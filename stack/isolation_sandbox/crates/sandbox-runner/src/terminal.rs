// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! A harness on a pty: the runner's end of its terminal.
//!
//! The runner opens the pty, dials the helper's terminal port and says hello
//! with its one-time token, then starts the harness with the pty as its
//! controlling terminal: in the child, before the harness's profile applies
//! as for any start, it gives the harness a session of its own on the pty.
//! The runner frames what crosses the port; the harness only ever has its
//! pty. When the host's end goes away the pty is hung up, as a terminal that
//! closes is.

use std::{
    fs::OpenOptions,
    io,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::{fs::OpenOptionsExt, process::ExitStatusExt},
    },
    process::Stdio,
    time::Duration,
};

use nix::{
    fcntl::{fcntl, FcntlArg, OFlag},
    pty::{grantpt, posix_openpt, ptsname_r, unlockpt, PtyMaster},
    sys::signal::{killpg, Signal},
    unistd::tcgetpgrp,
};
use sandbox_protocol::{
    read_terminal_frame, write_json_line, write_terminal_frame, TerminalFrame, TerminalHello,
    TtySize, RUNNER_PROTOCOL_VERSION, TERMINAL_VSOCK_PORT,
};
use tokio::{
    io::unix::AsyncFd,
    process::{Child, Command},
    sync::mpsc,
    time::timeout,
};

use crate::{
    connect,
    harness_profile::{Prepared, Refusals},
    Channel, RunnerConfig, RunnerError, ToolCommandSpec, Transport, TOOL_PATH,
};

const READ_CHUNK: usize = 16 * 1024;
/// After the harness exits, how long the last of its output has to drain.
const DRAIN: Duration = Duration::from_millis(200);
/// After the host's end goes, how long the harness has to exit on its hangup
/// before it is killed.
const HANGUP_GRACE: Duration = Duration::from_secs(2);

/// Where the terminal is dialed: the terminal port beside the runner's own
/// vsock port, or `terminal.sock` beside the runner's unix socket.
pub(crate) fn transport(runner: &Transport) -> Transport {
    match runner {
        Transport::Vsock { cid, .. } => Transport::Vsock {
            cid: *cid,
            port: TERMINAL_VSOCK_PORT,
        },
        Transport::Unix(path) => Transport::Unix(path.with_file_name("terminal.sock")),
    }
}

/// Starts the harness `spec` names, under `profile`, on a pty of `size`, and
/// relays the pty on a connection of its own. Returns the harness's pid.
pub(crate) async fn start(
    config: &RunnerConfig,
    spec: &ToolCommandSpec,
    size: TtySize,
    token: &str,
    request_id: &str,
    profile: Option<&Prepared>,
) -> Result<i32, RunnerError> {
    let (master, slave) = open_pty(size)?;
    let mut stream = connect(&transport(&config.transport)).await?;
    let hello = TerminalHello {
        version: RUNNER_PROTOCOL_VERSION,
        token: token.to_owned(),
        request_id: request_id.to_owned(),
    };
    write_json_line(&mut stream, &hello)
        .await
        .map_err(|error| RunnerError::Io(format!("terminal hello: {error}")))?;

    let (refused_tx, refused) = mpsc::unbounded_channel();
    let child = spawn(config, spec, &slave, profile, Some(refused_tx))?;
    drop(slave);
    let pid = child
        .id()
        .and_then(|id| i32::try_from(id).ok())
        .ok_or_else(|| RunnerError::SpawnFailed("the harness has no pid".into()))?;
    let master = AsyncFd::new(master).map_err(|error| RunnerError::SpawnFailed(format!("pty: {error}")))?;
    tokio::spawn(relay(child, master, stream, size, refused));
    Ok(pid)
}

/// A pty of `size`: its master, non-blocking, and its slave.
fn open_pty(size: TtySize) -> Result<(PtyMaster, OwnedFd), RunnerError> {
    let failed = |what: &str, error: &dyn std::fmt::Display| RunnerError::SpawnFailed(format!("{what}: {error}"));
    // The master is close-on-exec from the start, so no process started
    // meanwhile (nor the harness) ever holds it.
    let master = posix_openpt(OFlag::O_RDWR | OFlag::O_NOCTTY | OFlag::O_CLOEXEC)
        .map_err(|error| failed("posix_openpt", &error))?;
    grantpt(&master).map_err(|error| failed("grantpt", &error))?;
    unlockpt(&master).map_err(|error| failed("unlockpt", &error))?;
    let name = ptsname_r(&master).map_err(|error| failed("ptsname", &error))?;
    let slave: OwnedFd = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open(&name)
        .map_err(|error| failed(&name, &error))?
        .into();
    set_size(&master, size).map_err(|error| failed("pty size", &error))?;
    let flags = fcntl(master.as_raw_fd(), FcntlArg::F_GETFL).map_err(|error| failed("pty flags", &error))?;
    fcntl(
        master.as_raw_fd(),
        FcntlArg::F_SETFL(OFlag::from_bits_truncate(flags) | OFlag::O_NONBLOCK),
    )
    .map_err(|error| failed("pty flags", &error))?;
    Ok((master, slave))
}

/// As `spawn_detached_harness`, with the pty for stdin, stdout and stderr,
/// and a session of its own with the pty as its controlling terminal, made
/// in the child before the profile applies (the profile lets the harness
/// execute no `setsid`). Not a process group of its own: a group leader
/// cannot start a session.
#[allow(unsafe_code)]
fn spawn(
    config: &RunnerConfig,
    spec: &ToolCommandSpec,
    slave: &OwnedFd,
    profile: Option<&Prepared>,
    refused: Option<Refusals>,
) -> Result<Child, RunnerError> {
    let stdio = || {
        slave
            .try_clone()
            .map(Stdio::from)
            .map_err(|error| RunnerError::SpawnFailed(format!("pty: {error}")))
    };
    let mut command = Command::new(&spec.program);
    command
        .args(&spec.args)
        .current_dir(&spec.cwd)
        .env_clear()
        .env("PATH", spec.env.get("PATH").map_or(TOOL_PATH, String::as_str))
        .env("HOME", &config.harness_home)
        .env("TMPDIR", "/tmp")
        .env("LANG", "C.UTF-8")
        .env("TERM", "xterm-256color")
        .envs(&spec.env)
        .stdin(stdio()?)
        .stdout(stdio()?)
        .stderr(stdio()?);
    // SAFETY: runs in the forked child before exec, after its stdin became the
    // pty; setsid and ioctl are system calls on no shared data.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    if let Some(project) = &spec.project {
        crate::project::install(&mut command, project)?;
    }
    if let Some(profile) = profile {
        profile
            .install_async(&mut command, refused)
            .map_err(|error| RunnerError::SpawnFailed(format!("harness exec gate: {error}")))?;
    }
    command
        .spawn()
        .map_err(|error| RunnerError::SpawnFailed(error.to_string()))
}

#[allow(unsafe_code)]
fn set_size(master: &impl AsRawFd, size: TtySize) -> io::Result<()> {
    let winsize = libc::winsize {
        ws_row: size.rows,
        ws_col: size.cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCSWINSZ reads one `winsize` through the pointer, which
    // outlives the call, from a pty master this module opened.
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &raw const winsize) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The kernel signals the terminal's foreground process group when the size
/// changes. An unchanged size is signalled too, so the harness draws its
/// screen again for a client that has just attached.
fn resize(master: &AsyncFd<PtyMaster>, size: TtySize, unchanged: bool) {
    if set_size(master.get_ref(), size).is_ok() && unchanged {
        if let Ok(group) = tcgetpgrp(master.get_ref().as_fd()) {
            let _ = killpg(group, Signal::SIGWINCH);
        }
    }
}

async fn write_master(master: &AsyncFd<PtyMaster>, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        let mut ready = master.writable().await?;
        match ready.try_io(|pty| nix::unistd::write(pty.get_ref(), bytes).map_err(io::Error::from)) {
            Ok(Ok(written)) => bytes = &bytes[written..],
            Ok(Err(error)) => return Err(error),
            Err(_would_block) => {}
        }
    }
    Ok(())
}

/// One read of the pty's output; `None` once every slave end has closed
/// (Linux reports that as EIO).
async fn read_master(master: &AsyncFd<PtyMaster>, buf: &mut [u8]) -> Option<usize> {
    loop {
        let mut ready = master.readable().await.ok()?;
        match ready.try_io(|pty| nix::unistd::read(pty.get_ref().as_raw_fd(), buf).map_err(io::Error::from)) {
            Ok(Ok(0) | Err(_)) => return None,
            Ok(Ok(read)) => return Some(read),
            Err(_would_block) => {}
        }
    }
}

fn exit_code(status: std::process::ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

async fn relay(
    mut child: Child,
    master: AsyncFd<PtyMaster>,
    stream: Box<dyn Channel>,
    mut size: TtySize,
    mut refused: mpsc::UnboundedReceiver<()>,
) {
    let (mut read, mut write) = tokio::io::split(stream);
    // Frames are read whole in a task of their own: a read cancelled half
    // way through a frame would lose its place in the stream.
    let (keys_tx, mut keys) = mpsc::channel::<TerminalFrame>(64);
    let reader = tokio::spawn(async move {
        while let Ok(Some(frame)) = read_terminal_frame(&mut read).await {
            if keys_tx.send(frame).await.is_err() {
                break;
            }
        }
    });
    let mut buf = vec![0_u8; READ_CHUNK];
    let mut output = true;
    let mut gate = true;
    let exited = loop {
        tokio::select! {
            // A burst of refusals, one frame.
            told = refused.recv(), if gate => match told {
                Some(()) => {
                    let mut count = 1_u32;
                    while refused.try_recv().is_ok() {
                        count = count.saturating_add(1);
                    }
                    if write_terminal_frame(&mut write, &TerminalFrame::Refused(count)).await.is_err() {
                        break None;
                    }
                }
                None => gate = false,
            },
            read = read_master(&master, &mut buf), if output => match read {
                Some(n) => {
                    if write_terminal_frame(&mut write, &TerminalFrame::Data(buf[..n].to_vec())).await.is_err() {
                        break None;
                    }
                }
                None => output = false,
            },
            frame = keys.recv() => match frame {
                Some(TerminalFrame::Data(bytes)) => {
                    let _ = write_master(&master, &bytes).await;
                }
                Some(TerminalFrame::Resize(new)) => {
                    resize(&master, new, new == size);
                    size = new;
                }
                // Only keys and sizes come down; anything else, or the end
                // of the host's stream, is the host gone.
                Some(_) | None => break None,
            },
            // As PID 1 the runner reaps orphans before each request, and may
            // take the harness's status first: then it exited, code unknown.
            status = child.wait() => break Some(status.map_or(-1, exit_code)),
        }
    };
    reader.abort();
    if let Some(code) = exited {
        // What the harness wrote just before it exited.
        while output {
            match timeout(DRAIN, read_master(&master, &mut buf)).await {
                Ok(Some(n)) => {
                    if write_terminal_frame(&mut write, &TerminalFrame::Data(buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
                _ => output = false,
            }
        }
        let _ = write_terminal_frame(&mut write, &TerminalFrame::Exit(code)).await;
        tracing::info!(code, "harness on a terminal exited");
        return;
    }
    // The host's end went: hang up the pty, which ends the harness's session.
    drop(master);
    if timeout(HANGUP_GRACE, child.wait()).await.is_err() {
        let _ = child.kill().await;
    }
    tracing::info!("terminal closed by the host; the harness was hung up");
}

#[cfg(test)]
mod tests {
    use std::{
        path::Path,
        sync::atomic::{AtomicU32, Ordering},
    };

    use sandbox_protocol::{read_json_line, EnforcementReport, RunnerResponse};
    use tokio::{
        io::{duplex, AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream},
        net::{UnixListener, UnixStream},
        task::JoinHandle,
    };

    use super::*;
    use crate::serve_stream;

    /// A shell on the pty that reports what it was given, reads a line, and
    /// exits 3 on its first SIGWINCH after printing its size. Its pty's
    /// master would show as a ptmx fd whose fdinfo names the pty's index.
    const SCRIPT: &str = r#"stty size
n=$(tty); n=${n#/dev/pts/}; echo "pts=$n."
held=no
for f in /proc/$$/fd/*; do
  case "$(readlink "$f")" in *ptmx) grep -qx "tty-index:[[:space:]]*$n" "/proc/$$/fdinfo/${f##*/}" && held=yes ;; esac
done
echo "master-held=$held"
awk '{ print "leader=" ($6 == $1) " tty=" ($7 != 0) }' /proc/$$/stat
echo ready
read line
echo got:$line
trap 'echo trapped; stty size; exit 3' WINCH
echo armed
while :; do sleep 0.05; done"#;

    struct Started {
        terminal: UnixStream,
        pid: i32,
        _host: BufReader<DuplexStream>,
        _runner: JoinHandle<Result<(), RunnerError>>,
        dir: std::path::PathBuf,
    }

    impl Drop for Started {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// The runner serving a host on an in-memory channel, asked to start
    /// `SCRIPT` on a 24x80 pty: its terminal, once its hello checked out.
    async fn start_script() -> Started {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sbx-runner-tty-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("work")).unwrap();
        let listener = UnixListener::bind(dir.join("terminal.sock")).unwrap();
        let config = RunnerConfig {
            transport: Transport::Unix(dir.join("runner.sock")),
            harness_home: dir.clone(),
            harness_root: dir.join("harness"),
            workspace_path: dir.join("work"),
            ..RunnerConfig::default()
        };
        let (runner_end, host_end) = duplex(1 << 20);
        let runner = tokio::spawn(async move {
            serve_stream(runner_end, &config, "secret".into(), EnforcementReport::default()).await
        });
        let mut host = BufReader::new(host_end);
        let mut line = String::new();
        host.read_line(&mut line).await.unwrap();
        let request = serde_json::json!({
            "operation": "start_harness", "version": RUNNER_PROTOCOL_VERSION, "request_id": "r1",
            "argv": ["/bin/sh", "-c", SCRIPT], "cwd": dir.to_str().unwrap(),
            "env": {"PATH": "/usr/bin:/bin"}, "tty": {"rows": 24, "cols": 80},
        });
        host.get_mut().write_all(format!("{request}\n").as_bytes()).await.unwrap();

        let (terminal, _) = timeout(Duration::from_secs(10), listener.accept()).await.unwrap().unwrap();
        let mut terminal = BufReader::new(terminal);
        let hello: TerminalHello = serde_json::from_slice(&read_json_line(&mut terminal, 4096).await.unwrap()).unwrap();
        assert_eq!((hello.token.as_str(), hello.request_id.as_str()), ("secret", "r1"));
        assert!(terminal.buffer().is_empty(), "nothing before the harness starts");

        line.clear();
        timeout(Duration::from_secs(10), host.read_line(&mut line)).await.unwrap().unwrap();
        let RunnerResponse::HarnessStarted { pid, waited, .. } = serde_json::from_str(line.trim_end()).unwrap() else {
            panic!("expected harness_started: {line}");
        };
        assert!(pid > 0 && !waited, "{line}");
        Started {
            terminal: terminal.into_inner(),
            pid,
            _host: host,
            _runner: runner,
            dir,
        }
    }

    /// Output from the terminal until it contains `want`; the exit code if
    /// the harness exits first.
    async fn until(terminal: &mut UnixStream, seen: &mut String, want: &str) -> Option<i32> {
        let found = timeout(Duration::from_secs(10), async {
            while !seen.contains(want) {
                match read_terminal_frame(terminal).await.unwrap() {
                    Some(TerminalFrame::Data(bytes)) => seen.push_str(&String::from_utf8_lossy(&bytes)),
                    Some(TerminalFrame::Exit(code)) => return Some(code),
                    other => panic!("unexpected {other:?}"),
                }
            }
            None
        })
        .await;
        found.unwrap_or_else(|_| panic!("no {want:?} in time; saw {seen:?}"))
    }

    async fn exits_after(terminal: &mut UnixStream, seen: &mut String, want: &str) -> i32 {
        assert_eq!(until(terminal, seen, want).await, None, "exited before {want:?}");
        loop {
            match timeout(Duration::from_secs(10), read_terminal_frame(terminal)).await.unwrap().unwrap() {
                Some(TerminalFrame::Data(bytes)) => seen.push_str(&String::from_utf8_lossy(&bytes)),
                Some(TerminalFrame::Exit(code)) => return code,
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    fn gone(pid: i32) -> bool {
        !Path::new(&format!("/proc/{pid}")).exists()
    }

    /// Whether `pid` holds the master of /dev/pts/`index`.
    fn holds_master(pid: &str, index: &str) -> bool {
        std::fs::read_dir(format!("/proc/{pid}/fdinfo")).unwrap().flatten().any(|entry| {
            std::fs::read_to_string(entry.path())
                .is_ok_and(|info| info.lines().any(|l| l.split_whitespace().eq(["tty-index:", index])))
        })
    }

    #[tokio::test]
    async fn the_harness_leads_its_own_session_on_the_pty_and_holds_nothing_else() {
        let mut s = start_script().await;
        let mut seen = String::new();
        until(&mut s.terminal, &mut seen, "ready").await;
        assert!(seen.contains("24 80"), "{seen}");
        assert!(seen.contains("leader=1 tty=1"), "{seen}");
        let index = seen.split("pts=").nth(1).and_then(|rest| rest.split('.').next()).unwrap();
        // The runner (this process) holds the master, so the check can see one...
        assert!(holds_master("self", index), "the runner holds no master for pts/{index}");
        // ...and the harness does not.
        assert!(seen.contains("master-held=no"), "{seen}");

        write_terminal_frame(&mut s.terminal, &TerminalFrame::Data(b"hello\r".to_vec())).await.unwrap();
        until(&mut s.terminal, &mut seen, "got:hello").await;
        until(&mut s.terminal, &mut seen, "armed").await;
        // A new size reaches the harness as the kernel's SIGWINCH.
        let size = TtySize { rows: 40, cols: 120 };
        write_terminal_frame(&mut s.terminal, &TerminalFrame::Resize(size)).await.unwrap();
        assert_eq!(exits_after(&mut s.terminal, &mut seen, "trapped").await, 3);
        assert!(seen.contains("40 120"), "{seen}");
    }

    #[tokio::test]
    async fn an_unchanged_size_still_signals_the_harness_to_redraw() {
        let mut s = start_script().await;
        let mut seen = String::new();
        until(&mut s.terminal, &mut seen, "ready").await;
        write_terminal_frame(&mut s.terminal, &TerminalFrame::Data(b"x\r".to_vec())).await.unwrap();
        until(&mut s.terminal, &mut seen, "armed").await;
        let size = TtySize { rows: 24, cols: 80 };
        write_terminal_frame(&mut s.terminal, &TerminalFrame::Resize(size)).await.unwrap();
        assert_eq!(exits_after(&mut s.terminal, &mut seen, "trapped").await, 3);
    }

    #[tokio::test]
    async fn the_host_closing_its_end_hangs_the_harness_up() {
        let mut s = start_script().await;
        let mut seen = String::new();
        until(&mut s.terminal, &mut seen, "ready").await;
        assert!(!gone(s.pid));
        s.terminal.shutdown().await.unwrap();
        let pid = s.pid;
        drop(s);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !gone(pid) {
            assert!(std::time::Instant::now() < deadline, "harness {pid} still runs after its terminal closed");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Builtins only, since under its profile the harness can start no
    /// process; a write outside its tree shows the profile is on.
    const UNDER_PROFILE: &str = r#"read -r pid comm state ppid pgrp session tty rest < /proc/$$/stat
if [ "$session" = "$pid" ]; then l=1; else l=0; fi
if [ "$tty" != 0 ]; then t=1; else t=0; fi
echo "leader=$l tty=$t"
echo x > "$OUTSIDE" 2>/dev/null || echo refused-outside
echo ready
read line
echo "got:$line""#;

    async fn read_until(master: &AsyncFd<PtyMaster>, seen: &mut String, want: &str) {
        let mut buf = vec![0_u8; READ_CHUNK];
        let found = timeout(Duration::from_secs(10), async {
            while !seen.contains(want) {
                let n = read_master(master, &mut buf)
                    .await
                    .unwrap_or_else(|| panic!("the pty closed; saw {seen:?}"));
                seen.push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        })
        .await;
        found.unwrap_or_else(|_| panic!("no {want:?} in time; saw {seen:?}"));
    }

    #[tokio::test]
    async fn under_its_profile_the_harness_still_leads_a_session_on_the_pty() {
        use crate::harness_profile::{landlock_abi, prepare, Paths, ELF_LOADER, MIN_LANDLOCK_ABI};
        match landlock_abi() {
            Ok(abi) if abi >= MIN_LANDLOCK_ABI => {}
            other => {
                eprintln!("skipping: this kernel cannot apply the profile ({other:?})");
                return;
            }
        }
        let dir = std::env::temp_dir().join(format!("sbx-runner-tty-profile-{}", std::process::id()));
        let outside = dir.with_extension("outside");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&outside);
        std::fs::create_dir_all(&dir).unwrap();
        let sh = std::fs::canonicalize("/bin/sh").unwrap();
        let paths = Paths {
            execute: vec![sh.clone(), ELF_LOADER.into()],
            write: vec![dir.clone()],
            devices: vec!["/dev/null".into()],
        };
        let profile = prepare(&paths, None).unwrap();
        let config = RunnerConfig {
            harness_home: dir.clone(),
            ..RunnerConfig::default()
        };
        let spec = ToolCommandSpec {
            program: sh,
            args: vec!["-c".into(), UNDER_PROFILE.into()],
            cwd: dir.clone(),
            env: std::collections::BTreeMap::from([("OUTSIDE".to_owned(), outside.display().to_string())]),
            project: None,
        };
        let (master, slave) = open_pty(TtySize { rows: 24, cols: 80 }).unwrap();
        let mut child = spawn(&config, &spec, &slave, Some(&profile), None).unwrap();
        drop(slave);
        let master = AsyncFd::new(master).unwrap();
        let mut seen = String::new();
        read_until(&master, &mut seen, "ready").await;
        assert!(seen.contains("leader=1 tty=1"), "{seen}");
        assert!(seen.contains("refused-outside") && !outside.exists(), "the profile is not on: {seen}");
        write_master(&master, b"hi\n").await.unwrap();
        read_until(&master, &mut seen, "got:hi").await;
        let status = timeout(Duration::from_secs(10), child.wait()).await.unwrap().unwrap();
        assert_eq!(status.code(), Some(0), "{seen}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_terminal_is_dialed_beside_the_runner() {
        assert_eq!(
            transport(&Transport::Vsock { cid: 2, port: 10_240 }),
            Transport::Vsock { cid: 2, port: TERMINAL_VSOCK_PORT }
        );
        assert_eq!(
            transport(&Transport::Unix("/run/sbx/runner.sock".into())),
            Transport::Unix("/run/sbx/terminal.sock".into())
        );
    }
}
