// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! The unprivileged end runs once *inside* `axis run`. The privileged end
//! owns the pipes, deadline and a dedicated cgroup per lease. Only processes
//! present before the first command may survive between commands.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use nix::{errno::Errno, sys::signal::{kill, Signal}, unistd::Pid};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, BufReader},
    process::{Child, ChildStderr, ChildStdin, ChildStdout},
    time::{sleep, timeout},
};

use super::refuse;
use crate::{
    collect_child_output, command_with_stdio, degradation_markers, kill_and_reap, prepare_command, read_json_line, reap_orphans,
    write_frame, Cancel, CommandOutput, RunnerConfig, RunnerError, ToolCommandSpec, DEFAULT_MAX_REQUEST_BYTES,
};

const START_GRACE: Duration = Duration::from_secs(2);
const IPC_GRACE: Duration = Duration::from_secs(1);
const LOG_LIMIT: usize = 64 * 1024;
const CANCEL_KILL_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    sequence: u64,
    argv: Vec<String>,
    env: BTreeMap<String, String>,
    timeout_ms: u64,
    max_output: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Response {
    Ready { pid: i32 },
    Finished { sequence: u64, result: Result<CommandOutput, RunnerError> },
}

fn io_error(error: impl std::fmt::Display) -> RunnerError {
    RunnerError::Io(format!("lease supervisor: {error}"))
}

/// Internal subcommand. There is no socket, token, helper connection, or
/// privilege transition here. Its children receive new stdio, never these
/// pipes. Non-dumpability prevents a same-uid child reopening them via proc.
pub async fn run_supervisor() -> Result<(), RunnerError> {
    if nix::unistd::geteuid().is_root() {
        return Err(refuse("lease supervisor cannot run as root"));
    }
    nix::sys::prctl::set_dumpable(false).map_err(|e| RunnerError::Configuration(e.to_string()))?;
    let mut input = BufReader::new(tokio::io::stdin());
    let mut output = tokio::io::stdout();
    let cwd = std::env::current_dir().map_err(io_error)?;
    write_frame(&mut output, &Response::Ready { pid: nix::unistd::getpid().as_raw() }).await?;
    for sequence in 1..=u64::MAX {
        let frame = read_json_line(&mut input, DEFAULT_MAX_REQUEST_BYTES).await.map_err(io_error)?;
        let cmd: Command = serde_json::from_slice(&frame).map_err(|_| refuse("invalid supervisor IPC"))?;
        if cmd.sequence != sequence || cmd.argv.is_empty() {
            return Err(refuse("invalid supervisor sequence or argv"));
        }
        let mut args = cmd.argv.into_iter();
        let spec = ToolCommandSpec {
            program: args.next().ok_or_else(|| refuse("missing command"))?.into(),
            args: args.collect(),
            cwd: cwd.clone(),
            env: cmd.env,
            project: None, // inherited from the supervisor, including the stable bind
        };
        let result = execute_in_lease(&spec, cmd.max_output, cmd.timeout_ms).await;
        write_frame(&mut output, &Response::Finished { sequence, result }).await?;
    }
    Err(refuse("supervisor sequence exhausted"))
}

/// AXIS already owns this group. Keep the command in it: a new group is
/// forbidden, and signalling the inherited group would kill the supervisor.
/// The outer runner verifies the entire lease cgroup after every response.
async fn execute_in_lease(spec: &ToolCommandSpec, max_output: usize, timeout_ms: u64) -> Result<CommandOutput, RunnerError> {
    let mut child = command_with_stdio(spec, Stdio::null())?
        .spawn()
        .map_err(|error| RunnerError::SpawnFailed(error.to_string()))?;
    let output = collect_child_output(&mut child, max_output, timeout_ms, &Cancel::default()).await;
    if output.is_err() && child.id().is_some() {
        child.kill().await.map_err(io_error)?;
    }
    output
}

/// Read the kernel's membership, never the tool's claim about its children.
/// A missing controller/file, malformed pid or unreadable proc is fatal.
fn members(group: &Path) -> Result<BTreeSet<i32>, RunnerError> {
    let mut live = BTreeSet::new();
    for line in fs::read_to_string(group.join("cgroup.procs")).map_err(io_error)?.lines() {
        let pid = line.parse::<i32>().ok().filter(|p| *p > 1).ok_or_else(|| refuse("invalid cgroup pid"))?;
        match fs::read_to_string(format!("/proc/{pid}/status")) {
            Ok(status) if status.lines().any(|s| s.starts_with("State:") && s.contains('Z')) => {}
            Ok(_) => { live.insert(pid); }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_error(e)),
        }
    }
    Ok(live)
}

/// Kill all descendants, including process groups created with setsid.
/// Re-read until the exact pre-command membership is restored. Never use a
/// UID-wide kill here: another lease's supervisor runs as the same uid.
async fn restore_members(group: &Path, trusted: &BTreeSet<i32>) -> Result<(), RunnerError> {
    for _ in 0..100 {
        let live = members(group)?;
        if live == *trusted {
            reap_orphans();
            return Ok(());
        }
        if !trusted.is_subset(&live) {
            return Err(refuse("AXIS or supervisor exited"));
        }
        kill_new_members(group, trusted)?;
        sleep(Duration::from_millis(2)).await;
    }
    Err(refuse("cannot verify cgroup cleanup"))
}

/// What a command started, killed while its supervisor still runs it.
fn kill_new_members(group: &Path, trusted: &BTreeSet<i32>) -> Result<(), RunnerError> {
    for &pid in members(group)?.difference(trusted) {
        match kill(Pid::from_raw(pid), Signal::SIGKILL) {
            Ok(()) | Err(Errno::ESRCH) => {}
            Err(_) => return Err(refuse("cannot kill tool descendant")),
        }
    }
    Ok(())
}

pub(super) fn kill_group(group: &Path) -> Result<(), RunnerError> {
    // cgroup.kill is atomic across forks and process group changes. In
    // particular never create a regular file in place of a missing control.
    let mut control = fs::OpenOptions::new().write(true).open(group.join("cgroup.kill")).map_err(io_error)?;
    io::Write::write_all(&mut control, b"1").map_err(io_error)
}

pub(super) async fn empty_group(group: &Path) -> Result<(), RunnerError> {
    kill_group(group)?;
    restore_members(group, &BTreeSet::new()).await
}

pub(super) struct Supervisor {
    child: Child,
    tx: ChildStdin,
    rx: BufReader<ChildStdout>,
    stderr: ChildStderr,
    logs: Vec<u8>,
    group: PathBuf,
    trusted: BTreeSet<i32>,
    sequence: u64,
}

impl Supervisor {
    pub(super) async fn start(spec: &ToolCommandSpec, config: &RunnerConfig) -> Result<Self, RunnerError> {
        kill_group(&config.call_cgroup)?;
        let mut child = prepare_command(spec, Stdio::piped())?.spawn().map_err(io_error)?;
        let mut this = Self {
            tx: child.stdin.take().ok_or_else(|| refuse("missing supervisor input"))?,
            rx: BufReader::new(child.stdout.take().ok_or_else(|| refuse("missing supervisor output"))?),
            stderr: child.stderr.take().ok_or_else(|| refuse("missing AXIS diagnostics"))?,
            child, logs: Vec::new(), group: config.call_cgroup.clone(), trusted: BTreeSet::new(), sequence: 0,
        };
        if let Err(error) = timeout(START_GRACE, this.ready()).await.unwrap_or_else(|_| Err(refuse("supervisor startup timeout"))) {
            let _ = this.stop().await;
            return Err(error);
        }
        Ok(this)
    }

    async fn ready(&mut self) -> Result<(), RunnerError> {
        // Native AXIS logs its child's PID on stdout *after* spawning it and
        // installing the parent guard. The child can write Ready first. Drain
        // both before sampling the group or sending the first command.
        let mut started = None;
        let mut ready = None;
        let pid = loop {
            let frame = self.read_line(LOG_LIMIT).await?;
            let text = String::from_utf8_lossy(&frame);
            if text.starts_with('{') {
                let Ok(Response::Ready { pid }) = serde_json::from_slice(&frame) else {
                    return Err(refuse("expected supervisor readiness"));
                };
                if ready.replace(pid).is_some() {
                    return Err(refuse("duplicate supervisor readiness"));
                }
            } else if text.contains("axis_sandbox::") || text.contains("axis_proxy::") || text.starts_with("AXIS:") {
                record_log(&mut self.logs, &frame)?;
                if let Some((prefix, value)) = text.rsplit_once(" started, pid=") {
                    let pid = value.parse::<i32>().map_err(|_| refuse("invalid AXIS startup pid"))?;
                    if !prefix.contains("axis_sandbox::linux") || started.replace(pid).is_some() {
                        return Err(refuse("unexpected AXIS startup banner"));
                    }
                }
            } else {
                return Err(refuse("invalid supervisor IPC"));
            }
            if let (Some(axis_pid), Some(pid)) = (started, ready) {
                if axis_pid != pid {
                    return Err(refuse("AXIS and supervisor startup pids differ"));
                }
                break pid;
            }
        };
        self.trusted = members(&self.group)?;
        let wrapper = self.child.id().and_then(|pid| i32::try_from(pid).ok()).ok_or_else(|| refuse("AXIS exited"))?;
        if !self.trusted.contains(&pid) || !self.trusted.contains(&wrapper) {
            return Err(refuse("AXIS supervisor is not in its lease cgroup"));
        }
        self.verify_idle()
    }

    pub(super) fn verify_idle(&mut self) -> Result<(), RunnerError> {
        if self.child.try_wait().map_err(io_error)?.is_some() || members(&self.group)? != self.trusted {
            return Err(refuse("AXIS supervisor exited or left descendants"));
        }
        Ok(())
    }

    /// Keep the same pending line read across diagnostic writes.
    async fn read_line(&mut self, limit: usize) -> Result<Vec<u8>, RunnerError> {
        let mut buf = [0; 4096];
        let line = read_json_line(&mut self.rx, limit);
        tokio::pin!(line);
        loop {
            tokio::select! {
                biased;
                n = self.stderr.read(&mut buf) => {
                    let n = n.map_err(io_error)?;
                    if n == 0 { return Err(refuse("supervisor diagnostic pipe closed")); }
                    record_log(&mut self.logs, &buf[..n])?;
                }
                result = &mut line => return result.map_err(io_error),
            }
        }
    }

    /// The inner result is an ordinary command outcome, including timeout
    /// or output overflow. An outer error permanently poisons this lease.
    /// A cancel kills what the command started until the supervisor answers.
    pub(super) async fn command(
        &mut self, argv: Vec<String>, env: BTreeMap<String, String>, timeout_ms: u64, max_output: usize, cancel: &Cancel,
    ) -> Result<Result<CommandOutput, RunnerError>, RunnerError> {
        self.verify_idle()?;
        self.sequence = self.sequence.checked_add(1).ok_or_else(|| refuse("supervisor sequence exhausted"))?;
        let cmd = Command { sequence: self.sequence, argv, env, timeout_ms, max_output };
        let (group, trusted) = (self.group.clone(), self.trusted.clone());
        let exchange = async {
            write_frame(&mut self.tx, &cmd).await?;
            let frame = self.read_line(max_output.saturating_mul(4).saturating_add(LOG_LIMIT)).await?;
            serde_json::from_slice(&frame).map_err(|_| refuse("invalid supervisor IPC"))
        };
        let killing = async {
            cancel.wait().await;
            loop {
                kill_new_members(&group, &trusted)?;
                sleep(CANCEL_KILL_INTERVAL).await;
            }
        };
        let answered = async {
            tokio::select! {
                response = exchange => response,
                failed = killing => failed,
            }
        };
        let response = timeout(Duration::from_millis(timeout_ms) + IPC_GRACE, answered).await
            .map_err(|_| refuse("supervisor IPC deadline"))??;
        let Response::Finished { sequence, result } = response else { return Err(refuse("unexpected supervisor IPC")) };
        if sequence != self.sequence || result.as_ref().is_ok_and(|o| o.stdout.len() + o.stderr.len() > max_output) {
            return Err(refuse("invalid supervisor reply"));
        }
        restore_members(&self.group, &self.trusted).await?;
        self.verify_idle()?;
        Ok(result)
    }

    pub(super) async fn stop(&mut self) -> Result<(), RunnerError> {
        timeout(IPC_GRACE, kill_and_reap(&mut self.child)).await.map_err(|_| refuse("supervisor reap timeout"))?;
        if self.child.try_wait().map_err(io_error)?.is_none() {
            return Err(refuse("supervisor not reaped"));
        }
        empty_group(&self.group).await
    }
}

fn record_log(logs: &mut Vec<u8>, bytes: &[u8]) -> Result<(), RunnerError> {
    if logs.len() + bytes.len() > LOG_LIMIT {
        return Err(refuse("excessive AXIS diagnostics"));
    }
    logs.extend_from_slice(bytes);
    if !degradation_markers(&[&String::from_utf8_lossy(logs)]).is_empty() {
        return Err(refuse("AXIS enforcement degraded"));
    }
    Ok(())
}
