// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Exercise the real framed runner and the supervisor executable. At the
//! process boundary stand in for setpriv and AXIS; cgroup controls are files,
//! as in the runner's limit tests. This is not proof of guest enforcement.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use sandbox_protocol::{
    read_json_line, write_json_line, AxisMode, EnforcementReport, RunnerHello, RunnerResponse,
    GUEST_TOOL_GID, GUEST_TOOL_UID, RUNNER_PROTOCOL_VERSION,
};
use sandbox_runner::{probe_enforcement, serve_stream, RunnerConfig, ToolUser, Transport};
use serde_json::{json, Value};
use tokio::{
    io::{duplex, BufReader, DuplexStream},
    sync::{Mutex, MutexGuard},
};

static ONE_RUNNER: Mutex<()> = Mutex::const_new(());

fn script(path: &Path, text: &str) {
    fs::write(path, format!("#!/bin/sh\nset -eu\n{text}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

struct Guest {
    root: PathBuf,
    mode: AxisMode,
    wire: BufReader<DuplexStream>,
    _runner: MutexGuard<'static, ()>,
}

impl Drop for Guest {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Guest {
    async fn new(mode: AxisMode) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let one_runner = ONE_RUNNER.lock().await;
        let n = N.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("mode-{}-{}-{n}", std::process::id(), mode.as_str()));
        let _ = fs::remove_dir_all(&root);
        for path in ["workspace/L1", "workspace/L2", "policies", "project", "cg/call", "cg/call-L1", "cg/call-L2"] {
            fs::create_dir_all(root.join(path)).unwrap();
        }
        fs::write(root.join("cg/cgroup.controllers"), "memory cpu pids").unwrap();
        for group in ["call", "call-L1", "call-L2"] {
            fs::write(root.join(format!("cg/{group}/cgroup.kill")), "").unwrap();
        }
        let mut cfg = RunnerConfig {
            axis_mode: mode,
            workspace_path: root.join("workspace"),
            project_path: root.join("project"),
            call_policy_dir: root.join("policies"),
            call_cgroup: root.join("cg/call"),
            axis_path: root.join("axis"),
            setpriv_path: root.join("setpriv"),
            tool_user: Some(ToolUser { uid: nix::unistd::getuid().as_raw(), gid: nix::unistd::getgid().as_raw() }),
            max_output_bytes: 4096,
            ..RunnerConfig::default()
        };
        let group = if mode == AxisMode::PerLease { "call-${PWD##*/}" } else { "call" };
        script(&cfg.setpriv_path, &format!(r#"
root='{}'
printf '%s\n' "$*" >> "$root/priv"
while [ "$1" != -- ]; do shift; done
shift
group="$root/cg/{group}"
if [ -f "$group/cgroup.procs" ]; then
  [ "$(cat "$group/cgroup.procs")" = 0 ]
  echo $$ > "$group/cgroup.procs"
fi
exec "$@""#, root.display()));
        script(&cfg.axis_path, &format!(r#"
root='{}'
echo $$ >> "$root/starts"
if [ -e "$root/bad-ipc" ]; then echo not-json; exit 1; fi
[ "$1" = run ] && [ "$2" = --policy ] && [ -r "$3" ] && [ "$4" = -- ] || exit 5
shift 4
if [ "${{2-}}" = --lease-supervisor ]; then
  if [ -e "$root/ready-first" ]; then
    printf '{{"kind":"ready","pid":%s}}\n' "$$"
    printf 'INFO axis_sandbox::linux: sandbox test started, pid=%s\n' "$$"
    read -r request
    echo '{{"kind":"finished","sequence":1,"result":{{"Ok":{{"exit_code":0,"stdout":[111,107],"stderr":[]}}}}}}'
    read -r request
    exit 1
  fi
  pid=$$
  if [ -e "$root/mismatched-pid" ]; then pid=1; fi
  printf 'INFO axis_sandbox::linux: sandbox test started, pid=%s\n' "$pid"
  shift
  exec '{}' "$@"
fi
exec "$@""#, root.display(), env!("CARGO_BIN_EXE_sandbox-runner")));
        cfg.canary_path = Some(root.join("canary"));
        fs::write(root.join("canary"), "not-readable").unwrap();
        if mode == AxisMode::None {
            let measured = probe_enforcement(&cfg).await;
            assert!(!measured.probed && !measured.enforcing() && measured.axis_sha256.is_empty());
            assert!(!root.join("starts").exists(), "none invoked AXIS at startup");
        }
        let (runner, host) = duplex(8192);
        let enforcement = EnforcementReport {
            probed: mode != AxisMode::None,
            canary_blocked: mode != AxisMode::None,
            ..EnforcementReport::default()
        };
        tokio::spawn(async move {
            serve_stream(runner, &cfg, "one-token".into(), enforcement).await.unwrap();
        });
        let mut wire = BufReader::new(host);
        let hello: RunnerHello = serde_json::from_slice(&read_json_line(&mut wire, 4096).await.unwrap()).unwrap();
        assert_eq!(hello.axis_mode, mode);
        Self { root, mode, wire, _runner: one_runner }
    }

    fn request(&self, lease: &str, command: &str) -> Value {
        json!({"operation":"exec","lease_id":lease,"axis_mode":self.mode,
            "cwd":self.root.join("workspace").join(lease), "argv":["/bin/sh","-c",command],
            "env":{"CI":"yes"},"timeout_ms":2000,"policy":"test\n",
            "limits":{"tasks":12,"memory_mb":120,"cpu_millis":750}})
    }

    async fn send(&mut self, mut frame: Value) -> RunnerResponse {
        frame["version"] = json!(RUNNER_PROTOCOL_VERSION);
        frame["request_id"] = json!("call");
        write_json_line(self.wire.get_mut(), &frame).await.unwrap();
        let bytes = tokio::time::timeout(Duration::from_secs(6), read_json_line(&mut self.wire, 65_536)).await.unwrap().unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn exec(&mut self, lease: &str, command: &str, starts: u32) -> String {
        let reply = self.send(self.request(lease, command)).await;
        let RunnerResponse::Executed { execution, stdout, timed_out: false, exit_code: 0, .. } = reply else {
            panic!("exec: {reply:?}");
        };
        assert_eq!(execution.axis_mode, self.mode);
        assert_eq!(execution.lease_id, lease);
        assert_eq!(execution.axis_starts, starts);
        assert_eq!(execution.axis_invoked, starts > 0);
        assert_eq!(execution.axis_enforced, self.mode != AxisMode::None);
        assert_eq!(execution.policy_digest, "sha256:f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2");
        stdout
    }

    fn starts(&self) -> Vec<i32> {
        fs::read_to_string(self.root.join("starts")).unwrap_or_default().lines().map(|s| s.parse().unwrap()).collect()
    }

    async fn refused(&mut self, frame: Value, why: &str) {
        let reply = self.send(frame).await;
        let RunnerResponse::Error { error, .. } = reply else { panic!("expected {why}: {reply:?}") };
        assert!(error.message.contains(why), "expected {why}: {error:?}");
    }

    fn release(&self, lease: &str) -> Value {
        json!({"operation":"release_lease","lease_id":lease,"axis_mode":self.mode})
    }

    async fn cancel(&mut self, cancels: &str) {
        let frame = json!({"operation":"cancel","version":RUNNER_PROTOCOL_VERSION,"request_id":"stop","cancels":cancels});
        write_json_line(self.wire.get_mut(), &frame).await.unwrap();
    }

    /// Starts a call that would run 12 s, then touch `late`, and returns the
    /// pids of its shell and its `sleep`, once both run.
    async fn start_long_call(&mut self) -> Vec<i32> {
        let register = if self.mode == AxisMode::PerLease { " >> ../../cg/call-L1/cgroup.procs" } else { "" };
        let command = format!("echo $${register}; sleep 12 & echo $!{register}; echo $$ $! > pids; wait; touch late");
        let mut frame = self.request("L1", &command);
        frame["timeout_ms"] = json!(20_000);
        frame["version"] = json!(RUNNER_PROTOCOL_VERSION);
        frame["request_id"] = json!("call");
        write_json_line(self.wire.get_mut(), &frame).await.unwrap();
        let pids = self.root.join("workspace/L1/pids");
        for _ in 0..100 {
            if let Some(pids) = fs::read_to_string(&pids).ok().filter(|text| text.ends_with('\n')) {
                return pids.split_whitespace().map(|pid| pid.parse().unwrap()).collect();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the call never started");
    }

    async fn reply(&mut self, within: Duration) -> RunnerResponse {
        let bytes = tokio::time::timeout(within, read_json_line(&mut self.wire, 65_536)).await.unwrap().unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }
}

/// Dead, or a zombie its parent has yet to reap.
async fn all_gone(pids: &[i32]) -> bool {
    for _ in 0..50 {
        if pids.iter().all(|pid| {
            fs::read_to_string(format!("/proc/{pid}/stat"))
                .map_or(true, |stat| stat.rsplit_once(") ").is_some_and(|(_, rest)| rest.starts_with('Z')))
        }) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

#[tokio::test]
async fn axis_mode_two_calls_start_twice_once_or_never_and_every_call_runs() {
    for (mode, first, next) in [(AxisMode::PerCall, 1, 1), (AxisMode::PerLease, 1, 0), (AxisMode::None, 0, 0)] {
        let mut g = Guest::new(mode).await;
        assert_eq!(g.exec("L1", "echo first > file; echo \"$CI\"", first).await, "yes\n");
        assert_eq!(g.exec("L1", "cat file; echo second", next).await, "first\nsecond\n");
        assert_eq!(g.starts().len(), (first + next) as usize);
        assert!(matches!(g.send(g.release("L1")).await, RunnerResponse::LeaseReleased { .. }));
    }
}

#[tokio::test]
async fn axis_mode_ready_before_axis_start_is_not_invalid_supervisor_ipc() {
    let mut guest = Guest::new(AxisMode::PerLease).await;
    fs::write(guest.root.join("ready-first"), "").unwrap();
    assert_eq!(guest.exec("L1", "printf ok", 1).await, "ok");
    assert!(matches!(guest.send(guest.release("L1")).await, RunnerResponse::LeaseReleased { .. }));
}

#[tokio::test]
async fn axis_mode_mismatched_startup_pid_refuses_before_command() {
    let mut guest = Guest::new(AxisMode::PerLease).await;
    fs::write(guest.root.join("mismatched-pid"), "").unwrap();
    guest.refused(guest.request("L1", "touch unexpected"), "poison").await;
    assert!(!guest.root.join("workspace/L1/unexpected").exists());
}

#[tokio::test]
async fn axis_mode_lease_commands_stay_in_the_supervisors_process_group() {
    let mut guest = Guest::new(AxisMode::PerLease).await;
    // AXIS owns the process group. The real guest refuses a new group here.
    let group = r#"read -r pid name state parent pgid rest < /proc/self/stat; echo "$pgid""#;
    let first = guest.exec("L1", group, 1).await;
    let second = guest.exec("L1", group, 0).await;
    let supervisor = guest.starts()[0];
    assert!(matches!(guest.send(guest.release("L1")).await, RunnerResponse::LeaseReleased { .. }));
    assert_eq!(first.trim(), supervisor.to_string());
    assert_eq!(first, second);
}

#[tokio::test]
async fn axis_mode_each_lease_has_its_own_live_supervisor_until_release() {
    let mut g = Guest::new(AxisMode::PerLease).await;
    let one = g.exec("L1", "echo $PPID", 1).await;
    let two = g.exec("L2", "echo $PPID", 1).await;
    assert_ne!(one, two);
    assert_eq!(g.exec("L1", "echo $PPID", 0).await, one);
    let pids = g.starts();
    assert_eq!(pids.len(), 2);
    g.refused(json!({"operation":"export","path":"L1","max_bytes":10240}), "release").await;
    assert!(matches!(g.send(g.release("L1")).await, RunnerResponse::LeaseReleased { .. }));
    assert!(!Path::new(&format!("/proc/{}", pids[0])).exists(), "not reaped");
    assert_eq!(g.exec("L2", "echo $PPID", 0).await, two);
    g.refused(g.request("L1", "true"), "released").await;
    assert!(matches!(g.send(g.release("L2")).await, RunnerResponse::LeaseReleased { .. }));
}

#[tokio::test]
async fn axis_mode_a_binding_cannot_change_or_be_replaced() {
    let mut g = Guest::new(AxisMode::PerLease).await;
    g.exec("L1", "true", 1).await;
    for (field, value, why) in [
        ("policy", json!("test\r\n"), "binding"), // same canonical digest; different bytes
        ("policy", json!("other"), "binding"),
        ("limits", json!({"tasks":1,"memory_mb":10,"cpu_millis":10}), "binding"),
        ("stable_path", json!(true), "binding"),
        ("axis_mode", json!("none"), "mode"),
        ("tool_user", json!({"uid":0,"gid":0}), "unknown field"),
        ("project_path", json!("/tmp"), "unknown field"),
        ("lease_id", json!("L2"), "lease"),
        ("cwd", json!(g.root.join("workspace/L2")), "lease"),
    ] {
        let mut req = g.request("L1", "false");
        req[field] = value;
        g.refused(req, why).await;
    }
    fs::rename(g.root.join("workspace/L1"), g.root.join("old")).unwrap();
    fs::create_dir(g.root.join("workspace/L1")).unwrap();
    g.refused(g.request("L1", "true"), "binding").await;
    assert_eq!(g.starts().len(), 1);
    g.refused(g.release("L1"), "poison").await;
}

#[tokio::test]
async fn axis_mode_normalized_workspace_io_obeys_the_release_gate() {
    let mut g = Guest::new(AxisMode::PerLease).await;
    g.exec("L1", "true", 1).await;
    g.refused(json!({"operation":"export","path":"./L1","max_bytes":10240}), "release").await;
    g.refused(json!({"operation":"import","dest":"./L1","bytes":0}), "release").await;
    g.refused(json!({"operation":"import","dest":".","bytes":0}), "release").await;
    assert!(matches!(g.send(g.release("L1")).await, RunnerResponse::LeaseReleased { .. }));
}

#[tokio::test]
async fn axis_mode_dead_supervisor_blocks_inbox_import() {
    let mut g = Guest::new(AxisMode::PerLease).await;
    g.exec("L1", "true", 1).await;
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(g.starts()[0]), nix::sys::signal::Signal::SIGKILL).unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    g.refused(json!({"operation":"import","dest":"L1/inbox","bytes":0}), "poison").await;
    g.refused(g.request("L1", "true"), "poison").await;
}

#[tokio::test]
async fn axis_mode_none_missing_cleanup_control_is_terminal_before_export() {
    let mut g = Guest::new(AxisMode::None).await;
    fs::remove_file(g.root.join("cg/call/cgroup.kill")).unwrap();
    g.refused(g.request("L1", "touch never"), "poison").await;
    assert!(!g.root.join("workspace/L1/never").exists());
    g.refused(g.release("L1"), "poison").await;
    g.refused(json!({"operation":"export","path":"L1","max_bytes":10240}), "poison").await;
}

#[tokio::test]
async fn axis_mode_death_or_invalid_ipc_permanently_poison_and_block_export() {
    for death in [true, false] {
        let mut g = Guest::new(AxisMode::PerLease).await;
        if death {
            g.exec("L1", "true", 1).await;
            nix::sys::signal::kill(nix::unistd::Pid::from_raw(g.starts()[0]), nix::sys::signal::Signal::SIGKILL).unwrap();
        } else {
            fs::write(g.root.join("bad-ipc"), "1").unwrap();
        }
        for _ in 0..2 {
            g.refused(g.request("L1", "true"), "poison").await;
        }
        g.refused(g.release("L1"), "poison").await;
        g.refused(json!({"operation":"export","path":"L1","max_bytes":10240}), "poison").await;
        assert_eq!(g.starts().len(), 1);
    }
}

#[tokio::test]
async fn axis_mode_none_preserves_limits_setpriv_workspace_environment_and_refuses_wrappers() {
    let mut g = Guest::new(AxisMode::None).await;
    let stdout = g.exec("L1", "test -d \"$TMPDIR\" && echo \"$CI:${SECRET-unset}\"", 0).await;
    assert_eq!(stdout, "yes:unset\n");
    let args = fs::read_to_string(g.root.join("priv")).unwrap();
    for flag in ["--reuid=", "--regid=", "--clear-groups", "--no-new-privs", "--inh-caps=-all", "--bounding-set=-all"] {
        assert!(args.contains(flag), "{args}");
    }
    for (name, value) in [("pids.max","12"), ("cpu.max","75000 100000"), ("memory.max","125829120")] {
        assert_eq!(fs::read_to_string(g.root.join("cg/call").join(name)).unwrap(), value);
    }
    for (key, value, why) in [
        ("env", json!({"LD_PRELOAD":"bad"}), "not allowed"), ("limits", Value::Null, "limits"),
        ("cwd", json!(g.root), "lease"), ("policy", Value::Null, "policy"), ("axis_mode", json!("per_call"), "mode"),
    ] {
        let mut request = g.request("L1", "false");
        request[key] = value;
        g.refused(request, why).await;
    }
    g.refused(json!({"operation":"view_apply","lease":"L1","scan_id":1,"entries":[],"policy":"p"}), "mode").await;
    g.refused(json!({"operation":"start_service","service_id":"s","lease":"L1","argv":["true"],"policy":"p","ready_ms":500}), "mode").await;
    fs::remove_file(g.root.join("cg/cgroup.controllers")).unwrap();
    g.refused(g.request("L1", "true"), "limits_unavailable").await;
    assert_eq!(g.starts(), Vec::<i32>::new());
}

#[tokio::test]
async fn axis_mode_timeout_output_and_background_cleanup_do_not_restart_a_supervisor() {
    for mode in [AxisMode::PerLease, AxisMode::None] {
        let mut g = Guest::new(mode).await;
        let mut req = g.request("L1", "sleep 12");
        req["timeout_ms"] = json!(150);
        let out = g.send(req).await;
        assert!(matches!(out, RunnerResponse::Executed { timed_out:true, exit_code:-1, .. }), "{out:?}");
        g.refused(g.request("L1", "yes"), "output exceeded").await;
        // Our stand-in cgroup is a plain file, so it cannot automatically
        // register a fork. Give restore_members the real background PID.
        let background = "(sleep 0.2; touch leaked) >/dev/null 2>&1 &";
        if mode == AxisMode::PerLease {
            let register = format!(r#"{background} echo "$!" >> ../../cg/call-L1/cgroup.procs"#);
            g.exec("L1", &register, 0).await;
            assert_eq!(fs::read_to_string(g.root.join("cg/call-L1/cgroup.procs")).unwrap().lines().count(), 2);
            fs::write(g.root.join("cg/call-L1/cgroup.procs"), format!("{}\n", g.starts()[0])).unwrap();
        } else {
            g.exec("L1", background, 0).await;
        }
        g.exec("L1", "sleep 0.3; test ! -e leaked", 0).await;
        assert_eq!(g.starts().len(), usize::from(mode == AxisMode::PerLease));
        assert!(matches!(g.send(g.release("L1")).await, RunnerResponse::LeaseReleased { .. }));
    }
}

#[tokio::test]
async fn axis_mode_a_cancel_kills_the_call_before_it_is_answered() {
    for mode in [AxisMode::PerCall, AxisMode::PerLease, AxisMode::None] {
        let mut g = Guest::new(mode).await;
        let pids = g.start_long_call().await;
        g.cancel("call").await;
        let out = g.reply(Duration::from_secs(3)).await;
        let RunnerResponse::Executed { ref request_id, timed_out: true, exit_code: -1, ref stderr, .. } = out else {
            panic!("{mode:?}: {out:?}");
        };
        assert_eq!((request_id.as_str(), stderr.as_str()), ("call", "request cancelled"), "{mode:?}");
        assert!(all_gone(&pids).await, "{mode:?}: the call's processes outlived its answer");
        if mode == AxisMode::PerLease {
            fs::write(g.root.join("cg/call-L1/cgroup.procs"), format!("{}\n", g.starts()[0])).unwrap();
        }
        assert_eq!(g.exec("L1", "echo next", u32::from(mode == AxisMode::PerCall)).await, "next\n", "{mode:?}");
        assert!(!g.root.join("workspace/L1/late").exists(), "{mode:?}");
        assert!(matches!(g.send(g.release("L1")).await, RunnerResponse::LeaseReleased { .. }));
    }
}

#[tokio::test]
async fn axis_mode_a_cancel_for_a_call_that_ended_is_ignored() {
    let mut g = Guest::new(AxisMode::PerCall).await;
    g.exec("L1", "true", 1).await;
    g.cancel("call").await;
    assert_eq!(g.exec("L1", "echo still", 1).await, "still\n");
}

#[tokio::test]
async fn axis_mode_a_helper_gone_mid_call_kills_the_call() {
    for mode in [AxisMode::PerCall, AxisMode::PerLease, AxisMode::None] {
        let mut g = Guest::new(mode).await;
        let pids = g.start_long_call().await;
        tokio::io::AsyncWriteExt::shutdown(g.wire.get_mut()).await.unwrap();
        assert!(all_gone(&pids).await, "{mode:?}: the call outlived the helper");
        assert!(!g.root.join("workspace/L1/late").exists(), "{mode:?}");
    }
}

#[tokio::test]
async fn axis_mode_unverifiable_cleanup_refuses_release_and_export() {
    let mut g = Guest::new(AxisMode::PerLease).await;
    g.exec("L1", "true", 1).await;
    fs::remove_file(g.root.join("cg/call-L1/cgroup.procs")).unwrap();
    g.refused(g.release("L1"), "poison").await;
    g.refused(json!({"operation":"export","max_bytes":10240}), "poison").await;
}

#[test]
fn axis_mode_runner_binary_checks_the_startup_pin_before_dialing() {
    let _runner = ONE_RUNNER.blocking_lock();
    for mode in ["", "None", "per_lease", "none"] {
        let run = std::process::Command::new(env!("CARGO_BIN_EXE_sandbox-runner"))
            .env_clear().env(AxisMode::SETTING, mode)
            .env("SANDBOX_RUNNER_TRANSPORT", "unix:/no-runner.sock")
            .env("SANDBOX_RUNNER_CALL_POLICY_DIR", "/no-runner-dir/call-policy")
            .env("SANDBOX_RUNNER_TOKEN_FILE", "/no-runner-dir/token")
            .env("SANDBOX_RUNNER_TOOL_USER", "10001:10001").output().unwrap();
        assert!(!run.status.success());
        assert!(String::from_utf8_lossy(&run.stderr).contains(AxisMode::SETTING), "{run:?}");
    }
}

#[test]
fn axis_mode_runner_refuses_local_transport_or_missing_tool_identity() {
    for mode in [AxisMode::None, AxisMode::PerLease] {
        let mut cfg = RunnerConfig { axis_mode:mode, ..RunnerConfig::default() };
        assert!(cfg.validate().is_err());
        cfg.tool_user = Some(ToolUser { uid:GUEST_TOOL_UID, gid:GUEST_TOOL_GID });
        cfg.transport = Transport::Unix("/dev/null".into());
        assert!(cfg.validate().is_err());
    }
}
