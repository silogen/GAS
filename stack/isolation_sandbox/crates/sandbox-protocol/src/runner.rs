// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Helper <-> in-sandbox runner protocol.
//!
//! The runner dials the helper, sends [`RunnerHello`] once, then serves
//! [`RunnerRequest`]s sequentially. [`RunnerResponse::ExportReady`] is followed
//! by `bytes` of a tar archive, and so is [`RunnerRequest::Import`]. A harness
//! started with a `tty` has its terminal on a second connection
//! ([`crate::terminal`]).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::TtySize;

/// The helper refuses a runner whose hello or template report carries
/// another version, so a guest image and a helper built apart fail before a
/// session is served, never mid-session. Version 2: `ExportReady` carries
/// the archive's sha256.
pub const RUNNER_PROTOCOL_VERSION: u16 = 2;

/// Guest port the runner dials on the host (vsock CID 2). `guest/sandbox-init`
/// passes the same port to the runner.
pub const RUNNER_VSOCK_PORT: u32 = 10_240;
/// Guest Claude / harness HTTP. Helper splices this vsock to the gateway's
/// minted unix HTTP socket. Not the runner control port.
pub const HARNESS_VSOCK_PORT: u32 = 10_241;

/// The unprivileged uid and gid tools run as in the guest; they own the
/// workspace. `guest/Containerfile`, `guest/sandbox-init` and
/// `guest/sandbox-attach` use the same ids.
pub const GUEST_TOOL_UID: u32 = 10_001;
pub const GUEST_TOOL_GID: u32 = 10_001;

/// Long-lived harness (Claude) in the same guest. Distinct from the tool uid
/// so `stop_tools` after each AXIS call cannot kill it. Lease directories stay
/// `GUEST_TOOL_UID:0700`; this uid cannot `open()` them.
pub const GUEST_HARNESS_UID: u32 = 10_000;
pub const GUEST_HARNESS_GID: u32 = 10_000;
/// Read-only harness tree (`vdd`). Node / `claude` live here, never in rootfs.
pub const GUEST_HARNESS_ROOT: &str = "/harness";
/// Writable harness home (`CLAUDE_CONFIG_DIR` storage). Not a second route.
pub const GUEST_HARNESS_HOME: &str = "/home/harness";
/// Guest-proxy origin the harness must use. Anything else is refused.
pub const GUEST_HARNESS_BASE_URL: &str = "http://127.0.0.1:13400";
/// Read-only skill set (`vde`), when the helper has one (`skills_source`).
/// Outside every lease directory; a call reads it only where its policy grants it.
pub const GUEST_SKILLS_ROOT: &str = "/skills";

/// What the runner measured about AXIS before accepting any work.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnforcementReport {
    /// A canary probe was configured and executed.
    pub probed: bool,
    /// The probe could not read the canary through AXIS.
    pub canary_blocked: bool,
    /// AXIS degradation markers seen during the probe (e.g. skipped Landlock
    /// rules under `compatibility: best-effort`).
    pub degraded: Vec<String>,
    pub axis_sha256: String,
    pub policy_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl EnforcementReport {
    #[must_use]
    pub fn enforcing(&self) -> bool {
        self.probed && self.canary_blocked && self.degraded.is_empty()
    }
}

/// Resource limits for one call's processes: those of the calling lease's
/// envelope. The runner puts the call in a cgroup with them, and refuses a
/// call it cannot limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallLimits {
    /// Processes and threads together (`pids.max`).
    pub tasks: u32,
    /// Memory in MiB (`memory.max`), with no swap.
    pub memory_mb: u64,
    /// CPU time in thousandths of a CPU (`cpu.max`): 4000 is four CPUs.
    pub cpu_millis: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerHello {
    pub version: u16,
    pub token: String,
    pub enforcement: EnforcementReport,
}

/// Sent instead of [`RunnerHello`] by the runner of a snapshot template once
/// its AXIS probe is done; the helper snapshots the VM on receipt. Each
/// restored clone sees this connection reset, attaches its own drives, and
/// dials again with a [`RunnerHello`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerTemplateReady {
    pub version: u16,
    pub template_ready: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum RunnerRequest {
    Exec {
        version: u16,
        request_id: String,
        argv: Vec<String>,
        cwd: String,
        env: BTreeMap<String, String>,
        timeout_ms: u64,
        /// AXIS policy (YAML) for this call; `None` uses the baked policy.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        policy: Option<String>,
        /// Limits for this call's processes; `None` runs it without.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limits: Option<CallLimits>,
    },
    /// Stream the workspace (or `path`, a directory relative to it) back as
    /// a tar archive of at most `max_bytes`.
    Export {
        version: u16,
        request_id: String,
        max_bytes: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
    /// Unpack the `bytes` of tar that follow this frame into `dest`, a
    /// relative directory of the workspace. Regular files and directories
    /// only; existing entries are replaced, never written through.
    Import {
        version: u16,
        request_id: String,
        dest: String,
        bytes: u64,
    },
    Shutdown {
        version: u16,
        request_id: String,
    },
    /// Spawn as `GUEST_HARNESS_UID` under the runner's harness profile
    /// (Landlock and seccomp), not AXIS. `wait`: run to completion (probe /
    /// DAC). Otherwise detach (long-lived Claude).
    StartHarness {
        version: u16,
        request_id: String,
        argv: Vec<String>,
        cwd: String,
        env: BTreeMap<String, String>,
        #[serde(default)]
        wait: bool,
        #[serde(default)]
        timeout_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mcp_json: Option<String>,
        /// Claude Code's first-run state (`HarnessSpec::claude_json`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        claude_json: Option<String>,
        /// Detached only: start the harness on a pty of this size, its
        /// controlling terminal, relayed on `TERMINAL_VSOCK_PORT`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tty: Option<TtySize>,
    },
}

impl RunnerRequest {
    #[must_use]
    pub const fn version(&self) -> u16 {
        match self {
            Self::Exec { version, .. }
            | Self::Export { version, .. }
            | Self::Import { version, .. }
            | Self::Shutdown { version, .. }
            | Self::StartHarness { version, .. } => *version,
        }
    }

    #[must_use]
    pub fn request_id(&self) -> &str {
        match self {
            Self::Exec { request_id, .. }
            | Self::Export { request_id, .. }
            | Self::Import { request_id, .. }
            | Self::Shutdown { request_id, .. }
            | Self::StartHarness { request_id, .. } => request_id,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunnerErrorKind {
    InvalidRequest,
    UnsupportedVersion,
    SpawnFailed,
    Io,
    TimedOut,
    OutputTooLarge,
    Rejected,
    Internal,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerProtocolError {
    pub kind: RunnerErrorKind,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum RunnerResponse {
    Executed {
        version: u16,
        request_id: String,
        exit_code: i32,
        stdout: String,
        stderr: String,
        degraded: Vec<String>,
        duration_ms: u64,
    },
    ExportReady {
        version: u16,
        request_id: String,
        bytes: u64,
        /// Hex sha256 of the `bytes` that follow. The helper re-exports an
        /// archive that arrives with another digest.
        sha256: String,
    },
    Imported {
        version: u16,
        request_id: String,
        files: u64,
    },
    Shutdown {
        version: u16,
        request_id: String,
    },
    HarnessStarted {
        version: u16,
        request_id: String,
        pid: i32,
        uid: u32,
        waited: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        #[serde(default)]
        stdout: String,
        #[serde(default)]
        stderr: String,
    },
    Error {
        version: u16,
        request_id: String,
        error: RunnerProtocolError,
    },
}

impl RunnerResponse {
    #[must_use]
    pub fn request_id(&self) -> &str {
        match self {
            Self::Executed { request_id, .. }
            | Self::ExportReady { request_id, .. }
            | Self::Imported { request_id, .. }
            | Self::Shutdown { request_id, .. }
            | Self::HarnessStarted { request_id, .. }
            | Self::Error { request_id, .. } => request_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unknown_fields() {
        let unknown = r#"{"operation":"shutdown","version":1,"request_id":"r1","extra":true}"#;
        let image = r#"{"operation":"exec","version":1,"request_id":"r1","argv":["true"],"cwd":"/work/session","env":{},"timeout_ms":1000,"image":"latest"}"#;
        assert!(serde_json::from_str::<RunnerRequest>(unknown).is_err());
        assert!(serde_json::from_str::<RunnerRequest>(image).is_err());
    }

    #[test]
    fn exec_carries_limits_only_when_set_and_refuses_unknown_ones() {
        let limited = r#"{"operation":"exec","version":1,"request_id":"r1","argv":["true"],"cwd":"/work/session","env":{},"timeout_ms":1000,
            "limits":{"tasks":256,"memory_mb":8192,"cpu_millis":4000}}"#;
        let RunnerRequest::Exec { limits, .. } = serde_json::from_str(limited).unwrap() else {
            panic!("expected exec");
        };
        assert_eq!(
            limits,
            Some(CallLimits {
                tasks: 256,
                memory_mb: 8192,
                cpu_millis: 4000
            })
        );
        let unknown = limited.replace(r#""cpu_millis":4000"#, r#""cpu_millis":4000,"devices":["/dev/kfd"]"#);
        assert!(serde_json::from_str::<RunnerRequest>(&unknown).is_err());

        // A call without limits serializes as before, so a runner that predates them still parses it.
        let plain = RunnerRequest::Exec {
            version: 1,
            request_id: "r2".into(),
            argv: vec!["true".into()],
            cwd: "/work/session".into(),
            env: BTreeMap::new(),
            timeout_ms: 1000,
            policy: None,
            limits: None,
        };
        assert!(!serde_json::to_string(&plain).unwrap().contains("limits"));
    }

    #[test]
    fn export_ready_carries_the_archive_digest() {
        let undigested = r#"{"status":"export_ready","version":1,"request_id":"e1","bytes":3}"#;
        assert!(serde_json::from_str::<RunnerResponse>(undigested).is_err());
        let new = RunnerResponse::ExportReady {
            version: RUNNER_PROTOCOL_VERSION,
            request_id: "e1".into(),
            bytes: 3,
            sha256: "ab".into(),
        };
        let json = serde_json::to_string(&new).unwrap();
        assert!(json.contains(r#""sha256":"ab""#), "{json}");
        assert_eq!(serde_json::from_str::<RunnerResponse>(&json).unwrap(), new);
    }

    #[test]
    fn hello_rejects_unknown_fields() {
        let hello = r#"{"version":1,"token":"t","enforcement":{"probed":true,"canary_blocked":true,"degraded":[],"axis_sha256":"a","policy_sha256":"p"},"sandbox":"x"}"#;
        assert!(serde_json::from_str::<RunnerHello>(hello).is_err());
    }

    #[test]
    fn rejected_kind_is_wire_visible() {
        let error = RunnerProtocolError {
            kind: RunnerErrorKind::Rejected,
            message: "export_escape".into(),
        };
        let json = serde_json::to_string(&error).unwrap();
        assert!(json.contains("\"rejected\""), "{json}");
        assert!(json.contains("export_escape"), "{json}");
        let back: RunnerProtocolError = serde_json::from_str(&json).unwrap();
        assert_eq!(back.kind, RunnerErrorKind::Rejected);
        assert_eq!(back.message, "export_escape");
    }

    #[test]
    fn start_harness_round_trips() {
        let request = RunnerRequest::StartHarness {
            version: 1,
            request_id: "r1".into(),
            argv: vec!["/usr/local/bin/axis-channel".into(), "messages-probe".into()],
            cwd: GUEST_HARNESS_HOME.into(),
            env: BTreeMap::from([(
                "ANTHROPIC_BASE_URL".into(),
                GUEST_HARNESS_BASE_URL.into(),
            )]),
            wait: true,
            timeout_ms: 15_000,
            mcp_json: None,
            claude_json: None,
            tty: None,
        };
        let json = serde_json::to_string(&request).unwrap();
        assert!(json.contains("start_harness"), "{json}");
        assert!(!json.contains("tty"), "{json}");
        assert!(!json.contains("claude_json"), "{json}");
        assert_eq!(
            serde_json::from_str::<RunnerRequest>(&json).unwrap(),
            request
        );
        assert_eq!(GUEST_HARNESS_UID, 10_000);
        assert_ne!(GUEST_HARNESS_UID, GUEST_TOOL_UID);

        let on_a_tty = r#"{"operation":"start_harness","version":1,"request_id":"r2",
            "argv":["/harness/bin/claude"],"cwd":"/home/harness","env":{},"tty":{"rows":40,"cols":120},
            "claude_json":"{\"hasCompletedOnboarding\":true}"}"#;
        let RunnerRequest::StartHarness { tty, wait, claude_json, .. } = serde_json::from_str(on_a_tty).unwrap() else {
            panic!("expected start_harness");
        };
        assert_eq!(tty, Some(TtySize { rows: 40, cols: 120 }));
        assert!(!wait);
        assert_eq!(claude_json.as_deref(), Some(r#"{"hasCompletedOnboarding":true}"#));
    }

    #[test]
    fn enforcing_requires_probe_block_and_no_degradation() {
        let mut report = EnforcementReport {
            probed: true,
            canary_blocked: true,
            ..EnforcementReport::default()
        };
        assert!(report.enforcing());
        report.degraded.push("landlock_path_skipped".into());
        assert!(!report.enforcing());
        assert!(!EnforcementReport::default().enforcing());
    }
}
