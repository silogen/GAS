// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Helper <-> in-sandbox runner protocol.
//!
//! The runner dials the helper, sends [`RunnerHello`] once, then serves
//! [`RunnerRequest`]s sequentially. [`RunnerResponse::ExportReady`] is followed
//! by `bytes` of a tar archive, and so is [`RunnerRequest::Import`]. A harness
//! started with a `tty` has its terminal on a second connection
//! ([`crate::terminal`]); a service is reached on connections the host opens
//! ([`crate::service`]).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{AxisMode, ExecutionReport, TtySize};

/// The helper refuses a runner whose hello or template report carries
/// another version, so a guest image and a helper built apart fail before a
/// session is served, never mid-session. Version 2: `ExportReady` carries
/// the archive's sha256. Version 3: mandatory mode, lease and release.
/// Version 4: `Cancel`.
pub const RUNNER_PROTOCOL_VERSION: u16 = 4;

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
/// Where a call at the stable path sees its lease, and a harness with a view
/// sees its view: an empty directory in the guest image, mounted over only in
/// that process's own mount namespace.
pub const GUEST_PROJECT_PATH: &str = "/work/project";
/// The view drive's mount point: the harness's copy of the current lease,
/// `GUEST_HARNESS_UID:0700`, which no tool call can open.
pub const GUEST_VIEW_PATH: &str = "/work/view";
/// The view drive's file system label, which `guest/sandbox-attach` finds it by.
pub const VIEW_DRIVE_LABEL: &str = "gas-view";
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
    pub axis_mode: AxisMode,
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
    pub axis_mode: AxisMode,
    pub template_ready: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum RunnerRequest {
    Exec {
        version: u16,
        request_id: String,
        lease_id: String,
        axis_mode: AxisMode,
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
        /// Run the call in its own mount namespace with its lease at the
        /// runner's project path (`/work/project`), and from there: every lease
        /// shows at the same path, which AXIS takes as `{workspace}`.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        stable_path: bool,
    },
    ReleaseLease {
        version: u16,
        request_id: String,
        lease_id: String,
        axis_mode: AxisMode,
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
    /// Sent while the exec `cancels` names runs, which then ends as at its
    /// deadline (`timed_out`), its processes killed, and answers as usual.
    /// Never answered itself: one that names no exec in progress (it ended
    /// as this was sent) is ignored.
    Cancel {
        version: u16,
        request_id: String,
        cancels: String,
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
        /// Start the harness in a mount namespace of its own, with the view
        /// at `GUEST_PROJECT_PATH`, where it may write and works from, and the
        /// leases' directory covered by an empty one.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        view: bool,
    },
    /// Make the view hold what `lease` (a directory directly in the
    /// workspace) holds, in place, file by file. Paths GAS never syncs are
    /// left as they are on both sides.
    ViewFill {
        version: u16,
        request_id: String,
        lease: String,
    },
    /// Walk the view and hash every file: what changed since its last fill,
    /// and what no native file tool makes. The bytes of each changed file
    /// are kept under the scan's id, and are what a commit applies.
    ViewScan {
        version: u16,
        request_id: String,
    },
    /// Copy into the view what changed in `lease`, the lease it was filled
    /// from, since the view last held it: after a tool call that can write.
    /// Never a mirror: what is only in the view stays.
    ViewCopyBack {
        version: u16,
        request_id: String,
        lease: String,
    },
    /// Apply to `lease`, the lease the view holds, changes scan `scan_id`
    /// (the last) saw, with the bytes it kept: as the tool user, under
    /// `policy` (the lease's AXIS policy, never the baked one). An entry
    /// whose lease file is not the one it names is a conflict: not applied,
    /// and the view's copy reset to the lease's. `baseline` paths are taken
    /// as the view's own and never applied. `reset` paths, changes the
    /// gateway refused, are reset to the lease's as a conflict is.
    ViewApply {
        version: u16,
        request_id: String,
        lease: String,
        scan_id: u64,
        entries: Vec<ViewApplyEntry>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        baseline: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        reset: Vec<String>,
        policy: String,
    },
    /// What a commit is checked against, for paths scan `scan_id` (the last)
    /// saw change: the bytes it kept, and `lease`'s file now, the one an
    /// Edit was based on while its hash is the scan's `before`.
    ViewRead {
        version: u16,
        request_id: String,
        lease: String,
        scan_id: u64,
        paths: Vec<String>,
    },
    /// Start `argv` as a service ([`crate::service`]): from `lease`, a
    /// directory directly in the workspace, as a service uid of its own,
    /// under `policy` (never the baked one), detached. Answered once its
    /// socket is there, or refused, with the service stopped, when it is not
    /// within `ready_ms`.
    StartService {
        version: u16,
        request_id: String,
        service_id: String,
        lease: String,
        argv: Vec<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        policy: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limits: Option<CallLimits>,
        ready_ms: u64,
    },
    /// Stop a service: every process of its uid. A service that already
    /// ended is reported as it was, and forgotten.
    StopService {
        version: u16,
        request_id: String,
        service_id: String,
    },
}

/// A changed path's bytes for the commit's check, base64.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewBytes {
    pub path: String,
    /// What the scan kept; none for a delete, or a file too large to keep.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// The lease's file now; none if the lease has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<ViewLeaseFile>,
}

/// A lease file: its hash and bytes, or, for what is no regular file, what
/// it is in `hash` and no bytes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewLeaseFile {
    pub hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<String>,
}

/// One change to apply, by its path relative to the project path.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewApplyEntry {
    pub path: String,
    /// The hash of the lease's file the change was based on; none for a
    /// file the lease did not have.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<String>,
    /// The hash the scan saw, which is what is applied; none for a delete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

/// A change not applied: the lease's file was `found`, not `expected` (a
/// hash, or what the entry is when it is no regular file).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewConflict {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewApplyReport {
    pub applied: Vec<String>,
    pub conflicts: Vec<ViewConflict>,
    pub baseline: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reset: Vec<String>,
    pub duration_ms: u64,
}

impl RunnerRequest {
    #[must_use]
    pub const fn version(&self) -> u16 {
        match self {
            Self::Exec { version, .. }
            | Self::ReleaseLease { version, .. }
            | Self::Export { version, .. }
            | Self::Import { version, .. }
            | Self::Shutdown { version, .. }
            | Self::Cancel { version, .. }
            | Self::StartHarness { version, .. }
            | Self::ViewFill { version, .. }
            | Self::ViewScan { version, .. }
            | Self::ViewCopyBack { version, .. }
            | Self::ViewApply { version, .. }
            | Self::ViewRead { version, .. }
            | Self::StartService { version, .. }
            | Self::StopService { version, .. } => *version,
        }
    }

    #[must_use]
    pub fn request_id(&self) -> &str {
        match self {
            Self::Exec { request_id, .. }
            | Self::ReleaseLease { request_id, .. }
            | Self::Export { request_id, .. }
            | Self::Import { request_id, .. }
            | Self::Shutdown { request_id, .. }
            | Self::Cancel { request_id, .. }
            | Self::StartHarness { request_id, .. }
            | Self::ViewFill { request_id, .. }
            | Self::ViewScan { request_id, .. }
            | Self::ViewCopyBack { request_id, .. }
            | Self::ViewApply { request_id, .. }
            | Self::ViewRead { request_id, .. }
            | Self::StartService { request_id, .. }
            | Self::StopService { request_id, .. } => request_id,
        }
    }
}

/// A file in the view, or in a lease, as a walk read it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewFile {
    /// `blake3:<hex>` of its bytes.
    pub hash: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub executable: bool,
}

/// A path whose file is not what the view held at its last fill: created
/// (no `before`), deleted (no `after`) or modified. Paths are relative to the
/// project path.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewChange {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<ViewFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<ViewFile>,
    /// A path GAS never syncs (`paths`): never applied to a lease.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refused: bool,
}

/// An entry no native file tool makes, never read or followed: `symlink`,
/// `fifo`, `socket`, `device`, `other`, `hardlink` (a file with more than
/// one name), `name` (not UTF-8), or `too_large` (changed, and too large to
/// keep).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewIrregular {
    pub path: String,
    pub kind: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewScanReport {
    /// Names the bytes kept for `changes`, until the next scan or fill.
    pub scan_id: u64,
    /// Regular files read and hashed, and their bytes.
    pub files: u64,
    pub bytes: u64,
    pub changes: Vec<ViewChange>,
    pub irregular: Vec<ViewIrregular>,
    pub duration_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewFillReport {
    /// The lease's files the view now holds, and their bytes.
    pub files: u64,
    pub bytes: u64,
    /// Files written into the view, missing there or different.
    pub written: u64,
    /// Entries removed from the view: not in the lease, or irregular.
    pub removed: u64,
    /// Files read and hashed, in the lease or the view, because their stat
    /// changed since their hash was recorded; the rest were not read.
    pub hashed: u64,
    /// Lease entries left out, `<path> (<why>)`: links, special files,
    /// paths GAS never syncs.
    pub skipped: Vec<String>,
    pub duration_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewCopyReport {
    /// The lease's files, each looked at by its stat.
    pub files: u64,
    /// Those read and hashed, their stat having changed.
    pub hashed: u64,
    /// What the view holds now that it did not: `before` is what it held.
    pub changes: Vec<ViewChange>,
    pub skipped: Vec<String>,
    pub duration_ms: u64,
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
        execution: ExecutionReport,
        timed_out: bool,
        exit_code: i32,
        stdout: String,
        stderr: String,
        degraded: Vec<String>,
        duration_ms: u64,
    },
    LeaseReleased {
        version: u16,
        request_id: String,
        lease_id: String,
        axis_mode: AxisMode,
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
    ViewFilled {
        version: u16,
        request_id: String,
        fill: ViewFillReport,
    },
    ViewScanned {
        version: u16,
        request_id: String,
        scan: ViewScanReport,
    },
    ViewCopiedBack {
        version: u16,
        request_id: String,
        copy: ViewCopyReport,
    },
    ViewApplied {
        version: u16,
        request_id: String,
        apply: ViewApplyReport,
    },
    ViewBytesRead {
        version: u16,
        request_id: String,
        files: Vec<ViewBytes>,
    },
    ServiceStarted {
        version: u16,
        request_id: String,
        service: crate::ServiceReport,
    },
    ServiceStopped {
        version: u16,
        request_id: String,
        service: crate::ServiceReport,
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
            | Self::LeaseReleased { request_id, .. }
            | Self::ExportReady { request_id, .. }
            | Self::Imported { request_id, .. }
            | Self::Shutdown { request_id, .. }
            | Self::HarnessStarted { request_id, .. }
            | Self::ViewFilled { request_id, .. }
            | Self::ViewScanned { request_id, .. }
            | Self::ViewCopiedBack { request_id, .. }
            | Self::ViewApplied { request_id, .. }
            | Self::ViewBytesRead { request_id, .. }
            | Self::ServiceStarted { request_id, .. }
            | Self::ServiceStopped { request_id, .. }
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
        let image = r#"{"operation":"exec","version":1,"request_id":"r1","axis_mode":"per_call","lease_id":"L1","argv":["true"],"cwd":"/work/session","env":{},"timeout_ms":1000,"image":"latest"}"#;
        assert!(serde_json::from_str::<RunnerRequest>(unknown).is_err());
        assert!(serde_json::from_str::<RunnerRequest>(image).is_err());
    }

    #[test]
    fn exec_carries_limits_only_when_set_and_refuses_unknown_ones() {
        let limited = r#"{"operation":"exec","version":1,"request_id":"r1","axis_mode":"per_call","lease_id":"L1","argv":["true"],"cwd":"/work/session","env":{},"timeout_ms":1000,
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

        // A call without limits still omits that field.
        let plain = RunnerRequest::Exec {
            version: 1,
            request_id: "r2".into(),
            axis_mode: AxisMode::PerCall,
            lease_id: "L1".into(),
            argv: vec!["true".into()],
            cwd: "/work/session".into(),
            env: BTreeMap::new(),
            timeout_ms: 1000,
            policy: None,
            limits: None,
            stable_path: false,
        };
        assert!(!serde_json::to_string(&plain).unwrap().contains("limits"));
    }

    #[test]
    fn exec_carries_stable_path_only_when_set() {
        let plain = r#"{"operation":"exec","version":1,"request_id":"r1","axis_mode":"per_call","lease_id":"L1","argv":["true"],"cwd":"/work/session/L1","env":{},"timeout_ms":1000}"#;
        let RunnerRequest::Exec { stable_path, .. } = serde_json::from_str(plain).unwrap() else {
            panic!("expected exec");
        };
        assert!(!stable_path);
        let stable = plain.replace(r#""timeout_ms":1000"#, r#""timeout_ms":1000,"stable_path":true"#);
        let parsed: RunnerRequest = serde_json::from_str(&stable).unwrap();
        let RunnerRequest::Exec { stable_path, .. } = &parsed else {
            panic!("expected exec");
        };
        assert!(*stable_path);
        assert!(serde_json::to_string(&parsed).unwrap().contains(r#""stable_path":true"#));
        // Unset, the field is left out.
        let RunnerRequest::Exec { version, request_id, axis_mode, lease_id, argv, cwd, env, timeout_ms, policy, limits, .. } = parsed else {
            unreachable!()
        };
        let unset = RunnerRequest::Exec { version, request_id, axis_mode, lease_id, argv, cwd, env, timeout_ms, policy, limits, stable_path: false };
        assert!(!serde_json::to_string(&unset).unwrap().contains("stable_path"));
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
        let hello = r#"{"version":1,"axis_mode":"per_call","token":"t","enforcement":{"probed":true,"canary_blocked":true,"degraded":[],"axis_sha256":"a","policy_sha256":"p"},"sandbox":"x"}"#;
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
            view: false,
        };
        let json = serde_json::to_string(&request).unwrap();
        assert!(json.contains("start_harness"), "{json}");
        assert!(!json.contains("tty"), "{json}");
        assert!(!json.contains("claude_json"), "{json}");
        assert!(!json.contains("view"), "a start without the view is as it was: {json}");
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

        let with_view = on_a_tty.replace(r#""cwd":"/home/harness""#, r#""cwd":"/work/project","view":true"#);
        let RunnerRequest::StartHarness { view, cwd, .. } = serde_json::from_str(&with_view).unwrap() else {
            panic!("expected start_harness");
        };
        assert!(view);
        assert_eq!(cwd, GUEST_PROJECT_PATH);
    }

    #[test]
    fn the_view_s_operations_round_trip() {
        let fill: RunnerRequest =
            serde_json::from_str(r#"{"operation":"view_fill","version":1,"request_id":"r1","lease":"L1"}"#).unwrap();
        assert_eq!(fill.request_id(), "r1");
        assert!(matches!(fill, RunnerRequest::ViewFill { ref lease, .. } if lease == "L1"));
        let scan: RunnerRequest = serde_json::from_str(r#"{"operation":"view_scan","version":1,"request_id":"r2"}"#).unwrap();
        assert_eq!(scan.version(), 1);
        let copy: RunnerRequest =
            serde_json::from_str(r#"{"operation":"view_copy_back","version":1,"request_id":"r4","lease":"L1"}"#).unwrap();
        assert!(matches!(copy, RunnerRequest::ViewCopyBack { ref lease, .. } if lease == "L1"));
        let apply: RunnerRequest = serde_json::from_str(
            r#"{"operation":"view_apply","version":1,"request_id":"r5","lease":"L1","scan_id":3,"policy":"version: 1\n",
                "entries":[{"path":"a.py","expect":"blake3:aa","after":"blake3:bb"},{"path":"new.py","after":"blake3:cc"},{"path":"gone.py","expect":"blake3:dd"}]}"#,
        )
        .unwrap();
        let RunnerRequest::ViewApply { entries, baseline, reset, policy, scan_id, .. } = &apply else {
            panic!("expected view_apply");
        };
        assert_eq!((entries.len(), baseline.len(), reset.len(), policy.as_str(), *scan_id), (3, 0, 0, "version: 1\n", 3));
        assert_eq!((entries[1].expect.as_deref(), entries[2].after.as_deref()), (None, None), "created, and deleted");
        let json = serde_json::to_string(&apply).unwrap();
        assert!(!json.contains("baseline") && !json.contains("reset"), "{json}");
        let refused: RunnerRequest = serde_json::from_str(
            r#"{"operation":"view_apply","version":1,"request_id":"r6","lease":"L1","scan_id":3,"entries":[],"reset":["a.py"],"policy":"version: 1\n"}"#,
        )
        .unwrap();
        assert!(matches!(refused, RunnerRequest::ViewApply { ref reset, .. } if reset == &["a.py"]));
        assert!(
            serde_json::from_str::<RunnerRequest>(r#"{"operation":"view_apply","version":1,"request_id":"r7","lease":"L1","scan_id":3,"entries":[]}"#).is_err(),
            "an apply always names its policy: the baked one is never used"
        );
        assert!(serde_json::from_str::<RunnerRequest>(r#"{"operation":"view_scan","version":1,"request_id":"r3","lease":"L1"}"#).is_err());

        let state = |hash: &str, executable| ViewFile { hash: hash.into(), size: 3, executable };
        let response = RunnerResponse::ViewScanned {
            version: 1,
            request_id: "r2".into(),
            scan: ViewScanReport {
                scan_id: 4,
                files: 2,
                bytes: 6,
                changes: vec![
                    ViewChange { path: "a.py".into(), before: Some(state("blake3:aa", false)), after: Some(state("blake3:bb", true)), refused: false },
                    ViewChange { path: ".claude/settings.local.json".into(), before: None, after: Some(state("blake3:cc", false)), refused: true },
                ],
                irregular: vec![ViewIrregular { path: "link".into(), kind: "symlink".into() }],
                duration_ms: 1,
            },
        };
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains(r#""status":"view_scanned""#), "{json}");
        assert_eq!(json.matches("executable").count(), 1, "only where set: {json}");
        assert_eq!(json.matches("\"before\"").count(), 1, "a created file has no before: {json}");
        assert_eq!(serde_json::from_str::<RunnerResponse>(&json).unwrap(), response);
        assert_eq!(response.request_id(), "r2");
    }

    #[test]
    fn a_service_start_names_its_lease_and_policy_and_a_stop_its_id() {
        let start = r#"{"operation":"start_service","version":2,"request_id":"r1","service_id":"web","lease":"L1",
            "argv":["uvicorn","app:app","--uds","x"],"policy":"version: 1\n","ready_ms":30000}"#;
        let RunnerRequest::StartService { service_id, lease, env, limits, ready_ms, .. } = serde_json::from_str(start).unwrap() else {
            panic!("expected start_service");
        };
        assert_eq!((service_id.as_str(), lease.as_str(), ready_ms), ("web", "L1", 30_000));
        assert!(env.is_empty() && limits.is_none());
        let no_policy = start.replace(r#""policy":"version: 1\n","#, "");
        assert!(serde_json::from_str::<RunnerRequest>(&no_policy).is_err(), "a service never runs under the baked policy");
        let uid = start.replace(r#""ready_ms":30000"#, r#""ready_ms":30000,"uid":0"#);
        assert!(serde_json::from_str::<RunnerRequest>(&uid).is_err(), "the runner picks the uid");

        let stop: RunnerRequest =
            serde_json::from_str(r#"{"operation":"stop_service","version":2,"request_id":"r2","service_id":"web"}"#).unwrap();
        assert_eq!((stop.request_id(), stop.version()), ("r2", 2));

        let stopped = RunnerResponse::ServiceStopped {
            version: RUNNER_PROTOCOL_VERSION,
            request_id: "r2".into(),
            service: crate::ServiceReport {
                service_id: "web".into(),
                lease: "L1".into(),
                uid: crate::GUEST_SERVICE_UID_BASE,
                pid: 42,
                running: false,
                log_tail: "bye\n".into(),
            },
        };
        let json = serde_json::to_string(&stopped).unwrap();
        assert!(json.contains(r#""status":"service_stopped""#), "{json}");
        assert_eq!(serde_json::from_str::<RunnerResponse>(&json).unwrap(), stopped);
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
