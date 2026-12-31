// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Client <-> `sandbox-helper` control protocol: one JSON line request and one
//! JSON line response per Unix socket connection. The helper identifies the
//! caller by kernel peer credentials, never by a field in the request. The
//! exceptions are [`ControlOperation::AttachTerminal`]: after its `ok`
//! response the connection carries terminal frames ([`crate::terminal`]);
//! and [`ControlOperation::ConnectService`]: after its `ok` response the
//! connection is the service's ([`crate::service`]).
//! `import_archive` and `fetch_archive` also carry a tar: after the request
//! line until the caller closes its side, or after the response line.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{AxisMode, CallLimits, EnforcementReport, ExecutionReport, TtySize};

pub const CONTROL_PROTOCOL_VERSION: u16 = 1;

/// Lease lineage supplied by the connector. The helper records it on the
/// handle for audit correlation only; it never evaluates it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseRef {
    pub lease_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub campaign_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_epoch: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSpec {
    pub axis_mode: AxisMode,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<LeaseRef>,
    /// Host directory copied into the sandbox workspace at creation. Must be
    /// below a configured workspace root and owned by the caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_source: Option<String>,
    /// Boot with an empty workspace. `workspace_source` is then only the base
    /// that `import` reads from and `sync_back` writes to, so a session can
    /// bring in just the directories it uses.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub empty_workspace: bool,
    /// The developer's skill set for this sandbox, which GAS's launcher
    /// checked and screened. A helper with `developer_skills` copies it,
    /// hashes the copy against `digest`, and packs it on the skills drive
    /// under `/skills/.developer`; the handle's image says whether it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub developer_skills: Option<SkillSetSpec>,
}

/// A skill set sent in a request: every folder and file, parents first, as
/// paths relative to the set's root. `digest` is `sha256:<hex>` over the
/// tree, as for GAS's set (the isolation sandbox README, "Skill set").
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillSetSpec {
    pub digest: String,
    pub entries: Vec<SkillSetEntry>,
}

/// One folder (`dir`) or file of a [`SkillSetSpec`]. A file's bytes are its
/// UTF-8 `text`; `executable` gives it mode 0755 instead of 0644.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillSetEntry {
    pub path: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dir: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub executable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecSpec {
    pub sandbox_id: String,
    pub axis_mode: AxisMode,
    pub lease_id: String,
    pub argv: Vec<String>,
    /// Inside the sandbox workspace: absolute, or relative to the workspace.
    /// Defaults to the workspace. It becomes AXIS's `{workspace}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub timeout_ms: u64,
    /// AXIS policy (YAML) for this call only; defaults to the sandbox's
    /// baked policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// Resource limits for this call's processes; without, it runs without.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<CallLimits>,
    /// Run the call with its lease at the sandbox's project path
    /// (`/work/project`), in a mount namespace of its own.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stable_path: bool,
    /// The broker's receipt for this call (its command_id). A helper
    /// configured with a broker redeems it before the exec and refuses the
    /// call without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessSpec {
    pub sandbox_id: String,
    pub argv: Vec<String>,
    /// Guest path. Defaults to `GUEST_HARNESS_HOME`. Must not be the lease tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Wait for exit (probe / DAC). Default: detach the long-lived harness.
    #[serde(default)]
    pub wait: bool,
    #[serde(default)]
    pub timeout_ms: u64,
    /// Written to `<cwd>/.mcp.json` as the harness user (HTTP MCP, no stdio child).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_json: Option<String>,
    /// Claude Code's first-run state, written to `$CLAUDE_CONFIG_DIR/.claude.json`
    /// as the harness user when that file does not exist yet, so its own
    /// interface opens at its prompt: onboarding done, the guest key and the
    /// working directory accepted. Only those keys (the runner refuses others).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claude_json: Option<String>,
    /// The broker's harness receipt. A helper configured with a broker
    /// redeems it before it starts anything, and refuses without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<String>,
    /// Detached only: start the harness on a pty of this size, which the
    /// sandbox's owner then reaches with `attach_terminal`. Not part of the
    /// receipt's digest: it changes who can see and type to the harness, not
    /// what the harness runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tty: Option<TtySize>,
    /// Start the harness with the view at `/work/project`, where it works,
    /// and the leases hidden; `cwd` is then under `/work/project`. Needs a
    /// helper configured with a view drive. Part of the receipt's digest.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub view: bool,
}

/// A service to start ([`crate::service`]): `argv` from the lease directory
/// `lease`, under `policy`, until it is stopped or the sandbox ends.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSpec {
    pub sandbox_id: String,
    pub service_id: String,
    pub lease: String,
    pub argv: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// AXIS policy (YAML) the service runs under; there is no default.
    pub policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<CallLimits>,
    /// How long the start waits for the service's socket.
    pub ready_ms: u64,
    /// The broker's service receipt. A helper configured with a broker
    /// redeems it before it starts anything, and refuses without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlOperation {
    Create {
        spec: CreateSpec,
    },
    /// While it waits, the caller may write one `ExecCancel` on the
    /// connection; the exec then ends as at its deadline, its processes
    /// killed, and answers as usual.
    Exec {
        spec: ExecSpec,
    },
    ReleaseLease {
        sandbox_id: String,
        lease_id: String,
        axis_mode: AxisMode,
    },
    /// Copy the sandbox workspace to a fresh host directory. Never writes into
    /// the original workspace source.
    Export {
        sandbox_id: String,
    },
    /// Copy `<workspace_source>/<path>` (a directory) into the same relative
    /// path of the sandbox workspace, e.g. the lease inbox after an envelope
    /// was delivered on the host.
    Import {
        sandbox_id: String,
        path: String,
    },
    /// Replace the workspace source with the sandbox workspace. Entries named
    /// in `keep` (top-level, host-authoritative, e.g. `inbox`) stay as they are
    /// on the host. The directory itself is not renamed: a file that differs
    /// is renamed into place, and a file whose bytes already match is left
    /// alone, so a watch on the lease folder stays attached. With `path`,
    /// only that directory is updated, on both sides, and `keep` names
    /// entries directly below it.
    SyncBack {
        sandbox_id: String,
        #[serde(default)]
        keep: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
    /// `Import` for a caller that keeps its own tree: the directory comes as
    /// a tar after the request line, and the helper never reads host paths.
    ImportArchive {
        sandbox_id: String,
        dest: String,
    },
    /// The sandbox's `path` directory as a tar: an `archive` response line,
    /// then its `bytes` of tar, for a caller that syncs back its own tree.
    FetchArchive {
        sandbox_id: String,
        path: String,
    },
    Destroy {
        sandbox_id: String,
    },
    /// Spawn uid 10000 in the guest without AXIS (completions via guest-proxy).
    StartHarness {
        spec: HarnessSpec,
    },
    /// Handles owned by the caller.
    List,
    /// What every sandbox of this helper boots (backend, assurance, image
    /// digests, the skill set's among them), so a launcher can check the set
    /// before it lists it for the model.
    Describe,
    /// Attach to the terminal of a harness started with a `tty`, one client
    /// at a time. Without `sandbox_id`, the caller's only sandbox with one.
    /// After the `ok` response the connection carries terminal frames: keys
    /// and sizes from the client, filtered output, the exit and a report
    /// from the helper.
    AttachTerminal {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sandbox_id: Option<String>,
        size: TtySize,
    },
    /// Make the view (a helper with a view drive) hold what the lease
    /// directory `lease` holds. See `RunnerRequest::ViewFill`.
    ViewFill {
        sandbox_id: String,
        lease: String,
    },
    /// Hash the view: what changed since its last fill, and what no native
    /// file tool makes. See `RunnerRequest::ViewScan`.
    ViewScan {
        sandbox_id: String,
    },
    /// Copy into the view what a tool call changed in `lease`. See
    /// `RunnerRequest::ViewCopyBack`.
    ViewCopyBack {
        sandbox_id: String,
        lease: String,
    },
    /// The bytes a commit is checked against. See `RunnerRequest::ViewRead`.
    ViewRead {
        sandbox_id: String,
        lease: String,
        scan_id: u64,
        paths: Vec<String>,
    },
    /// Apply what scan `scan_id` saw to `lease`. See `RunnerRequest::ViewApply`.
    ViewApply {
        sandbox_id: String,
        lease: String,
        scan_id: u64,
        entries: Vec<crate::ViewApplyEntry>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        baseline: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        reset: Vec<String>,
        policy: String,
    },
    /// Start a service. See `RunnerRequest::StartService`.
    StartService {
        spec: ServiceSpec,
    },
    /// Stop a service: every process of its uid.
    StopService {
        sandbox_id: String,
        service_id: String,
    },
    /// One connection to a running service. After the `ok` response the
    /// connection carries the service's bytes both ways until either end
    /// closes it.
    ConnectService {
        sandbox_id: String,
        service_id: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlRequest {
    pub version: u16,
    pub op: ControlOperation,
}

/// `{"cancel":true}`, after an `Exec` on its connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecCancel {
    pub cancel: bool,
}

/// Content digests of what booted, so audit can prove which sandbox ran.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_sha256: Option<String>,
    /// The skill set on the read-only `vde` drive: `sha256:<hex>` over its
    /// tree (the isolation sandbox README, "Skill set"). Absent without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skills_digest: Option<String>,
    /// Why a helper configured with a skill set boots without its drive: the
    /// set was refused (a link, a limit) or did not hash to its pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skills_refused: Option<String>,
    /// The helper's sandboxes take a developer skill set
    /// ([`CreateSpec::developer_skills`]). `describe` reports it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub developer_skills: bool,
    /// The developer's set on this sandbox's skills drive, under
    /// `.developer`: its digest. On a handle only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub developer_skills_digest: Option<String>,
    /// Why a developer set the create request carried is not on the drive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub developer_skills_refused: Option<String>,
}

/// What a helper boots, as `describe` reports it before any sandbox exists.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperInfo {
    pub axis_mode: AxisMode,
    pub backend: String,
    /// `high` (microVM), `low` (container), `none`.
    pub assurance: String,
    pub image: ImageRef,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxHandle {
    pub sandbox_id: String,
    pub axis_mode: AxisMode,
    pub helper_axis_mode: AxisMode,
    pub runner_axis_mode: AxisMode,
    pub session_id: String,
    pub backend: String,
    /// `high` (microVM), `low` (container), `none`.
    #[serde(default)]
    pub assurance: String,
    pub owner_uid: u32,
    pub created_at_ms: u64,
    pub boot_ms: u64,
    pub image: ImageRef,
    pub enforcement: EnforcementReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<LeaseRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_source: Option<String>,
    /// Every exec on this sandbox is redeemed with the broker first.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub receipts: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecResult {
    pub execution: ExecutionReport,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub degraded: Vec<String>,
    /// Wall time measured by the helper, including the runner round trip.
    pub duration_ms: u64,
    /// Exit code and output come from inside the untrusted sandbox.
    pub reported_by: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessResult {
    pub pid: i32,
    pub uid: u32,
    pub waited: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportResult {
    pub path: String,
    pub files: u64,
    pub bytes: u64,
    /// Entries refused on export (links, devices, hook files, bad paths).
    pub skipped: Vec<String>,
    /// Exports before this one that arrived corrupt and were asked for again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retries: Vec<ExportRetry>,
}

/// An export that did not arrive as the runner sent it, or did not extract.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportRetry {
    /// The digest the runner sent with the archive.
    pub runner_sha256: String,
    /// The digest of the bytes the helper read; the same as `runner_sha256`
    /// when the archive arrived whole but does not extract.
    pub received_sha256: String,
    pub error: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportResult {
    pub files: u64,
    pub bytes: u64,
    /// Host entries not sent (links, devices).
    pub skipped: Vec<String>,
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlResult {
    Created { handle: SandboxHandle },
    Executed { result: ExecResult },
    LeaseReleased { lease_id: String, axis_mode: AxisMode },
    Exported { export: ExportResult },
    Imported { import: ImportResult },
    Synced { export: ExportResult },
    ImportedArchive { bytes: u64 },
    Archive {
        bytes: u64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        retries: Vec<ExportRetry>,
    },
    Destroyed,
    HarnessStarted { result: HarnessResult },
    Listed { handles: Vec<SandboxHandle> },
    Described { helper: HelperInfo },
    TerminalAttached { sandbox_id: String, pid: i32 },
    ViewFilled { fill: crate::ViewFillReport },
    ViewScanned { scan: crate::ViewScanReport },
    ViewCopiedBack { copy: crate::ViewCopyReport },
    ViewApplied { apply: crate::ViewApplyReport },
    ViewBytesRead { files: Vec<crate::ViewBytes> },
    ServiceStarted { service: crate::ServiceReport },
    ServiceStopped { service: crate::ServiceReport },
    ServiceConnected { sandbox_id: String, service_id: String },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlErrorKind {
    InvalidRequest,
    UnsupportedVersion,
    NotFound,
    Rejected,
    Unavailable,
    NotEnforcing,
    Internal,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlError {
    pub kind: ControlErrorKind,
    pub message: String,
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlResponse {
    Ok { version: u16, body: ControlResult },
    Error { version: u16, error: ControlError },
}

impl ControlResponse {
    #[must_use]
    pub const fn ok(body: ControlResult) -> Self {
        Self::Ok {
            version: CONTROL_PROTOCOL_VERSION,
            body,
        }
    }

    #[must_use]
    pub fn error(kind: ControlErrorKind, message: impl Into<String>) -> Self {
        Self::Error {
            version: CONTROL_PROTOCOL_VERSION,
            error: ControlError {
                kind,
                message: message.into(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_accepts_lease_lineage() {
        let request = r#"{"version":1,"op":{"operation":"create","spec":{
            "axis_mode":"per_call","session_id":"s1","workspace_source":"/home/dev/project",
            "lease":{"lease_id":"L101","campaign_id":"L1","lease_epoch":3}}}}"#;
        let request: ControlRequest = serde_json::from_str(request).unwrap();
        let ControlOperation::Create { spec } = request.op else {
            panic!("expected create");
        };
        let lease = spec.lease.unwrap();
        assert_eq!(lease.campaign_id.as_deref(), Some("L1"));
        assert_eq!(lease.lease_epoch, Some(3));
    }

    #[test]
    fn create_rejects_caller_chosen_image_or_owner() {
        for extra in [r#""image":"evil:latest""#, r#""owner_uid":0"#] {
            let request = format!(
                r#"{{"version":1,"op":{{"operation":"create","spec":{{"axis_mode":"per_call","session_id":"s1",{extra}}}}}}}"#
            );
            assert!(
                serde_json::from_str::<ControlRequest>(&request).is_err(),
                "{extra}"
            );
        }
    }

    #[test]
    fn exec_carries_the_broker_receipt() {
        let request = r#"{"version":1,"op":{"operation":"exec","spec":{
            "axis_mode":"per_call","lease_id":"L1",
            "sandbox_id":"sbx-1","argv":["true"],"timeout_ms":1000,"cwd":"L1",
            "policy":"version: 1\n","receipt":"run:s1:n:0"}}}"#;
        let request: ControlRequest = serde_json::from_str(request).unwrap();
        let ControlOperation::Exec { spec } = request.op else {
            panic!("expected exec");
        };
        assert_eq!(spec.receipt.as_deref(), Some("run:s1:n:0"));
    }

    #[test]
    fn start_harness_control_round_trips() {
        let request = r#"{"version":1,"op":{"operation":"start_harness","spec":{
            "sandbox_id":"sbx-1","argv":["/usr/local/bin/axis-channel","messages-probe"],
            "wait":true,"timeout_ms":15000}}}"#;
        let request: ControlRequest = serde_json::from_str(request).unwrap();
        let ControlOperation::StartHarness { spec } = request.op else {
            panic!("expected start_harness");
        };
        assert_eq!(spec.sandbox_id, "sbx-1");
        assert!(spec.wait);
        assert_eq!(spec.timeout_ms, 15_000);
        assert_eq!(spec.tty, None);
    }

    #[test]
    fn a_terminal_is_asked_for_by_size_and_attached_by_the_owner() {
        let start = r#"{"version":1,"op":{"operation":"start_harness","spec":{
            "sandbox_id":"sbx-1","argv":["/harness/bin/claude"],"tty":{"rows":40,"cols":120},
            "claude_json":"{\"theme\":\"dark\"}"}}}"#;
        let ControlOperation::StartHarness { spec } = serde_json::from_str::<ControlRequest>(start).unwrap().op else {
            panic!("expected start_harness");
        };
        assert_eq!(spec.tty, Some(TtySize { rows: 40, cols: 120 }));
        assert_eq!(spec.claude_json.as_deref(), Some(r#"{"theme":"dark"}"#));

        let attach = r#"{"version":1,"op":{"operation":"attach_terminal","size":{"rows":24,"cols":80}}}"#;
        let ControlOperation::AttachTerminal { sandbox_id, size } =
            serde_json::from_str::<ControlRequest>(attach).unwrap().op
        else {
            panic!("expected attach_terminal");
        };
        assert_eq!(sandbox_id, None);
        assert_eq!(size, TtySize { rows: 24, cols: 80 });
        // The helper reads the caller from the kernel; a uid in the request is refused.
        let claimed = r#"{"version":1,"op":{"operation":"attach_terminal","size":{"rows":24,"cols":80},"uid":0}}"#;
        assert!(serde_json::from_str::<ControlRequest>(claimed).is_err());

        let attached = ControlResponse::ok(ControlResult::TerminalAttached {
            sandbox_id: "sbx-1".into(),
            pid: 42,
        });
        let encoded = serde_json::to_string(&attached).unwrap();
        assert!(encoded.contains(r#""kind":"terminal_attached""#), "{encoded}");
        assert_eq!(serde_json::from_str::<ControlResponse>(&encoded).unwrap(), attached);
    }

    #[test]
    fn a_service_is_started_with_its_policy_and_receipt_and_connected_by_id() {
        let start = r#"{"version":1,"op":{"operation":"start_service","spec":{"sandbox_id":"sbx-1","service_id":"web",
            "lease":"L1","argv":["uvicorn","app:app"],"policy":"version: 1\n","ready_ms":30000,"receipt":"service:s1:web:0"}}}"#;
        let ControlOperation::StartService { spec } = serde_json::from_str::<ControlRequest>(start).unwrap().op else {
            panic!("expected start_service");
        };
        assert_eq!((spec.lease.as_str(), spec.receipt.as_deref(), spec.ready_ms), ("L1", Some("service:s1:web:0"), 30_000));
        let no_policy = start.replace(r#""policy":"version: 1\n","#, "");
        assert!(serde_json::from_str::<ControlRequest>(&no_policy).is_err());
        let uid = start.replace(r#""ready_ms":30000"#, r#""ready_ms":30000,"uid":0"#);
        assert!(serde_json::from_str::<ControlRequest>(&uid).is_err());

        let connect = r#"{"version":1,"op":{"operation":"connect_service","sandbox_id":"sbx-1","service_id":"web"}}"#;
        assert!(matches!(
            serde_json::from_str::<ControlRequest>(connect).unwrap().op,
            ControlOperation::ConnectService { ref service_id, .. } if service_id == "web"
        ));
        let connected = ControlResponse::ok(ControlResult::ServiceConnected { sandbox_id: "sbx-1".into(), service_id: "web".into() });
        let encoded = serde_json::to_string(&connected).unwrap();
        assert!(encoded.contains(r#""kind":"service_connected""#), "{encoded}");
        assert_eq!(serde_json::from_str::<ControlResponse>(&encoded).unwrap(), connected);
    }

    #[test]
    fn archive_operations_name_only_sandbox_paths() {
        let import = r#"{"version":1,"op":{"operation":"import_archive","sandbox_id":"sbx-1","dest":"L1/inbox"}}"#;
        let ControlOperation::ImportArchive { dest, .. } =
            serde_json::from_str::<ControlRequest>(import).unwrap().op
        else {
            panic!("expected import_archive");
        };
        assert_eq!(dest, "L1/inbox");
        let fetch =
            r#"{"version":1,"op":{"operation":"fetch_archive","sandbox_id":"sbx-1","path":"L1"}}"#;
        assert!(matches!(
            serde_json::from_str::<ControlRequest>(fetch).unwrap().op,
            ControlOperation::FetchArchive { .. }
        ));
        let with_host_path = r#"{"version":1,"op":{"operation":"import_archive","sandbox_id":"sbx-1","dest":"L1","path":"/etc"}}"#;
        assert!(serde_json::from_str::<ControlRequest>(with_host_path).is_err());
    }

    #[test]
    fn re_exports_are_named_only_when_there_were_any() {
        let clean = ControlResult::Archive {
            bytes: 7,
            retries: vec![],
        };
        assert_eq!(
            serde_json::to_string(&clean).unwrap(),
            r#"{"kind":"archive","bytes":7}"#
        );
        let retried = ControlResult::Archive {
            bytes: 7,
            retries: vec![ExportRetry {
                runner_sha256: "aa".into(),
                received_sha256: "bb".into(),
                error: "extract: archive arrived as sha256 bb, the runner sent aa".into(),
            }],
        };
        let encoded = serde_json::to_string(&retried).unwrap();
        assert!(encoded.contains(r#""runner_sha256":"aa","received_sha256":"bb""#), "{encoded}");
        assert_eq!(serde_json::from_str::<ControlResult>(&encoded).unwrap(), retried);
    }

    #[test]
    fn response_round_trips() {
        let response = ControlResponse::ok(ControlResult::Destroyed);
        let encoded = serde_json::to_string(&response).unwrap();
        assert_eq!(
            serde_json::from_str::<ControlResponse>(&encoded).unwrap(),
            response
        );
    }

    #[test]
    fn create_carries_the_developer_skill_set_and_the_handle_says_what_the_drive_holds() {
        let request: ControlRequest = serde_json::from_str(
            r##"{"version":1,"op":{"operation":"create","spec":{"axis_mode":"per_call","session_id":"s1","developer_skills":{"digest":"sha256:ab","entries":[{"path":"a","dir":true},{"path":"a/SKILL.md","text":"---\nname: a\n---\n"},{"path":"a/run.sh","executable":true,"text":"#!/bin/sh\n"}]}}}}"##,
        )
        .unwrap();
        let ControlOperation::Create { spec } = request.op else {
            panic!("not a create");
        };
        let set = spec.developer_skills.unwrap();
        assert_eq!(set.digest, "sha256:ab");
        assert!(set.entries[0].dir && set.entries[0].text.is_none());
        assert!(!set.entries[1].executable && set.entries[2].executable);
        assert!(serde_json::from_str::<ControlRequest>(
            r#"{"version":1,"op":{"operation":"create","spec":{"axis_mode":"per_call","session_id":"s1","developer_skills":{"digest":"sha256:ab","entries":[{"path":"a","mode":511}]}}}}"#
        )
        .is_err(), "an entry takes no other field");
        let encoded = serde_json::to_string(&ImageRef {
            developer_skills_refused: Some("developer skills digest mismatch".into()),
            ..ImageRef::default()
        })
        .unwrap();
        assert_eq!(encoded, r#"{"developer_skills_refused":"developer skills digest mismatch"}"#);
        let described = serde_json::to_string(&ImageRef {
            developer_skills: true,
            ..ImageRef::default()
        })
        .unwrap();
        assert_eq!(described, r#"{"developer_skills":true}"#);
    }

    #[test]
    fn describe_reports_the_skill_set_or_why_there_is_none() {
        let request: ControlRequest =
            serde_json::from_str(r#"{"version":1,"op":{"operation":"describe"}}"#).unwrap();
        assert_eq!(request.op, ControlOperation::Describe);
        let refused = ControlResponse::ok(ControlResult::Described {
            helper: HelperInfo {
                axis_mode: AxisMode::PerCall,
                backend: "firecracker".into(),
                assurance: "high".into(),
                image: ImageRef {
                    skills_refused: Some("skills digest mismatch".into()),
                    ..ImageRef::default()
                },
            },
        });
        let encoded = serde_json::to_string(&refused).unwrap();
        assert!(
            encoded.contains(r#""kind":"described""#)
                && encoded.contains(r#""skills_refused":"skills digest mismatch""#)
        );
        assert!(!encoded.contains("skills_digest"), "no set, no digest");
        assert_eq!(
            serde_json::from_str::<ControlResponse>(&encoded).unwrap(),
            refused
        );
    }
}
