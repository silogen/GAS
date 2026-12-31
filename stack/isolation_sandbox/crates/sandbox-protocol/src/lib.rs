// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Wire protocols for the per-session sandbox.
//!
//! * [`control`]: client (MCP connector) <-> host `sandbox-helper`, one
//!   newline-delimited JSON request and response per Unix socket connection.
//! * [`runner`]: host `sandbox-helper` <-> in-sandbox `sandbox-runner`, a
//!   long-lived stream (vsock for microVMs, Unix socket for dev) carrying
//!   newline-delimited JSON frames, with raw tar payloads for export/import.
//! * [`terminal`]: an interactive harness's pty, runner -> helper -> one
//!   attached client, in binary frames.
//! * [`paths`]: the paths GAS never syncs, which both ends refuse.
//! * [`service`]: a server in the sandbox, host -> runner -> its socket,
//!   one connection at a time.

pub mod control;
pub mod framing;
pub mod paths;
pub mod runner;
pub mod service;
pub mod terminal;

pub use control::*;
pub use framing::{read_json_line, write_json_line, FrameReader};
pub use runner::*;
pub use service::*;
pub use terminal::*;

/// Only process startup can default the mode. Every wire field is required.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AxisMode {
    #[default]
    PerCall,
    PerLease,
    None,
}

impl AxisMode {
    pub const SETTING: &'static str = "GAS_EXPERIMENTAL_AXIS_MODE";

    pub fn parse(value: &str) -> Result<Self, &'static str> {
        match value {
            "per_call" => Ok(Self::PerCall),
            "per_lease" => Ok(Self::PerLease),
            "none" => Ok(Self::None),
            _ => Err("GAS_EXPERIMENTAL_AXIS_MODE must be per_call, per_lease or none"),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PerCall => "per_call",
            Self::PerLease => "per_lease",
            Self::None => "none",
        }
    }
}

/// Per-command measurements, not cumulative counters. A reused supervisor
/// can enforce AXIS without invoking it again.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionReport {
    pub lease_id: String,
    pub axis_mode: AxisMode,
    pub policy_digest: String,
    pub axis_invoked: bool,
    pub axis_enforced: bool,
    pub axis_starts: u32,
}

#[cfg(test)]
mod mode_tests {
    use super::*;
    use serde_json::{from_value, json, to_value};

    #[test]
    fn control_requires_requested_mode_and_lease_not_just_cwd() {
        let mut create = json!({"session_id":"s1"});
        assert!(from_value::<CreateSpec>(create.clone()).is_err());
        let mut exec = json!({"sandbox_id":"sb", "argv":["true"], "timeout_ms":500, "cwd":"L1"});
        assert!(from_value::<ExecSpec>(exec.clone()).is_err());
        exec["lease_id"] = json!("L1");
        for mode in ["per_call", "per_lease", "none", "", "none ", "disable"] {
            create["axis_mode"] = json!(mode);
            exec["axis_mode"] = json!(mode);
            let valid = matches!(mode, "per_call" | "per_lease" | "none");
            assert_eq!(from_value::<CreateSpec>(create.clone()).is_ok(), valid);
            assert_eq!(from_value::<ExecSpec>(exec.clone()).is_ok(), valid);
        }
        exec["axis_mode"] = json!("per_call");
        exec.as_object_mut().unwrap().remove("lease_id");
        assert!(from_value::<ExecSpec>(exec).is_err());
    }

    #[test]
    fn runner_requires_effective_mode_before_restore_and_exec() {
        let mut hello = json!({"version":3, "token":"t", "enforcement":EnforcementReport::default()});
        let mut template = json!({"version":3, "template_ready":true});
        let mut exec = json!({"operation":"exec","version":3,"request_id":"r1","argv":["true"],
            "cwd":"/work/session/L1","env":{},"timeout_ms":500});
        assert!(from_value::<RunnerHello>(hello.clone()).is_err());
        assert!(from_value::<RunnerTemplateReady>(template.clone()).is_err());
        assert!(from_value::<RunnerRequest>(exec.clone()).is_err());
        for value in [&mut hello, &mut template, &mut exec] {
            value["axis_mode"] = json!("per_lease");
        }
        assert!(from_value::<RunnerRequest>(exec.clone()).is_err());
        exec["lease_id"] = json!("L1");
        assert!(from_value::<RunnerRequest>(exec).is_ok());
        assert!(from_value::<RunnerHello>(hello).is_ok());
        assert!(from_value::<RunnerTemplateReady>(template).is_ok());
    }

    #[test]
    fn release_is_explicit_and_round_trips_both_protocols() {
        let control = json!({"operation":"release_lease","sandbox_id":"sb","lease_id":"L1","axis_mode":"none"});
        let runner = json!({"operation":"release_lease","version":3,"request_id":"r1","lease_id":"L1","axis_mode":"none"});
        assert_eq!(to_value(from_value::<ControlOperation>(control.clone()).unwrap()).unwrap(), control);
        let parsed = from_value::<RunnerRequest>(runner.clone()).unwrap();
        assert_eq!((parsed.request_id(), parsed.version()), ("r1", 3));
        assert_eq!(to_value(parsed).unwrap(), runner);
        let reply = json!({"status":"lease_released","version":3,"request_id":"r1","lease_id":"L1","axis_mode":"none"});
        assert_eq!(from_value::<RunnerResponse>(reply).unwrap().request_id(), "r1");
        let reply = json!({"kind":"lease_released","lease_id":"L1","axis_mode":"none"});
        assert!(from_value::<ControlResult>(reply).is_ok());
    }

    #[test]
    fn results_require_execution_identity_and_measurements() {
        let mut reply = json!({"status":"executed","version":3,"request_id":"r1","exit_code":0,
            "stdout":"","stderr":"","degraded":[],"duration_ms":1});
        assert!(from_value::<RunnerResponse>(reply.clone()).is_err());
        reply["timed_out"] = json!(false);
        reply["execution"] = json!({"lease_id":"L1","axis_mode":"none","policy_digest":"sha256:ab",
            "axis_invoked":false,"axis_enforced":false,"axis_starts":0});
        assert!(from_value::<RunnerResponse>(reply.clone()).is_ok());
        reply["execution"]["unknown"] = json!(false);
        assert!(from_value::<RunnerResponse>(reply).is_err());
    }
}
