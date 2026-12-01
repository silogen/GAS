// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! A service: a long-lived server in the sandbox that only the sandbox's
//! owner reaches.
//!
//! The runner starts it with [`crate::RunnerRequest::StartService`] as a uid
//! of its own, under AXIS with the policy the request carries, in a directory
//! of its own (`GUEST_SERVICES_ROOT/<service_id>`, AXIS's `{workspace}`),
//! from its lease, which it reads but does not own. It listens on the unix
//! socket `$GAS_SERVICE_SOCKET` in that directory, and on nothing else: its
//! policy gives it no network.
//!
//! The host reaches it, one connection at a time, by dialing the guest's
//! [`SERVICE_VSOCK_PORT`] (Firecracker's `CONNECT`; a sibling `service.sock`
//! for the local backend) and saying one [`ServiceHello`] line; the runner
//! answers one [`ServiceAccept`] line and then splices the connection to the
//! service's socket. Nothing in the guest can dial the host for a service.

use serde::{Deserialize, Serialize};

/// Guest port the runner listens on for the host's connections to a
/// service. Bound at boot, before any tool runs, so no tool can hold it.
pub const SERVICE_VSOCK_PORT: u32 = 10_243;

/// The first of the uids services run as, one per running service:
/// `GUEST_SERVICE_UID_BASE + slot` for slots `0..MAX_SERVICES`. Distinct from
/// the tool uid, so `stop_tools` after each call leaves them running, and
/// from each other, so stopping one stops only its own processes.
pub const GUEST_SERVICE_UID_BASE: u32 = 10_100;
/// Every service's group: the group that may pass through the workspace and
/// a lease's directory to read the lease, which the harness may not.
pub const GUEST_SERVICE_GID: u32 = 10_100;
/// Services that may run in one sandbox at once.
pub const MAX_SERVICES: u32 = 4;
/// Where each service's own directory is: on the guest's `/run`, outside the
/// workspace, so nothing it writes is synced back.
pub const GUEST_SERVICES_ROOT: &str = "/run/gas-services";
/// The socket a service listens on, in its own directory.
pub const SERVICE_SOCKET_NAME: &str = "http.sock";
/// The service's stdout and stderr, in its own directory.
pub const SERVICE_LOG_NAME: &str = "service.log";
/// The most of the log a report carries: its end.
pub const MAX_SERVICE_LOG_TAIL: usize = 16 * 1024;
/// The longest a start waits for the service's socket.
pub const MAX_SERVICE_READY_MS: u64 = 120_000;

/// What the hello's `proof` is a digest of, with the runner's token after it.
/// The helper proves it holds the token without sending it.
pub const SERVICE_PROOF_CONTEXT: &str = "gas-service-connect-v1\0";

/// A service's id: 1 to 64 of `a-z`, `0-9` and `-`, not starting with `-`.
#[must_use]
pub fn valid_service_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && !id.starts_with('-')
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The host's first line on a service connection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceHello {
    pub version: u16,
    /// Hex sha256 of `SERVICE_PROOF_CONTEXT` then the runner's token.
    pub proof: String,
    pub service_id: String,
}

/// The runner's answer: `ok`, and the connection is the service's from the
/// next byte; or why not, and the connection ends.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceAccept {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A service as the runner last saw it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceReport {
    pub service_id: String,
    pub lease: String,
    pub uid: u32,
    pub pid: i32,
    /// Some process of its uid is alive.
    pub running: bool,
    /// The end of its log, at most `MAX_SERVICE_LOG_TAIL` bytes. From inside
    /// the sandbox: the server wrote it.
    #[serde(default)]
    pub log_tail: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_ids_are_restricted() {
        for good in ["web", "dev-server-1", "a", &"a".repeat(64)] {
            assert!(valid_service_id(good), "{good}");
        }
        for bad in ["", "-web", "Web", "web/../x", "web.1", "web 1", &"a".repeat(65)] {
            assert!(!valid_service_id(bad), "{bad}");
        }
    }

    #[test]
    fn hello_and_accept_refuse_unknown_fields() {
        assert!(serde_json::from_str::<ServiceHello>(r#"{"version":2,"proof":"p","service_id":"web","uid":0}"#).is_err());
        assert!(serde_json::from_str::<ServiceAccept>(r#"{"ok":true,"socket":"/tmp/x"}"#).is_err());
        let accept = ServiceAccept { ok: true, error: None };
        assert_eq!(serde_json::to_string(&accept).unwrap(), r#"{"ok":true}"#);
    }

    #[test]
    fn service_uids_are_apart_from_the_tool_and_the_harness() {
        let uids = GUEST_SERVICE_UID_BASE..GUEST_SERVICE_UID_BASE + MAX_SERVICES;
        assert!(!uids.contains(&crate::GUEST_TOOL_UID));
        assert!(!uids.contains(&crate::GUEST_HARNESS_UID));
        assert_ne!(GUEST_SERVICE_GID, crate::GUEST_TOOL_GID);
        assert_ne!(GUEST_SERVICE_GID, crate::GUEST_HARNESS_GID);
    }
}
