// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Receipt redemption. Before each exec the helper asks the broker whether
//! the call's receipt may run now, in this session and lease directory, under
//! this policy. The broker decides; the helper refuses on anything but a yes,
//! and the refusal is the call's, not the sandbox's.

use std::{fmt::Write as _, time::Duration};

use sandbox_protocol::{read_json_line, write_json_line};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{io::BufReader, net::UnixStream, time::timeout};

use crate::{config::BrokerConfig, HelperError};

const MAX_BROKER_REPLY: usize = 64 * 1024;

/// What the broker is asked for one exec.
#[derive(Debug, Serialize)]
pub struct Redeem<'a> {
    pub command_id: &'a str,
    pub session: &'a str,
    pub lease_id: &'a str,
    pub policy_sha256: &'a str,
}

#[derive(Serialize)]
struct Request<'a> {
    id: u64,
    op: &'static str,
    #[serde(flatten)]
    redeem: &'a Redeem<'a>,
}

#[derive(Deserialize)]
struct Reply {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
}

/// `sha256:<hex>` of a policy as the gateway pins it: line endings become
/// `\n` first (shared/policy_digest.js canonicalPolicyBytes).
#[must_use]
pub fn policy_digest(policy: &str) -> String {
    let canonical = policy.replace("\r\n", "\n").replace('\r', "\n");
    Sha256::digest(canonical.as_bytes())
        .iter()
        .fold(String::from("sha256:"), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// Asks the broker to redeem one receipt. A broker that cannot be reached,
/// is answered by the wrong uid, or says no, refuses the call.
pub async fn redeem(broker: &BrokerConfig, redeem: &Redeem<'_>) -> Result<(), HelperError> {
    let exchange = async {
        let stream = UnixStream::connect(&broker.socket)
            .await
            .map_err(|error| refused(format!("broker unavailable: {error}")))?;
        let peer = stream
            .peer_cred()
            .map_err(|error| refused(format!("broker peer: {error}")))?
            .uid();
        if peer != broker.uid {
            return Err(refused(format!(
                "broker socket answered by uid {peer}, not {}",
                broker.uid
            )));
        }
        let mut stream = BufReader::new(stream);
        let request = Request {
            id: 1,
            op: "receipt.redeem",
            redeem,
        };
        write_json_line(&mut stream, &request)
            .await
            .map_err(|error| refused(format!("broker write: {error}")))?;
        let line = read_json_line(&mut stream, MAX_BROKER_REPLY)
            .await
            .map_err(|error| refused(format!("broker reply: {error}")))?;
        let reply: Reply = serde_json::from_slice(&line)
            .map_err(|error| refused(format!("broker reply: {error}")))?;
        if reply.ok {
            Ok(())
        } else {
            Err(refused(format!(
                "receipt refused: {}",
                reply.error.as_deref().unwrap_or("no reason given")
            )))
        }
    };
    timeout(Duration::from_millis(broker.timeout_ms), exchange)
        .await
        .map_err(|_| refused("broker did not answer in time".into()))?
}

fn refused(message: String) -> HelperError {
    HelperError::Rejected(message)
}

#[cfg(test)]
mod tests {
    use std::{
        path::{Path, PathBuf},
        sync::atomic::{AtomicUsize, Ordering},
    };

    use tokio::{io::AsyncWriteExt, net::UnixListener, task::JoinHandle};

    use super::*;

    const REDEEM: Redeem<'static> = Redeem {
        command_id: "run:s1:n:0",
        session: "s1",
        lease_id: "L1",
        policy_sha256: "sha256:00",
    };

    fn me() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    fn config(socket: PathBuf, uid: u32) -> BrokerConfig {
        BrokerConfig {
            socket,
            uid,
            timeout_ms: 2_000,
        }
    }

    /// Accepts one connection, answers `reply`, and returns the request.
    fn fake_broker(reply: &'static str) -> (PathBuf, JoinHandle<Option<serde_json::Value>>) {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "helper-broker-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("helper.sock");
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.ok()?;
            let mut stream = BufReader::new(stream);
            let line = read_json_line(&mut stream, 4096).await.ok()?;
            stream.get_mut().write_all(reply.as_bytes()).await.ok()?;
            serde_json::from_slice(&line).ok()
        });
        (path, task)
    }

    #[tokio::test]
    async fn a_yes_from_the_broker_uid_lets_the_exec_run() {
        let (path, task) = fake_broker("{\"id\":1,\"ok\":true,\"ledger_ok\":true}\n");
        redeem(&config(path, me()), &REDEEM).await.unwrap();
        let request = task.await.unwrap().unwrap();
        assert_eq!(request["op"], "receipt.redeem");
        assert_eq!(request["command_id"], "run:s1:n:0");
        assert_eq!(request["session"], "s1");
        assert_eq!(request["lease_id"], "L1");
        assert_eq!(request["policy_sha256"], "sha256:00");
    }

    #[tokio::test]
    async fn a_no_the_wrong_uid_or_no_broker_refuses_the_call() {
        let (path, _task) = fake_broker("{\"id\":1,\"ok\":false,\"error\":\"receipt_spent\"}\n");
        let error = redeem(&config(path, me()), &REDEEM).await.unwrap_err();
        assert!(
            matches!(&error, HelperError::Rejected(message) if message.contains("receipt_spent")),
            "{error}"
        );

        let (path, _task) = fake_broker("{\"id\":1,\"ok\":true}\n");
        let error = redeem(&config(path, me().wrapping_add(1)), &REDEEM)
            .await
            .unwrap_err();
        assert!(
            matches!(&error, HelperError::Rejected(message) if message.contains("answered by uid")),
            "{error}"
        );

        let missing = std::env::temp_dir().join(format!("helper-broker-missing-{}.sock", std::process::id()));
        let error = redeem(&config(missing, me()), &REDEEM).await.unwrap_err();
        assert!(matches!(error, HelperError::Rejected(_)), "{error}");
    }

    #[test]
    fn policy_digest_matches_the_committed_pins() {
        let halo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../platforms/halo");
        for stem in [
            "axis-policy-readonly",
            "axis-policy-execlocal",
            "axis-policy-writecapable-gateway",
        ] {
            let policy = std::fs::read_to_string(halo.join(format!("{stem}.yaml"))).unwrap();
            let pin = std::fs::read_to_string(halo.join(format!("{stem}.digest"))).unwrap();
            let pin = pin
                .lines()
                .map(str::trim)
                .find(|line| line.starts_with("sha256:"))
                .unwrap();
            assert_eq!(policy_digest(&policy), pin, "{stem}");
        }
        assert_eq!(policy_digest("a\r\nb\rc\n"), policy_digest("a\nb\nc\n"));
    }
}
