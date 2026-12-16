// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Receipt redemption. Before each exec the helper asks the broker whether
//! the call's receipt may run now, in this session and lease directory, under
//! this policy; before it starts the harness, whether this session may start
//! exactly this harness; before it starts a service, whether this session may
//! start exactly this service from this lease. The broker decides; the helper refuses on anything
//! but a yes, and the refusal is the call's, not the sandbox's.

use std::{collections::BTreeMap, fmt::Write as _, time::Duration};

use sandbox_protocol::{read_json_line, write_json_line};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{io::BufReader, net::UnixStream, time::timeout};

use crate::{config::BrokerConfig, HelperError};

const MAX_BROKER_REPLY: usize = 64 * 1024;

/// What the broker is asked for one exec. `argv_sha256` is `exec_digest` of
/// the argv about to run: a receipt bound to one command (a native Bash
/// call) is refused for any other.
#[derive(Debug, Serialize)]
pub struct Redeem<'a> {
    pub command_id: &'a str,
    pub session: &'a str,
    pub lease_id: &'a str,
    pub policy_sha256: &'a str,
    pub argv_sha256: &'a str,
}

/// What the broker is asked for one harness start.
#[derive(Debug, Serialize)]
pub struct RedeemHarness<'a> {
    pub command_id: &'a str,
    pub session: &'a str,
    pub harness_sha256: &'a str,
}

/// What the broker is asked for one service start: as for an exec, with
/// `service_sha256` (`service_digest`) for the argv, so a run receipt never
/// starts a service, nor a service receipt runs a call.
#[derive(Debug, Serialize)]
pub struct RedeemService<'a> {
    pub command_id: &'a str,
    pub session: &'a str,
    pub lease_id: &'a str,
    pub policy_sha256: &'a str,
    pub service_sha256: &'a str,
}

#[derive(Serialize)]
struct Request<'a, T> {
    id: u64,
    op: &'static str,
    #[serde(flatten)]
    body: &'a T,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    id: u64,
    ok: bool,
    ledger_ok: Option<bool>,
    lease_id: Option<String>,
    policy_digest: Option<String>,
    #[serde(rename = "envelope")]
    _envelope: Option<String>,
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

/// `sha256:<hex>` of the argv an exec runs, each field length-prefixed. The
/// gateway computes the same (client `execDigest`) when the broker binds a
/// receipt to one command.
#[must_use]
pub fn exec_digest(argv: &[String]) -> String {
    let mut hash = Sha256::new();
    let mut field = |text: &str| {
        hash.update(format!("{}:", text.len()).as_bytes());
        hash.update(text.as_bytes());
    };
    field("exec-v1");
    field(&argv.len().to_string());
    for arg in argv {
        field(arg);
    }
    hash.finalize()
        .iter()
        .fold(String::from("sha256:"), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// `sha256:<hex>` of what a `start_harness` runs: argv, env, cwd and MCP
/// config as received, whether it runs on a terminal (not the terminal's
/// size, which changes while it runs), the first-run state it starts with,
/// if any, and whether it starts with the view. Each field is
/// length-prefixed, so no two specs share a
/// digest. The gateway computes the same (client `harnessDigest`) when it asks
/// the broker for the receipt.
#[must_use]
pub fn harness_digest(
    argv: &[String],
    env: &BTreeMap<String, String>,
    cwd: Option<&str>,
    mcp_json: Option<&str>,
    tty: bool,
    claude_json: Option<&str>,
    view: bool,
) -> String {
    let mut hash = Sha256::new();
    let mut field = |text: &str| {
        hash.update(format!("{}:", text.len()).as_bytes());
        hash.update(text.as_bytes());
    };
    field("harness-v1");
    field(&argv.len().to_string());
    for arg in argv {
        field(arg);
    }
    field(&env.len().to_string());
    for (key, value) in env {
        field(key);
        field(value);
    }
    for part in [cwd, mcp_json] {
        match part {
            Some(text) => {
                field("1");
                field(text);
            }
            None => field("0"),
        }
    }
    if tty {
        field("tty");
    }
    if let Some(seed) = claude_json {
        field("claude-json");
        field(seed);
    }
    // Last, and only when set, so every digest from before the view stays.
    if view {
        field("view");
    }
    hash.finalize()
        .iter()
        .fold(String::from("sha256:"), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// `sha256:<hex>` of what a `start_service` runs: its id, argv and env, each
/// field length-prefixed. The gateway computes the same (client
/// `serviceDigest`) when it asks the broker for the receipt.
#[must_use]
pub fn service_digest(service_id: &str, argv: &[String], env: &BTreeMap<String, String>) -> String {
    let mut hash = Sha256::new();
    let mut field = |text: &str| {
        hash.update(format!("{}:", text.len()).as_bytes());
        hash.update(text.as_bytes());
    };
    field("service-v1");
    field(service_id);
    field(&argv.len().to_string());
    for arg in argv {
        field(arg);
    }
    field(&env.len().to_string());
    for (key, value) in env {
        field(key);
        field(value);
    }
    hash.finalize()
        .iter()
        .fold(String::from("sha256:"), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// Asks the broker to redeem one service receipt, on the same terms.
pub async fn redeem_service(broker: &BrokerConfig, redeem: &RedeemService<'_>) -> Result<(), HelperError> {
    ask(broker, "service.redeem", redeem).await.map(|_| ())
}

/// Asks the broker to redeem one receipt. A broker that cannot be reached,
/// is answered by the wrong uid, or says no, refuses the call.
pub async fn redeem(broker: &BrokerConfig, redeem: &Redeem<'_>) -> Result<(), HelperError> {
    let reply = ask(broker, "receipt.redeem", redeem).await?;
    if reply.ledger_ok != Some(true) || reply.lease_id.as_deref() != Some(redeem.lease_id)
        || reply.policy_digest.as_deref() != Some(redeem.policy_sha256)
    {
        return Err(refused("redeemed receipt ledger, lease or policy mismatch".into()));
    }
    Ok(())
}

/// Asks the broker to redeem one harness receipt, on the same terms.
pub async fn redeem_harness(
    broker: &BrokerConfig,
    redeem: &RedeemHarness<'_>,
) -> Result<(), HelperError> {
    ask(broker, "harness.redeem", redeem).await.map(|_| ())
}

async fn ask<T: Serialize>(
    broker: &BrokerConfig,
    op: &'static str,
    body: &T,
) -> Result<Reply, HelperError> {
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
        let request = Request { id: 1, op, body };
        write_json_line(&mut stream, &request)
            .await
            .map_err(|error| refused(format!("broker write: {error}")))?;
        let line = read_json_line(&mut stream, MAX_BROKER_REPLY)
            .await
            .map_err(|error| refused(format!("broker reply: {error}")))?;
        let reply: Reply = serde_json::from_slice(&line)
            .map_err(|error| refused(format!("broker reply: {error}")))?;
        if reply.id == request.id && reply.ok && reply.error.is_none() && reply.ledger_ok != Some(false) {
            Ok(reply)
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
        argv_sha256: "sha256:11",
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
    async fn axis_mode_rejects_a_broker_yes_for_another_or_missing_lease_or_policy() {
        for reply in [
            "{\"id\":1,\"ok\":true,\"ledger_ok\":true,\"lease_id\":\"L2\",\"policy_digest\":\"sha256:00\"}\n",
            "{\"id\":1,\"ok\":true,\"ledger_ok\":true,\"lease_id\":\"L1\",\"policy_digest\":\"sha256:01\"}\n",
            "{\"id\":1,\"ok\":true,\"ledger_ok\":true}\n",
            "{\"id\":1,\"ok\":true,\"ledger_ok\":false,\"lease_id\":\"L1\",\"policy_digest\":\"sha256:00\"}\n",
            "{\"id\":1,\"ok\":true,\"ledger_ok\":true,\"lease_id\":\"L1\",\"policy_digest\":\"sha256:00\",\"unknown\":1}\n",
        ] {
            let (path, task) = fake_broker(reply);
            assert!(redeem(&config(path, me()), &REDEEM).await.is_err(), "{reply}");
            task.await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn a_yes_from_the_broker_uid_lets_the_exec_run() {
        let (path, task) = fake_broker("{\"id\":1,\"ok\":true,\"ledger_ok\":true,\"lease_id\":\"L1\",\"policy_digest\":\"sha256:00\"}\n");
        redeem(&config(path, me()), &REDEEM).await.unwrap();
        let request = task.await.unwrap().unwrap();
        assert_eq!(request["op"], "receipt.redeem");
        assert_eq!(request["command_id"], "run:s1:n:0");
        assert_eq!(request["session"], "s1");
        assert_eq!(request["lease_id"], "L1");
        assert_eq!(request["policy_sha256"], "sha256:00");
        assert_eq!(request["argv_sha256"], "sha256:11");
    }

    /// The same vectors as the client's execDigest test.
    #[test]
    fn exec_digest_matches_the_client() {
        let argv = |args: &[&str]| args.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(
            exec_digest(&argv(&["bash", "-c", "echo hi"])),
            "sha256:c8c78f3a6f9b85a847beda9540054a20e6d7ab6167bc466fb88488a0298f6bc6"
        );
        assert_ne!(exec_digest(&argv(&["bash", "-c", "echo hi"])), exec_digest(&argv(&["bash", "-c echo hi"])));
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
        for stem in ["axis-policy-readonly", "axis-policy-execlocal"] {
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

    /// The same vectors as the client's harnessDigest test.
    #[test]
    fn harness_digest_matches_the_client() {
        let argv = |args: &[&str]| args.iter().map(ToString::to_string).collect::<Vec<_>>();
        let env = BTreeMap::from([
            ("HOME".to_string(), "/home/harness".to_string()),
            ("ANTHROPIC_BASE_URL".to_string(), "http://127.0.0.1:13400".to_string()),
        ]);
        let mcp = Some("{\"mcpServers\":{}}");
        assert_eq!(
            harness_digest(&argv(&["/harness/bin/claude", "-p", "hi"]), &env, Some("/home/harness"), mcp, false, None, false),
            "sha256:4b1deca250191a8b69f34b5464c7ef1f3ceda2a99dbb51b9b1293dd97263d0db"
        );
        assert_eq!(
            harness_digest(&argv(&["/harness/bin/claude", "-p hi"]), &env, Some("/home/harness"), mcp, false, None, false),
            "sha256:0c8f5932e3829be314d237f78f1bdd05097745ce295b8c96ddb4dcfe5e501d90"
        );
        assert_eq!(
            harness_digest(&argv(&["/usr/local/bin/axis-channel", "messages-probe"]), &BTreeMap::new(), None, None, false, None, false),
            "sha256:abe5f272677392b3431904a66d91096a908666c9a2b45d4cfa7c9d57ada98c6a"
        );
        let interactive = argv(&["/harness/bin/claude"]);
        assert_eq!(
            harness_digest(&interactive, &env, Some("/home/harness"), mcp, false, None, false),
            "sha256:c462c47691b0c4667dc5d556958306f90f0aa3eb210db26e2610d068665c5bdb"
        );
        assert_eq!(
            harness_digest(&interactive, &env, Some("/home/harness"), mcp, true, None, false),
            "sha256:b88bd377f497a53567aed8140af062ce5199a5e38cdd2c73cda79c87343cb31c"
        );
        assert_eq!(
            harness_digest(&interactive, &env, Some("/home/harness"), mcp, true, Some("{\"hasCompletedOnboarding\":true}"), false),
            "sha256:91bc5b2535128d70debd8be91c280d694b5eea4ae3e8a8c802f77428a474b3d9"
        );
        assert_eq!(
            harness_digest(&interactive, &env, Some("/work/project"), mcp, true, None, true),
            "sha256:10bf5e8a2f6b747b41db5d765e7e6a78e242edc73a2487c5a61140caa3200c2d"
        );
        assert_eq!(
            harness_digest(&interactive, &env, Some("/work/project"), mcp, true, None, false),
            "sha256:5fa381be4a7e69707cf95dc3a74f440c2d4060a299b08d4d23a0b15c2bdedee6",
            "the same start out of the view"
        );
    }

    #[tokio::test]
    async fn a_service_start_is_redeemed_with_its_own_digest() {
        let argv = vec!["uvicorn".to_string(), "app:app".to_string()];
        let digest = service_digest("web", &argv, &BTreeMap::new());
        assert_ne!(digest, exec_digest(&argv), "a run receipt's digest never matches a service's");
        assert_ne!(digest, service_digest("api", &argv, &BTreeMap::new()), "the id is part of it");
        let with_env = BTreeMap::from([("TZ".to_string(), "UTC".to_string())]);
        assert_ne!(digest, service_digest("web", &argv, &with_env));
        let redeem = RedeemService {
            command_id: "service:s1:web:0",
            session: "s1",
            lease_id: "L1",
            policy_sha256: "sha256:00",
            service_sha256: &digest,
        };
        let (path, task) = fake_broker("{\"id\":1,\"ok\":true}\n");
        redeem_service(&config(path, me()), &redeem).await.unwrap();
        let request = task.await.unwrap().unwrap();
        assert_eq!(request["op"], "service.redeem");
        assert_eq!(request["lease_id"], "L1");
        assert_eq!(request["service_sha256"], digest.as_str());

        let (path, _task) = fake_broker("{\"id\":1,\"ok\":false,\"error\":\"op_not_allowed\"}\n");
        let error = redeem_service(&config(path, me()), &redeem).await.unwrap_err();
        assert!(matches!(&error, HelperError::Rejected(message) if message.contains("op_not_allowed")), "{error}");
    }

    #[tokio::test]
    async fn a_harness_start_is_redeemed_with_its_digest() {
        let redeem = RedeemHarness {
            command_id: "harness:s1:x",
            session: "s1",
            harness_sha256: "sha256:00",
        };
        let (path, task) = fake_broker("{\"id\":1,\"ok\":true}\n");
        redeem_harness(&config(path, me()), &redeem).await.unwrap();
        let request = task.await.unwrap().unwrap();
        assert_eq!(request["op"], "harness.redeem");
        assert_eq!(request["command_id"], "harness:s1:x");
        assert_eq!(request["session"], "s1");
        assert_eq!(request["harness_sha256"], "sha256:00");

        let (path, _task) = fake_broker("{\"id\":1,\"ok\":false,\"error\":\"harness_mismatch\"}\n");
        let error = redeem_harness(&config(path, me()), &redeem).await.unwrap_err();
        assert!(
            matches!(&error, HelperError::Rejected(message) if message.contains("harness_mismatch")),
            "{error}"
        );
    }
}
