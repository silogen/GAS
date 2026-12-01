// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! A service's connections, on the host ([`sandbox_protocol::service`]).
//!
//! Each connection is the helper's to open: on a microVM it dials the
//! guest's service port through Firecracker's vsock socket (`CONNECT
//! <port>`), for the local backend the runner's `service.sock`. Its hello
//! proves the runner's token without sending it, so a listener that is not
//! the runner learns nothing it could use.

use std::{fmt::Write as _, path::Path, time::Duration};

use sandbox_protocol::{
    read_json_line, write_json_line, ServiceAccept, ServiceHello, RUNNER_PROTOCOL_VERSION, SERVICE_PROOF_CONTEXT,
    SERVICE_VSOCK_PORT,
};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    time::timeout,
};

use crate::{backend::SocketDir, HelperError};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_LINE: usize = 4096;

/// How a sandbox's services are reached.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ServiceRoute {
    /// Firecracker's `vsock.sock` in the sandbox dir, host-initiated.
    Vsock,
    /// The local runner's `service.sock` in the sandbox dir.
    Local,
}

/// `hex(sha256(SERVICE_PROOF_CONTEXT ++ token))`, as the runner expects it.
pub(crate) fn proof(token: &str) -> String {
    Sha256::digest(format!("{SERVICE_PROOF_CONTEXT}{token}").as_bytes())
        .iter()
        .fold(String::new(), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// Opens one connection to `service_id` in the sandbox whose dir is `dir`.
/// On `Ok`, the stream is the service's from its next byte.
pub(crate) async fn connect(
    route: ServiceRoute,
    dir: &Path,
    proof: &str,
    service_id: &str,
) -> Result<BufReader<UnixStream>, HelperError> {
    let unavailable = |what: &str, error: &dyn std::fmt::Display| HelperError::Unavailable(format!("service {what}: {error}"));
    let sockets = SocketDir::open(dir)?;
    let name = match route {
        ServiceRoute::Vsock => "vsock.sock",
        ServiceRoute::Local => "service.sock",
    };
    let exchange = async {
        let stream = UnixStream::connect(sockets.path(name)).await.map_err(|error| unavailable("connect", &error))?;
        let mut stream = BufReader::new(stream);
        if route == ServiceRoute::Vsock {
            stream
                .get_mut()
                .write_all(format!("CONNECT {SERVICE_VSOCK_PORT}\n").as_bytes())
                .await
                .map_err(|error| unavailable("connect", &error))?;
            let mut line = String::new();
            (&mut stream).take(MAX_LINE as u64).read_line(&mut line).await.map_err(|error| unavailable("connect", &error))?;
            if !line.starts_with("OK ") {
                return Err(HelperError::Unavailable(format!(
                    "service connect: the guest's service port did not answer ({:?})",
                    line.trim_end()
                )));
            }
        }
        let hello = ServiceHello { version: RUNNER_PROTOCOL_VERSION, proof: proof.to_owned(), service_id: service_id.to_owned() };
        write_json_line(&mut stream, &hello).await.map_err(|error| unavailable("hello", &error))?;
        let line = read_json_line(&mut stream, MAX_LINE).await.map_err(|error| unavailable("hello", &error))?;
        let accept: ServiceAccept =
            serde_json::from_slice(&line).map_err(|error| unavailable("answer", &error))?;
        if accept.ok {
            Ok(stream)
        } else {
            Err(HelperError::NotFound(accept.error.unwrap_or_else(|| format!("service {service_id:?}"))))
        }
    };
    timeout(CONNECT_TIMEOUT, exchange)
        .await
        .map_err(|_| HelperError::Unavailable("service connect: no answer in time".into()))?
}

#[cfg(test)]
#[allow(clippy::pedantic)]
mod tests {
    use std::os::unix::fs::DirBuilderExt;

    use tokio::net::UnixListener;

    use super::*;

    fn dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("helper-service-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        dir
    }

    /// Plays Firecracker and the runner on `vsock.sock`: answers `CONNECT`,
    /// checks the hello, and echoes after an `ok`.
    fn fake_guest(dir: &Path, expect_proof: String) {
        let listener = UnixListener::bind(dir.join("vsock.sock")).unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let expect_proof = expect_proof.clone();
                tokio::spawn(async move {
                    let mut stream = BufReader::new(stream);
                    let mut connect = String::new();
                    stream.read_line(&mut connect).await.unwrap();
                    assert_eq!(connect, format!("CONNECT {SERVICE_VSOCK_PORT}\n"));
                    stream.get_mut().write_all(b"OK 1073741824\n").await.unwrap();
                    let hello: ServiceHello = serde_json::from_slice(&read_json_line(&mut stream, 4096).await.unwrap()).unwrap();
                    if hello.proof != expect_proof {
                        return;
                    }
                    let accept = if hello.service_id == "web" {
                        ServiceAccept { ok: true, error: None }
                    } else {
                        ServiceAccept { ok: false, error: Some(format!("no service {:?}", hello.service_id)) }
                    };
                    write_json_line(&mut stream, &accept).await.unwrap();
                    let mut buf = [0_u8; 4];
                    if accept.ok && stream.read_exact(&mut buf).await.is_ok() {
                        stream.get_mut().write_all(&buf).await.unwrap();
                    }
                });
            }
        });
    }

    #[tokio::test]
    async fn a_connection_dials_the_service_port_and_proves_the_token() {
        let dir = dir("vsock");
        fake_guest(&dir, proof("secret"));
        let mut stream = connect(ServiceRoute::Vsock, &dir, &proof("secret"), "web").await.unwrap();
        stream.get_mut().write_all(b"ping").await.unwrap();
        let mut back = [0_u8; 4];
        stream.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"ping");

        let unknown = connect(ServiceRoute::Vsock, &dir, &proof("secret"), "api").await.unwrap_err();
        assert!(matches!(&unknown, HelperError::NotFound(message) if message.contains("api")), "{unknown}");
        let wrong = connect(ServiceRoute::Vsock, &dir, &proof("other"), "web").await.unwrap_err();
        assert!(matches!(wrong, HelperError::Unavailable(_)), "{wrong}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn no_listener_is_unavailable() {
        let dir = dir("absent");
        let error = connect(ServiceRoute::Local, &dir, &proof("secret"), "web").await.unwrap_err();
        assert!(matches!(error, HelperError::Unavailable(_)), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_proof_never_carries_the_token() {
        assert!(!proof("0123456789abcdef").contains("0123456789abcdef"));
        assert_eq!(proof("t").len(), 64);
    }
}
