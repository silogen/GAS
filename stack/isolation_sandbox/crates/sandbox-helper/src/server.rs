// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

use std::{fs, os::unix::fs::PermissionsExt, sync::Arc, time::Duration};

use sandbox_protocol::{
    read_json_line, write_json_line, ControlErrorKind, ControlOperation, ControlRequest,
    ControlResponse, ControlResult, TtySize, CONTROL_PROTOCOL_VERSION,
};
use tokio::{
    io::BufReader,
    net::{UnixListener, UnixStream},
    time::timeout,
};

use crate::{terminal::serve_client, Helper, HelperError};

const MAX_CONTROL_REQUEST: usize = 8 * 1024 * 1024;
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(10);

pub fn bind_control_socket(helper: &Helper) -> Result<UnixListener, HelperError> {
    let path = &helper.config().control_socket;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| HelperError::Config(error.to_string()))?;
    }
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path)
        .map_err(|error| HelperError::Config(format!("bind {}: {error}", path.display())))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|error| HelperError::Config(error.to_string()))?;
    Ok(listener)
}

pub async fn serve(helper: Arc<Helper>, listener: UnixListener) {
    let reaper = Arc::clone(&helper);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        loop {
            tick.tick().await;
            reaper.reap_idle().await;
        }
    });
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let helper = Arc::clone(&helper);
                tokio::spawn(async move {
                    if let Err(error) = handle_connection(&helper, stream).await {
                        tracing::debug!(%error, "control connection ended");
                    }
                });
            }
            Err(error) => tracing::warn!(%error, "accept failed"),
        }
    }
}

async fn handle_connection(helper: &Helper, stream: UnixStream) -> std::io::Result<()> {
    // The caller is whoever the kernel says is on the other end of the socket.
    let caller = stream.peer_cred()?.uid();
    let mut stream = BufReader::new(stream);
    let response = if helper.config().uid_allowed(caller) {
        match timeout(
            REQUEST_READ_TIMEOUT,
            read_json_line(&mut stream, MAX_CONTROL_REQUEST),
        )
        .await
        {
            Ok(Ok(line)) => match serde_json::from_slice::<ControlRequest>(&line) {
                Ok(ControlRequest {
                    version: CONTROL_PROTOCOL_VERSION,
                    op: ControlOperation::AttachTerminal { sandbox_id, size },
                }) => return attach_terminal(helper, caller, sandbox_id.as_deref(), size, stream).await,
                Ok(request) => dispatch(helper, caller, request).await,
                Err(error) => {
                    ControlResponse::error(ControlErrorKind::InvalidRequest, error.to_string())
                }
            },
            Ok(Err(error)) => {
                ControlResponse::error(ControlErrorKind::InvalidRequest, error.to_string())
            }
            Err(_) => {
                ControlResponse::error(ControlErrorKind::InvalidRequest, "request read timed out")
            }
        }
    } else {
        tracing::warn!(
            uid = caller,
            "rejected control connection from disallowed uid"
        );
        ControlResponse::error(ControlErrorKind::Rejected, "caller uid is not allowed")
    };
    write_json_line(&mut stream, &response).await
}

/// After its `ok` line the connection is the caller's terminal, until the
/// caller leaves or the harness ends.
async fn attach_terminal(
    helper: &Helper,
    caller: u32,
    sandbox_id: Option<&str>,
    size: TtySize,
    mut stream: BufReader<UnixStream>,
) -> std::io::Result<()> {
    let (sandbox_id, attach) = match helper.attach_terminal(caller, sandbox_id, size).await {
        Ok(attached) => attached,
        Err(error) => {
            let response = ControlResponse::error(error.kind(), error.to_string());
            return write_json_line(&mut stream, &response).await;
        }
    };
    let attached = ControlResult::TerminalAttached {
        sandbox_id: sandbox_id.clone(),
        pid: attach.pid,
    };
    write_json_line(&mut stream, &ControlResponse::ok(attached)).await?;
    tracing::info!(sandbox = %sandbox_id, uid = caller, "terminal attached");
    serve_client(attach, stream).await;
    tracing::info!(sandbox = %sandbox_id, uid = caller, "terminal detached");
    Ok(())
}

pub async fn dispatch(helper: &Helper, caller: u32, request: ControlRequest) -> ControlResponse {
    if request.version != CONTROL_PROTOCOL_VERSION {
        return ControlResponse::error(
            ControlErrorKind::UnsupportedVersion,
            format!("expected version {CONTROL_PROTOCOL_VERSION}"),
        );
    }
    let result = match request.op {
        ControlOperation::Create { spec } => helper
            .create(caller, spec)
            .await
            .map(|handle| ControlResult::Created { handle }),
        ControlOperation::Exec { spec } => helper
            .exec(caller, spec)
            .await
            .map(|result| ControlResult::Executed { result }),
        ControlOperation::StartHarness { spec } => helper
            .start_harness(caller, spec)
            .await
            .map(|result| ControlResult::HarnessStarted { result }),
        ControlOperation::Export { sandbox_id } => helper
            .export(caller, &sandbox_id)
            .await
            .map(|export| ControlResult::Exported { export }),
        ControlOperation::Import { sandbox_id, path } => helper
            .import(caller, &sandbox_id, &path)
            .await
            .map(|import| ControlResult::Imported { import }),
        ControlOperation::SyncBack {
            sandbox_id,
            keep,
            path,
        } => helper
            .sync_back(caller, &sandbox_id, keep, path)
            .await
            .map(|export| ControlResult::Synced { export }),
        ControlOperation::Destroy { sandbox_id } => helper
            .destroy(caller, &sandbox_id)
            .await
            .map(|()| ControlResult::Destroyed),
        ControlOperation::List => Ok(ControlResult::Listed {
            handles: helper.list(caller).await,
        }),
        // It keeps its connection, so `handle_connection` serves it.
        ControlOperation::AttachTerminal { .. } => Err(HelperError::InvalidRequest(
            "attach_terminal needs its own connection to the control socket".into(),
        )),
    };
    match result {
        Ok(body) => ControlResponse::ok(body),
        Err(error) => ControlResponse::error(error.kind(), error.to_string()),
    }
}
