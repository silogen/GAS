// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

use std::{fs, os::unix::fs::PermissionsExt, sync::Arc, time::Duration};

use sandbox_protocol::{
    read_json_line, write_json_line, ControlErrorKind, ControlOperation, ControlRequest,
    ControlResponse, ControlResult, CONTROL_PROTOCOL_VERSION,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    time::timeout,
};

use crate::{Helper, HelperError};

const MAX_CONTROL_REQUEST: usize = 8 * 1024 * 1024;
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(10);
const ARCHIVE_TIMEOUT: Duration = Duration::from_secs(300);

pub fn bind_control_socket(helper: &Helper) -> Result<UnixListener, HelperError> {
    let path = &helper.config().control_socket;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| HelperError::Config(error.to_string()))?;
    }
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path)
        .map_err(|error| HelperError::Config(format!("bind {}: {error}", path.display())))?;
    let group = helper.config().control_socket_group;
    if let Some(gid) = group {
        std::os::unix::fs::chown(path, None, Some(gid))
            .map_err(|error| HelperError::Config(format!("control socket group {gid}: {error}")))?;
    }
    let mode = if group.is_some() { 0o660 } else { 0o600 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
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
    if !helper.config().uid_allowed(caller) {
        tracing::warn!(
            uid = caller,
            "rejected control connection from disallowed uid"
        );
        let response =
            ControlResponse::error(ControlErrorKind::Rejected, "caller uid is not allowed");
        return write_json_line(&mut stream, &response).await;
    }
    let request = match timeout(
        REQUEST_READ_TIMEOUT,
        read_json_line(&mut stream, MAX_CONTROL_REQUEST),
    )
    .await
    {
        Ok(Ok(line)) => serde_json::from_slice::<ControlRequest>(&line).map_err(|error| {
            ControlResponse::error(ControlErrorKind::InvalidRequest, error.to_string())
        }),
        Ok(Err(error)) => Err(ControlResponse::error(
            ControlErrorKind::InvalidRequest,
            error.to_string(),
        )),
        Err(_) => Err(ControlResponse::error(
            ControlErrorKind::InvalidRequest,
            "request read timed out",
        )),
    };
    let request = match request.and_then(|request| check_version(&request).map(|()| request)) {
        Ok(request) => request,
        Err(response) => return write_json_line(&mut stream, &response).await,
    };
    match request.op {
        ControlOperation::ImportArchive { sandbox_id, dest } => {
            let limit = helper.config().max_export_bytes;
            let result = match read_archive(&mut stream, limit).await {
                Ok(archive) => helper
                    .import_archive(caller, &sandbox_id, &dest, &archive)
                    .await
                    .map(|bytes| ControlResult::ImportedArchive { bytes }),
                Err(error) => Err(error),
            };
            write_json_line(&mut stream, &respond(result)).await
        }
        ControlOperation::FetchArchive { sandbox_id, path } => {
            match helper.fetch_path(caller, &sandbox_id, &path).await {
                Ok(archive) => {
                    let header = ControlResponse::ok(ControlResult::Archive {
                        bytes: archive.len() as u64,
                    });
                    write_json_line(&mut stream, &header).await?;
                    stream.get_mut().write_all(&archive).await
                }
                Err(error) => write_json_line(&mut stream, &respond(Err(error))).await,
            }
        }
        op => {
            let response = dispatch(
                helper,
                caller,
                ControlRequest {
                    version: request.version,
                    op,
                },
            )
            .await;
            write_json_line(&mut stream, &response).await
        }
    }
}

/// The tar after an `import_archive` request line: everything up to the
/// caller's end of writing, at most `limit` bytes.
async fn read_archive(
    stream: &mut BufReader<UnixStream>,
    limit: u64,
) -> Result<Vec<u8>, HelperError> {
    let mut archive = Vec::new();
    let read = timeout(
        ARCHIVE_TIMEOUT,
        stream
            .take(limit.saturating_add(1))
            .read_to_end(&mut archive),
    )
    .await;
    match read {
        Ok(Ok(_)) if archive.len() as u64 > limit => Err(HelperError::Rejected(format!(
            "import exceeds {limit} bytes"
        ))),
        Ok(Ok(_)) => Ok(archive),
        Ok(Err(error)) => Err(HelperError::InvalidRequest(format!(
            "import archive: {error}"
        ))),
        Err(_) => Err(HelperError::InvalidRequest(
            "import archive read timed out".into(),
        )),
    }
}

fn check_version(request: &ControlRequest) -> Result<(), ControlResponse> {
    if request.version == CONTROL_PROTOCOL_VERSION {
        Ok(())
    } else {
        Err(ControlResponse::error(
            ControlErrorKind::UnsupportedVersion,
            format!("expected version {CONTROL_PROTOCOL_VERSION}"),
        ))
    }
}

fn respond(result: Result<ControlResult, HelperError>) -> ControlResponse {
    match result {
        Ok(body) => ControlResponse::ok(body),
        Err(error) => ControlResponse::error(error.kind(), error.to_string()),
    }
}

pub async fn dispatch(helper: &Helper, caller: u32, request: ControlRequest) -> ControlResponse {
    if let Err(response) = check_version(&request) {
        return response;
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
        ControlOperation::ImportArchive { .. } | ControlOperation::FetchArchive { .. } => Err(
            HelperError::InvalidRequest("archive operations stream over the control socket".into()),
        ),
        ControlOperation::Destroy { sandbox_id } => helper
            .destroy(caller, &sandbox_id)
            .await
            .map(|()| ControlResult::Destroyed),
        ControlOperation::List => Ok(ControlResult::Listed {
            handles: helper.list(caller).await,
        }),
    };
    respond(result)
}
