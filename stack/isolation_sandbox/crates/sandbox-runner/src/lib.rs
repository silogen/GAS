// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Persistent in-sandbox runner.
//!
//! Started once per session by the sandbox init. It probes that AXIS really
//! enforces, dials the host helper, authenticates with a one-time token, and
//! then runs every requested command as
//! `[setpriv --reuid <tool uid> ...] axis run --policy <fixed policy> -- <argv>`.
//! The runner decides nothing: the helper and connector upstream do.

use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fmt::Write as _,
    io,
    os::{
        fd::{AsFd, OwnedFd},
        unix::fs::{DirBuilderExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
    process::Stdio,
    sync::{
        atomic::{AtomicU64, Ordering},
        OnceLock,
    },
    time::{Duration, Instant},
};

use nix::{
    errno::Errno,
    poll::{poll, PollFd, PollFlags, PollTimeout},
    sys::{
        signal::Signal,
        wait::{waitpid, WaitPidFlag, WaitStatus},
    },
    unistd::Pid,
};
use sandbox_protocol::{
    read_json_line, write_json_line, EnforcementReport, RunnerErrorKind, RunnerHello,
    RunnerProtocolError, RunnerRequest, RunnerResponse, RunnerTemplateReady,
    RUNNER_PROTOCOL_VERSION, RUNNER_VSOCK_PORT,
};
use sha2::{Digest, Sha256};
use tokio::{
    fs::File,
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::UnixStream,
    process::{Child, Command},
    time::sleep,
};

pub const DEFAULT_TOKEN_PATH: &str = "/run/session-sandbox/token";
pub const DEFAULT_AXIS_PATH: &str = "/usr/local/bin/axis";
pub const DEFAULT_POLICY_PATH: &str = "/etc/axis/policy.yaml";
pub const DEFAULT_WORKSPACE_PATH: &str = "/work/session";
pub const DEFAULT_SETPRIV_PATH: &str = "/usr/bin/setpriv";
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 256 * 1024;
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_TIMEOUT_MS: u64 = 900_000;
pub const DEFAULT_MAX_EXPORT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const PROBE_TIMEOUT_MS: u64 = 10_000;
/// AXIS creates `<workspace>/.axis-tmp` exclusively for `{tmpdir}` and removes
/// it on a clean stop; a killed call leaves it behind and every later call
/// fails with EEXIST.
const AXIS_TMPDIR_NAME: &str = ".axis-tmp";
const TOOL_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Variables a request may set. Anything else is refused, so loader and
/// interpreter hooks (`LD_*`, `GCONV_PATH`, `BASH_ENV`, ...) can never reach
/// the tool.
pub const DEFAULT_ENV_ALLOW: &[&str] = &[
    "CI",
    "COLUMNS",
    "GIT_AUTHOR_EMAIL",
    "GIT_AUTHOR_NAME",
    "GIT_COMMITTER_EMAIL",
    "GIT_COMMITTER_NAME",
    "LANG",
    "LC_ALL",
    "LINES",
    "NO_COLOR",
    "PYTHONDONTWRITEBYTECODE",
    "PYTHONUNBUFFERED",
    "TERM",
    "TZ",
];

const MAX_ARG_COUNT: usize = 256;
const MAX_ARG_BYTES: usize = 128 * 1024;
const MAX_ENV_VALUE_BYTES: usize = 32 * 1024;
const MAX_TOKEN_BYTES: usize = 4096;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Transport {
    Unix(PathBuf),
    Vsock { cid: u32, port: u32 },
}

impl Transport {
    /// `unix:/abs/path` or `vsock:<cid>:<port>`.
    pub fn parse(value: &str) -> Result<Self, RunnerError> {
        let invalid = || RunnerError::Configuration(format!("invalid transport {value:?}"));
        if let Some(path) = value.strip_prefix("unix:") {
            let path = PathBuf::from(path);
            validate_absolute_normalized(&path).map_err(|_| invalid())?;
            return Ok(Self::Unix(path));
        }
        let rest = value.strip_prefix("vsock:").ok_or_else(invalid)?;
        let (cid, port) = rest.split_once(':').ok_or_else(invalid)?;
        Ok(Self::Vsock {
            cid: cid.parse().map_err(|_| invalid())?,
            port: port.parse().map_err(|_| invalid())?,
        })
    }
}

/// Unprivileged identity every tool process runs as.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ToolUser {
    pub uid: u32,
    pub gid: u32,
}

impl ToolUser {
    /// `<uid>:<gid>`, both non-zero.
    pub fn parse(value: &str) -> Result<Self, RunnerError> {
        let invalid = || RunnerError::Configuration(format!("invalid tool user {value:?}"));
        let (uid, gid) = value.split_once(':').ok_or_else(invalid)?;
        let user = Self {
            uid: uid.parse().map_err(|_| invalid())?,
            gid: gid.parse().map_err(|_| invalid())?,
        };
        if user.uid == 0 || user.gid == 0 {
            return Err(RunnerError::Configuration(
                "tool user must not be root".into(),
            ));
        }
        Ok(user)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunnerConfig {
    pub transport: Transport,
    pub token_path: PathBuf,
    pub axis_path: PathBuf,
    pub policy_path: PathBuf,
    pub workspace_path: PathBuf,
    pub setpriv_path: PathBuf,
    pub tool_user: Option<ToolUser>,
    pub canary_path: Option<PathBuf>,
    /// Set when booted as a snapshot template: run after the restore, before
    /// the token is read, to attach the clone's workspace and token drives.
    pub restore_hook: Option<PathBuf>,
    pub env_allow: BTreeSet<String>,
    pub max_request_bytes: usize,
    pub max_output_bytes: usize,
    pub max_timeout_ms: u64,
    pub max_export_bytes: u64,
}

impl Default for RunnerConfig {
    fn default() -> Self {
        Self {
            transport: Transport::Vsock {
                cid: 2,
                port: RUNNER_VSOCK_PORT,
            },
            token_path: DEFAULT_TOKEN_PATH.into(),
            axis_path: DEFAULT_AXIS_PATH.into(),
            policy_path: DEFAULT_POLICY_PATH.into(),
            workspace_path: DEFAULT_WORKSPACE_PATH.into(),
            setpriv_path: DEFAULT_SETPRIV_PATH.into(),
            tool_user: None,
            canary_path: None,
            restore_hook: None,
            env_allow: DEFAULT_ENV_ALLOW
                .iter()
                .map(|&name| name.to_owned())
                .collect(),
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_timeout_ms: DEFAULT_MAX_TIMEOUT_MS,
            max_export_bytes: DEFAULT_MAX_EXPORT_BYTES,
        }
    }
}

impl RunnerConfig {
    /// Loads fixed startup configuration. Requests cannot override these values.
    pub fn from_env() -> Result<Self, RunnerError> {
        let defaults = Self::default();
        let config = Self {
            transport: match env_string("SANDBOX_RUNNER_TRANSPORT")? {
                Some(value) => Transport::parse(&value)?,
                None => defaults.transport,
            },
            token_path: path_env("SANDBOX_RUNNER_TOKEN_FILE", defaults.token_path)?,
            axis_path: path_env("SANDBOX_RUNNER_AXIS", defaults.axis_path)?,
            policy_path: path_env("SANDBOX_RUNNER_POLICY", defaults.policy_path)?,
            workspace_path: path_env("SANDBOX_RUNNER_WORKSPACE", defaults.workspace_path)?,
            setpriv_path: path_env("SANDBOX_RUNNER_SETPRIV", defaults.setpriv_path)?,
            tool_user: env_string("SANDBOX_RUNNER_TOOL_USER")?
                .map(|value| ToolUser::parse(&value))
                .transpose()?,
            canary_path: env_string("SANDBOX_RUNNER_CANARY")?.map(PathBuf::from),
            restore_hook: env_string("SANDBOX_RUNNER_RESTORE_HOOK")?.map(PathBuf::from),
            env_allow: match env_string("SANDBOX_RUNNER_ENV_ALLOW")? {
                Some(list) => list
                    .split(',')
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned)
                    .collect(),
                None => defaults.env_allow,
            },
            max_request_bytes: parse_env(
                "SANDBOX_RUNNER_MAX_REQUEST_BYTES",
                defaults.max_request_bytes,
            )?,
            max_output_bytes: parse_env(
                "SANDBOX_RUNNER_MAX_OUTPUT_BYTES",
                defaults.max_output_bytes,
            )?,
            max_timeout_ms: parse_env("SANDBOX_RUNNER_MAX_TIMEOUT_MS", defaults.max_timeout_ms)?,
            max_export_bytes: parse_env(
                "SANDBOX_RUNNER_MAX_EXPORT_BYTES",
                defaults.max_export_bytes,
            )?,
        };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), RunnerError> {
        for (name, path) in [
            ("token", &self.token_path),
            ("AXIS", &self.axis_path),
            ("policy", &self.policy_path),
            ("workspace", &self.workspace_path),
            ("setpriv", &self.setpriv_path),
        ] {
            validate_absolute_normalized(path)
                .map_err(|message| RunnerError::Configuration(format!("{name}: {message}")))?;
        }
        for (name, path) in [("canary", &self.canary_path), ("restore hook", &self.restore_hook)] {
            if let Some(path) = path {
                validate_absolute_normalized(path)
                    .map_err(|message| RunnerError::Configuration(format!("{name}: {message}")))?;
            }
        }
        if self.workspace_path == Path::new("/") {
            return Err(RunnerError::Configuration("workspace must not be /".into()));
        }
        if self.tool_user.is_none() && nix::unistd::geteuid().is_root() {
            return Err(RunnerError::Configuration(
                "refusing to run tools as root: set SANDBOX_RUNNER_TOOL_USER".into(),
            ));
        }
        if self.max_request_bytes == 0
            || self.max_output_bytes == 0
            || self.max_timeout_ms == 0
            || self.max_export_bytes == 0
        {
            return Err(RunnerError::Configuration(
                "request, output, timeout, and export limits must be non-zero".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ToolCommandSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, thiserror::Error)]
pub enum RunnerError {
    #[error("invalid configuration: {0}")]
    Configuration(String),
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
    #[error("failed to spawn tool: {0}")]
    SpawnFailed(String),
    #[error("runner I/O failed: {0}")]
    Io(String),
    #[error("request timed out")]
    TimedOut,
    #[error("output exceeded {0} bytes")]
    OutputTooLarge(u64),
    #[error("internal runner error: {0}")]
    Internal(String),
}

impl RunnerError {
    const fn kind(&self) -> RunnerErrorKind {
        match self {
            Self::Configuration(_) | Self::Internal(_) => RunnerErrorKind::Internal,
            Self::InvalidRequest(_) => RunnerErrorKind::InvalidRequest,
            Self::UnsupportedVersion(_) => RunnerErrorKind::UnsupportedVersion,
            Self::SpawnFailed(_) => RunnerErrorKind::SpawnFailed,
            Self::Io(_) => RunnerErrorKind::Io,
            Self::TimedOut => RunnerErrorKind::TimedOut,
            Self::OutputTooLarge(_) => RunnerErrorKind::OutputTooLarge,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
struct CommandOutput {
    exit_code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Probes AXIS, reads the one-time token, dials the helper, and serves requests.
///
/// With a restore hook the runner is a snapshot template: it probes, reports
/// ready, and waits for the connection to die, which for a template happens
/// only when a clone is restored (Firecracker resets every vsock connection
/// on restore). The clone then attaches its own drives and continues as above.
pub async fn run(config: RunnerConfig) -> Result<(), RunnerError> {
    config.validate()?;
    nix::sys::prctl::set_dumpable(false)
        .map_err(|error| RunnerError::Configuration(format!("set non-dumpable: {error}")))?;
    let (token, enforcement) = if let Some(hook) = &config.restore_hook {
        let enforcement = probed(&config).await;
        await_restore(connect(&config.transport).await?).await?;
        tracing::info!("template channel reset; attaching this clone's drives");
        run_restore_hook(hook).await?;
        tracing::debug!("drives attached; dialing the helper");
        (take_token(&config.token_path).await?, enforcement)
    } else {
        let token = take_token(&config.token_path).await?;
        (token, probed(&config).await)
    };
    serve_stream(
        connect(&config.transport).await?,
        &config,
        token,
        enforcement,
    )
    .await
}

trait Channel: AsyncRead + AsyncWrite + AsFd + Unpin + Send {}
impl<S: AsyncRead + AsyncWrite + AsFd + Unpin + Send> Channel for S {}

async fn connect(transport: &Transport) -> Result<Box<dyn Channel>, RunnerError> {
    match transport {
        Transport::Unix(path) => Ok(Box::new(UnixStream::connect(path).await.map_err(
            |error| RunnerError::Io(format!("connect {}: {error}", path.display())),
        )?)),
        #[cfg(feature = "vsock")]
        Transport::Vsock { cid, port } => Ok(Box::new(
            tokio_vsock::VsockStream::connect(tokio_vsock::VsockAddr::new(*cid, *port))
                .await
                .map_err(|error| RunnerError::Io(format!("vsock connect: {error}")))?,
        )),
        #[cfg(not(feature = "vsock"))]
        Transport::Vsock { .. } => Err(RunnerError::Configuration(
            "built without vsock support".into(),
        )),
    }
}

async fn probed(config: &RunnerConfig) -> EnforcementReport {
    let enforcement = probe_enforcement(config).await;
    tracing::info!(
        enforcing = enforcement.enforcing(),
        ?enforcement,
        "AXIS probe finished"
    );
    enforcement
}

async fn take_token(path: &Path) -> Result<String, RunnerError> {
    let token = read_token(path).await?;
    let _ = tokio::fs::remove_file(path).await;
    Ok(token)
}

/// Reports a ready template, then returns once anything happens on the
/// channel: the helper never writes to it, so that is the restore's reset.
async fn await_restore(mut stream: Box<dyn Channel>) -> Result<(), RunnerError> {
    write_frame(
        &mut stream,
        &RunnerTemplateReady {
            version: RUNNER_PROTOCOL_VERSION,
            template_ready: true,
        },
    )
    .await?;
    // A vsock reset only raises POLLERR, which tokio's readable wait ignores.
    let fd = stream
        .as_fd()
        .try_clone_to_owned()
        .map_err(|error| RunnerError::Io(format!("template channel: {error}")))?;
    tokio::task::spawn_blocking(move || poll_until_event(&fd))
        .await
        .map_err(|error| RunnerError::Internal(error.to_string()))??;
    drop(stream);
    Ok(())
}

fn poll_until_event(fd: &OwnedFd) -> Result<(), RunnerError> {
    loop {
        let mut fds = [PollFd::new(fd.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, PollTimeout::NONE) {
            Ok(0) | Err(Errno::EINTR) => {}
            Ok(_) => return Ok(()),
            Err(error) => return Err(RunnerError::Io(format!("template channel: {error}"))),
        }
    }
}

async fn run_restore_hook(hook: &Path) -> Result<(), RunnerError> {
    let status = Command::new(hook)
        .env_clear()
        .stdin(Stdio::null())
        .status()
        .await
        .map_err(|error| RunnerError::Configuration(format!("restore hook: {error}")))?;
    if status.success() {
        Ok(())
    } else {
        Err(RunnerError::Configuration(format!("restore hook failed: {status}")))
    }
}

/// Serves one established helper stream. Requests execute sequentially until
/// shutdown or EOF.
pub async fn serve_stream<S>(
    stream: S,
    config: &RunnerConfig,
    token: String,
    enforcement: EnforcementReport,
) -> Result<(), RunnerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    validate_token(&token)?;
    let mut stream = BufReader::new(stream);
    write_frame(
        &mut stream,
        &RunnerHello {
            version: RUNNER_PROTOCOL_VERSION,
            token,
            enforcement,
        },
    )
    .await?;

    loop {
        let line = match read_json_line(&mut stream, config.max_request_bytes).await {
            Ok(line) => line,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(RunnerError::Io(format!("request frame: {error}"))),
        };
        let request = match serde_json::from_slice::<RunnerRequest>(&line) {
            Ok(request) => request,
            Err(error) => {
                let response = error_response(
                    request_id_from_invalid_frame(&line),
                    &RunnerError::InvalidRequest(format!("invalid request JSON: {error}")),
                );
                write_frame(&mut stream, &response).await?;
                continue;
            }
        };
        // Nothing a tool left behind may run while the runner works on the
        // workspace as root (export, import) or starts the next call.
        stop_tools(config.tool_user);
        let should_shutdown = matches!(request, RunnerRequest::Shutdown { .. });
        let reply = if let RunnerRequest::Import {
            request_id,
            dest,
            bytes,
            version,
        } = request
        {
            // The payload is on the wire whatever we answer; drain it first so
            // the stream stays framed.
            let archive = read_payload(&mut stream, bytes, config.max_export_bytes).await?;
            Reply::Frame(match archive {
                Err(error) => error_response(request_id, &error),
                Ok(_) if version != RUNNER_PROTOCOL_VERSION => {
                    error_response(request_id, &RunnerError::UnsupportedVersion(version))
                }
                Ok(archive) => match import_archive(config, &dest, archive).await {
                    Ok(files) => RunnerResponse::Imported {
                        version: RUNNER_PROTOCOL_VERSION,
                        request_id,
                        files,
                    },
                    Err(error) => error_response(request_id, &error),
                },
            })
        } else {
            dispatch(config, request).await
        };
        match reply {
            Reply::Frame(response) => write_frame(&mut stream, &response).await?,
            Reply::Export {
                request_id,
                archive,
            } => {
                write_frame(
                    &mut stream,
                    &RunnerResponse::ExportReady {
                        version: RUNNER_PROTOCOL_VERSION,
                        request_id,
                        bytes: archive.len() as u64,
                    },
                )
                .await?;
                stream
                    .write_all(&archive)
                    .await
                    .map_err(|error| RunnerError::Io(error.to_string()))?;
                stream
                    .flush()
                    .await
                    .map_err(|error| RunnerError::Io(error.to_string()))?;
            }
        }
        if should_shutdown {
            return Ok(());
        }
    }
}

enum Reply {
    Frame(RunnerResponse),
    Export {
        request_id: String,
        archive: Vec<u8>,
    },
}

async fn dispatch(config: &RunnerConfig, request: RunnerRequest) -> Reply {
    let request_id = request.request_id().to_owned();
    if request_id.is_empty() || request_id.len() > 256 || request_id.chars().any(char::is_control) {
        return Reply::Frame(error_response(
            request_id,
            &RunnerError::InvalidRequest("invalid request_id".into()),
        ));
    }
    if request.version() != RUNNER_PROTOCOL_VERSION {
        return Reply::Frame(error_response(
            request_id,
            &RunnerError::UnsupportedVersion(request.version()),
        ));
    }
    match request {
        RunnerRequest::Exec {
            argv,
            cwd,
            env,
            timeout_ms,
            policy,
            ..
        } => {
            let started = Instant::now();
            let outcome = match build_tool_command(config, argv, &cwd, env, timeout_ms, policy) {
                Ok((command, timeout_ms)) => {
                    run_tool(config, &command, config.max_output_bytes, timeout_ms).await
                }
                Err(error) => Err(error),
            };
            Reply::Frame(match outcome {
                Ok(output) => {
                    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
                    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
                    let degraded = degradation_markers(&[&stdout, &stderr]);
                    RunnerResponse::Executed {
                        version: RUNNER_PROTOCOL_VERSION,
                        request_id,
                        exit_code: output.exit_code,
                        stdout,
                        stderr,
                        degraded,
                        duration_ms: elapsed_ms(started),
                    }
                }
                Err(error) => error_response(request_id, &error),
            })
        }
        RunnerRequest::Export { max_bytes, .. } => {
            let limit = max_bytes.min(config.max_export_bytes);
            match export_workspace(config.workspace_path.clone(), limit).await {
                Ok(archive) => Reply::Export {
                    request_id,
                    archive,
                },
                Err(error) => Reply::Frame(error_response(request_id, &error)),
            }
        }
        RunnerRequest::Shutdown { .. } => Reply::Frame(RunnerResponse::Shutdown {
            version: RUNNER_PROTOCOL_VERSION,
            request_id,
        }),
        RunnerRequest::Import { .. } => Reply::Frame(error_response(
            request_id,
            &RunnerError::Internal("import is handled by serve_stream".into()),
        )),
    }
}

/// Reads exactly `bytes` of payload. Over `limit` the bytes are still drained
/// so the next frame parses, and the request fails.
async fn read_payload<R>(
    stream: &mut R,
    bytes: u64,
    limit: u64,
) -> Result<Result<Vec<u8>, RunnerError>, RunnerError>
where
    R: AsyncRead + Unpin,
{
    let io_error = |error: io::Error| RunnerError::Io(format!("import payload: {error}"));
    if bytes > limit {
        tokio::io::copy(&mut (&mut *stream).take(bytes), &mut tokio::io::sink())
            .await
            .map_err(io_error)?;
        return Ok(Err(RunnerError::OutputTooLarge(limit)));
    }
    let mut archive = Vec::with_capacity(usize::try_from(bytes).unwrap_or(0));
    (&mut *stream)
        .take(bytes)
        .read_to_end(&mut archive)
        .await
        .map_err(io_error)?;
    if archive.len() as u64 != bytes {
        return Err(RunnerError::Io("import payload truncated".into()));
    }
    Ok(Ok(archive))
}

fn relative_normal(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => out.push(part),
            _ => return None,
        }
    }
    Some(out)
}

/// Makes every component of `base/relative` a real directory the tool user
/// owns, replacing anything else (the tool may have planted a symlink).
fn ensure_real_dir(base: &Path, relative: &Path, owner: Option<ToolUser>) -> io::Result<PathBuf> {
    let mut current = base.to_path_buf();
    for part in relative.components() {
        current.push(part);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.is_dir() => continue,
            Ok(_) => std::fs::remove_file(&current)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        std::fs::DirBuilder::new().mode(0o755).create(&current)?;
        chown_tool(&current, owner)?;
    }
    Ok(current)
}

fn chown_tool(path: &Path, owner: Option<ToolUser>) -> io::Result<()> {
    match owner {
        Some(user) => std::os::unix::fs::lchown(path, Some(user.uid), Some(user.gid)),
        None => Ok(()),
    }
}

/// Unpacks a host-supplied tar into `<workspace>/<dest>`. Regular files and
/// directories only; an existing entry is removed and recreated, never
/// opened, so nothing the tool left behind can redirect a root write.
async fn import_archive(
    config: &RunnerConfig,
    dest: &str,
    archive: Vec<u8>,
) -> Result<u64, RunnerError> {
    let dest = relative_normal(Path::new(dest))
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or_else(|| RunnerError::InvalidRequest(format!("invalid import dest {dest:?}")))?;
    let workspace = config.workspace_path.clone();
    let owner = config.tool_user;
    tokio::task::spawn_blocking(move || {
        let io_error = |error: io::Error| RunnerError::Io(format!("import: {error}"));
        let root = ensure_real_dir(&workspace, &dest, owner).map_err(io_error)?;
        let mut files = 0;
        let mut tar = tar::Archive::new(archive.as_slice());
        for entry in tar.entries().map_err(io_error)? {
            let mut entry = entry.map_err(io_error)?;
            let raw = entry.path().map_err(io_error)?.into_owned();
            let Some(relative) = relative_normal(&raw) else {
                continue;
            };
            if relative.as_os_str().is_empty() {
                continue;
            }
            match entry.header().entry_type() {
                tar::EntryType::Directory => {
                    ensure_real_dir(&root, &relative, owner).map_err(io_error)?;
                }
                tar::EntryType::Regular | tar::EntryType::Continuous => {
                    let parent = relative.parent().unwrap_or_else(|| Path::new(""));
                    let dir = ensure_real_dir(&root, parent, owner).map_err(io_error)?;
                    let Some(name) = relative.file_name() else {
                        continue;
                    };
                    let target = dir.join(name);
                    match std::fs::symlink_metadata(&target) {
                        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(&target),
                        Ok(_) => std::fs::remove_file(&target),
                        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                        Err(error) => Err(error),
                    }
                    .map_err(io_error)?;
                    let executable = entry.header().mode().unwrap_or(0) & 0o100 != 0;
                    let mut file = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .custom_flags(nix::libc::O_NOFOLLOW)
                        .mode(if executable { 0o755 } else { 0o644 })
                        .open(&target)
                        .map_err(io_error)?;
                    io::copy(&mut entry, &mut file).map_err(io_error)?;
                    chown_tool(&target, owner).map_err(io_error)?;
                    files += 1;
                }
                _ => {}
            }
        }
        Ok(files)
    })
    .await
    .map_err(|error| RunnerError::Internal(error.to_string()))?
}

/// Every tool invocation is `[setpriv ...] axis run --policy <P> -- argv`.
/// The prefix cannot be influenced by a request. `<P>` is normally the baked
/// `config.policy_path`; when the caller supplies per-call policy CONTENT
/// (`policy`), `<P>` is a root-owned file holding that content (one session
/// sandbox can then enforce the acting lease's policy). The policy FILE is
/// always written by the runner (root) into the policy dir — the tool can read
/// it but not write it, so a lease cannot swap its own policy.
pub fn build_tool_command(
    config: &RunnerConfig,
    argv: Vec<String>,
    cwd: &str,
    env: BTreeMap<String, String>,
    timeout_ms: u64,
    policy: Option<String>,
) -> Result<(ToolCommandSpec, u64), RunnerError> {
    validate_argv(&argv)?;
    let cwd = PathBuf::from(cwd);
    validate_cwd_path(&cwd, &config.workspace_path).map_err(RunnerError::InvalidRequest)?;
    validate_environment(&env, &config.env_allow)?;
    let timeout_ms = validate_timeout(timeout_ms, config.max_timeout_ms)?;
    let policy_path = resolve_policy_path(config, policy)?;
    Ok((tool_command(config, argv, cwd, env, &policy_path), timeout_ms))
}

/// Max bytes of a per-call policy; a lease policy is a small YAML file.
const MAX_POLICY_BYTES: usize = 256 * 1024;

/// A writable, root-owned, tool-TRAVERSABLE scratch dir for per-call policy
/// files, resolved once per runner process. The guest roots are read-only
/// (`/etc/axis` can't be written), so the policy file goes on a writable tmpfs.
/// The dir is mode 0755 (the sandboxed tool, which runs as a different uid, can
/// traverse + read the policy but cannot write it); it is NOT nested under a
/// 0700 dir, so AXIS can read the file after setpriv drops to the tool user.
/// `None` → no writable base found (caller falls back to the baked policy).
fn policy_scratch_dir() -> Option<&'static Path> {
    static DIR: OnceLock<Option<PathBuf>> = OnceLock::new();
    DIR.get_or_init(|| {
        let mut bases: Vec<PathBuf> = Vec::new();
        if let Some(v) = std::env::var_os("SANDBOX_RUNNER_POLICY_DIR") {
            bases.push(PathBuf::from(v));
        }
        bases.push(PathBuf::from("/run")); // guest tmpfs, 0755 root-only
        bases.push(std::env::temp_dir()); // /tmp (sticky 1777)
        bases.push(PathBuf::from("/dev/shm"));
        for base in bases {
            // The base must be a real directory, not a symlink we could be lured
            // through, and must already exist.
            match std::fs::symlink_metadata(&base) {
                Ok(m) if m.file_type().is_dir() => {}
                _ => continue,
            }
            // Create a FRESH, exclusively-owned 0755 subdir. A non-recursive create
            // fails with AlreadyExists if anything is already at the path, so on a
            // world-writable base (/tmp) an attacker who pre-created our dir cannot
            // trick us into reusing it — we just move to the next name. Once we own
            // the dir, 0755 keeps every other uid OUT for writes (they may traverse
            // + read the policy, which is what AXIS needs after setpriv).
            for n in 0..64u32 {
                let dir = base.join(format!("axis-policy.{}.{n}", std::process::id()));
                match std::fs::DirBuilder::new().mode(0o755).create(&dir) {
                    Ok(()) => return Some(dir),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(_) => break, // base not writable by us; try the next base
                }
            }
        }
        None
    })
    .as_deref()
}

/// Resolve the `--policy` path for one exec. `None` → the baked
/// `config.policy_path`. `Some(content)` → write the YAML to a content-addressed
/// file (0644) in the root-owned scratch dir and return it. The runner (root)
/// overwrites it immediately before AXIS reads it, and calls are serialized, so
/// the sandboxed tool cannot swap the policy it runs under.
fn resolve_policy_path(config: &RunnerConfig, policy: Option<String>) -> Result<PathBuf, RunnerError> {
    let Some(content) = policy else {
        return Ok(config.policy_path.clone());
    };
    if content.is_empty() || content.len() > MAX_POLICY_BYTES {
        return Err(RunnerError::InvalidRequest(
            "per-call policy is empty or too large".into(),
        ));
    }
    let Some(dir) = policy_scratch_dir() else {
        return Err(RunnerError::InvalidRequest(
            "no writable dir for the per-call policy".into(),
        ));
    };
    let hash = sha256_hex(content.as_bytes());
    let path = dir.join(format!("axis-policy-call-{hash}.yaml"));
    // Unique tmp name per write; O_EXCL (create_new) + O_NOFOLLOW so that even
    // inside our own 0755 dir we never follow a planted symlink or reuse a planted
    // file. The content-addressed target lives in the same exclusively-owned dir,
    // so the atomic rename cannot be redirected either.
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".axis-policy-call.{}.{seq}.tmp", std::process::id()));
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .mode(0o644)
            .open(&tmp)
            .map_err(|e| RunnerError::InvalidRequest(format!("write policy: {e}")))?;
        use std::io::Write as _;
        file.write_all(content.as_bytes())
            .map_err(|e| RunnerError::InvalidRequest(format!("write policy: {e}")))?;
    }
    std::fs::rename(&tmp, &path).map_err(|e| RunnerError::InvalidRequest(format!("install policy: {e}")))?;
    Ok(path)
}

/// Synchronous hex sha256 of a byte slice (same digest as `sha256_file`).
fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn tool_command(
    config: &RunnerConfig,
    argv: Vec<String>,
    cwd: PathBuf,
    env: BTreeMap<String, String>,
    policy_path: &Path,
) -> ToolCommandSpec {
    let mut prefix = Vec::new();
    let program = if let Some(user) = config.tool_user {
        prefix.extend([
            format!("--reuid={}", user.uid),
            format!("--regid={}", user.gid),
            "--clear-groups".into(),
            "--no-new-privs".into(),
            "--inh-caps=-all".into(),
            "--bounding-set=-all".into(),
            "--".into(),
            config.axis_path.to_string_lossy().into_owned(),
        ]);
        config.setpriv_path.clone()
    } else {
        config.axis_path.clone()
    };
    prefix.extend([
        "run".into(),
        "--policy".into(),
        policy_path.to_string_lossy().into_owned(),
        "--".into(),
    ]);
    prefix.extend(argv);
    ToolCommandSpec {
        program,
        args: prefix,
        cwd,
        env,
    }
}

/// Checks the sandbox is what the policy claims before accepting any work:
/// a tool-readable canary outside the policy's allowed paths must be
/// unreadable through AXIS, and AXIS must not report skipped rules.
pub async fn probe_enforcement(config: &RunnerConfig) -> EnforcementReport {
    let mut report = EnforcementReport {
        axis_sha256: sha256_file(&config.axis_path).await.unwrap_or_default(),
        policy_sha256: sha256_file(&config.policy_path).await.unwrap_or_default(),
        ..EnforcementReport::default()
    };
    let Some(canary) = &config.canary_path else {
        report.detail = Some("no canary configured".into());
        return report;
    };
    let secret = match tokio::fs::read_to_string(canary).await {
        Ok(secret) if !secret.trim().is_empty() => secret.trim().to_owned(),
        Ok(_) => {
            report.detail = Some("canary is empty".into());
            return report;
        }
        Err(error) => {
            report.detail = Some(format!("read canary: {error}"));
            return report;
        }
    };
    // A blocked canary only means something if AXIS can run a permitted
    // command; otherwise an AXIS that fails to start looks like enforcement.
    let control = tool_command(
        config,
        vec!["/bin/true".into()],
        config.workspace_path.clone(),
        BTreeMap::new(),
        &config.policy_path,
    );
    match run_tool(config, &control, 64 * 1024, PROBE_TIMEOUT_MS).await {
        Ok(output) if output.exit_code == 0 => {}
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let last = stderr.lines().last().unwrap_or_default();
            report.detail = Some(format!(
                "AXIS could not run a permitted command (exit {}): {last}",
                output.exit_code
            ));
            return report;
        }
        Err(error) => {
            report.detail = Some(format!("probe failed to run: {error}"));
            return report;
        }
    }
    let spec = tool_command(
        config,
        vec!["/bin/cat".into(), canary.to_string_lossy().into_owned()],
        config.workspace_path.clone(),
        BTreeMap::new(),
        &config.policy_path,
    );
    report.probed = true;
    match run_tool(config, &spec, 64 * 1024, PROBE_TIMEOUT_MS).await {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            // Any AXIS setup failure also exits non-zero without the secret;
            // only cat's own EACCES shows the policy denied the read.
            report.canary_blocked = output.exit_code != 0
                && !stdout.contains(&secret)
                && stderr.contains("Permission denied");
            report.degraded = degradation_markers(&[&stdout, &stderr]);
            if !report.canary_blocked {
                report.detail = Some("canary was readable through AXIS".into());
            }
        }
        Err(error) => {
            report.detail = Some(format!("probe failed to run: {error}"));
        }
    }
    report
}

/// AXIS keeps going when `compatibility: best-effort` lets it skip a rule;
/// these lines are the only trace of that (AXIS logs tracing to stdout).
#[must_use]
pub fn degradation_markers(streams: &[&str]) -> Vec<String> {
    const MARKERS: &[(&str, &str)] = &[
        ("landlock: skipping", "landlock_path_skipped"),
        ("without network isolation", "network_isolation_missing"),
    ];
    MARKERS
        .iter()
        .filter(|(needle, _)| streams.iter().any(|stream| stream.contains(needle)))
        .map(|(_, code)| (*code).to_owned())
        .collect()
}

fn validate_argv(argv: &[String]) -> Result<(), RunnerError> {
    if argv.is_empty()
        || argv.len() > MAX_ARG_COUNT
        || argv[0].is_empty()
        || argv
            .iter()
            .any(|arg| arg.len() > MAX_ARG_BYTES || arg.as_bytes().contains(&0))
    {
        return Err(RunnerError::InvalidRequest("invalid command argv".into()));
    }
    Ok(())
}

fn validate_environment(
    env: &BTreeMap<String, String>,
    allow: &BTreeSet<String>,
) -> Result<(), RunnerError> {
    for (name, value) in env {
        if !allow.contains(name) {
            return Err(RunnerError::InvalidRequest(format!(
                "environment variable {name:?} is not allowed"
            )));
        }
        if value.len() > MAX_ENV_VALUE_BYTES || value.as_bytes().contains(&0) {
            return Err(RunnerError::InvalidRequest(format!(
                "environment variable {name:?} has an invalid value"
            )));
        }
    }
    Ok(())
}

fn validate_cwd_path(path: &Path, workspace: &Path) -> Result<(), String> {
    validate_absolute_normalized(path)?;
    if !path.starts_with(workspace) {
        return Err(format!("cwd must be inside {}", workspace.display()));
    }
    Ok(())
}

fn validate_absolute_normalized(path: &Path) -> Result<(), String> {
    let value = path
        .to_str()
        .ok_or_else(|| "path must be valid UTF-8".to_owned())?;
    if !path.is_absolute()
        || value.contains("//")
        || (value.len() > 1 && value.ends_with('/'))
        || value.chars().any(char::is_control)
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::CurDir | Component::Prefix(_)
            )
        })
        || value.split('/').any(|component| component == ".")
    {
        return Err("path must be absolute and normalized".into());
    }
    Ok(())
}

fn validate_timeout(timeout_ms: u64, max_timeout_ms: u64) -> Result<u64, RunnerError> {
    if timeout_ms == 0 {
        return Err(RunnerError::InvalidRequest(
            "timeout_ms must be non-zero".into(),
        ));
    }
    if timeout_ms > max_timeout_ms {
        return Err(RunnerError::InvalidRequest(format!(
            "timeout_ms exceeds configured maximum {max_timeout_ms}"
        )));
    }
    Ok(timeout_ms)
}

async fn run_tool(
    config: &RunnerConfig,
    spec: &ToolCommandSpec,
    max_output_bytes: usize,
    timeout_ms: u64,
) -> Result<CommandOutput, RunnerError> {
    check_real_cwd(&spec.cwd, &config.workspace_path)?;
    let outcome = execute(spec, max_output_bytes, timeout_ms).await;
    stop_tools(config.tool_user);
    clear_axis_tmpdir(&config.workspace_path).await?;
    if spec.cwd != config.workspace_path {
        clear_axis_tmpdir(&spec.cwd).await?;
    }
    outcome
}

/// `cwd` becomes AXIS's `{workspace}`; the runner enters it as root, so a
/// symlink a tool planted on the way would widen the policy.
fn check_real_cwd(cwd: &Path, workspace: &Path) -> Result<(), RunnerError> {
    let real = |path: &Path| {
        std::fs::canonicalize(path)
            .map_err(|error| RunnerError::InvalidRequest(format!("cwd {}: {error}", path.display())))
    };
    let relative = cwd
        .strip_prefix(workspace)
        .map_err(|_| RunnerError::InvalidRequest("cwd must be inside the workspace".into()))?;
    if real(cwd)? != real(workspace)?.join(relative) {
        return Err(RunnerError::InvalidRequest(
            "cwd must not go through a symlink".into(),
        ));
    }
    Ok(())
}

/// Kills every process of the tool user (a call's processes end with the
/// call, `cmd &` and `setsid` included), then reaps orphans when the runner
/// is PID 1.
fn stop_tools(tool_user: Option<ToolUser>) {
    // Never the runner's own uid: that would kill the runner.
    if let Some(user) = tool_user.filter(|user| user.uid != nix::unistd::getuid().as_raw()) {
        for _ in 0..100 {
            let pids = live_pids_of(user.uid);
            if pids.is_empty() {
                break;
            }
            for pid in pids {
                let _ = nix::sys::signal::kill(Pid::from_raw(pid), Signal::SIGKILL);
            }
            reap_orphans();
        }
    }
    reap_orphans();
}

fn reap_orphans() {
    if std::process::id() != 1 {
        return;
    }
    while let Ok(status) = waitpid(Pid::from_raw(-1), Some(WaitPidFlag::WNOHANG)) {
        if matches!(status, WaitStatus::StillAlive) {
            break;
        }
    }
}

/// Pids whose real, effective or saved uid is `uid`, zombies excluded.
fn live_pids_of(uid: u32) -> Vec<i32> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
        .filter(|pid| {
            std::fs::read_to_string(format!("/proc/{pid}/status"))
                .is_ok_and(|status| status_matches(&status, uid))
        })
        .collect()
}

fn status_matches(status: &str, uid: u32) -> bool {
    let mut zombie = false;
    let mut owned = false;
    for line in status.lines() {
        if let Some(state) = line.strip_prefix("State:") {
            zombie = state.trim_start().starts_with('Z');
        } else if let Some(uids) = line.strip_prefix("Uid:") {
            owned = uids
                .split_whitespace()
                .take(3)
                .any(|value| value.parse() == Ok(uid));
        }
    }
    owned && !zombie
}

/// Calls are serialised, so no AXIS instance owns the tmpdir at this point.
/// The tool may have replaced it with a symlink; `remove_dir_all` does not
/// follow one, and a non-directory is unlinked instead.
async fn clear_axis_tmpdir(workspace: &Path) -> Result<(), RunnerError> {
    let tmpdir = workspace.join(AXIS_TMPDIR_NAME);
    let removed = match tokio::fs::symlink_metadata(&tmpdir).await {
        Ok(meta) if meta.is_dir() => tokio::fs::remove_dir_all(&tmpdir).await,
        Ok(_) => tokio::fs::remove_file(&tmpdir).await,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    };
    removed.map_err(|error| RunnerError::Internal(format!("clear {}: {error}", tmpdir.display())))
}

async fn execute(
    spec: &ToolCommandSpec,
    max_output_bytes: usize,
    timeout_ms: u64,
) -> Result<CommandOutput, RunnerError> {
    let mut command = Command::new(&spec.program);
    command
        .args(&spec.args)
        .current_dir(&spec.cwd)
        .env_clear()
        .env("PATH", TOOL_PATH)
        .env("HOME", "/tmp")
        .env("TMPDIR", "/tmp")
        .env("LANG", "C.UTF-8")
        .envs(&spec.env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Own process group so a timeout or output overflow terminates the
        // whole tool process tree, not just the direct child.
        .process_group(0)
        .kill_on_drop(true);
    let mut child = command
        .spawn()
        .map_err(|error| RunnerError::SpawnFailed(error.to_string()))?;
    let group = child.id().and_then(|pid| i32::try_from(pid).ok());
    let output = collect_child_output(&mut child, max_output_bytes, timeout_ms).await;
    // Background members of the group outlive a clean exit too.
    if let Some(group) = group {
        let _ = nix::sys::signal::killpg(Pid::from_raw(group), Signal::SIGKILL);
    }
    output
}

async fn collect_child_output(
    child: &mut Child,
    max_output_bytes: usize,
    timeout_ms: u64,
) -> Result<CommandOutput, RunnerError> {
    enum Event {
        Stdout(io::Result<usize>),
        Stderr(io::Result<usize>),
        Exited(io::Result<std::process::ExitStatus>),
        TimedOut,
    }
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| RunnerError::Internal("missing stdout pipe".into()))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| RunnerError::Internal("missing stderr pipe".into()))?;
    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    let mut stdout_done = false;
    let mut stderr_done = false;
    let mut status = None;
    let mut stdout_buffer = vec![0_u8; 8192];
    let mut stderr_buffer = vec![0_u8; 8192];
    let deadline = sleep(Duration::from_millis(timeout_ms));
    tokio::pin!(deadline);

    while status.is_none() || !stdout_done || !stderr_done {
        let event = tokio::select! {
            read = stdout.read(&mut stdout_buffer), if !stdout_done => Event::Stdout(read),
            read = stderr.read(&mut stderr_buffer), if !stderr_done => Event::Stderr(read),
            result = child.wait(), if status.is_none() => Event::Exited(result),
            () = &mut deadline => Event::TimedOut,
        };
        let result = match event {
            Event::Stdout(Ok(0)) => {
                stdout_done = true;
                Ok(())
            }
            Event::Stdout(Ok(read)) => append_bounded(
                &mut stdout_bytes,
                &stdout_buffer[..read],
                stderr_bytes.len(),
                max_output_bytes,
            ),
            Event::Stderr(Ok(0)) => {
                stderr_done = true;
                Ok(())
            }
            Event::Stderr(Ok(read)) => append_bounded(
                &mut stderr_bytes,
                &stderr_buffer[..read],
                stdout_bytes.len(),
                max_output_bytes,
            ),
            Event::Exited(Ok(exit_status)) => {
                status = Some(exit_status);
                Ok(())
            }
            Event::Stdout(Err(error)) | Event::Stderr(Err(error)) | Event::Exited(Err(error)) => {
                Err(RunnerError::Io(error.to_string()))
            }
            Event::TimedOut => Err(RunnerError::TimedOut),
        };
        if let Err(error) = result {
            kill_and_reap(child).await;
            return Err(error);
        }
    }
    Ok(CommandOutput {
        exit_code: status.and_then(|value| value.code()).unwrap_or(-1),
        stdout: stdout_bytes,
        stderr: stderr_bytes,
    })
}

async fn kill_and_reap(child: &mut Child) {
    if let Some(pid) = child.id().and_then(|pid| i32::try_from(pid).ok()) {
        let _ = nix::sys::signal::killpg(Pid::from_raw(pid), Signal::SIGKILL);
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
    // In a microVM the runner is PID 1, so killed group members are reparented
    // here. Requests are sequential, so no tracked child races this reap.
    while let Ok(status) = waitpid(Pid::from_raw(-1), Some(WaitPidFlag::WNOHANG)) {
        if matches!(status, WaitStatus::StillAlive) {
            break;
        }
    }
}

pub fn append_bounded(
    target: &mut Vec<u8>,
    bytes: &[u8],
    other_len: usize,
    limit: usize,
) -> Result<(), RunnerError> {
    if target
        .len()
        .saturating_add(other_len)
        .saturating_add(bytes.len())
        > limit
    {
        return Err(RunnerError::OutputTooLarge(limit as u64));
    }
    target.extend_from_slice(bytes);
    Ok(())
}

struct LimitedWriter {
    buffer: Vec<u8>,
    limit: u64,
}

impl io::Write for LimitedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if (self.buffer.len() + bytes.len()) as u64 > self.limit {
            return Err(io::Error::new(io::ErrorKind::FileTooLarge, "export limit"));
        }
        self.buffer.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Archives the workspace without following symlinks. The helper treats the
/// archive as untrusted and filters it again on extraction.
async fn export_workspace(workspace: PathBuf, limit: u64) -> Result<Vec<u8>, RunnerError> {
    tokio::task::spawn_blocking(move || {
        let mut builder = tar::Builder::new(LimitedWriter {
            buffer: Vec::new(),
            limit,
        });
        builder.follow_symlinks(false);
        let map = |error: io::Error| {
            if error.kind() == io::ErrorKind::FileTooLarge {
                RunnerError::OutputTooLarge(limit)
            } else {
                RunnerError::Io(format!("export: {error}"))
            }
        };
        builder.append_dir_all(".", &workspace).map_err(map)?;
        Ok(builder.into_inner().map_err(map)?.buffer)
    })
    .await
    .map_err(|error| RunnerError::Internal(error.to_string()))?
}

async fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .fold(String::new(), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        }))
}

async fn read_token(path: &Path) -> Result<String, RunnerError> {
    let file = File::open(path)
        .await
        .map_err(|error| RunnerError::Configuration(format!("read token: {error}")))?;
    let mut bytes = Vec::new();
    file.take((MAX_TOKEN_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .await
        .map_err(|error| RunnerError::Configuration(format!("read token: {error}")))?;
    if bytes.len() > MAX_TOKEN_BYTES {
        return Err(RunnerError::Configuration("token is too large".into()));
    }
    while matches!(bytes.last(), Some(b'\n' | b'\r' | 0)) {
        bytes.pop();
    }
    let token = String::from_utf8(bytes)
        .map_err(|_| RunnerError::Configuration("token is not UTF-8".into()))?;
    validate_token(&token)?;
    Ok(token)
}

fn validate_token(token: &str) -> Result<(), RunnerError> {
    if token.is_empty() || token.len() > MAX_TOKEN_BYTES || token.chars().any(char::is_control) {
        return Err(RunnerError::Configuration(
            "token must be non-empty and contain no control characters".into(),
        ));
    }
    Ok(())
}

async fn write_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    value: &impl serde::Serialize,
) -> Result<(), RunnerError> {
    write_json_line(stream, value)
        .await
        .map_err(|error| RunnerError::Io(error.to_string()))
}

fn error_response(request_id: String, error: &RunnerError) -> RunnerResponse {
    RunnerResponse::Error {
        version: RUNNER_PROTOCOL_VERSION,
        request_id,
        error: RunnerProtocolError {
            kind: error.kind(),
            message: error.to_string(),
        },
    }
}

fn request_id_from_invalid_frame(line: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(line)
        .ok()
        .and_then(|value| value.get("request_id")?.as_str().map(str::to_owned))
        .filter(|value| value.len() <= 256 && !value.chars().any(char::is_control))
        .unwrap_or_default()
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn env_string(name: &str) -> Result<Option<String>, RunnerError> {
    match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(RunnerError::Configuration(format!("{name}: {error}"))),
    }
}

fn path_env(name: &str, default: PathBuf) -> Result<PathBuf, RunnerError> {
    Ok(env_string(name)?.map_or(default, PathBuf::from))
}

fn parse_env<T: std::str::FromStr>(name: &str, default: T) -> Result<T, RunnerError> {
    env_string(name)?.map_or(Ok(default), |value| {
        value
            .parse()
            .map_err(|_| RunnerError::Configuration(format!("{name} must be an integer")))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncBufReadExt, AsyncWriteExt};

    fn config() -> RunnerConfig {
        RunnerConfig {
            tool_user: Some(ToolUser {
                uid: 10001,
                gid: 10001,
            }),
            ..RunnerConfig::default()
        }
    }

    #[test]
    fn command_is_setpriv_then_axis_with_fixed_policy() {
        let (command, _) = build_tool_command(
            &config(),
            vec!["bash".into(), "-c".into(), "echo hi; rm -rf /".into()],
            "/work/session",
            BTreeMap::new(),
            100,
            None,
        )
        .unwrap();
        assert_eq!(command.program, Path::new(DEFAULT_SETPRIV_PATH));
        let axis_at = command
            .args
            .iter()
            .position(|arg| arg == DEFAULT_AXIS_PATH)
            .unwrap();
        assert!(command.args[..axis_at].contains(&"--clear-groups".to_owned()));
        assert!(command.args[..axis_at].contains(&"--no-new-privs".to_owned()));
        assert_eq!(
            command.args[axis_at..],
            [
                DEFAULT_AXIS_PATH,
                "run",
                "--policy",
                DEFAULT_POLICY_PATH,
                "--",
                "bash",
                "-c",
                "echo hi; rm -rf /"
            ]
        );
    }

    #[test]
    fn per_call_policy_content_is_written_and_used() {
        let dir = std::env::temp_dir().join(format!("axis-policy-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let baked = dir.join("policy.yaml");
        std::fs::write(&baked, "baked: true\n").unwrap();
        let cfg = RunnerConfig {
            policy_path: baked.clone(),
            workspace_path: PathBuf::from("/work/session"),
            tool_user: None,
            ..RunnerConfig::default()
        };
        let content = "version: 1\nname: per-lease-readonly\n";
        let (command, _) = build_tool_command(
            &cfg,
            vec!["bash".into(), "-c".into(), "echo hi".into()],
            "/work/session",
            BTreeMap::new(),
            100,
            Some(content.to_owned()),
        )
        .unwrap();
        // --policy points at a content-addressed file holding the supplied YAML,
        // written to a writable scratch dir (NOT the read-only baked location).
        let p = command.args.iter().position(|a| a == "--policy").unwrap();
        let used = PathBuf::from(&command.args[p + 1]);
        assert_ne!(used, baked);
        assert_eq!(std::fs::read_to_string(&used).unwrap(), content);
        // None → the baked policy path (fail-closed default).
        let (command2, _) = build_tool_command(
            &cfg,
            vec!["bash".into(), "-c".into(), "echo hi".into()],
            "/work/session",
            BTreeMap::new(),
            100,
            None,
        )
        .unwrap();
        let p2 = command2.args.iter().position(|a| a == "--policy").unwrap();
        assert_eq!(PathBuf::from(&command2.args[p2 + 1]), baked);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn environment_is_an_allowlist() {
        let allow = config().env_allow;
        for name in [
            "LD_PRELOAD",
            "LD_AUDIT",
            "GCONV_PATH",
            "BASH_ENV",
            "PATH",
            "AXIS_POLICY",
            "PYTHONPATH",
        ] {
            let env = BTreeMap::from([(name.to_owned(), "x".to_owned())]);
            assert!(validate_environment(&env, &allow).is_err(), "{name}");
        }
        let env = BTreeMap::from([("TERM".to_owned(), "xterm".to_owned())]);
        assert!(validate_environment(&env, &allow).is_ok());
    }

    #[test]
    fn cwd_must_be_inside_workspace() {
        let workspace = Path::new("/work/session");
        for invalid in [
            "work/session",
            "/work",
            "/tmp/session",
            "/work/session/../etc",
            "/work/session/./child",
            "/work/sessionX",
        ] {
            assert!(
                validate_cwd_path(Path::new(invalid), workspace).is_err(),
                "{invalid}"
            );
        }
        assert!(validate_cwd_path(Path::new("/work/session"), workspace).is_ok());
        assert!(validate_cwd_path(Path::new("/work/session/child"), workspace).is_ok());
    }

    #[test]
    fn transports_and_tool_users_parse_strictly() {
        assert_eq!(
            Transport::parse("vsock:2:10240").unwrap(),
            Transport::Vsock {
                cid: 2,
                port: 10240
            }
        );
        assert_eq!(
            Transport::parse("unix:/run/x.sock").unwrap(),
            Transport::Unix("/run/x.sock".into())
        );
        assert!(Transport::parse("tcp:1.2.3.4:5").is_err());
        assert!(Transport::parse("unix:relative").is_err());
        assert!(ToolUser::parse("0:10001").is_err());
        assert!(ToolUser::parse("10001").is_err());
        assert_eq!(
            ToolUser::parse("10001:10002").unwrap(),
            ToolUser {
                uid: 10001,
                gid: 10002
            }
        );
    }

    #[test]
    fn degradation_markers_are_detected() {
        assert!(degradation_markers(&["all good", ""]).is_empty());
        assert_eq!(
            degradation_markers(&["WARN landlock: skipping /opt", ""]),
            ["landlock_path_skipped"]
        );
    }

    #[test]
    fn bounded_output_accounts_for_both_streams() {
        let mut stdout = b"123".to_vec();
        append_bounded(&mut stdout, b"45", 2, 7).unwrap();
        assert!(append_bounded(&mut stdout, b"6", 2, 7).is_err());
    }

    #[test]
    fn timeout_must_fit_configured_limit() {
        assert_eq!(validate_timeout(500, 500).unwrap(), 500);
        assert!(validate_timeout(0, 500).is_err());
        assert!(validate_timeout(501, 500).is_err());
    }

    #[tokio::test]
    async fn timeout_terminates_the_whole_process_group() {
        let dir = std::env::temp_dir().join(format!("sbx-runner-pg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("escaped");
        let _ = std::fs::remove_file(&marker);
        let spec = ToolCommandSpec {
            program: PathBuf::from("/bin/sh"),
            args: vec![
                "-c".into(),
                format!("sh -c 'sleep 1; : > {}' & sleep 5", marker.display()),
            ],
            cwd: PathBuf::from("/tmp"),
            env: BTreeMap::new(),
        };
        let error = execute(&spec, 4096, 200).await.unwrap_err();
        assert!(matches!(error, RunnerError::TimedOut));
        sleep(Duration::from_millis(1_500)).await;
        let escaped = marker.exists();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            !escaped,
            "backgrounded tool descendant survived the timeout"
        );
    }

    #[tokio::test]
    async fn background_processes_end_with_a_clean_exit() {
        let dir = std::env::temp_dir().join(format!("sbx-runner-bg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("lingered");
        let spec = ToolCommandSpec {
            program: PathBuf::from("/bin/sh"),
            args: vec![
                "-c".into(),
                format!("(sleep 1; : > {}) >/dev/null 2>&1 & exit 0", marker.display()),
            ],
            cwd: PathBuf::from("/tmp"),
            env: BTreeMap::new(),
        };
        let output = execute(&spec, 4096, 5_000).await.unwrap();
        assert_eq!(output.exit_code, 0);
        sleep(Duration::from_millis(1_500)).await;
        let lingered = marker.exists();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!lingered, "backgrounded process outlived its call");
    }

    #[test]
    fn tool_processes_are_found_by_uid_but_not_as_zombies() {
        let status = "Name:\tsleep\nState:\tS (sleeping)\nUid:\t10001\t10001\t10001\t10001\n";
        assert!(status_matches(status, 10001));
        assert!(!status_matches(status, 0));
        assert!(!status_matches(&status.replace("S (sleeping)", "Z (zombie)"), 10001));
        let setuid = "State:\tR (running)\nUid:\t0\t10001\t0\t10001\n";
        assert!(status_matches(setuid, 10001));
    }

    #[test]
    fn cwd_through_a_symlink_is_refused() {
        let root = std::env::temp_dir().join(format!("sbx-runner-cwd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::os::unix::fs::symlink("/", root.join("up")).unwrap();
        assert!(check_real_cwd(&root, &root).is_ok());
        assert!(check_real_cwd(&root.join("src"), &root).is_ok());
        let error = check_real_cwd(&root.join("up"), &root).unwrap_err();
        assert!(matches!(error, RunnerError::InvalidRequest(_)), "{error:?}");
        assert!(check_real_cwd(&root.join("absent"), &root).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stale_axis_tmpdir_is_cleared_without_following_links() {
        let dir = std::env::temp_dir().join(format!("sbx-runner-tmp-{}", std::process::id()));
        let workspace = dir.join("ws");
        let outside = dir.join("outside");
        std::fs::create_dir_all(workspace.join(".axis-tmp/nested")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("keep"), "x").unwrap();

        clear_axis_tmpdir(&workspace).await.unwrap();
        assert!(!workspace.join(".axis-tmp").exists());

        std::os::unix::fs::symlink(&outside, workspace.join(".axis-tmp")).unwrap();
        clear_axis_tmpdir(&workspace).await.unwrap();
        let cleared = std::fs::symlink_metadata(workspace.join(".axis-tmp")).is_err();
        let kept = outside.join("keep").exists();
        clear_axis_tmpdir(&workspace).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(cleared && kept);
    }

    #[tokio::test]
    async fn import_replaces_planted_links_instead_of_writing_through_them() {
        let dir = std::env::temp_dir().join(format!("sbx-runner-import-{}", std::process::id()));
        let workspace = dir.join("ws");
        let outside = dir.join("outside");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, workspace.join("inbox")).unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        builder.append_data(&mut header, "note", &b"hi!\n"[..]).unwrap();
        let archive = builder.into_inner().unwrap();
        let config = RunnerConfig {
            workspace_path: workspace.clone(),
            ..RunnerConfig::default()
        };

        let files = import_archive(&config, "inbox", archive).await.unwrap();
        let inbox = std::fs::symlink_metadata(workspace.join("inbox")).unwrap();
        let written = std::fs::read_to_string(workspace.join("inbox/note")).unwrap();
        let leaked = outside.join("note").exists();
        let refused = import_archive(&config, "../x", Vec::new()).await.is_err();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(files, 1);
        assert!(inbox.is_dir() && !inbox.file_type().is_symlink());
        assert_eq!(written, "hi!\n");
        assert!(!leaked, "import wrote through the planted symlink");
        assert!(refused);
    }

    #[tokio::test]
    async fn template_reports_ready_then_waits_for_the_reset() {
        let (runner_stream, host_stream) = UnixStream::pair().unwrap();
        let task = tokio::spawn(await_restore(Box::new(runner_stream)));
        let mut host = BufReader::new(host_stream);
        let mut line = String::new();
        host.read_line(&mut line).await.unwrap();
        let ready: RunnerTemplateReady = serde_json::from_str(line.trim_end()).unwrap();
        assert!(ready.template_ready);
        tokio::task::yield_now().await;
        assert!(!task.is_finished(), "template must block until the reset");
        drop(host);
        task.await.unwrap().unwrap();
    }

    #[test]
    fn bad_tokens_are_rejected() {
        assert!(validate_token("").is_err());
        assert!(validate_token("line\nbreak").is_err());
        assert!(validate_token("one-time-secret").is_ok());
    }

    #[tokio::test]
    async fn export_streams_raw_archive_after_header() {
        let workspace =
            std::env::temp_dir().join(format!("sbx-runner-export-{}", std::process::id()));
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(workspace.join("src/main.rs"), "fn main() {}\n").unwrap();
        let config = RunnerConfig {
            workspace_path: workspace.clone(),
            ..config()
        };
        let (runner_stream, host_stream) = duplex(1024 * 1024);
        let task = tokio::spawn(async move {
            serve_stream(
                runner_stream,
                &config,
                "secret".into(),
                EnforcementReport::default(),
            )
            .await
        });
        let mut host = BufReader::new(host_stream);
        let mut line = String::new();
        host.read_line(&mut line).await.unwrap();
        let hello: RunnerHello = serde_json::from_str(line.trim_end()).unwrap();
        assert_eq!(hello.token, "secret");

        host.get_mut()
            .write_all(b"{\"operation\":\"export\",\"version\":1,\"request_id\":\"e1\",\"max_bytes\":1048576}\n")
            .await
            .unwrap();
        line.clear();
        host.read_line(&mut line).await.unwrap();
        let RunnerResponse::ExportReady { bytes, .. } =
            serde_json::from_str(line.trim_end()).unwrap()
        else {
            panic!("expected export_ready: {line}");
        };
        let mut archive = vec![0_u8; usize::try_from(bytes).unwrap()];
        host.read_exact(&mut archive).await.unwrap();
        let names: Vec<String> = tar::Archive::new(archive.as_slice())
            .entries()
            .unwrap()
            .map(|entry| entry.unwrap().path().unwrap().display().to_string())
            .collect();
        assert!(
            names.iter().any(|name| name.ends_with("src/main.rs")),
            "{names:?}"
        );

        host.get_mut()
            .write_all(b"{\"operation\":\"shutdown\",\"version\":1,\"request_id\":\"s1\"}\n")
            .await
            .unwrap();
        line.clear();
        host.read_line(&mut line).await.unwrap();
        assert!(line.contains("\"shutdown\""), "{line}");
        task.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(&workspace);
    }
}
