// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Persistent in-sandbox runner.
//!
//! Started once per session by the sandbox init. By default it probes that AXIS really
//! enforces, dials the host helper, authenticates with a one-time token, and
//! then runs every requested command as
//! `[setpriv --reuid <tool uid> ...] axis run --policy <policy> -- <argv>`,
//! where the policy is the baked one or the one the caller sent for that
//! call. The runner decides nothing: the helper and connector upstream do.
//! The two experimental alternatives are pinned before the first probe and
//! cannot be selected by a request. See `leases` for their execution boundary.
//! The harness runs as its own uid under the profile in `harness_profile`.

use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fmt::Write as _,
    io,
    os::{
        fd::{AsFd, OwnedFd},
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
            process::CommandExt,
        },
    },
    path::{Component, Path, PathBuf},
    process::Stdio,
    sync::atomic::{AtomicU64, Ordering},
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
    read_json_line, write_json_line, AxisMode, FrameReader, CallLimits, EnforcementReport, ExecutionReport, RunnerErrorKind, RunnerHello,
    RunnerProtocolError, RunnerRequest, RunnerResponse, RunnerTemplateReady, ViewApplyEntry, ViewApplyReport, ViewFile,
    GUEST_HARNESS_BASE_URL, GUEST_HARNESS_HOME, GUEST_HARNESS_ROOT, GUEST_SERVICES_ROOT, GUEST_VIEW_PATH,
    MAX_SERVICES, RUNNER_PROTOCOL_VERSION, RUNNER_VSOCK_PORT,
};
#[cfg(test)]
use sandbox_protocol::GUEST_HARNESS_UID;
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
/// Where a call that asks for the stable path sees its lease: an empty
/// directory in the guest image, mounted over only in that call's namespace.
pub const DEFAULT_PROJECT_PATH: &str = "/work/project";
pub const DEFAULT_SETPRIV_PATH: &str = "/usr/bin/setpriv";
pub const DEFAULT_CALL_POLICY_DIR: &str = "/run/axis-call-policy";
/// The cgroup v2 a call that carries limits runs in. Calls are serialised and
/// a call's processes end with it, so one cgroup serves every call, each
/// under its own limits.
pub const DEFAULT_CALL_CGROUP: &str = "/sys/fs/cgroup/gas-call";
const CALL_CONTROLLERS: [&str; 3] = ["cpu", "memory", "pids"];
const CPU_PERIOD_US: u64 = 100_000;
/// `sh -c` joins the cgroup whose `cgroup.procs` is `$0`, then execs the tool
/// command, so nothing of the call starts outside the cgroup.
const JOIN_CGROUP_SCRIPT: &str = r#"echo 0 > "$0" && exec "$@""#;
const SH_PATH: &str = "/bin/sh";
/// A lease policy is a few KiB of YAML.
const MAX_CALL_POLICY_BYTES: usize = 64 * 1024;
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

mod harness_profile;
mod leases;
mod pack;
mod project;
mod service;
mod terminal;
mod view;

pub use leases::run_supervisor;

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

/// Variables the harness (uid 10000) may set. `ANTHROPIC_BASE_URL` if present
/// must be [`GUEST_HARNESS_BASE_URL`]. `LD_*` / `PATH` into the lease tree are
/// refused.
pub const HARNESS_ENV_ALLOW: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_BASE_URL",
    "CI",
    "CLAUDE_CODE_AUTO_CONNECT_IDE",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
    "CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL",
    "CLAUDE_CODE_DISABLE_TERMINAL_TITLE",
    "CLAUDE_CONFIG_DIR",
    "COLORTERM",
    "COLUMNS",
    "DISABLE_AUTOUPDATER",
    "DISABLE_INSTALLATION_CHECKS",
    "HOME",
    "LANG",
    "LC_ALL",
    "LINES",
    "NO_COLOR",
    "PATH",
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
    pub axis_mode: AxisMode,
    pub transport: Transport,
    pub token_path: PathBuf,
    pub axis_path: PathBuf,
    pub policy_path: PathBuf,
    /// Where per-call policies are written: created at startup, before any
    /// tool runs, owned by the runner and not writable by the tool user.
    pub call_policy_dir: PathBuf,
    /// The cgroup a call with limits runs in; its parent must offer cpu,
    /// memory and pids. A call with limits is refused where it cannot be made.
    pub call_cgroup: PathBuf,
    /// `MemTotal` of the machine the runner is on, in MiB. A call's
    /// `memory.max` stays below it by a reserve for the harness, the runner
    /// and guest-proxy, whatever the lease allows. `None`: no cap (tests).
    pub memory_total_mb: Option<u64>,
    pub workspace_path: PathBuf,
    /// An empty directory outside the workspace. A call with `stable_path`
    /// runs with its lease mounted here, in a mount namespace of its own.
    pub project_path: PathBuf,
    /// Where the view drive is mounted, the harness's own; a harness started
    /// with `view` sees it at the project path.
    pub view_path: PathBuf,
    pub setpriv_path: PathBuf,
    pub tool_user: Option<ToolUser>,
    /// Distinct from `tool_user`. `None` means the runner's own uid (tests).
    pub harness_user: Option<ToolUser>,
    /// The first service uid and the services' group: a service in slot `n`
    /// runs as `uid + n`. `None` means the runner's own uid (tests).
    pub service_user: Option<ToolUser>,
    /// Where each service's own directory is made; outside the workspace.
    pub services_root: PathBuf,
    pub harness_home: PathBuf,
    pub harness_root: PathBuf,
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
            axis_mode: AxisMode::PerCall,
            transport: Transport::Vsock {
                cid: 2,
                port: RUNNER_VSOCK_PORT,
            },
            token_path: DEFAULT_TOKEN_PATH.into(),
            axis_path: DEFAULT_AXIS_PATH.into(),
            policy_path: DEFAULT_POLICY_PATH.into(),
            call_policy_dir: DEFAULT_CALL_POLICY_DIR.into(),
            call_cgroup: DEFAULT_CALL_CGROUP.into(),
            memory_total_mb: None,
            workspace_path: DEFAULT_WORKSPACE_PATH.into(),
            project_path: DEFAULT_PROJECT_PATH.into(),
            view_path: GUEST_VIEW_PATH.into(),
            setpriv_path: DEFAULT_SETPRIV_PATH.into(),
            tool_user: None,
            harness_user: None,
            service_user: None,
            services_root: GUEST_SERVICES_ROOT.into(),
            harness_home: GUEST_HARNESS_HOME.into(),
            harness_root: GUEST_HARNESS_ROOT.into(),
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
            axis_mode: env_string(AxisMode::SETTING)?.as_deref().map(AxisMode::parse)
                .transpose().map_err(|why| RunnerError::Configuration(why.into()))?.unwrap_or_default(),
            transport: match env_string("SANDBOX_RUNNER_TRANSPORT")? {
                Some(value) => Transport::parse(&value)?,
                None => defaults.transport,
            },
            token_path: path_env("SANDBOX_RUNNER_TOKEN_FILE", defaults.token_path)?,
            axis_path: path_env("SANDBOX_RUNNER_AXIS", defaults.axis_path)?,
            policy_path: path_env("SANDBOX_RUNNER_POLICY", defaults.policy_path)?,
            call_policy_dir: path_env("SANDBOX_RUNNER_CALL_POLICY_DIR", defaults.call_policy_dir)?,
            call_cgroup: path_env("SANDBOX_RUNNER_CALL_CGROUP", defaults.call_cgroup)?,
            memory_total_mb: Some(memory_total_mb()?),
            workspace_path: path_env("SANDBOX_RUNNER_WORKSPACE", defaults.workspace_path)?,
            project_path: path_env("SANDBOX_RUNNER_PROJECT_PATH", defaults.project_path)?,
            view_path: path_env("SANDBOX_RUNNER_VIEW_PATH", defaults.view_path)?,
            setpriv_path: path_env("SANDBOX_RUNNER_SETPRIV", defaults.setpriv_path)?,
            tool_user: env_string("SANDBOX_RUNNER_TOOL_USER")?
                .map(|value| ToolUser::parse(&value))
                .transpose()?,
            harness_user: env_string("SANDBOX_RUNNER_HARNESS_USER")?
                .map(|value| ToolUser::parse(&value))
                .transpose()?,
            service_user: env_string("SANDBOX_RUNNER_SERVICE_USER")?
                .map(|value| ToolUser::parse(&value))
                .transpose()?,
            services_root: path_env("SANDBOX_RUNNER_SERVICES_ROOT", defaults.services_root)?,
            harness_home: path_env(
                "SANDBOX_RUNNER_HARNESS_HOME",
                defaults.harness_home,
            )?,
            harness_root: path_env(
                "SANDBOX_RUNNER_HARNESS_ROOT",
                defaults.harness_root,
            )?,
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
        if self.axis_mode != AxisMode::PerCall
            && (!matches!(self.transport, Transport::Vsock { cid: 2, port: RUNNER_VSOCK_PORT })
                || self.tool_user != Some(ToolUser { uid: sandbox_protocol::GUEST_TOOL_UID, gid: sandbox_protocol::GUEST_TOOL_GID })
                || !nix::unistd::geteuid().is_root() || std::process::id() != 1)
        {
            return Err(RunnerError::Configuration(format!("{} requires the Firecracker guest init and tool user", AxisMode::SETTING)));
        }
        for (name, path) in [
            ("token", &self.token_path),
            ("AXIS", &self.axis_path),
            ("policy", &self.policy_path),
            ("call policy dir", &self.call_policy_dir),
            ("call cgroup", &self.call_cgroup),
            ("workspace", &self.workspace_path),
            ("project", &self.project_path),
            ("view", &self.view_path),
            ("setpriv", &self.setpriv_path),
            ("harness home", &self.harness_home),
            ("harness root", &self.harness_root),
            ("services root", &self.services_root),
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
        let apart = |a: &Path, b: &Path| a != Path::new("/") && !a.starts_with(b) && !b.starts_with(a);
        if !apart(&self.project_path, &self.workspace_path)
            || !apart(&self.view_path, &self.workspace_path)
            || !apart(&self.view_path, &self.project_path)
            || !apart(&self.services_root, &self.workspace_path)
        {
            return Err(RunnerError::Configuration(
                "the project path, the view, the services' root and the workspace must each be outside the others".into(),
            ));
        }
        if let Some(base) = self.service_user {
            let uids = base.uid..base.uid.saturating_add(MAX_SERVICES);
            let taken = [self.tool_user, self.harness_user].into_iter().flatten().any(|user| uids.contains(&user.uid) || user.gid == base.gid);
            if taken || uids.contains(&nix::unistd::getuid().as_raw()) {
                return Err(RunnerError::Configuration(
                    "service uids and group must differ from the runner's, the tool's and the harness's".into(),
                ));
            }
        }
        if self.harness_home == Path::new("/") || self.harness_root == Path::new("/") {
            return Err(RunnerError::Configuration(
                "harness home and root must not be /".into(),
            ));
        }
        if let (Some(tool), Some(harness)) = (self.tool_user, self.harness_user) {
            if tool.uid == harness.uid {
                return Err(RunnerError::Configuration(
                    "harness uid must differ from the tool uid".into(),
                ));
            }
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
    /// Where the runner checks and starts the call, in its own namespace.
    pub cwd: PathBuf,
    pub env: BTreeMap<String, String>,
    /// With the stable path: the lease mounted at the project path in the
    /// call's own mount namespace, where the call then runs.
    pub project: Option<ProjectMount>,
}

/// A call's lease, or a harness's view, at the project path. `cwd` is the
/// working directory under `target`. `hide`, for a harness, is covered by an
/// empty directory: the leases' directory, which it never sees.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectMount {
    pub source: PathBuf,
    pub target: PathBuf,
    pub cwd: PathBuf,
    pub hide: Option<PathBuf>,
}

#[derive(Debug, thiserror::Error, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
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
    #[error("{0}")]
    Rejected(String),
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
            Self::Rejected(_) => RunnerErrorKind::Rejected,
        }
    }
}

#[derive(Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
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
    if let Err(error) = prepare_call_policy_dir(&config.call_policy_dir) {
        // Calls with the baked policy still work; per-call policies are refused.
        tracing::warn!(dir = %config.call_policy_dir.display(), %error, "no per-call policy dir");
    }
    let (token, enforcement) = if let Some(hook) = &config.restore_hook {
        let enforcement = probed(&config).await;
        await_restore(connect(&config.transport).await?, config.axis_mode).await?;
        tracing::info!("template channel reset; attaching this clone's drives");
        run_restore_hook(hook).await?;
        tracing::debug!("drives attached; dialing the helper");
        (take_token(&config.token_path).await?, enforcement)
    } else {
        let token = take_token(&config.token_path).await?;
        (token, probed(&config).await)
    };
    // Before any call runs, so no tool can hold the service port first.
    let listener = match service::Listener::bind(&config.transport) {
        Ok(listener) => Some(listener),
        Err(error) => {
            tracing::warn!(%error, "no service port: every service start is refused");
            None
        }
    };
    let services = service::Services::new(&config, &token, listener);
    serve_stream_with(
        connect(&config.transport).await?,
        &config,
        token,
        enforcement,
        &services,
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
async fn await_restore(mut stream: Box<dyn Channel>, mode: AxisMode) -> Result<(), RunnerError> {
    write_frame(
        &mut stream,
        &RunnerTemplateReady {
            version: RUNNER_PROTOCOL_VERSION,
            axis_mode: mode,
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
/// shutdown or EOF. No service port: every service start is refused.
pub async fn serve_stream<S>(
    stream: S,
    config: &RunnerConfig,
    token: String,
    enforcement: EnforcementReport,
) -> Result<(), RunnerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let services = service::Services::new(config, &token, None);
    serve_stream_with(stream, config, token, enforcement, &services).await
}

async fn serve_stream_with<S>(
    stream: S,
    config: &RunnerConfig,
    token: String,
    enforcement: EnforcementReport,
    services: &service::Services,
) -> Result<(), RunnerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    validate_token(&token)?;
    // A harness's terminal says hello with the same token.
    let terminal_token = token.clone();
    let mut stream = BufReader::new(stream);
    let mut leases = leases::Leases::new(enforcement.enforcing());
    write_frame(
        &mut stream,
        &RunnerHello {
            version: RUNNER_PROTOCOL_VERSION,
            axis_mode: config.axis_mode,
            token,
            enforcement,
        },
    )
    .await?;

    let mut harness_pid: Option<i32> = None;
    let mut view_state = view::ViewState::default();
    let mut frames = FrameReader::default();
    loop {
        let line = match frames.next(&mut stream, config.max_request_bytes).await {
            Ok(line) => line,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return leases.shutdown().await,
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
        // The exec it named ended as it was sent.
        if matches!(request, RunnerRequest::Cancel { .. }) {
            continue;
        }
        // Nothing a tool left behind may run while the runner works on the
        // workspace as root (export, import) or starts the next call.
        if config.axis_mode != AxisMode::PerLease {
            stop_tools(config.tool_user);
        }
        let should_shutdown = matches!(request, RunnerRequest::Shutdown { .. });
        let reply = if let RunnerRequest::Import {
            request_id,
            dest,
            bytes,
            version,
        } = request
        {
            // The payload is on the wire whatever we answer; it is always read
            // to its end so the stream stays framed.
            let imported = if bytes > config.max_export_bytes {
                drain_payload(&mut stream, bytes).await?;
                Err(RunnerError::OutputTooLarge(config.max_export_bytes))
            } else if version != RUNNER_PROTOCOL_VERSION {
                drain_payload(&mut stream, bytes).await?;
                Err(RunnerError::UnsupportedVersion(version))
            } else if let Err(error) = leases.check_import(&dest).await {
                drain_payload(&mut stream, bytes).await?;
                Err(error)
            } else {
                import_stream(config, &dest, &mut stream, bytes).await?
            };
            Reply::Frame(match imported {
                Ok(Imported { files, dest, written }) => {
                    view_state.record_import(&dest, written);
                    RunnerResponse::Imported {
                        version: RUNNER_PROTOCOL_VERSION,
                        request_id,
                        files,
                    }
                }
                Err(error) => error_response(request_id, &error),
            })
        } else if matches!(request, RunnerRequest::Exec { .. }) {
            enum Interrupted {
                HelperGone,
                Failed(RunnerError),
            }
            let running = request.request_id().to_owned();
            let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
            let cancel = Cancel(Some(cancel_rx));
            let (reply, interrupted) = {
                let call = dispatch(config, request, &mut harness_pid, &mut view_state, &terminal_token, services, &mut leases, &cancel);
                tokio::pin!(call);
                // The helper writes nothing during an exec but its cancel, and
                // closes the stream only when it is gone.
                let mut interrupted = None;
                loop {
                    tokio::select! {
                        reply = &mut call => break (reply, interrupted),
                        frame = frames.next(&mut stream, config.max_request_bytes), if interrupted.is_none() => {
                            interrupted = match frame.map(|line| serde_json::from_slice::<RunnerRequest>(&line)) {
                                Ok(Ok(RunnerRequest::Cancel { cancels, .. })) if cancels == running => None,
                                Ok(_) => Some(Interrupted::Failed(RunnerError::InvalidRequest("a request during an exec".into()))),
                                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Some(Interrupted::HelperGone),
                                Err(error) => Some(Interrupted::Failed(RunnerError::Io(format!("request frame: {error}")))),
                            };
                            cancel_tx.send_replace(true);
                        }
                    }
                }
            };
            match interrupted {
                Some(Interrupted::HelperGone) => return leases.shutdown().await,
                Some(Interrupted::Failed(error)) => return Err(error),
                None => reply,
            }
        } else {
            dispatch(config, request, &mut harness_pid, &mut view_state, &terminal_token, services, &mut leases, &Cancel::default()).await
        };
        match reply {
            Reply::Frame(response) => write_frame(&mut stream, &response).await?,
            Reply::Export {
                request_id,
                archive,
                sha256,
            } => {
                write_frame(
                    &mut stream,
                    &RunnerResponse::ExportReady {
                        version: RUNNER_PROTOCOL_VERSION,
                        request_id,
                        bytes: archive.len() as u64,
                        sha256,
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
            services.stop_all();
            stop_tools(config.harness_user);
            return Ok(());
        }
    }
}

enum Reply {
    Frame(RunnerResponse),
    Export {
        request_id: String,
        archive: Vec<u8>,
        sha256: String,
    },
}

#[allow(clippy::too_many_arguments)]
async fn dispatch(
    config: &RunnerConfig,
    request: RunnerRequest,
    harness_pid: &mut Option<i32>,
    view_state: &mut view::ViewState,
    token: &str,
    services: &service::Services,
    leases: &mut leases::Leases,
    cancel: &Cancel,
) -> Reply {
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
    if config.axis_mode != AxisMode::PerCall && !matches!(request,
        RunnerRequest::Exec { .. } | RunnerRequest::ReleaseLease { .. } | RunnerRequest::Export { .. }
        | RunnerRequest::Shutdown { .. } | RunnerRequest::StartHarness { view: false, .. })
    {
        return Reply::Frame(error_response(request_id, &RunnerError::Rejected("unsupported operation in this AXIS mode".into())));
    }
    match request {
        RunnerRequest::Exec { .. } | RunnerRequest::ReleaseLease { .. } => Reply::Frame(
            leases.handle(config, request, cancel).await.unwrap_or_else(|error| error_response(request_id, &error))
        ),
        RunnerRequest::Export {
            max_bytes, path, ..
        } => {
            if let Err(error) = leases.check_export(path.as_deref()) {
                return Reply::Frame(error_response(request_id, &error));
            }
            let limit = max_bytes.min(config.max_export_bytes);
            let root = match export_root(config, path.as_deref()) {
                Ok(root) => root,
                Err(error) => return Reply::Frame(error_response(request_id, &error)),
            };
            match export_workspace(root, limit).await {
                Ok((archive, sha256)) => Reply::Export {
                    request_id,
                    archive,
                    sha256,
                },
                Err(error) => Reply::Frame(error_response(request_id, &error)),
            }
        }
        RunnerRequest::Shutdown { .. } => Reply::Frame(match leases.shutdown().await {
            Ok(()) => RunnerResponse::Shutdown { version: RUNNER_PROTOCOL_VERSION, request_id },
            Err(error) => error_response(request_id, &error),
        }),
        RunnerRequest::StartHarness {
            argv,
            cwd,
            env,
            wait,
            timeout_ms,
            mcp_json,
            claude_json,
            tty,
            view,
            ..
        } => Reply::Frame(match run_harness(
            config,
            HarnessStart {
                argv,
                cwd: &cwd,
                env,
                wait,
                timeout_ms,
                mcp_json: mcp_json.as_deref(),
                claude_json: claude_json.as_deref(),
                tty: tty.map(|size| (size, token, request_id.clone())),
                view,
            },
            harness_pid,
        )
        .await
        {
            Ok(started) => started.into_response(request_id),
            Err(error) => error_response(request_id, &error),
        }),
        RunnerRequest::Import { .. } | RunnerRequest::Cancel { .. } => Reply::Frame(error_response(
            request_id,
            &RunnerError::Internal("handled by serve_stream".into()),
        )),
        RunnerRequest::ViewFill { lease, .. } => {
            let filled = match lease_dir(config, &lease) {
                Ok(root) => {
                    let (view, owner) = (config.view_path.clone(), config.harness_user);
                    on_the_view(config, view_state, move |state| view::fill(&lease, &root, &view, owner, state)).await
                }
                Err(error) => Err(error),
            };
            Reply::Frame(match filled {
                Ok(fill) => RunnerResponse::ViewFilled { version: RUNNER_PROTOCOL_VERSION, request_id, fill },
                Err(error) => error_response(request_id, &error),
            })
        }
        RunnerRequest::ViewCopyBack { lease, .. } => {
            let copied = match lease_dir(config, &lease) {
                Ok(root) => {
                    let (view, owner) = (config.view_path.clone(), config.harness_user);
                    on_the_view(config, view_state, move |state| view::copy_back(&lease, &root, &view, owner, state)).await
                }
                Err(error) => Err(error),
            };
            Reply::Frame(match copied {
                Ok(copy) => RunnerResponse::ViewCopiedBack { version: RUNNER_PROTOCOL_VERSION, request_id, copy },
                Err(error) => error_response(request_id, &error),
            })
        }
        RunnerRequest::ViewScan { .. } => {
            let view = config.view_path.clone();
            Reply::Frame(match on_the_view(config, view_state, move |state| view::scan(&view, state)).await {
                Ok(scan) => RunnerResponse::ViewScanned { version: RUNNER_PROTOCOL_VERSION, request_id, scan },
                Err(error) => error_response(request_id, &error),
            })
        }
        RunnerRequest::ViewRead { lease, scan_id, paths, .. } => {
            let read = match lease_dir(config, &lease) {
                Ok(root) => on_the_view(config, view_state, move |state| view::read_for_commit(&lease, &root, state, scan_id, &paths)).await,
                Err(error) => Err(error),
            };
            Reply::Frame(match read {
                Ok(files) => RunnerResponse::ViewBytesRead { version: RUNNER_PROTOCOL_VERSION, request_id, files },
                Err(error) => error_response(request_id, &error),
            })
        }
        RunnerRequest::ViewApply { lease, scan_id, entries, baseline, reset, policy, .. } => {
            let applied = view_apply(config, view_state, lease, scan_id, entries, baseline, reset, policy).await;
            Reply::Frame(match applied {
                Ok(apply) => RunnerResponse::ViewApplied { version: RUNNER_PROTOCOL_VERSION, request_id, apply },
                Err(error) => error_response(request_id, &error),
            })
        }
        RunnerRequest::StartService { service_id, lease, argv, env, policy, limits, ready_ms, .. } => {
            let start = service::Start { service_id, lease, argv, env, policy, limits, ready_ms };
            Reply::Frame(match services.start(config, start).await {
                Ok(service) => RunnerResponse::ServiceStarted { version: RUNNER_PROTOCOL_VERSION, request_id, service },
                Err(error) => error_response(request_id, &error),
            })
        }
        RunnerRequest::StopService { service_id, .. } => Reply::Frame(match services.stop(&service_id) {
            Ok(service) => RunnerResponse::ServiceStopped { version: RUNNER_PROTOCOL_VERSION, request_id, service },
            Err(error) => error_response(request_id, &error),
        }),
    }
}

/// How long `axis-channel apply` may take.
const APPLY_TIMEOUT_MS: u64 = 120_000;

/// The apply step. The runner checks each change as root; `axis-channel
/// apply` writes them into the lease as the tool user, under the lease's
/// AXIS policy, reading only what the runner hands it; then the runner
/// records them. A write that is not done is `apply_refused`.
#[allow(clippy::too_many_arguments)]
async fn view_apply(
    config: &RunnerConfig,
    state: &mut view::ViewState,
    lease: String,
    scan_id: u64,
    entries: Vec<ViewApplyEntry>,
    baseline: Vec<String>,
    reset: Vec<String>,
    policy: String,
) -> Result<ViewApplyReport, RunnerError> {
    let started = Instant::now();
    if policy.trim().is_empty() {
        return Err(RunnerError::InvalidRequest("view_apply needs the lease's policy".into()));
    }
    let root = lease_dir(config, &lease)?;
    let plan = {
        let (lease, root) = (lease.clone(), root.clone());
        on_the_view(config, state, move |state| view::plan_apply(&lease, &root, state, scan_id, &entries, &baseline, &reset)).await?
    };
    let writes: Vec<String> = plan.writes().map(str::to_owned).collect();
    if !writes.is_empty() {
        let refused = |message: String| RunnerError::Rejected(format!("apply_refused: {message}"));
        let cwd = root.to_str().ok_or_else(|| RunnerError::InvalidRequest("the lease's path is not UTF-8".into()))?;
        let argv = vec![harness_profile::AXIS_CHANNEL.into(), "apply".into()];
        let (command, timeout_ms) = build_tool_command(config, argv, cwd, BTreeMap::new(), APPLY_TIMEOUT_MS, Some(policy.as_str()), None, false)?;
        let output = run_tool_with_input(config, &command, config.max_output_bytes, timeout_ms, Some(plan.input.clone()), &Cancel::default())
            .await
            .map_err(|error| refused(error.to_string()))?;
        let mut reported = BTreeMap::new();
        let mut landed = Vec::new();
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let Some(value) = line.strip_prefix("GAS-APPLY ").and_then(|json| serde_json::from_str::<serde_json::Value>(json).ok()) else {
                continue;
            };
            if let Some(path) = value.get("path").and_then(serde_json::Value::as_str) {
                reported.insert(path.to_owned(), value.get("error").and_then(serde_json::Value::as_str).map(str::to_owned));
                if value.get("landed").and_then(serde_json::Value::as_bool) == Some(true) {
                    landed.push(path.to_owned());
                }
            }
        }
        let problems: Vec<String> = writes
            .iter()
            .filter_map(|path| match reported.get(path) {
                Some(None) => None,
                Some(Some(error)) => Some(format!("{path}: {error}")),
                None => Some(format!("{path}: not reported")),
            })
            .collect();
        if output.exit_code != 0 || !problems.is_empty() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let last: Vec<&str> = stderr.lines().filter(|line| !line.trim().is_empty()).rev().take(2).collect();
            // All or nothing (axis-channel apply): only what could not be
            // undone is in the lease, and the refusal names it.
            let held = if landed.is_empty() { String::new() } else { format!("; in the lease although not applied: {}", landed.join(", ")) };
            return Err(refused(format!("{} (exit {}: {}){held}", problems.join("; "), output.exit_code, last.join(" | "))));
        }
    }
    let (view, owner) = (config.view_path.clone(), config.harness_user);
    on_the_view(config, state, move |state| view::finish_apply(&lease, &root, &view, owner, state, plan, started)).await
}

/// `work` on the view drive, off the async threads: it reads every file.
async fn on_the_view<T: Send + 'static>(
    config: &RunnerConfig,
    state: &mut view::ViewState,
    work: impl FnOnce(&mut view::ViewState) -> Result<T, RunnerError> + Send + 'static,
) -> Result<T, RunnerError> {
    check_view_drive(config).map_err(|message| RunnerError::Rejected(format!("view: {message}")))?;
    let mut taken = std::mem::take(state);
    let (taken, result) = tokio::task::spawn_blocking(move || {
        let result = work(&mut taken);
        (taken, result)
    })
    .await
    .map_err(|error| RunnerError::Internal(format!("view: {error}")))?;
    *state = taken;
    result
}

/// A lease's directory: one name directly in the workspace, a real directory.
fn lease_dir(config: &RunnerConfig, lease: &str) -> Result<PathBuf, RunnerError> {
    let name = relative_normal(Path::new(lease))
        .filter(|name| name.components().count() == 1)
        .ok_or_else(|| RunnerError::InvalidRequest(format!("invalid lease {lease:?}")))?;
    let root = config.workspace_path.join(name);
    check_real_cwd(&root, &config.workspace_path)?;
    if !std::fs::symlink_metadata(&root).is_ok_and(|meta| meta.is_dir()) {
        return Err(RunnerError::InvalidRequest(format!("lease {lease:?} is not a directory")));
    }
    Ok(root)
}

async fn drain_payload<R>(stream: &mut R, bytes: u64) -> Result<(), RunnerError>
where
    R: AsyncRead + Unpin,
{
    let copied = tokio::io::copy(&mut (&mut *stream).take(bytes), &mut tokio::io::sink())
        .await
        .map_err(|error| RunnerError::Io(format!("import payload: {error}")))?;
    if copied != bytes {
        return Err(RunnerError::Io("import payload truncated".into()));
    }
    Ok(())
}

const IMPORT_CHUNK: u64 = 64 * 1024;
const IMPORT_QUEUE_CHUNKS: usize = 16;

/// Unpacks the payload while it arrives: the archive is never held whole in
/// guest memory, where every fresh page is a costly fault under nested
/// virtualization, and unpacking overlaps the transfer. The payload is read to
/// its end even when unpacking stops early. The outer error means the stream
/// itself failed.
async fn import_stream<R>(
    config: &RunnerConfig,
    dest: &str,
    stream: &mut R,
    bytes: u64,
) -> Result<Result<Imported, RunnerError>, RunnerError>
where
    R: AsyncRead + Unpin,
{
    let (chunks, receiver) = tokio::sync::mpsc::channel(IMPORT_QUEUE_CHUNKS);
    let feed = async {
        let chunks = chunks;
        let mut remaining = bytes;
        let mut unpacking = true;
        while remaining > 0 {
            let mut chunk = vec![0_u8; usize::try_from(remaining.min(IMPORT_CHUNK)).unwrap_or(0)];
            stream.read_exact(&mut chunk).await?;
            remaining -= chunk.len() as u64;
            if unpacking && chunks.send(chunk).await.is_err() {
                unpacking = false;
            }
        }
        Ok::<_, io::Error>(())
    };
    let (payload, imported) = tokio::join!(
        feed,
        import_archive(
            config,
            dest,
            ChunkReader {
                receiver,
                chunk: Vec::new(),
                at: 0
            }
        )
    );
    payload.map_err(|error| RunnerError::Io(format!("import payload: {error}")))?;
    Ok(imported)
}

/// The unpacker's end of `import_stream`'s queue.
struct ChunkReader {
    receiver: tokio::sync::mpsc::Receiver<Vec<u8>>,
    chunk: Vec<u8>,
    at: usize,
}

impl io::Read for ChunkReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.at == self.chunk.len() {
            match self.receiver.blocking_recv() {
                Some(chunk) => {
                    self.chunk = chunk;
                    self.at = 0;
                }
                None => return Ok(0),
            }
        }
        let n = buf.len().min(self.chunk.len() - self.at);
        buf[..n].copy_from_slice(&self.chunk[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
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
/// opened, so nothing the tool left behind can redirect a root write. Each
/// file is hashed as it is written: the files, and what was written, by
/// path below `dest`, for the lease's record.
async fn import_archive(
    config: &RunnerConfig,
    dest: &str,
    archive: impl io::Read + Send + 'static,
) -> Result<Imported, RunnerError> {
    let dest = relative_normal(Path::new(dest))
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or_else(|| RunnerError::InvalidRequest(format!("invalid import dest {dest:?}")))?;
    let workspace = config.workspace_path.clone();
    let owner = config.tool_user;
    tokio::task::spawn_blocking(move || {
        let io_error = |error: io::Error| RunnerError::Io(format!("import: {error}"));
        let root = ensure_real_dir(&workspace, &dest, owner).map_err(io_error)?;
        let mut files = 0;
        let mut written = Vec::new();
        let mut tar = tar::Archive::new(archive);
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
                    let (size, hash) = view::copy_hashed(&mut entry, &mut file).map_err(io_error)?;
                    chown_tool(&target, owner).map_err(io_error)?;
                    let stat = view::Stat::of_meta(&file.metadata().map_err(io_error)?);
                    if let Some(path) = relative.to_str() {
                        written.push((path.to_owned(), stat, ViewFile { hash, size, executable }));
                    }
                    files += 1;
                }
                _ => {}
            }
        }
        Ok(Imported { files, dest, written })
    })
    .await
    .map_err(|error| RunnerError::Internal(error.to_string()))?
}

/// What an import wrote: `written` is by path below `dest`.
struct Imported {
    files: u64,
    dest: PathBuf,
    written: Vec<view::Record>,
}

/// Every tool invocation is `[setpriv ...] axis run --policy <P> -- argv`.
/// The prefix cannot be influenced by a request. `<P>` is the baked policy,
/// or a file the runner writes from the request's `policy` text: the caller
/// picks the policy for each call, the tool cannot change it. With `limits`,
/// the invocation starts inside the call cgroup, which carries them. With
/// `stable_path`, it runs with its lease at the project path.
#[allow(clippy::too_many_arguments)]
pub fn build_tool_command(
    config: &RunnerConfig,
    argv: Vec<String>,
    cwd: &str,
    env: BTreeMap<String, String>,
    timeout_ms: u64,
    policy: Option<&str>,
    limits: Option<&CallLimits>,
    stable_path: bool,
) -> Result<(ToolCommandSpec, u64), RunnerError> {
    validate_argv(&argv)?;
    let cwd = PathBuf::from(cwd);
    validate_cwd_path(&cwd, &config.workspace_path).map_err(RunnerError::InvalidRequest)?;
    validate_environment(&env, &config.env_allow)?;
    let timeout_ms = validate_timeout(timeout_ms, config.max_timeout_ms)?;
    let project = stable_path.then(|| project_mount(config, &cwd)).transpose()?;
    let policy_path = match policy {
        Some(content) => write_call_policy(&config.call_policy_dir, content)?,
        None => config.policy_path.clone(),
    };
    let mut command = tool_command(config, argv, cwd, env, &policy_path);
    command.project = project;
    let command = match limits {
        Some(limits) => in_cgroup(
            command,
            &limit_call(&config.call_cgroup, limits, config.memory_total_mb)?,
        ),
        None => command,
    };
    Ok((command, timeout_ms))
}

/// The lease `cwd` is in, mounted at the project path, and `cwd` there. A
/// call at the project path runs in a lease, never at the workspace's root.
fn project_mount(config: &RunnerConfig, cwd: &Path) -> Result<ProjectMount, RunnerError> {
    let relative = cwd
        .strip_prefix(&config.workspace_path)
        .map_err(|_| RunnerError::InvalidRequest("cwd must be inside the workspace".into()))?;
    let mut parts = relative.components();
    let Some(Component::Normal(lease)) = parts.next() else {
        return Err(RunnerError::InvalidRequest(
            "a call at the project path runs in a lease's directory, not the workspace's root".into(),
        ));
    };
    Ok(ProjectMount {
        source: config.workspace_path.join(lease),
        target: config.project_path.clone(),
        cwd: config.project_path.join(parts.as_path()),
        hide: None,
    })
}

/// The view drive must be mounted at the view path, and be the harness's.
fn check_view_drive(config: &RunnerConfig) -> Result<(), String> {
    let view = &config.view_path;
    let meta = std::fs::symlink_metadata(view).map_err(|error| format!("{}: {error}", view.display()))?;
    if !meta.is_dir() {
        return Err(format!("{} is not a directory", view.display()));
    }
    let parent = view.parent().unwrap_or(Path::new("/"));
    let parent = std::fs::symlink_metadata(parent).map_err(|error| format!("{}: {error}", parent.display()))?;
    if parent.dev() == meta.dev() {
        return Err(format!("no view drive is mounted at {}", view.display()));
    }
    if let Some(user) = config.harness_user {
        if meta.uid() != user.uid {
            return Err(format!("{} belongs to uid {}, not the harness's {}", view.display(), meta.uid(), user.uid));
        }
    }
    Ok(())
}

/// The project path must be an empty directory of its own file system in the
/// runner's namespace, before a call and after it: a call's lease is mounted
/// there only in the call's namespace.
fn check_project_mountpoint(target: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(target).map_err(|error| format!("{}: {error}", target.display()))?;
    if !meta.is_dir() {
        return Err(format!("{} is not a directory", target.display()));
    }
    if let Some(parent) = target.parent() {
        let parent = std::fs::symlink_metadata(parent).map_err(|error| format!("{}: {error}", parent.display()))?;
        if parent.dev() != meta.dev() {
            return Err(format!("{} has something mounted on it", target.display()));
        }
    }
    let mut entries = std::fs::read_dir(target).map_err(|error| format!("{}: {error}", target.display()))?;
    if entries.next().is_some() {
        return Err(format!("{} is not empty", target.display()));
    }
    Ok(())
}

/// Least memory kept back from a call for the rest of the machine.
const MIN_MEMORY_RESERVE_MB: u64 = 256;
/// Least memory a call is given, however small the machine.
const MIN_CALL_MEMORY_MB: u64 = 64;

/// The most a call may hold on a machine of `total_mb`: all but a quarter,
/// at least `MIN_MEMORY_RESERVE_MB`, kept for the harness, the runner and
/// guest-proxy. A lease's 8 GiB in a 2 GiB VM would otherwise be no limit,
/// and one tool would take the guest, and the harness with it, out of memory.
fn call_memory_cap_mb(total_mb: u64) -> u64 {
    let reserve = (total_mb / 4).max(MIN_MEMORY_RESERVE_MB);
    total_mb.saturating_sub(reserve).max(MIN_CALL_MEMORY_MB)
}

/// `MemTotal` from /proc/meminfo, in MiB.
fn memory_total_mb() -> Result<u64, RunnerError> {
    let meminfo = std::fs::read_to_string("/proc/meminfo")
        .map_err(|error| RunnerError::Internal(format!("/proc/meminfo: {error}")))?;
    meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|rest| rest.trim().strip_suffix("kB"))
        .and_then(|kb| kb.trim().parse::<u64>().ok())
        .map(|kb| kb / 1024)
        .ok_or_else(|| RunnerError::Internal("/proc/meminfo has no MemTotal".into()))
}

/// Writes `limits` to the call cgroup, making it on first use, and returns
/// its `cgroup.procs`. Where it cannot, the call is refused
/// (`limits_unavailable`): a call that must be limited never runs unlimited.
/// Memory is the lease's, capped by `call_memory_cap_mb` of `memory_total_mb`.
fn limit_call(
    cgroup: &Path,
    limits: &CallLimits,
    memory_total_mb: Option<u64>,
) -> Result<PathBuf, RunnerError> {
    if limits.tasks == 0 || limits.memory_mb == 0 || limits.cpu_millis < 10 {
        return Err(RunnerError::InvalidRequest(
            "limits need tasks and memory_mb above 0 and cpu_millis of at least 10".into(),
        ));
    }
    let unavailable = |path: &Path, error: &dyn std::fmt::Display| {
        RunnerError::Rejected(format!("limits_unavailable: {}: {error}", path.display()))
    };
    let write = |path: PathBuf, value: String| std::fs::write(&path, value).map_err(|error| unavailable(&path, &error));
    let parent = cgroup.parent().unwrap_or(cgroup);
    let offered = parent.join("cgroup.controllers");
    let controllers = std::fs::read_to_string(&offered).map_err(|error| unavailable(&offered, &error))?;
    let missing: Vec<&str> = CALL_CONTROLLERS
        .into_iter()
        .filter(|wanted| !controllers.split_whitespace().any(|have| have == *wanted))
        .collect();
    if !missing.is_empty() {
        return Err(unavailable(&offered, &format!("no {} controller", missing.join(", "))));
    }
    write(parent.join("cgroup.subtree_control"), "+cpu +memory +pids".into())?;
    match std::fs::create_dir(cgroup) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(unavailable(cgroup, &error)),
        _ => {}
    }
    write(cgroup.join("pids.max"), limits.tasks.to_string())?;
    let memory_mb = memory_total_mb.map_or(limits.memory_mb, |total| {
        limits.memory_mb.min(call_memory_cap_mb(total))
    });
    write(cgroup.join("memory.max"), memory_mb.saturating_mul(1024 * 1024).to_string())?;
    // Without swap accounting there is no file, and no swap to limit.
    let swap = cgroup.join("memory.swap.max");
    if swap.exists() {
        write(swap, "0".into())?;
    }
    let quota = u64::from(limits.cpu_millis) * (CPU_PERIOD_US / 1000);
    write(cgroup.join("cpu.max"), format!("{quota} {CPU_PERIOD_US}"))?;
    Ok(cgroup.join("cgroup.procs"))
}

/// `command`, started in the cgroup whose `cgroup.procs` is `procs`.
fn in_cgroup(command: ToolCommandSpec, procs: &Path) -> ToolCommandSpec {
    let mut args = vec![
        "-c".to_owned(),
        JOIN_CGROUP_SCRIPT.to_owned(),
        procs.to_string_lossy().into_owned(),
        command.program.to_string_lossy().into_owned(),
    ];
    args.extend(command.args);
    ToolCommandSpec {
        program: SH_PATH.into(),
        args,
        ..command
    }
}

/// Makes the per-call policy dir before any tool runs, so no tool can have
/// planted it. 0755: AXIS reads the policy as the tool user, who cannot
/// write it.
fn prepare_call_policy_dir(dir: &Path) -> io::Result<()> {
    match std::fs::DirBuilder::new().mode(0o755).create(dir) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => check_call_policy_dir(dir),
        other => other,
    }
}

fn check_call_policy_dir(dir: &Path) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.uid() != nix::unistd::geteuid().as_raw() || meta.mode() & 0o022 != 0 {
        return Err(io::Error::other(format!(
            "{} is not a directory only the runner can write",
            dir.display()
        )));
    }
    Ok(())
}

/// Writes `content` to `<dir>/call-<sha256>.yaml` and returns that path.
fn write_call_policy(dir: &Path, content: &str) -> Result<PathBuf, RunnerError> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    if content.trim().is_empty() || content.len() > MAX_CALL_POLICY_BYTES || content.contains('\0') {
        return Err(RunnerError::InvalidRequest(format!(
            "per-call policy must be 1..={MAX_CALL_POLICY_BYTES} bytes of text"
        )));
    }
    let failed = |error: io::Error| RunnerError::InvalidRequest(format!("per-call policy: {error}"));
    check_call_policy_dir(dir).map_err(failed)?;
    let path = dir.join(format!("call-{}.yaml", sha256_hex(content.as_bytes())));
    if std::fs::read(&path).is_ok_and(|existing| existing == content.as_bytes()) {
        return Ok(path);
    }
    let staging = dir.join(format!(".call-{}.tmp", NEXT.fetch_add(1, Ordering::Relaxed)));
    match std::fs::remove_file(&staging) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(failed(error)),
        _ => {}
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .mode(0o644)
        .open(&staging)
        .map_err(failed)?;
    io::Write::write_all(&mut file, content.as_bytes()).map_err(failed)?;
    drop(file);
    std::fs::rename(&staging, &path).map_err(failed)?;
    Ok(path)
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// The directory an export reads: the workspace, or `path` below it, which
/// must be a real directory (not reached through a symlink).
fn export_root(config: &RunnerConfig, path: Option<&str>) -> Result<PathBuf, RunnerError> {
    let Some(path) = path else {
        return Ok(config.workspace_path.clone());
    };
    let relative = relative_normal(Path::new(path))
        .filter(|relative| !relative.as_os_str().is_empty())
        .ok_or_else(|| RunnerError::InvalidRequest(format!("invalid export path {path:?}")))?;
    let root = config.workspace_path.join(relative);
    check_real_cwd(&root, &config.workspace_path)?;
    if !std::fs::symlink_metadata(&root).is_ok_and(|meta| meta.is_dir()) {
        return Err(RunnerError::InvalidRequest(format!("export path {path:?} is not a directory")));
    }
    Ok(root)
}

fn tool_command(
    config: &RunnerConfig,
    argv: Vec<String>,
    cwd: PathBuf,
    env: BTreeMap<String, String>,
    policy_path: &Path,
) -> ToolCommandSpec {
    let mut inner = argv.into_iter();
    let mut prefix = Vec::new();
    let target = if config.axis_mode == AxisMode::None {
        // validate_argv has already required a non-empty program.
        PathBuf::from(inner.next().unwrap_or_default())
    } else {
        config.axis_path.clone()
    };
    let program = if let Some(user) = config.tool_user {
        prefix.extend([
            format!("--reuid={}", user.uid),
            format!("--regid={}", user.gid),
            "--clear-groups".into(),
            "--no-new-privs".into(),
            "--inh-caps=-all".into(),
            "--bounding-set=-all".into(),
            "--".into(),
            target.to_string_lossy().into_owned(),
        ]);
        config.setpriv_path.clone()
    } else {
        target
    };
    if config.axis_mode != AxisMode::None {
        prefix.extend([
            "run".into(),
            "--policy".into(),
            policy_path.to_string_lossy().into_owned(),
            "--".into(),
        ]);
    }
    prefix.extend(inner);
    ToolCommandSpec {
        program,
        args: prefix,
        cwd,
        env,
        project: None,
    }
}

/// Checks the sandbox is what the policy claims before accepting any work:
/// a tool-readable canary outside the policy's allowed paths must be
/// unreadable through AXIS, and AXIS must not report skipped rules.
pub async fn probe_enforcement(config: &RunnerConfig) -> EnforcementReport {
    if config.axis_mode == AxisMode::None {
        return EnforcementReport {
            detail: Some("GAS controls and Firecracker only; AXIS not invoked".into()),
            ..EnforcementReport::default()
        };
    }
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

const MAX_MCP_JSON_BYTES: usize = 32 * 1024;

struct HarnessOutcome {
    pid: i32,
    uid: u32,
    waited: bool,
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl HarnessOutcome {
    fn into_response(self, request_id: String) -> RunnerResponse {
        RunnerResponse::HarnessStarted {
            version: RUNNER_PROTOCOL_VERSION,
            request_id,
            pid: self.pid,
            uid: self.uid,
            waited: self.waited,
            exit_code: self.exit_code,
            stdout: self.stdout,
            stderr: self.stderr,
        }
    }
}

fn harness_uid(config: &RunnerConfig) -> u32 {
    config
        .harness_user
        .map_or_else(|| nix::unistd::getuid().as_raw(), |user| user.uid)
}

fn harness_env_allow() -> BTreeSet<String> {
    HARNESS_ENV_ALLOW.iter().map(|&name| name.to_owned()).collect()
}

fn validate_harness_base_url(env: &BTreeMap<String, String>) -> Result<(), RunnerError> {
    match env.get("ANTHROPIC_BASE_URL") {
        None => Ok(()),
        Some(url)
            if url == GUEST_HARNESS_BASE_URL
                || url.as_str() == format!("{GUEST_HARNESS_BASE_URL}/") =>
        {
            Ok(())
        }
        Some(url) => Err(RunnerError::InvalidRequest(format!(
            "ANTHROPIC_BASE_URL must be {GUEST_HARNESS_BASE_URL}, not {url:?}"
        ))),
    }
}

fn validate_harness_path_env(env: &BTreeMap<String, String>, workspace: &Path) -> Result<(), RunnerError> {
    let Some(path) = env.get("PATH") else {
        return Ok(());
    };
    if path.split(':').any(|part| {
        part.is_empty()
            || part.contains("..")
            || Path::new(part).starts_with(workspace)
    }) {
        return Err(RunnerError::InvalidRequest(
            "PATH must not include the lease workspace or relative components".into(),
        ));
    }
    Ok(())
}

fn validate_harness_argv(argv: &[String], config: &RunnerConfig) -> Result<(), RunnerError> {
    validate_argv(argv)?;
    let program = Path::new(&argv[0]);
    validate_absolute_normalized(program).map_err(RunnerError::InvalidRequest)?;
    if program.starts_with(&config.workspace_path) {
        return Err(RunnerError::InvalidRequest(
            "harness argv must not run from the lease workspace".into(),
        ));
    }
    if config.harness_user.is_none() {
        return Ok(());
    }
    // What the harness profile lets the harness uid execute, so anything else
    // is refused here rather than at exec.
    let allowed = program.starts_with(&config.harness_root) || program == Path::new(harness_profile::AXIS_CHANNEL);
    if !allowed {
        return Err(RunnerError::InvalidRequest(format!(
            "harness program {} is not under {} or {}",
            program.display(),
            config.harness_root.display(),
            harness_profile::AXIS_CHANNEL
        )));
    }
    Ok(())
}

/// The profile a harness start runs under, or none where the runner has no
/// harness user (tests). With one, no harness starts without it. With the
/// view, the harness may also write in it: the rule is on the view drive's
/// root, which it reaches at the project path in its namespace.
fn harness_profile(config: &RunnerConfig, view: bool) -> Result<Option<harness_profile::Prepared>, RunnerError> {
    let Some(user) = config.harness_user else {
        return Ok(None);
    };
    let mut paths = harness_profile::Paths::harness(&config.harness_root, &config.harness_home);
    if view {
        paths.write.push(config.view_path.clone());
    }
    harness_profile::prepare(&paths, Some(user))
        .map(Some)
        .map_err(|error| RunnerError::Rejected(format!("harness_profile_unavailable: {error}")))
}

fn validate_harness_cwd(cwd: &Path, config: &RunnerConfig, view: bool) -> Result<(), RunnerError> {
    validate_absolute_normalized(cwd).map_err(RunnerError::InvalidRequest)?;
    if view {
        // The view, at the project path, and nowhere else.
        if cwd.starts_with(&config.project_path) {
            return Ok(());
        }
        return Err(RunnerError::InvalidRequest(format!(
            "a harness with the view works under {}",
            config.project_path.display()
        )));
    }
    if cwd.starts_with(&config.workspace_path) {
        return Err(RunnerError::InvalidRequest(
            "harness cwd must not be the lease workspace".into(),
        ));
    }
    if cwd.starts_with(&config.harness_home) || cwd.starts_with(&config.harness_root) {
        return Ok(());
    }
    Err(RunnerError::InvalidRequest(format!(
        "harness cwd must be under {} or {}",
        config.harness_home.display(),
        config.harness_root.display()
    )))
}

fn write_mcp_json(cwd: &Path, json: &str, owner: Option<ToolUser>) -> Result<(), RunnerError> {
    if json.len() > MAX_MCP_JSON_BYTES || json.as_bytes().contains(&0) || !json.contains("http") {
        return Err(RunnerError::InvalidRequest(
            "mcp_json must be HTTP MCP config, not a stdio child".into(),
        ));
    }
    if json.contains("\"command\"") || json.contains("\"args\"") {
        return Err(RunnerError::InvalidRequest(
            "mcp_json must be HTTP MCP; stdio command/args are refused".into(),
        ));
    }
    let path = cwd.join(".mcp.json");
    std::fs::write(&path, json.as_bytes())
        .map_err(|error| RunnerError::Io(format!("write .mcp.json: {error}")))?;
    chown_tool(&path, owner).map_err(|error| RunnerError::Io(format!("chown .mcp.json: {error}")))?;
    Ok(())
}

const MAX_CLAUDE_JSON_BYTES: usize = 16 * 1024;
/// What a launch may seed in Claude Code's global config: its first-run state.
/// Not `mcpServers`, hooks or anything else that names a program.
const CLAUDE_JSON_KEYS: &[&str] = &["customApiKeyResponses", "hasCompletedOnboarding", "projects", "theme"];
/// And for a directory, under `projects`.
const CLAUDE_JSON_PROJECT_KEYS: &[&str] = &["enabledMcpjsonServers", "hasTrustDialogAccepted"];

/// Claude Code's first-run state as `$CLAUDE_CONFIG_DIR/.claude.json`, when
/// that file does not exist yet: a later start in the same sandbox finds
/// Claude Code's own and leaves it. The directory is made real (the harness
/// may have left a symlink there) and the file is created, never opened.
fn write_claude_json(config: &RunnerConfig, env: &BTreeMap<String, String>, json: &str) -> Result<(), RunnerError> {
    let invalid = |why: String| RunnerError::InvalidRequest(format!("claude_json: {why}"));
    if json.len() > MAX_CLAUDE_JSON_BYTES {
        return Err(invalid(format!("more than {MAX_CLAUDE_JSON_BYTES} bytes")));
    }
    let value: serde_json::Value = serde_json::from_str(json).map_err(|error| invalid(error.to_string()))?;
    let object = value.as_object().ok_or_else(|| invalid("not an object".into()))?;
    for (key, field) in object {
        if !CLAUDE_JSON_KEYS.contains(&key.as_str()) {
            return Err(invalid(format!("{key} is not first-run state")));
        }
        if key == "projects" {
            let projects = field.as_object().ok_or_else(|| invalid("projects is not an object".into()))?;
            for project in projects.values() {
                let keys = project.as_object().ok_or_else(|| invalid("a project is not an object".into()))?;
                if let Some(other) = keys.keys().find(|k| !CLAUDE_JSON_PROJECT_KEYS.contains(&k.as_str())) {
                    return Err(invalid(format!("projects.*.{other} is not first-run state")));
                }
            }
        }
    }
    let dir = env
        .get("CLAUDE_CONFIG_DIR")
        .map(PathBuf::from)
        .ok_or_else(|| invalid("needs CLAUDE_CONFIG_DIR".into()))?;
    let relative = dir
        .strip_prefix(&config.harness_home)
        .ok()
        .and_then(relative_normal)
        .ok_or_else(|| invalid(format!("CLAUDE_CONFIG_DIR must be under {}", config.harness_home.display())))?;
    let io_error = |error: io::Error| RunnerError::Io(format!("write .claude.json: {error}"));
    let dir = ensure_real_dir(&config.harness_home, &relative, config.harness_user).map_err(io_error)?;
    let path = dir.join(".claude.json");
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Ok(()),
        Err(error) => return Err(io_error(error)),
    };
    io::Write::write_all(&mut file, json.as_bytes()).map_err(io_error)?;
    chown_tool(&path, config.harness_user).map_err(io_error)?;
    Ok(())
}

/// The harness's command. With the view it starts from the project path, an
/// empty directory in the runner's namespace, and works at `cwd` once the
/// view is bound there in its own.
fn harness_spec(
    config: &RunnerConfig,
    argv: Vec<String>,
    cwd: PathBuf,
    env: BTreeMap<String, String>,
    view: bool,
) -> ToolCommandSpec {
    if !view {
        return harness_command(argv, cwd, env);
    }
    let mut spec = harness_command(argv, config.project_path.clone(), env);
    spec.project = Some(ProjectMount {
        source: config.view_path.clone(),
        target: config.project_path.clone(),
        cwd,
        hide: Some(config.workspace_path.clone()),
    });
    spec
}

/// The harness program itself: the uid, the capabilities and the rest come
/// from its profile, applied in the child before exec.
fn harness_command(argv: Vec<String>, cwd: PathBuf, env: BTreeMap<String, String>) -> ToolCommandSpec {
    let mut argv = argv.into_iter();
    ToolCommandSpec {
        program: argv.next().map(PathBuf::from).unwrap_or_default(),
        args: argv.collect(),
        cwd,
        env,
        project: None,
    }
}

/// What a `start_harness` asks for.
struct HarnessStart<'a> {
    argv: Vec<String>,
    cwd: &'a str,
    env: BTreeMap<String, String>,
    wait: bool,
    timeout_ms: u64,
    mcp_json: Option<&'a str>,
    claude_json: Option<&'a str>,
    /// On a pty: its size, the token its terminal says hello with, and the
    /// request the terminal answers.
    tty: Option<(sandbox_protocol::TtySize, &'a str, String)>,
    /// With the view at the project path, and the leases hidden.
    view: bool,
}

async fn run_harness(
    config: &RunnerConfig,
    start: HarnessStart<'_>,
    harness_pid: &mut Option<i32>,
) -> Result<HarnessOutcome, RunnerError> {
    let HarnessStart {
        argv,
        cwd,
        env,
        wait,
        timeout_ms,
        mcp_json,
        claude_json,
        tty,
        view,
    } = start;
    validate_harness_argv(&argv, config)?;
    let cwd = PathBuf::from(cwd);
    validate_harness_cwd(&cwd, config, view)?;
    if view {
        check_view_drive(config).map_err(|message| RunnerError::Rejected(format!("view: {message}")))?;
        check_project_mountpoint(&config.project_path)
            .map_err(|message| RunnerError::Configuration(format!("project path: {message}")))?;
    }
    // With the view, the MCP config goes in the harness's home, the path the
    // launch names: the view holds the lease's files and nothing else.
    let mcp_dir = if view { config.harness_home.clone() } else { cwd.clone() };
    validate_environment(&env, &harness_env_allow())?;
    validate_harness_base_url(&env)?;
    validate_harness_path_env(&env, &config.workspace_path)?;
    if let Some((size, ..)) = &tty {
        if wait {
            return Err(RunnerError::InvalidRequest(
                "a harness on a terminal is detached: wait must be false".into(),
            ));
        }
        if !size.is_valid() {
            return Err(RunnerError::InvalidRequest(format!(
                "tty must have 1..={} rows and columns",
                sandbox_protocol::MAX_TTY_SIDE
            )));
        }
    }
    let profile = harness_profile(config, view)?;
    if wait {
        let timeout_ms = validate_timeout(timeout_ms, config.max_timeout_ms)?;
        if let Some(json) = mcp_json {
            write_mcp_json(&mcp_dir, json, config.harness_user)?;
        }
        if let Some(json) = claude_json {
            write_claude_json(config, &env, json)?;
        }
        let spec = harness_spec(config, argv, cwd, env, view);
        let output = execute_under(&spec, config.max_output_bytes, timeout_ms, profile.as_ref(), None, &Cancel::default()).await?;
        Ok(HarnessOutcome {
            pid: 0,
            uid: harness_uid(config),
            waited: true,
            exit_code: Some(output.exit_code),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    } else {
        if timeout_ms != 0 {
            return Err(RunnerError::InvalidRequest(
                "detached start_harness must not set timeout_ms".into(),
            ));
        }
        if let Some(pid) = *harness_pid {
            if !live_pids_of(harness_uid(config)).is_empty()
                && std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok()
            {
                return Err(RunnerError::Rejected("harness already started".into()));
            }
        }
        if let Some(json) = mcp_json {
            write_mcp_json(&mcp_dir, json, config.harness_user)?;
        }
        if let Some(json) = claude_json {
            write_claude_json(config, &env, json)?;
        }
        let spec = harness_spec(config, argv, cwd, env, view);
        let pid = if let Some((size, token, request_id)) = tty {
            terminal::start(config, &spec, size, token, &request_id, profile.as_ref()).await?
        } else {
            spawn_detached_harness(config, &spec, profile.as_ref())?
        };
        *harness_pid = Some(pid);
        Ok(HarnessOutcome {
            pid,
            uid: harness_uid(config),
            waited: false,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
        })
    }
}

fn spawn_detached_harness(
    config: &RunnerConfig,
    spec: &ToolCommandSpec,
    profile: Option<&harness_profile::Prepared>,
) -> Result<i32, RunnerError> {
    let log = config.harness_home.join("harness.log");
    let stdout = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log)
        .map_err(|error| RunnerError::SpawnFailed(format!("harness.log: {error}")))?;
    let stderr = stdout
        .try_clone()
        .map_err(|error| RunnerError::SpawnFailed(format!("harness.log: {error}")))?;
    let mut command = std::process::Command::new(&spec.program);
    command
        .args(&spec.args)
        .current_dir(&spec.cwd)
        .env_clear()
        .env("PATH", spec.env.get("PATH").map_or(TOOL_PATH, String::as_str))
        .env("HOME", &config.harness_home)
        .env("TMPDIR", "/tmp")
        .env("LANG", "C.UTF-8")
        .envs(&spec.env)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .process_group(0);
    if let Some(project) = &spec.project {
        project::install_std(&mut command, project)?;
    }
    if let Some(profile) = profile {
        profile
            .install(&mut command)
            .map_err(|error| RunnerError::SpawnFailed(format!("harness exec gate: {error}")))?;
    }
    let child = command
        .spawn()
        .map_err(|error| RunnerError::SpawnFailed(error.to_string()))?;
    i32::try_from(child.id()).map_err(|_| RunnerError::SpawnFailed("pid overflow".into()))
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
    run_tool_with_input(config, spec, max_output_bytes, timeout_ms, None, &Cancel::default()).await
}

/// `run_tool`, with `input` on the call's stdin.
async fn run_tool_with_input(
    config: &RunnerConfig,
    spec: &ToolCommandSpec,
    max_output_bytes: usize,
    timeout_ms: u64,
    input: Option<Vec<u8>>,
    cancel: &Cancel,
) -> Result<CommandOutput, RunnerError> {
    check_real_cwd(&spec.cwd, &config.workspace_path)?;
    if let Some(project) = &spec.project {
        check_project_mountpoint(&project.target)
            .map_err(|message| RunnerError::Configuration(format!("project path: {message}")))?;
    }
    let outcome = execute_under(spec, max_output_bytes, timeout_ms, None, input, cancel).await;
    stop_tools(config.tool_user);
    clear_axis_tmpdir(&config.workspace_path).await?;
    if spec.cwd != config.workspace_path {
        clear_axis_tmpdir(&spec.cwd).await?;
    }
    if let Some(project) = &spec.project {
        check_project_mountpoint(&project.target).map_err(|message| {
            RunnerError::Internal(format!("after a call at the project path, in the runner's namespace: {message}"))
        })?;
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

#[cfg(test)]
async fn execute(
    spec: &ToolCommandSpec,
    max_output_bytes: usize,
    timeout_ms: u64,
) -> Result<CommandOutput, RunnerError> {
    execute_under(spec, max_output_bytes, timeout_ms, None, None, &Cancel::default()).await
}

/// A new outer command owns its process group, including the AXIS wrapper.
fn prepare_command(spec: &ToolCommandSpec, stdin: Stdio) -> Result<Command, RunnerError> {
    let mut command = command_with_stdio(spec, stdin)?;
    command.process_group(0);
    Ok(command)
}

/// Share environment, pipes and mount setup with children already inside AXIS.
fn command_with_stdio(spec: &ToolCommandSpec, stdin: Stdio) -> Result<Command, RunnerError> {
    // AXIS's {tmpdir}: the one scratch directory every lease policy grants,
    // under the working directory the call runs in. A harness with the view
    // keeps /tmp, so nothing of its own lands in the view.
    let tmpdir = match &spec.project {
        Some(project) if project.hide.is_some() => PathBuf::from("/tmp"),
        Some(project) => project.cwd.join(AXIS_TMPDIR_NAME),
        None => spec.cwd.join(AXIS_TMPDIR_NAME),
    };
    let mut command = Command::new(&spec.program);
    command
        .args(&spec.args)
        .current_dir(&spec.cwd)
        .env_clear()
        .env("PATH", TOOL_PATH)
        .env("HOME", "/tmp")
        .env("TMPDIR", &tmpdir)
        .env("TMP", &tmpdir)
        .env("TEMP", &tmpdir)
        .env("LANG", "C.UTF-8")
        .envs(&spec.env)
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(project) = &spec.project {
        project::install(&mut command, project)?;
    }
    Ok(command)
}

/// `execute`, with the harness profile applied in the child when there is
/// one, and `input` on its stdin.
async fn execute_under(
    spec: &ToolCommandSpec,
    max_output_bytes: usize,
    timeout_ms: u64,
    profile: Option<&harness_profile::Prepared>,
    input: Option<Vec<u8>>,
    cancel: &Cancel,
) -> Result<CommandOutput, RunnerError> {
    let mut command = prepare_command(spec, if input.is_some() { Stdio::piped() } else { Stdio::null() })?;
    if let Some(profile) = profile {
        profile
            .install_async(&mut command, None)
            .map_err(|error| RunnerError::SpawnFailed(format!("harness exec gate: {error}")))?;
    }
    let mut child = command
        .spawn()
        .map_err(|error| RunnerError::SpawnFailed(error.to_string()))?;
    let group = child.id().and_then(|pid| i32::try_from(pid).ok());
    // Written while the output is read, so neither side waits on the other.
    if let (Some(bytes), Some(mut stdin)) = (input, child.stdin.take()) {
        tokio::spawn(async move {
            let _ = stdin.write_all(&bytes).await;
        });
    }
    let output = collect_child_output(&mut child, max_output_bytes, timeout_ms, cancel).await;
    if output.is_err() {
        kill_and_reap(&mut child).await;
    }
    // Background members of the group outlive a clean exit too.
    if let Some(group) = group {
        let _ = nix::sys::signal::killpg(Pid::from_raw(group), Signal::SIGKILL);
    }
    output
}

/// The helper's `Cancel` of the exec in progress; `default()` is never
/// cancelled.
#[derive(Clone, Debug, Default)]
pub(crate) struct Cancel(Option<tokio::sync::watch::Receiver<bool>>);

impl Cancel {
    pub(crate) fn requested(&self) -> bool {
        self.0.as_ref().is_some_and(|receiver| *receiver.borrow())
    }

    pub(crate) async fn wait(&self) {
        if let Some(receiver) = &self.0 {
            if receiver.clone().wait_for(|&cancelled| cancelled).await.is_ok() {
                return;
            }
        }
        std::future::pending::<()>().await;
    }
}

/// A cancel ends the call as its deadline does.
async fn collect_child_output(
    child: &mut Child,
    max_output_bytes: usize,
    timeout_ms: u64,
    cancel: &Cancel,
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
            () = cancel.wait() => Event::TimedOut,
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
        result?;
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

/// Archives the workspace without following symlinks. Helper extract still
/// skips symlink members; that is not this control — a followed link is
/// serialized as regular files. The pack walk classifies links and omits
/// them; freeze refuses named export paths that cross a skip.
async fn export_workspace(workspace: PathBuf, limit: u64) -> Result<(Vec<u8>, String), RunnerError> {
    tokio::task::spawn_blocking(move || {
        let archive = pack::pack_workspace_env(&workspace, limit).map_err(pack::PackError::into_runner)?;
        let sha256 = sha256_hex(&archive);
        Ok((archive, sha256))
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
#[allow(clippy::pedantic)]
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
            None,
            false,
        )
        .unwrap();
        assert_eq!(command.program, Path::new(DEFAULT_SETPRIV_PATH));
        assert_eq!(command.project, None, "a call runs where it is unless it asks for the stable path");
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

    fn scratch(name: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("runner-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A cgroup v2 parent as plain files: what it offers, and its subtree_control.
    fn fake_cgroup_parent(name: &str, controllers: &str) -> PathBuf {
        let root = scratch(name);
        std::fs::write(root.join("cgroup.controllers"), format!("{controllers}\n")).unwrap();
        std::fs::write(root.join("cgroup.subtree_control"), "").unwrap();
        root
    }

    const LIMITS: CallLimits = CallLimits {
        tasks: 256,
        memory_mb: 8192,
        cpu_millis: 4000,
    };

    fn build_limited(config: &RunnerConfig, limits: &CallLimits) -> Result<ToolCommandSpec, RunnerError> {
        build_tool_command(
            config,
            vec!["true".into()],
            "/work/session",
            BTreeMap::new(),
            100,
            None,
            Some(limits),
            false,
        )
        .map(|(command, _)| command)
    }

    #[test]
    fn a_limited_call_starts_in_the_call_cgroup_with_its_limits() {
        let root = fake_cgroup_parent("call-cgroup", "cpuset cpu io memory pids");
        let cgroup = root.join("gas-call");
        std::fs::create_dir(&cgroup).unwrap();
        std::fs::write(cgroup.join("memory.swap.max"), "max").unwrap();
        let config = RunnerConfig {
            call_cgroup: cgroup.clone(),
            ..config()
        };
        let plain = build_tool_command(&config, vec!["true".into()], "/work/session", BTreeMap::new(), 100, None, None, false)
            .unwrap()
            .0;
        let limited = build_limited(&config, &LIMITS).unwrap();
        assert_eq!(limited.program, Path::new(SH_PATH));
        let procs = cgroup.join("cgroup.procs");
        assert_eq!(
            limited.args[..4],
            [
                "-c".to_owned(),
                JOIN_CGROUP_SCRIPT.to_owned(),
                procs.to_string_lossy().into_owned(),
                plain.program.to_string_lossy().into_owned()
            ]
        );
        assert_eq!(limited.args[4..], plain.args[..]);
        let read = |file: &str| std::fs::read_to_string(cgroup.join(file)).unwrap();
        assert_eq!(std::fs::read_to_string(root.join("cgroup.subtree_control")).unwrap(), "+cpu +memory +pids");
        assert_eq!(read("pids.max"), "256");
        assert_eq!(read("memory.max"), (8192_u64 * 1024 * 1024).to_string());
        assert_eq!(read("memory.swap.max"), "0");
        assert_eq!(read("cpu.max"), "400000 100000");

        // The next call brings its own lease's limits.
        build_limited(&config, &CallLimits { tasks: 64, memory_mb: 256, cpu_millis: 500 }).unwrap();
        assert_eq!(read("pids.max"), "64");
        assert_eq!(read("memory.max"), (256_u64 * 1024 * 1024).to_string());
        assert_eq!(read("cpu.max"), "50000 100000");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_limited_call_is_refused_where_its_cgroup_cannot_be_made() {
        let no_memory = fake_cgroup_parent("call-cgroup-no-memory", "cpu pids");
        let missing = scratch("call-cgroup-missing").join("absent");
        for (parent, expect) in [(&no_memory, "no memory controller"), (&missing, "cgroup.controllers")] {
            let config = RunnerConfig {
                call_cgroup: parent.join("gas-call"),
                ..config()
            };
            let error = build_limited(&config, &LIMITS).unwrap_err();
            assert!(
                matches!(&error, RunnerError::Rejected(message) if message.starts_with("limits_unavailable:") && message.contains(expect)),
                "{error:?}"
            );
            assert!(!parent.join("gas-call").exists());
        }
        let ok = fake_cgroup_parent("call-cgroup-bad-limits", "cpu memory pids");
        let config = RunnerConfig {
            call_cgroup: ok.join("gas-call"),
            ..config()
        };
        for bad in [
            CallLimits { tasks: 0, ..LIMITS },
            CallLimits { memory_mb: 0, ..LIMITS },
            CallLimits { cpu_millis: 9, ..LIMITS },
        ] {
            assert!(matches!(build_limited(&config, &bad), Err(RunnerError::InvalidRequest(_))), "{bad:?}");
        }
        for dir in [no_memory, ok, missing.parent().unwrap().to_path_buf()] {
            std::fs::remove_dir_all(dir).ok();
        }
    }

    #[test]
    fn a_call_never_gets_the_memory_the_rest_of_the_machine_needs() {
        let root = fake_cgroup_parent("call-cgroup-cap", "cpu memory pids");
        let cgroup = root.join("gas-call");
        let config = RunnerConfig {
            call_cgroup: cgroup.clone(),
            memory_total_mb: Some(2048),
            ..config()
        };
        let read = || std::fs::read_to_string(cgroup.join("memory.max")).unwrap();
        build_limited(&config, &LIMITS).unwrap();
        assert_eq!(read(), (1536_u64 * 1024 * 1024).to_string(), "8 GiB lease in a 2 GiB VM");
        build_limited(&config, &CallLimits { memory_mb: 256, ..LIMITS }).unwrap();
        assert_eq!(read(), (256_u64 * 1024 * 1024).to_string(), "a smaller lease keeps its own");
        assert_eq!(call_memory_cap_mb(1024), 768);
        assert_eq!(call_memory_cap_mb(256), MIN_CALL_MEMORY_MB);
        assert_eq!(call_memory_cap_mb(131_072), 98_304);
        assert!(memory_total_mb().unwrap() > 0);
        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn the_cgroup_join_runs_the_command_only_once_it_joined() {
        let dir = scratch("cgroup-join");
        let procs = dir.join("cgroup.procs");
        let echo = |procs: &Path| {
            in_cgroup(
                ToolCommandSpec {
                    program: PathBuf::from("/bin/echo"),
                    args: vec!["ran".into()],
                    cwd: dir.clone(),
                    env: BTreeMap::new(),
                    project: None,
                },
                procs,
            )
        };
        let joined = execute(&echo(&procs), 4096, 5_000).await.unwrap();
        assert_eq!((joined.exit_code, joined.stdout.as_slice()), (0, b"ran\n".as_slice()));
        assert_eq!(std::fs::read_to_string(&procs).unwrap(), "0\n");
        let refused = execute(&echo(&dir.join("absent/cgroup.procs")), 4096, 5_000).await.unwrap();
        assert_ne!(refused.exit_code, 0);
        assert!(refused.stdout.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn tools_get_their_axis_tmpdir_as_tmpdir() {
        let dir = scratch("tool-tmpdir");
        let spec = ToolCommandSpec {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), r#"echo "$TMPDIR $TMP $TEMP""#.into()],
            cwd: dir.clone(),
            env: BTreeMap::new(),
            project: None,
        };
        let output = execute(&spec, 4096, 5_000).await.unwrap();
        let tmpdir = dir.join(AXIS_TMPDIR_NAME).to_string_lossy().into_owned();
        assert_eq!(String::from_utf8(output.stdout).unwrap(), format!("{tmpdir} {tmpdir} {tmpdir}\n"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_stable_path_call_runs_in_its_lease_at_the_project_path() {
        let root = scratch("stable-path");
        let workspace = root.join("work");
        std::fs::create_dir_all(workspace.join("L1/src")).unwrap();
        let config = RunnerConfig {
            workspace_path: workspace.clone(),
            project_path: root.join("project"),
            ..config()
        };
        let build = |cwd: &Path| {
            build_tool_command(&config, vec!["true".into()], cwd.to_str().unwrap(), BTreeMap::new(), 100, None, None, true)
                .map(|(command, _)| command)
        };
        let at_lease = build(&workspace.join("L1")).unwrap();
        assert_eq!(
            at_lease.project,
            Some(ProjectMount { source: workspace.join("L1"), target: root.join("project"), cwd: root.join("project"), hide: None })
        );
        assert_eq!(at_lease.cwd, workspace.join("L1"), "the runner still checks and starts the call at the lease");
        let below = build(&workspace.join("L1/src")).unwrap();
        assert_eq!(below.project.unwrap().cwd, root.join("project/src"), "a directory in the lease keeps its place below the project path");
        assert!(matches!(build(&workspace), Err(RunnerError::InvalidRequest(_))), "the workspace's root is no lease");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn the_project_path_is_outside_the_workspace() {
        for (workspace, project) in [("/work/session", "/work/session/project"), ("/work/session/inner", "/work/session"), ("/work/session", "/")] {
            let config = RunnerConfig { workspace_path: workspace.into(), project_path: project.into(), ..config() };
            assert!(matches!(config.validate(), Err(RunnerError::Configuration(_))), "{workspace} and {project}");
        }
        let config = RunnerConfig { workspace_path: "/work/session".into(), project_path: "/work/project".into(), ..config() };
        assert!(config.validate().is_ok());
        for view in ["/work/session/view", "/work/project/view", "/work/project", "/work"] {
            let config = RunnerConfig { view_path: view.into(), ..config.clone() };
            assert!(matches!(config.validate(), Err(RunnerError::Configuration(_))), "the view at {view}");
        }
        let in_the_workspace = RunnerConfig { services_root: "/work/session/services".into(), ..config.clone() };
        assert!(matches!(in_the_workspace.validate(), Err(RunnerError::Configuration(_))), "a service's files are never synced back");
    }

    #[test]
    fn service_uids_are_apart_from_the_tool_s_and_the_harness_s() {
        let user = |uid, gid| Some(ToolUser { uid, gid });
        let base = RunnerConfig { harness_user: user(10000, 10000), ..config() };
        assert!(RunnerConfig { service_user: user(10100, 10100), ..base.clone() }.validate().is_ok());
        for (uid, gid) in [(9998, 10100), (10001, 10100), (10100, 10001), (10100, 10000)] {
            let config = RunnerConfig { service_user: user(uid, gid), ..base.clone() };
            assert!(matches!(config.validate(), Err(RunnerError::Configuration(_))), "services from {uid}:{gid}");
        }
    }

    #[test]
    fn a_harness_with_the_view_starts_from_the_project_path_with_the_leases_hidden() {
        let cfg = config();
        let spec = harness_spec(&cfg, vec!["/harness/bin/claude".into()], "/work/project/src".into(), BTreeMap::new(), true);
        assert_eq!(spec.cwd, PathBuf::from(DEFAULT_PROJECT_PATH), "a directory that exists in the runner's namespace");
        assert_eq!(
            spec.project,
            Some(ProjectMount {
                source: GUEST_VIEW_PATH.into(),
                target: DEFAULT_PROJECT_PATH.into(),
                cwd: "/work/project/src".into(),
                hide: Some(DEFAULT_WORKSPACE_PATH.into()),
            })
        );
        let plain = harness_spec(&cfg, vec!["/harness/bin/claude".into()], GUEST_HARNESS_HOME.into(), BTreeMap::new(), false);
        assert_eq!((plain.cwd, plain.project), (PathBuf::from(GUEST_HARNESS_HOME), None));
    }

    #[tokio::test]
    async fn a_view_operation_names_one_lease_and_needs_the_view_drive() {
        let root = scratch("view-ops");
        let workspace = root.join("work");
        std::fs::create_dir_all(workspace.join("L1")).unwrap();
        std::fs::create_dir_all(root.join("view")).unwrap();
        std::os::unix::fs::symlink(root.join("view"), workspace.join("L2")).unwrap();
        std::fs::write(workspace.join("file"), "x").unwrap();
        let config = RunnerConfig { workspace_path: workspace.clone(), view_path: root.join("view"), ..config() };
        assert_eq!(lease_dir(&config, "L1").unwrap(), workspace.join("L1"));
        for bad in ["", ".", "..", "L1/src", "/work/session/L1", "L2", "file", "missing"] {
            assert!(lease_dir(&config, bad).is_err(), "{bad:?}");
        }
        let mut state = view::ViewState::default();
        let request = RunnerRequest::ViewScan { version: RUNNER_PROTOCOL_VERSION, request_id: "r1".into() };
        let services = service::Services::new(&config, "t", None);
        let Reply::Frame(RunnerResponse::Error { error, .. }) =
            dispatch(&config, request, &mut None, &mut state, "t", &services, &mut leases::Leases::new(false), &Cancel::default()).await
        else {
            panic!("a scan without the view drive is refused");
        };
        assert_eq!(error.kind, RunnerErrorKind::Rejected);
        assert!(error.message.contains("no view drive is mounted"), "{}", error.message);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn the_view_must_be_its_own_drive_and_the_harness_s() {
        let root = scratch("view-drive");
        std::fs::create_dir_all(root.join("view")).unwrap();
        let cfg = RunnerConfig { view_path: root.join("view"), ..config() };
        let error = check_view_drive(&cfg).unwrap_err();
        assert!(error.contains("no view drive is mounted"), "{error}");
        let missing = RunnerConfig { view_path: root.join("absent"), ..config() };
        assert!(check_view_drive(&missing).is_err());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn the_project_path_must_be_an_empty_directory() {
        let root = scratch("project-mountpoint");
        let project = root.join("project");
        std::fs::create_dir_all(&project).unwrap();
        assert!(check_project_mountpoint(&project).is_ok());
        std::fs::write(project.join("left"), "x").unwrap();
        assert!(check_project_mountpoint(&project).unwrap_err().contains("not empty"));
        std::fs::remove_file(project.join("left")).unwrap();
        std::fs::remove_dir(&project).unwrap();
        std::fs::write(&project, "x").unwrap();
        assert!(check_project_mountpoint(&project).unwrap_err().contains("not a directory"));
        std::fs::remove_file(&project).unwrap();
        std::os::unix::fs::symlink(&root, &project).unwrap();
        assert!(check_project_mountpoint(&project).unwrap_err().contains("not a directory"), "a link is not the directory");
        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn a_stable_path_call_the_kernel_refuses_fails_to_start() {
        // Unprivileged, the call's mount namespace is refused, and the call
        // never runs where it was not asked to.
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let root = scratch("stable-path-refused");
        std::fs::create_dir_all(root.join("L1")).unwrap();
        std::fs::create_dir_all(root.join("project")).unwrap();
        let spec = ToolCommandSpec {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), "touch ran".into()],
            cwd: root.join("L1"),
            env: BTreeMap::new(),
            project: Some(ProjectMount { source: root.join("L1"), target: root.join("project"), cwd: root.join("project"), hide: None }),
        };
        assert!(matches!(execute(&spec, 4096, 5_000).await, Err(RunnerError::SpawnFailed(_))));
        assert!(!root.join("L1/ran").exists());
        std::fs::remove_dir_all(&root).ok();
    }

    fn policy_arg(command: &ToolCommandSpec) -> PathBuf {
        let at = command.args.iter().position(|arg| arg == "--policy").unwrap();
        PathBuf::from(&command.args[at + 1])
    }

    #[test]
    fn per_call_policy_is_written_by_the_runner_and_used() {
        let root = scratch("call-policy");
        let workspace = root.join("work");
        std::fs::create_dir_all(workspace.join("L1")).unwrap();
        let config = RunnerConfig {
            call_policy_dir: root.join("policies"),
            workspace_path: workspace.clone(),
            ..config()
        };
        prepare_call_policy_dir(&config.call_policy_dir).unwrap();
        let cwd = workspace.join("L1");
        let build = |policy| {
            build_tool_command(
                &config,
                vec!["true".into()],
                cwd.to_str().unwrap(),
                BTreeMap::new(),
                100,
                policy,
                None,
                false,
            )
            .unwrap()
            .0
        };

        let command = build(Some("version: 1\nname: readonly\n"));
        let used = policy_arg(&command);
        assert_eq!(used.parent(), Some(config.call_policy_dir.as_path()));
        assert_eq!(std::fs::read_to_string(&used).unwrap(), "version: 1\nname: readonly\n");
        // Same text, same file; other text, another file.
        assert_eq!(policy_arg(&build(Some("version: 1\nname: readonly\n"))), used);
        assert_ne!(policy_arg(&build(Some("version: 1\nname: execlocal\n"))), used);

        let baked = build(None);
        assert_eq!(policy_arg(&baked), Path::new(DEFAULT_POLICY_PATH));
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn per_call_policy_is_refused_without_a_private_dir_or_with_bad_text() {
        let root = scratch("call-policy-refused");
        let open = root.join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::os::unix::fs::PermissionsExt::from_mode(0o777)).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&open, &link).unwrap();
        for dir in [&open, &link] {
            assert!(prepare_call_policy_dir(dir).is_err(), "{}", dir.display());
        }
        for dir in [open, link, root.join("missing")] {
            assert!(write_call_policy(&dir, "version: 1\n").is_err(), "{}", dir.display());
        }
        let private = root.join("private");
        prepare_call_policy_dir(&private).unwrap();
        for bad in ["", "  \n", "a\0b"] {
            assert!(write_call_policy(&private, bad).is_err(), "{bad:?}");
        }
        assert!(write_call_policy(&private, &"x".repeat(MAX_CALL_POLICY_BYTES + 1)).is_err());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn export_root_is_the_workspace_or_a_real_subdirectory() {
        let root = scratch("export-root");
        let workspace = root.join("work");
        std::fs::create_dir_all(workspace.join("L1")).unwrap();
        std::fs::create_dir_all(root.join("outside")).unwrap();
        std::os::unix::fs::symlink(root.join("outside"), workspace.join("L2")).unwrap();
        std::fs::write(workspace.join("file"), "x").unwrap();
        let config = RunnerConfig {
            workspace_path: workspace.clone(),
            ..config()
        };
        assert_eq!(export_root(&config, None).unwrap(), workspace);
        assert_eq!(export_root(&config, Some("L1")).unwrap(), workspace.join("L1"));
        for bad in ["", "..", "../outside", "/etc", "L2", "file", "missing"] {
            assert!(export_root(&config, Some(bad)).is_err(), "{bad}");
        }
        std::fs::remove_dir_all(&root).ok();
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
    fn harness_env_is_a_narrower_allowlist_and_pins_the_guest_proxy() {
        let allow = harness_env_allow();
        for name in ["LD_PRELOAD", "BASH_ENV", "PYTHONPATH", "AXIS_POLICY"] {
            let env = BTreeMap::from([(name.to_owned(), "x".to_owned())]);
            assert!(validate_environment(&env, &allow).is_err(), "{name}");
        }
        let ok = BTreeMap::from([
            ("ANTHROPIC_BASE_URL".to_owned(), GUEST_HARNESS_BASE_URL.to_owned()),
            ("CLAUDE_CONFIG_DIR".to_owned(), format!("{GUEST_HARNESS_HOME}/.claude")),
            ("DISABLE_INSTALLATION_CHECKS".to_owned(), "1".to_owned()),
            ("PATH".to_owned(), format!("/harness/bin:/usr/bin:{GUEST_HARNESS_HOME}/.local/bin")),
        ]);
        assert!(validate_environment(&ok, &allow).is_ok());
        assert!(validate_harness_path_env(&ok, Path::new("/work/session")).is_ok());
        assert!(validate_harness_base_url(&ok).is_ok());
        let mut bad = ok.clone();
        bad.insert(
            "ANTHROPIC_BASE_URL".into(),
            "https://api.anthropic.com".into(),
        );
        assert!(validate_harness_base_url(&bad).is_err());
        let mut lease_path = BTreeMap::from([("PATH".to_owned(), "/work/session/bin:/usr/bin".to_owned())]);
        assert!(validate_harness_path_env(&lease_path, Path::new("/work/session")).is_err());
        lease_path.insert("PATH".into(), "/harness/bin:/usr/bin".into());
        assert!(validate_harness_path_env(&lease_path, Path::new("/work/session")).is_ok());
    }

    #[test]
    fn harness_stays_off_the_lease_tree_and_is_not_axis() {
        let cfg = config();
        assert!(validate_harness_cwd(Path::new("/work/session/L1"), &cfg, false).is_err());
        assert!(validate_harness_cwd(Path::new(GUEST_HARNESS_HOME), &cfg, false).is_ok());
        assert!(validate_harness_cwd(Path::new(DEFAULT_PROJECT_PATH), &cfg, false).is_err(), "only with the view");
        assert!(validate_harness_cwd(Path::new("/work/project/src"), &cfg, true).is_ok());
        for elsewhere in [GUEST_HARNESS_HOME, "/work/session/L1", "/work/view", "/work/projects"] {
            assert!(validate_harness_cwd(Path::new(elsewhere), &cfg, true).is_err(), "{elsewhere}");
        }
        assert!(validate_harness_argv(
            &["/work/session/evil".into()],
            &cfg
        )
        .is_err());
        let with_user = RunnerConfig {
            harness_user: Some(ToolUser {
                uid: GUEST_HARNESS_UID,
                gid: GUEST_HARNESS_UID,
            }),
            ..cfg.clone()
        };
        assert!(validate_harness_argv(
            &["/usr/local/bin/axis-channel".into(), "messages-probe".into()],
            &with_user
        )
        .is_ok());
        assert!(validate_harness_argv(&["/harness/bin/claude".into(), "-p".into()], &with_user).is_ok());
        // Only what the harness profile lets it execute.
        for program in ["/tmp/claude", "/home/harness/claude", "/usr/bin/python3", "/bin/sh", "/usr/bin/setpriv"] {
            assert!(validate_harness_argv(&[program.into()], &with_user).is_err(), "{program}");
        }
        let command = harness_command(
            vec!["/usr/local/bin/axis-channel".into(), "messages-probe".into()],
            PathBuf::from(GUEST_HARNESS_HOME),
            BTreeMap::new(),
        );
        assert_eq!(command.program, Path::new("/usr/local/bin/axis-channel"));
        assert_eq!(command.args, ["messages-probe"]);
        assert!(write_mcp_json(
            Path::new("/tmp"),
            r#"{"mcpServers":{"axis":{"command":"node"}}}"#,
            None
        )
        .is_err());
    }

    #[test]
    fn claude_json_seeds_first_run_state_once_and_nothing_else() {
        let root = std::env::temp_dir().join(format!("sbx-runner-seed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let outside = root.join("outside");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let cfg = RunnerConfig {
            harness_home: home.clone(),
            ..config()
        };
        let env = BTreeMap::from([("CLAUDE_CONFIG_DIR".to_owned(), home.join(".claude").display().to_string())]);
        let seed = r#"{"hasCompletedOnboarding":true,"theme":"dark","customApiKeyResponses":{"approved":["sk-ant-guest-proxy"],"rejected":[]},"projects":{"/home/harness":{"hasTrustDialogAccepted":true,"enabledMcpjsonServers":["axis"]}}}"#;

        // A directory the harness left as a symlink is replaced, not followed.
        std::os::unix::fs::symlink(&outside, home.join(".claude")).unwrap();
        write_claude_json(&cfg, &env, seed).unwrap();
        let path = home.join(".claude/.claude.json");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), seed);
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert!(!outside.join(".claude.json").exists());

        // A later start finds Claude Code's own state, and leaves it.
        std::fs::write(&path, "{\"own\":1}").unwrap();
        write_claude_json(&cfg, &env, seed).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"own\":1}");

        for bad in [
            r#"{"mcpServers":{"x":{"type":"stdio","command":"sh"}}}"#,
            r#"{"projects":{"/home/harness":{"mcpServers":{}}}}"#,
            r#"{"hooks":{}}"#,
            r#"{"projects":[]}"#,
            "[]",
            "not json",
        ] {
            assert!(write_claude_json(&cfg, &env, bad).is_err(), "{bad}");
        }
        for dir in ["/etc".to_owned(), format!("{}/../outside", home.display())] {
            let elsewhere = BTreeMap::from([("CLAUDE_CONFIG_DIR".to_owned(), dir.clone())]);
            assert!(write_claude_json(&cfg, &elsewhere, seed).is_err(), "{dir}");
        }
        assert!(write_claude_json(&cfg, &BTreeMap::new(), seed).is_err());
        assert!(!outside.join(".claude.json").exists());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn harness_uid_is_not_the_tool_uid() {
        let mut cfg = config();
        cfg.harness_user = Some(ToolUser {
            uid: 10000,
            gid: 10000,
        });
        assert!(cfg.validate().is_ok());
        cfg.harness_user = cfg.tool_user;
        assert!(cfg.validate().is_err());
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
            project: None,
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
            project: None,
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

        let imported = import_archive(&config, "inbox", io::Cursor::new(archive))
            .await
            .unwrap();
        let inbox = std::fs::symlink_metadata(workspace.join("inbox")).unwrap();
        let written = std::fs::read_to_string(workspace.join("inbox/note")).unwrap();
        let leaked = outside.join("note").exists();
        let refused = import_archive(&config, "../x", io::empty()).await.is_err();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(imported.files, 1);
        assert_eq!(imported.dest, Path::new("inbox"));
        let [(path, _, file)] = imported.written.as_slice() else {
            panic!("one file recorded");
        };
        assert_eq!((path.as_str(), file.size), ("note", 4));
        assert_eq!(file.hash, format!("blake3:{}", blake3::hash(b"hi!\n").to_hex()), "hashed as it was written");
        assert!(inbox.is_dir() && !inbox.file_type().is_symlink());
        assert_eq!(written, "hi!\n");
        assert!(!leaked, "import wrote through the planted symlink");
        assert!(refused);
    }

    #[tokio::test]
    async fn template_reports_ready_then_waits_for_the_reset() {
        let (runner_stream, host_stream) = UnixStream::pair().unwrap();
        let task = tokio::spawn(await_restore(Box::new(runner_stream), AxisMode::None));
        let mut host = BufReader::new(host_stream);
        let mut line = String::new();
        host.read_line(&mut line).await.unwrap();
        let ready: RunnerTemplateReady = serde_json::from_str(line.trim_end()).unwrap();
        assert!(ready.template_ready);
        assert_eq!(ready.axis_mode, AxisMode::None);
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
    async fn import_stays_framed_when_unpacking_stops_early() {
        let workspace =
            std::env::temp_dir().join(format!("sbx-runner-stream-{}", std::process::id()));
        std::fs::create_dir_all(&workspace).unwrap();
        let config = RunnerConfig {
            workspace_path: workspace.clone(),
            ..RunnerConfig::default()
        };
        // Larger than the unpacker's queue, so the rest must be drained.
        let big = vec![7_u8; 3 * 1024 * 1024];
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(big.len() as u64);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        builder
            .append_data(&mut header, "big.bin", big.as_slice())
            .unwrap();
        let archive = builder.into_inner().unwrap();
        let (runner_stream, host_stream) = duplex(64 * 1024);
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
        let mut replies = Vec::new();
        for (id, dest) in [("bad", "../x"), ("good", "inbox")] {
            let request = format!(
                "{{\"operation\":\"import\",\"version\":{RUNNER_PROTOCOL_VERSION},\"request_id\":\"{id}\",\"dest\":\"{dest}\",\"bytes\":{}}}\n",
                archive.len()
            );
            host.get_mut().write_all(request.as_bytes()).await.unwrap();
            host.get_mut().write_all(&archive).await.unwrap();
            line.clear();
            host.read_line(&mut line).await.unwrap();
            replies.push(serde_json::from_str::<RunnerResponse>(line.trim_end()).unwrap());
        }
        drop(host);
        task.await.unwrap().unwrap();
        let written = std::fs::read(workspace.join("inbox/big.bin")).unwrap();
        let _ = std::fs::remove_dir_all(&workspace);
        assert!(
            matches!(replies[0], RunnerResponse::Error { .. }),
            "{:?}",
            replies[0]
        );
        assert!(
            matches!(replies[1], RunnerResponse::Imported { files: 1, .. }),
            "{:?}",
            replies[1]
        );
        assert_eq!(written, big);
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
            .write_all(format!("{{\"operation\":\"export\",\"version\":{RUNNER_PROTOCOL_VERSION},\"request_id\":\"e1\",\"max_bytes\":1048576}}\n").as_bytes())
            .await
            .unwrap();
        line.clear();
        host.read_line(&mut line).await.unwrap();
        let RunnerResponse::ExportReady { bytes, sha256, .. } =
            serde_json::from_str(line.trim_end()).unwrap()
        else {
            panic!("expected export_ready: {line}");
        };
        let mut archive = vec![0_u8; usize::try_from(bytes).unwrap()];
        host.read_exact(&mut archive).await.unwrap();
        assert_eq!(sha256, sha256_hex(&archive));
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
            .write_all(format!("{{\"operation\":\"shutdown\",\"version\":{RUNNER_PROTOCOL_VERSION},\"request_id\":\"s1\"}}\n").as_bytes())
            .await
            .unwrap();
        line.clear();
        host.read_line(&mut line).await.unwrap();
        assert!(line.contains("\"shutdown\""), "{line}");
        task.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(&workspace);
    }
}
