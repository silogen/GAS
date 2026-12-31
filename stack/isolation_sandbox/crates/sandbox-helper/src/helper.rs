// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Session registry and its operations. Ownership is the kernel uid of
//! the caller that created a sandbox; a different uid gets `not_found`.

use std::{
    collections::{BTreeSet, HashMap},
    fmt::Write as _,
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use sandbox_protocol::{
    read_json_line, write_json_line, AxisMode, ControlErrorKind, FrameReader, CreateSpec, ExecResult, ExecSpec,
    ExportResult, ExportRetry, HarnessResult, HarnessSpec, HelperInfo, ImportResult, LeaseRef,
    RunnerHello, RunnerRequest, RunnerResponse, SandboxHandle, ServiceReport, ServiceSpec, TtySize, ViewCopyReport,
    ViewFillReport, ViewScanReport, GUEST_HARNESS_HOME, GUEST_HARNESS_ROOT, GUEST_HARNESS_UID,
    GUEST_PROJECT_PATH, MAX_SERVICE_READY_MS, MAX_TTY_SIDE, RUNNER_PROTOCOL_VERSION,
};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    process::Child,
    sync::Mutex,
    time::timeout,
};

use crate::{
    backend::{write_private, Backend, LaunchRequest},
    broker::{exec_digest, harness_digest, policy_digest, service_digest, Redeem, RedeemHarness, RedeemService},
    config::HelperConfig,
    harness_forward::HarnessRelay,
    service::ServiceRoute,
    export::{
        check_archive, extract_untrusted, fresh_export_dir, is_refused_path, pack_tree,
        relative_normal, swap_in_archive,
    },
    terminal::{Attach, Terminal},
    HelperError,
};

const MAX_RUNNER_FRAME: usize = 64 * 1024 * 1024;
const MAX_ID_BYTES: usize = 128;
const RESPONSE_GRACE: Duration = Duration::from_secs(5);
const SHUTDOWN_GRACE: Duration = Duration::from_secs(3);
/// Exports per sync_back when the archive arrives corrupt (seen on nested KVM
/// under WSL2: a 32 KiB run of the vsock stream delivered twice).
const SYNC_BACK_ATTEMPTS: u32 = 3;
const STALE_DRAIN_IDLE: Duration = Duration::from_millis(500);

struct RunnerChannel {
    stream: BufReader<UnixStream>,
    next_request: u64,
    broken: bool,
}

struct Session {
    handle: SandboxHandle,
    dir: PathBuf,
    workspace_path: String,
    channel: Mutex<RunnerChannel>,
    process: Mutex<Child>,
    last_used_ms: AtomicU64,
    /// A command ran, so the workspace may hold work that is nowhere else.
    ran_exec: AtomicBool,
    /// Detached uid-10000 harness: idle reap must not kill the VM under it.
    harness_alive: AtomicBool,
    /// Held across a whole sync-back or import, which touch the host tree.
    host_tree: Mutex<()>,
    /// Where a harness started on a `tty` is relayed; `None` on a backend
    /// without a terminal port.
    terminal: Option<Arc<Terminal>>,
    /// The harness relay; teardown takes it, which closes it, whoever else
    /// still holds the session.
    harness_relay: std::sync::Mutex<Option<HarnessRelay>>,
    /// How its services are reached; `None` on a backend without a service port.
    service_route: Option<ServiceRoute>,
    /// What a service connection's hello proves: the runner's token.
    service_proof: String,
    /// Services started and not stopped: the idle reap must not kill the VM
    /// under them, and only these are connected to.
    services: std::sync::Mutex<BTreeSet<String>>,
}

impl Session {
    fn services(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.services.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

pub struct Helper {
    config: HelperConfig,
    backend: Backend,
    sessions: Mutex<HashMap<String, Arc<Session>>>,
    /// Creates between the `max_sessions` check and their insert.
    booting: AtomicUsize,
    started: Instant,
    /// Exports still to damage (`HelperConfig::damage_exports`).
    #[cfg(feature = "fault-injection")]
    damage_left: std::sync::atomic::AtomicU32,
}

/// Releases a `booting` slot however `create` returns.
struct BootSlot<'a>(&'a AtomicUsize);

impl Drop for BootSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Helper {
    pub async fn new(config: HelperConfig) -> Result<Self, HelperError> {
        config.validate()?;
        for dir in [&config.state_dir, &config.export_root] {
            DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(dir)
                .map_err(|error| HelperError::Config(format!("{}: {error}", dir.display())))?;
        }
        sweep_orphans(&config.state_dir);
        let backend = Backend::new(
            &config.backend,
            config.profile,
            &config.state_dir,
            Duration::from_millis(config.boot_timeout_ms),
        )
        .await?;
        #[cfg(feature = "fault-injection")]
        if config.damage_exports > 0 {
            tracing::warn!(exports = config.damage_exports, "fault injection: the first exports will arrive damaged");
        }
        Ok(Self {
            #[cfg(feature = "fault-injection")]
            damage_left: std::sync::atomic::AtomicU32::new(config.damage_exports),
            config,
            backend,
            sessions: Mutex::new(HashMap::new()),
            booting: AtomicUsize::new(0),
            started: Instant::now(),
        })
    }

    /// Changes one byte of `archive` while `damage_exports` has some left.
    #[cfg(feature = "fault-injection")]
    fn damage(&self, archive: &mut [u8], sandbox_id: &str) {
        let Ok(left) = self
            .damage_left
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        else {
            return;
        };
        if let Some(byte) = archive.get_mut(archive.len() / 2) {
            *byte ^= 0xff;
        }
        tracing::warn!(sandbox = %sandbox_id, left = left - 1, "fault injection: damaged an export");
    }

    #[must_use]
    pub const fn config(&self) -> &HelperConfig {
        &self.config
    }

    /// What every sandbox of this helper boots. Host-attributed, like a handle's.
    #[must_use]
    pub fn describe(&self) -> HelperInfo {
        HelperInfo {
            axis_mode: self.config.axis_mode,
            backend: self.backend.name().into(),
            assurance: self.backend.assurance().into(),
            image: self.backend.image(),
        }
    }

    pub async fn create(
        &self,
        caller: u32,
        spec: CreateSpec,
    ) -> Result<SandboxHandle, HelperError> {
        if spec.axis_mode != self.config.axis_mode {
            return Err(HelperError::Rejected("requested AXIS mode differs from helper".into()));
        }
        validate_id("session_id", &spec.session_id)?;
        if let Some(lease) = &spec.lease {
            validate_lease(lease)?;
        }
        let workspace_source = spec
            .workspace_source
            .as_deref()
            .map(|source| self.resolve_workspace(caller, source))
            .transpose()?;
        let _slot = {
            let sessions = self.sessions.lock().await;
            if sessions.len() + self.booting.load(Ordering::SeqCst) >= self.config.max_sessions {
                return Err(HelperError::Rejected(format!(
                    "max_sessions {} reached",
                    self.config.max_sessions
                )));
            }
            self.booting.fetch_add(1, Ordering::SeqCst);
            BootSlot(&self.booting)
        };

        let sandbox_id = format!("sbx-{}", random_hex(8)?);
        let token = random_hex(32)?;
        let dir = self.config.state_dir.join(&sandbox_id);
        DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|error| HelperError::Internal(format!("state dir: {error}")))?;

        let boot_started = Instant::now();
        let launched = self
            .backend
            .launch(&LaunchRequest {
                sandbox_id: &sandbox_id,
                dir: &dir,
                token: &token,
                workspace_source: workspace_source.as_deref().filter(|_| !spec.empty_workspace),
                boot_timeout: Duration::from_millis(self.config.boot_timeout_ms),
                harness_http_unix: self.config.harness_http_unix.as_deref(),
                developer_skills: spec.developer_skills.as_ref(),
            })
            .await;
        let launched = match launched {
            Ok(launched) => launched,
            Err(error) => {
                remove_dir_keep_console(&dir);
                return Err(error);
            }
        };
        if let Some(pid) = launched.process.id() {
            let _ = write_private(&dir.join("pid"), format!("{pid}\n").as_bytes());
        }
        let terminal_port = launched.terminal;
        let harness_relay = launched.harness_relay;
        let mut image = self.backend.image();
        match (spec.developer_skills.is_some(), launched.developer_skills) {
            (false, _) => {}
            (true, Some(Ok(digest))) => image.developer_skills_digest = Some(digest),
            (true, Some(Err(reason))) => {
                tracing::warn!(sandbox = %sandbox_id, %reason, "developer skill set refused: the drive holds GAS's set alone");
                image.developer_skills_refused = Some(reason);
            }
            (true, None) => {
                image.developer_skills_refused =
                    Some("this helper's sandboxes take no developer skill set (backend.developer_skills)".into());
            }
        }
        let mut process = launched.process;
        let mut stream = BufReader::new(launched.stream);
        let remaining = Duration::from_millis(self.config.boot_timeout_ms)
            .saturating_sub(boot_started.elapsed())
            .max(Duration::from_secs(1));
        let hello = match timeout(remaining, read_hello(&mut stream)).await {
            Ok(Ok(hello)) => hello,
            Ok(Err(error)) => {
                abort(&self.backend, &sandbox_id, &mut process, &dir).await;
                return Err(error);
            }
            Err(_) => {
                abort(&self.backend, &sandbox_id, &mut process, &dir).await;
                return Err(HelperError::Unavailable("runner hello timed out".into()));
            }
        };
        if let Err(error) = check_hello(&hello, &token, self.config.axis_mode) {
            abort(&self.backend, &sandbox_id, &mut process, &dir).await;
            return Err(error);
        }
        if self.config.axis_mode != AxisMode::None && self.config.require_enforcement && !hello.enforcement.enforcing() {
            abort(&self.backend, &sandbox_id, &mut process, &dir).await;
            return Err(HelperError::NotEnforcing(format!(
                "AXIS enforcement not proven: {:?}",
                hello.enforcement
            )));
        }
        let boot_ms = millis(boot_started.elapsed());

        // backend/assurance are host-attributed. A guest Hello cannot raise them.
        let handle = SandboxHandle {
            sandbox_id: sandbox_id.clone(),
            axis_mode: spec.axis_mode,
            helper_axis_mode: self.config.axis_mode,
            runner_axis_mode: hello.axis_mode,
            session_id: spec.session_id,
            backend: self.backend.name().into(),
            assurance: self.backend.assurance().into(),
            owner_uid: caller,
            created_at_ms: unix_ms(),
            boot_ms,
            image,
            enforcement: hello.enforcement,
            lease: spec.lease,
            workspace_source: workspace_source.map(|path| path.to_string_lossy().into_owned()),
            receipts: self.config.broker.is_some(),
        };
        let session = Arc::new(Session {
            handle: handle.clone(),
            workspace_path: self.backend.workspace_path(&dir),
            dir,
            channel: Mutex::new(RunnerChannel {
                stream,
                next_request: 1,
                broken: false,
            }),
            process: Mutex::new(process),
            last_used_ms: AtomicU64::new(self.now_ms()),
            ran_exec: AtomicBool::new(false),
            harness_alive: AtomicBool::new(false),
            host_tree: Mutex::new(()),
            terminal: terminal_port.map(|port| Terminal::listen(&token, port)),
            harness_relay: std::sync::Mutex::new(harness_relay),
            service_route: self.backend.service_route(),
            service_proof: crate::service::proof(&token),
            services: std::sync::Mutex::default(),
        });
        self.sessions.lock().await.insert(sandbox_id, session);
        tracing::info!(sandbox = %handle.sandbox_id, session = %handle.session_id, boot_ms, "sandbox ready");
        Ok(handle)
    }

    fn check_mode(&self, handle: &SandboxHandle, requested: AxisMode) -> Result<(), HelperError> {
        if [self.config.axis_mode, handle.axis_mode, handle.helper_axis_mode, handle.runner_axis_mode]
            .iter().any(|&mode| mode != requested)
            || (requested != AxisMode::PerCall && (handle.backend != "firecracker" || handle.assurance != "high"
                || !handle.receipts || self.config.broker.is_none()))
        {
            return Err(HelperError::Rejected("AXIS mode or sandbox assurance mismatch".into()));
        }
        Ok(())
    }

    pub async fn release_lease(
        &self, caller: u32, sandbox_id: &str, lease_id: &str, axis_mode: AxisMode,
    ) -> Result<(), HelperError> {
        let session = self.owned(caller, sandbox_id).await?;
        self.check_mode(&session.handle, axis_mode)?;
        validate_id("lease_id", lease_id)?;
        self.on_the_runner(
            &session,
            |request_id| RunnerRequest::ReleaseLease {
                version: RUNNER_PROTOCOL_VERSION, request_id, lease_id: lease_id.into(), axis_mode,
            },
            RESPONSE_GRACE,
            |response| match response {
                RunnerResponse::LeaseReleased { version: RUNNER_PROTOCOL_VERSION, lease_id: got, axis_mode: mode, .. }
                    if got == lease_id && mode == axis_mode => Some(()),
                _ => None,
            },
        ).await
    }

    pub async fn exec(&self, caller: u32, spec: ExecSpec) -> Result<ExecResult, HelperError> {
        self.exec_until(caller, spec, std::future::pending()).await
    }

    /// `exec`, which `cancelled` ends early: a call still waiting for the
    /// runner never runs; a running one is killed and answers as timed out.
    pub async fn exec_until(
        &self,
        caller: u32,
        spec: ExecSpec,
        cancelled: impl std::future::Future<Output = ()>,
    ) -> Result<ExecResult, HelperError> {
        let session = self.owned(caller, &spec.sandbox_id).await?;
        self.check_mode(&session.handle, spec.axis_mode)?;
        validate_id("lease_id", &spec.lease_id)?;
        if spec.axis_mode != AxisMode::PerCall && spec.limits.is_none() {
            return Err(HelperError::Rejected("experimental AXIS mode requires lease limits".into()));
        }
        if spec.timeout_ms == 0 || spec.timeout_ms > self.config.max_timeout_ms {
            return Err(HelperError::InvalidRequest(format!(
                "timeout_ms must be 1..={}",
                self.config.max_timeout_ms
            )));
        }
        let cwd = guest_cwd(&session.workspace_path, spec.cwd.as_deref())?;
        let digest = spec.policy.as_deref().map(policy_digest);
        let started = Instant::now();
        // Redeem immediately before dispatch, not before waiting behind another call.
        tokio::pin!(cancelled);
        let mut channel = tokio::select! {
            channel = session.channel.lock() => channel,
            () = &mut cancelled => return Err(HelperError::Rejected("exec cancelled before it ran".into())),
        };
        if let Some(broker) = &self.config.broker {
            if receipt_lease(spec.cwd.as_deref())? != spec.lease_id {
                return Err(HelperError::Rejected("lease_id differs from lease directory".into()));
            }
            let receipt = spec
                .receipt
                .as_deref()
                .filter(|id| !id.trim().is_empty())
                .ok_or_else(|| HelperError::Rejected("exec without a broker receipt".into()))?;
            let policy_sha256 = digest.as_deref().ok_or_else(|| {
                HelperError::Rejected("a receipted exec carries the policy it runs under".into())
            })?;
            let redeem = Redeem {
                command_id: receipt,
                session: &session.handle.session_id,
                lease_id: &spec.lease_id,
                policy_sha256,
                argv_sha256: &exec_digest(&spec.argv),
            };
            crate::broker::redeem(broker, &redeem).await?;
        }
        session.last_used_ms.store(self.now_ms(), Ordering::Relaxed);
        let request_id = next_request_id(&mut channel);
        let request = RunnerRequest::Exec {
            version: RUNNER_PROTOCOL_VERSION,
            request_id: request_id.clone(),
            axis_mode: spec.axis_mode,
            lease_id: spec.lease_id.clone(),
            argv: spec.argv,
            cwd,
            env: spec.env,
            timeout_ms: spec.timeout_ms,
            policy: spec.policy,
            limits: spec.limits,
            stable_path: spec.stable_path,
        };
        let deadline = Duration::from_millis(spec.timeout_ms) + RESPONSE_GRACE;
        let cancel = RunnerRequest::Cancel {
            version: RUNNER_PROTOCOL_VERSION,
            request_id: next_request_id(&mut channel),
            cancels: request_id.clone(),
        };
        let cancel = async move {
            cancelled.await;
            cancel
        };
        let response = match round_trip_until(&mut channel, &request, deadline, cancel).await {
            Ok(response) => response,
            Err(error) => return Err(self.channel_failed(&session, channel, error).await),
        };
        drop(channel);
        session.last_used_ms.store(self.now_ms(), Ordering::Relaxed);
        session.ran_exec.store(true, Ordering::Relaxed);
        let duration_ms = millis(started.elapsed());
        match response {
            RunnerResponse::Executed {
                version: RUNNER_PROTOCOL_VERSION,
                request_id: got,
                execution,
                timed_out,
                exit_code,
                stdout,
                stderr,
                degraded,
                ..
            } if got == request_id && execution.axis_mode == spec.axis_mode && execution.lease_id == spec.lease_id
                && digest.is_none_or(|expected| expected == execution.policy_digest)
                && execution.axis_starts == u32::from(execution.axis_invoked)
                && match spec.axis_mode {
                    AxisMode::None => !execution.axis_invoked && !execution.axis_enforced && degraded.is_empty(),
                    AxisMode::PerLease => execution.axis_enforced && degraded.is_empty(),
                    AxisMode::PerCall => execution.axis_invoked
                        && execution.axis_enforced == (session.handle.enforcement.enforcing() && degraded.is_empty()),
                } => Ok(ExecResult {
                execution,
                exit_code,
                stdout,
                stderr,
                timed_out,
                degraded,
                duration_ms,
                reported_by: "sandbox".into(),
            }),
            RunnerResponse::Error {
                version: RUNNER_PROTOCOL_VERSION,
                request_id: got,
                error,
            } if got == request_id => Err(exec_refusal(error.kind, error.message)),
            _ => Err(self
                .poison(&session, "runner execution identity or mode mismatch".into())
                .await),
        }
    }

    pub async fn start_harness(
        &self,
        caller: u32,
        spec: HarnessSpec,
    ) -> Result<HarnessResult, HelperError> {
        let session = self.owned(caller, &spec.sandbox_id).await?;
        if spec.wait {
            if spec.timeout_ms == 0 || spec.timeout_ms > self.config.max_timeout_ms {
                return Err(HelperError::InvalidRequest(format!(
                    "timeout_ms must be 1..={} when wait=true",
                    self.config.max_timeout_ms
                )));
            }
        } else if spec.timeout_ms != 0 {
            return Err(HelperError::InvalidRequest(
                "detached start_harness must not set timeout_ms".into(),
            ));
        }
        if spec.argv.is_empty() {
            return Err(HelperError::InvalidRequest("harness argv is empty".into()));
        }
        let terminal = match spec.tty {
            Some(size) => Some(terminal_for(&session, spec.wait, size)?),
            None => None,
        };
        let cwd = guest_harness_cwd(spec.cwd.as_deref(), spec.view)?;
        if let Some(broker) = &self.config.broker {
            let receipt = spec.receipt.as_deref().ok_or_else(|| {
                HelperError::Rejected("start_harness without a broker receipt".into())
            })?;
            let digest = harness_digest(
                &spec.argv,
                &spec.env,
                spec.cwd.as_deref(),
                spec.mcp_json.as_deref(),
                spec.tty.is_some(),
                spec.claude_json.as_deref(),
                spec.view,
            );
            let redeem = RedeemHarness {
                command_id: receipt,
                session: &session.handle.session_id,
                harness_sha256: &digest,
            };
            crate::broker::redeem_harness(broker, &redeem).await?;
        }
        let mut channel = session.channel.lock().await;
        session.last_used_ms.store(self.now_ms(), Ordering::Relaxed);
        let request_id = next_request_id(&mut channel);
        if let Some(terminal) = &terminal {
            terminal.expect(&request_id)?;
        }
        let request = RunnerRequest::StartHarness {
            version: RUNNER_PROTOCOL_VERSION,
            request_id: request_id.clone(),
            argv: spec.argv,
            cwd,
            env: spec.env,
            wait: spec.wait,
            timeout_ms: spec.timeout_ms,
            mcp_json: spec.mcp_json,
            claude_json: spec.claude_json,
            tty: spec.tty,
            view: spec.view,
        };
        let deadline = if spec.wait {
            Duration::from_millis(spec.timeout_ms) + RESPONSE_GRACE
        } else {
            Duration::from_secs(15)
        };
        let response = match round_trip(&mut channel, &request, deadline).await {
            Ok(response) => response,
            Err(error) => {
                if let Some(terminal) = &terminal {
                    terminal.cancel(&request_id);
                }
                return Err(self.channel_failed(&session, channel, error).await);
            }
        };
        drop(channel);
        session.last_used_ms.store(self.now_ms(), Ordering::Relaxed);
        let started = self.harness_started(&session, &request_id, response).await;
        if let Some(terminal) = &terminal {
            match &started {
                Ok(result) => terminal.started(result.pid),
                Err(_) => terminal.cancel(&request_id),
            }
        }
        started
    }

    /// Makes the view hold what the lease directory `lease` holds.
    pub async fn view_fill(&self, caller: u32, sandbox_id: &str, lease: &str) -> Result<ViewFillReport, HelperError> {
        validate_id("lease", lease)?;
        let session = self.owned(caller, sandbox_id).await?;
        let request = |request_id| RunnerRequest::ViewFill {
            version: RUNNER_PROTOCOL_VERSION,
            request_id,
            lease: lease.to_owned(),
        };
        self.on_the_view(&session, request, |response| match response {
            RunnerResponse::ViewFilled { fill, .. } => Some(fill),
            _ => None,
        })
        .await
    }

    /// Copies into the view what a tool call changed in the lease directory
    /// `lease`.
    pub async fn view_copy_back(&self, caller: u32, sandbox_id: &str, lease: &str) -> Result<ViewCopyReport, HelperError> {
        validate_id("lease", lease)?;
        let session = self.owned(caller, sandbox_id).await?;
        let request = |request_id| RunnerRequest::ViewCopyBack {
            version: RUNNER_PROTOCOL_VERSION,
            request_id,
            lease: lease.to_owned(),
        };
        self.on_the_view(&session, request, |response| match response {
            RunnerResponse::ViewCopiedBack { copy, .. } => Some(copy),
            _ => None,
        })
        .await
    }

    /// The bytes a commit is checked against, for paths scan `scan_id` saw.
    pub async fn view_read(
        &self,
        caller: u32,
        sandbox_id: &str,
        lease: &str,
        scan_id: u64,
        paths: Vec<String>,
    ) -> Result<Vec<sandbox_protocol::ViewBytes>, HelperError> {
        validate_id("lease", lease)?;
        let session = self.owned(caller, sandbox_id).await?;
        let request = |request_id| RunnerRequest::ViewRead {
            version: RUNNER_PROTOCOL_VERSION,
            request_id,
            lease: lease.to_owned(),
            scan_id,
            paths,
        };
        self.on_the_view(&session, request, |response| match response {
            RunnerResponse::ViewBytesRead { files, .. } => Some(files),
            _ => None,
        })
        .await
    }

    /// Applies to the lease directory `lease` what scan `scan_id` saw.
    #[allow(clippy::too_many_arguments)]
    pub async fn view_apply(
        &self,
        caller: u32,
        sandbox_id: &str,
        lease: &str,
        scan_id: u64,
        entries: Vec<sandbox_protocol::ViewApplyEntry>,
        baseline: Vec<String>,
        reset: Vec<String>,
        policy: String,
    ) -> Result<sandbox_protocol::ViewApplyReport, HelperError> {
        validate_id("lease", lease)?;
        let session = self.owned(caller, sandbox_id).await?;
        let request = |request_id| RunnerRequest::ViewApply {
            version: RUNNER_PROTOCOL_VERSION,
            request_id,
            lease: lease.to_owned(),
            scan_id,
            entries,
            baseline,
            reset,
            policy,
        };
        self.on_the_view(&session, request, |response| match response {
            RunnerResponse::ViewApplied { apply, .. } => Some(apply),
            _ => None,
        })
        .await
    }

    /// Hashes the view against its last fill.
    pub async fn view_scan(&self, caller: u32, sandbox_id: &str) -> Result<ViewScanReport, HelperError> {
        let session = self.owned(caller, sandbox_id).await?;
        let request = |request_id| RunnerRequest::ViewScan { version: RUNNER_PROTOCOL_VERSION, request_id };
        self.on_the_view(&session, request, |response| match response {
            RunnerResponse::ViewScanned { scan, .. } => Some(scan),
            _ => None,
        })
        .await
    }

    /// One view operation: the runner's report, picked out by `answer`, or
    /// its refusal. Any other answer is a protocol violation.
    async fn on_the_view<T>(
        &self,
        session: &Arc<Session>,
        request: impl FnOnce(String) -> RunnerRequest,
        answer: impl FnOnce(RunnerResponse) -> Option<T>,
    ) -> Result<T, HelperError> {
        self.check_mode(&session.handle, AxisMode::PerCall)?;
        let deadline = Duration::from_millis(self.config.max_timeout_ms) + RESPONSE_GRACE;
        self.on_the_runner(session, request, deadline, answer).await
    }

    /// Attaches the caller to the terminal of the harness in `sandbox_id`,
    /// or, without one, in the caller's only sandbox with such a harness.
    pub(crate) async fn attach_terminal(
        &self,
        caller: u32,
        sandbox_id: Option<&str>,
        size: TtySize,
    ) -> Result<(String, Attach), HelperError> {
        if !size.is_valid() {
            return Err(HelperError::InvalidRequest(format!(
                "a terminal has 1..={MAX_TTY_SIDE} rows and columns"
            )));
        }
        let session = if let Some(id) = sandbox_id {
            self.owned(caller, id).await?
        } else {
            let mut mine: Vec<Arc<Session>> = self
                .sessions
                .lock()
                .await
                .values()
                .filter(|s| s.handle.owner_uid == caller && s.terminal.as_ref().is_some_and(|t| t.in_use()))
                .cloned()
                .collect();
            match mine.len() {
                1 => mine.remove(0),
                0 => {
                    return Err(HelperError::NotFound(
                        "no sandbox of yours has a harness on a terminal".into(),
                    ))
                }
                n => {
                    return Err(HelperError::InvalidRequest(format!(
                        "{n} of your sandboxes have a harness on a terminal; name one"
                    )))
                }
            }
        };
        let terminal = session.terminal.clone().ok_or_else(|| {
            HelperError::Rejected(format!("the {} backend has no terminal", session.handle.backend))
        })?;
        let attach = terminal.attach(size).await?;
        session.last_used_ms.store(self.now_ms(), Ordering::Relaxed);
        Ok((session.handle.sandbox_id.clone(), attach))
    }

    /// Starts a service in the caller's sandbox, once the broker redeemed
    /// its receipt (with a broker), and returns when its socket is there.
    pub async fn start_service(&self, caller: u32, spec: ServiceSpec) -> Result<ServiceReport, HelperError> {
        let session = self.owned(caller, &spec.sandbox_id).await?;
        self.check_mode(&session.handle, AxisMode::PerCall)?;
        service_route(&session)?;
        if !sandbox_protocol::valid_service_id(&spec.service_id) {
            return Err(HelperError::InvalidRequest(format!("invalid service id {:?}", spec.service_id)));
        }
        validate_id("lease", &spec.lease)?;
        if spec.argv.is_empty() || spec.policy.trim().is_empty() {
            return Err(HelperError::InvalidRequest("a service needs its argv and the policy it runs under".into()));
        }
        if spec.ready_ms == 0 || spec.ready_ms > MAX_SERVICE_READY_MS {
            return Err(HelperError::InvalidRequest(format!("ready_ms must be 1..={MAX_SERVICE_READY_MS}")));
        }
        if let Some(broker) = &self.config.broker {
            let receipt = spec
                .receipt
                .as_deref()
                .ok_or_else(|| HelperError::Rejected("start_service without a broker receipt".into()))?;
            let redeem = RedeemService {
                command_id: receipt,
                session: &session.handle.session_id,
                lease_id: &spec.lease,
                policy_sha256: &policy_digest(&spec.policy),
                service_sha256: &service_digest(&spec.service_id, &spec.argv, &spec.env),
            };
            crate::broker::redeem_service(broker, &redeem).await?;
        }
        let deadline = Duration::from_millis(spec.ready_ms) + RESPONSE_GRACE;
        let service_id = spec.service_id.clone();
        let request = |request_id| RunnerRequest::StartService {
            version: RUNNER_PROTOCOL_VERSION,
            request_id,
            service_id: spec.service_id,
            lease: spec.lease,
            argv: spec.argv,
            env: spec.env,
            policy: spec.policy,
            limits: spec.limits,
            ready_ms: spec.ready_ms,
        };
        let started = self
            .on_the_runner(&session, request, deadline, |response| match response {
                RunnerResponse::ServiceStarted { service, .. } => Some(service),
                _ => None,
            })
            .await?;
        session.services().insert(service_id);
        Ok(started)
    }

    /// Stops a service in the caller's sandbox. It is forgotten whatever the
    /// runner answers, so a service that is gone never keeps the VM alive.
    pub async fn stop_service(&self, caller: u32, sandbox_id: &str, service_id: &str) -> Result<ServiceReport, HelperError> {
        let session = self.owned(caller, sandbox_id).await?;
        service_route(&session)?;
        if !sandbox_protocol::valid_service_id(service_id) {
            return Err(HelperError::InvalidRequest(format!("invalid service id {service_id:?}")));
        }
        let request = |request_id| RunnerRequest::StopService {
            version: RUNNER_PROTOCOL_VERSION,
            request_id,
            service_id: service_id.to_owned(),
        };
        let stopped = self
            .on_the_runner(&session, request, Duration::from_secs(15), |response| match response {
                RunnerResponse::ServiceStopped { service, .. } => Some(service),
                _ => None,
            })
            .await;
        session.services().remove(service_id);
        stopped
    }

    /// One connection to a service the caller started in its sandbox: the
    /// stream is the service's from its next byte.
    pub(crate) async fn connect_service(
        &self,
        caller: u32,
        sandbox_id: &str,
        service_id: &str,
    ) -> Result<BufReader<UnixStream>, HelperError> {
        let session = self.owned(caller, sandbox_id).await?;
        let route = service_route(&session)?;
        if !session.services().contains(service_id) {
            return Err(HelperError::NotFound(format!("no service {service_id:?} was started in {sandbox_id}")));
        }
        session.last_used_ms.store(self.now_ms(), Ordering::Relaxed);
        crate::service::connect(route, &session.dir, &session.service_proof, service_id).await
    }

    /// One runner operation: its report, picked out by `answer`, or its
    /// refusal. Any other answer is a protocol violation.
    async fn on_the_runner<T>(
        &self,
        session: &Arc<Session>,
        request: impl FnOnce(String) -> RunnerRequest,
        deadline: Duration,
        answer: impl FnOnce(RunnerResponse) -> Option<T>,
    ) -> Result<T, HelperError> {
        let mut channel = session.channel.lock().await;
        session.last_used_ms.store(self.now_ms(), Ordering::Relaxed);
        let request_id = next_request_id(&mut channel);
        let response = match round_trip(&mut channel, &request(request_id.clone()), deadline).await {
            Ok(response) => response,
            Err(error) => return Err(self.channel_failed(session, channel, error).await),
        };
        drop(channel);
        session.last_used_ms.store(self.now_ms(), Ordering::Relaxed);
        if response.request_id() != request_id {
            return Err(self.poison(session, format!("unexpected runner response {response:?}")).await);
        }
        if let RunnerResponse::Error { error, .. } = response {
            return Err(exec_refusal(error.kind, error.message));
        }
        let unexpected = format!("unexpected runner response: {response:?}");
        match answer(response) {
            Some(report) => Ok(report),
            None => Err(self.poison(session, unexpected).await),
        }
    }

    async fn harness_started(
        &self,
        session: &Arc<Session>,
        request_id: &str,
        response: RunnerResponse,
    ) -> Result<HarnessResult, HelperError> {
        match response {
            RunnerResponse::HarnessStarted {
                request_id: got,
                pid,
                uid,
                waited,
                exit_code,
                stdout,
                stderr,
                ..
            } if got == request_id => {
                if !waited {
                    session.harness_alive.store(true, Ordering::Relaxed);
                }
                Ok(HarnessResult {
                    pid,
                    uid,
                    waited,
                    exit_code,
                    stdout,
                    stderr,
                })
            }
            RunnerResponse::Error {
                request_id: got,
                error,
                ..
            } if got == request_id => match error.kind {
                sandbox_protocol::RunnerErrorKind::InvalidRequest => {
                    Err(HelperError::InvalidRequest(error.message))
                }
                sandbox_protocol::RunnerErrorKind::SpawnFailed
                | sandbox_protocol::RunnerErrorKind::Rejected => {
                    Err(HelperError::Rejected(error.message))
                }
                sandbox_protocol::RunnerErrorKind::TimedOut => Ok(HarnessResult {
                    pid: 0,
                    uid: GUEST_HARNESS_UID,
                    waited: true,
                    exit_code: Some(-1),
                    stdout: String::new(),
                    stderr: error.message,
                }),
                _ => Err(HelperError::Unavailable(error.message)),
            },
            other => Err(self
                .poison(session, format!("unexpected harness response {other:?}"))
                .await),
        }
    }

    pub async fn export(&self, caller: u32, sandbox_id: &str) -> Result<ExportResult, HelperError> {
        let session = self.owned(caller, sandbox_id).await?;
        self.export_session(&session, true).await
    }

    /// Copies the workspace to a fresh directory under `export_root`. With
    /// `poison` false a broken runner channel leaves the sandbox as it is.
    async fn export_session(
        &self,
        session: &Arc<Session>,
        poison: bool,
    ) -> Result<ExportResult, HelperError> {
        let archive = match self.fetch_archive(session, None, poison).await.and_then(Fetched::checked) {
            Err(error) if is_corrupt(&error) => {
                self.drain_stale(session).await;
                return Err(error);
            }
            other => other?,
        };
        let dest = fresh_export_dir(
            &self.config.export_root,
            &session.handle.session_id,
            &session.handle.sandbox_id,
        )
        .map_err(|error| HelperError::Internal(format!("export dir: {error}")))?;
        let result = tokio::task::spawn_blocking(move || extract_untrusted(&archive, &dest))
            .await
            .map_err(|error| HelperError::Internal(error.to_string()))?
            .map_err(|error| HelperError::Internal(format!("extract: {error}")));
        if result.as_ref().is_err_and(is_corrupt) {
            self.drain_stale(session).await;
        }
        result
    }

    /// Replaces the workspace source, or `path` below it, with the same
    /// directory of the sandbox workspace (see `ControlOperation::SyncBack`).
    pub async fn sync_back(
        &self,
        caller: u32,
        sandbox_id: &str,
        keep: Vec<String>,
        path: Option<String>,
    ) -> Result<ExportResult, HelperError> {
        let session = self.owned(caller, sandbox_id).await?;
        let mut target = workspace_source(&session)?;
        for name in &keep {
            validate_top_level(name)?;
        }
        let relative = path
            .as_deref()
            .map(|path| sandbox_relative("sync_back", path))
            .transpose()?;
        if let Some(relative) = &relative {
            target = real_dir_below(&target, relative)?;
        }
        let _host_tree = session.host_tree.lock().await;
        let path = relative.map(|r| r.to_string_lossy().into_owned());
        // A corrupt transfer fails before the host tree is touched, and tools
        // are stopped, so a fresh export is safe.
        let (mut export, retries) = self
            .re_exporting(&session, sandbox_id, path, "sync_back", |archive| {
                let (target, keep) = (target.clone(), keep.clone());
                async move {
                    tokio::task::spawn_blocking(move || swap_in_archive(&archive, &target, &keep))
                        .await
                        .map_err(|error| HelperError::Internal(error.to_string()))?
                }
            })
            .await?;
        export.retries = retries;
        Ok(export)
    }

    /// Copies `<workspace_source>/<path>` into the sandbox (see
    /// `ControlOperation::Import`).
    pub async fn import(
        &self,
        caller: u32,
        sandbox_id: &str,
        path: &str,
    ) -> Result<ImportResult, HelperError> {
        let session = self.owned(caller, sandbox_id).await?;
        let relative = sandbox_relative("import", path)?;
        let source = workspace_source(&session)?.join(&relative);
        let limit = self.config.max_export_bytes;
        let _host_tree = session.host_tree.lock().await;
        let started = Instant::now();
        let (archive, result) = tokio::task::spawn_blocking(move || pack_tree(&source, limit))
            .await
            .map_err(|error| HelperError::Internal(error.to_string()))??;
        self.send_import(&session, sandbox_id, &relative, &archive, started)
            .await?;
        Ok(result)
    }

    /// `import` from a tar the caller packed from its own tree (see
    /// `ControlOperation::ImportArchive`). Returns the bytes forwarded.
    pub async fn import_archive(
        &self,
        caller: u32,
        sandbox_id: &str,
        dest: &str,
        archive: &[u8],
    ) -> Result<u64, HelperError> {
        let session = self.owned(caller, sandbox_id).await?;
        let relative = sandbox_relative("import", dest)?;
        self.send_import(&session, sandbox_id, &relative, archive, Instant::now())
            .await?;
        Ok(archive.len() as u64)
    }

    /// The sandbox's `path` directory as a tar, for a caller that syncs it
    /// back into its own tree (see `ControlOperation::FetchArchive`), and the
    /// exports before it that arrived corrupt.
    pub async fn fetch_path(
        &self,
        caller: u32,
        sandbox_id: &str,
        path: &str,
    ) -> Result<(Vec<u8>, Vec<ExportRetry>), HelperError> {
        let session = self.owned(caller, sandbox_id).await?;
        let relative = sandbox_relative("sync_back", path)?;
        let path = Some(relative.to_string_lossy().into_owned());
        // The caller extracts this itself, so the corrupt transfer sync_back
        // retries is caught here, before it leaves the helper.
        self.re_exporting(&session, sandbox_id, path, "fetch_archive", |archive| async move {
            tokio::task::spawn_blocking(move || {
                check_archive(&archive)
                    .map(|()| archive)
                    .map_err(|error| HelperError::Internal(format!("extract: {error}")))
            })
            .await
            .map_err(|error| HelperError::Internal(error.to_string()))?
        })
        .await
    }

    /// Exports `path` and hands the archive to `apply`; an export that arrived
    /// corrupt or does not extract is asked for again, up to
    /// `SYNC_BACK_ATTEMPTS` in all. Its tail is drained each time, the last
    /// too, or the next request reads it. Returns what `apply` made of the
    /// export that held, and the ones before it.
    async fn re_exporting<T, F, Fut>(
        &self,
        session: &Arc<Session>,
        sandbox_id: &str,
        path: Option<String>,
        op: &str,
        mut apply: F,
    ) -> Result<(T, Vec<ExportRetry>), HelperError>
    where
        F: FnMut(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<T, HelperError>>,
    {
        let mut retries = Vec::new();
        loop {
            let (digests, result) = match self.fetch_archive(session, path.clone(), true).await {
                Ok(fetched) => {
                    let digests = (fetched.runner_sha256.clone(), fetched.received_sha256.clone());
                    let result = match fetched.checked() {
                        Ok(archive) => apply(archive).await,
                        Err(error) => Err(error),
                    };
                    (digests, result)
                }
                Err(error) => return Err(error),
            };
            match result {
                Err(error) if is_corrupt(&error) => {
                    let stale = self.drain_stale(session).await;
                    let attempt = retries.len() + 1;
                    if attempt >= SYNC_BACK_ATTEMPTS as usize {
                        tracing::warn!(sandbox = %sandbox_id, attempt, stale, %error, "{op} archive did not extract; giving up");
                        return Err(error);
                    }
                    tracing::warn!(sandbox = %sandbox_id, attempt, stale, %error, "{op} archive did not extract; re-exporting");
                    let (runner_sha256, received_sha256) = digests;
                    retries.push(ExportRetry {
                        runner_sha256,
                        received_sha256,
                        error: error.to_string(),
                    });
                }
                other => return other.map(|value| (value, retries)),
            }
        }
    }

    /// `started`: when this import began, so its log splits packing from sending.
    async fn send_import(
        &self,
        session: &Arc<Session>,
        sandbox_id: &str,
        relative: &Path,
        archive: &[u8],
        started: Instant,
    ) -> Result<(), HelperError> {
        let mut channel = session.channel.lock().await;
        let request_id = next_request_id(&mut channel);
        let request = RunnerRequest::Import {
            version: RUNNER_PROTOCOL_VERSION,
            request_id: request_id.clone(),
            dest: relative.to_string_lossy().into_owned(),
            bytes: archive.len() as u64,
        };
        let deadline = Duration::from_secs(300);
        if channel.broken {
            return Err(HelperError::Unavailable("runner channel is broken".into()));
        }
        let packed = started.elapsed();
        let mut written = packed;
        let sent = timeout(deadline, async {
            write_json_line(&mut channel.stream, &request).await?;
            channel.stream.get_mut().write_all(archive).await?;
            written = started.elapsed();
            read_json_line(&mut channel.stream, MAX_RUNNER_FRAME).await
        })
        .await;
        tracing::debug!(
            sandbox = %sandbox_id,
            bytes = archive.len(),
            pack_ms = packed.as_millis(),
            send_ms = written.saturating_sub(packed).as_millis(),
            reply_ms = started.elapsed().saturating_sub(written).as_millis(),
            "import"
        );
        let Ok(Ok(line)) = sent else {
            channel.broken = true;
            let error = HelperError::Unavailable("import stream failed".into());
            return Err(self.channel_failed(session, channel, error).await);
        };
        let response = match serde_json::from_slice::<RunnerResponse>(reply_line(&line)) {
            Ok(response) => response,
            Err(error) => {
                channel.broken = true;
                let error = HelperError::Unavailable(format!("runner response: {error}"));
                return Err(self.channel_failed(session, channel, error).await);
            }
        };
        drop(channel);
        session.last_used_ms.store(self.now_ms(), Ordering::Relaxed);
        match response {
            RunnerResponse::Imported {
                request_id: got, ..
            } if got == request_id => Ok(()),
            RunnerResponse::Error { error, .. } => Err(HelperError::Unavailable(error.message)),
            other => Err(self
                .poison(session, format!("unexpected import response {other:?}"))
                .await),
        }
    }

    /// Discards bytes left on the runner channel after a corrupt export. The
    /// runner is idle between requests, so anything still arriving is the tail
    /// of that export; returns how many bytes were dropped.
    async fn drain_stale(&self, session: &Arc<Session>) -> usize {
        let mut channel = session.channel.lock().await;
        let mut buf = vec![0_u8; 64 * 1024];
        let mut dropped = 0;
        while let Ok(Ok(read)) = timeout(STALE_DRAIN_IDLE, channel.stream.read(&mut buf)).await {
            if read == 0 {
                break;
            }
            dropped += read;
        }
        dropped
    }

    async fn fetch_archive(
        &self,
        session: &Arc<Session>,
        path: Option<String>,
        poison: bool,
    ) -> Result<Fetched, HelperError> {
        let mut channel = session.channel.lock().await;
        let request_id = next_request_id(&mut channel);
        let request = RunnerRequest::Export {
            version: RUNNER_PROTOCOL_VERSION,
            request_id: request_id.clone(),
            max_bytes: self.config.max_export_bytes,
            path,
        };
        let deadline = Duration::from_secs(300);
        let header = match round_trip(&mut channel, &request, deadline).await {
            Ok(header) => header,
            Err(error) if !poison => return Err(error),
            Err(error) => return Err(self.channel_failed(session, channel, error).await),
        };
        let (bytes, sha256) = match header {
            RunnerResponse::ExportReady {
                request_id: got,
                bytes,
                sha256,
                ..
            } if got == request_id && bytes <= self.config.max_export_bytes => (bytes, sha256),
            RunnerResponse::Error { error, .. } => {
                return Err(match error.kind {
                    sandbox_protocol::RunnerErrorKind::Rejected
                    | sandbox_protocol::RunnerErrorKind::OutputTooLarge => {
                        HelperError::Rejected(error.message)
                    }
                    sandbox_protocol::RunnerErrorKind::InvalidRequest => {
                        HelperError::InvalidRequest(error.message)
                    }
                    _ => HelperError::Unavailable(error.message),
                });
            }
            other if !poison => {
                channel.broken = true;
                return Err(HelperError::Unavailable(format!(
                    "bad export header {other:?}"
                )));
            }
            other => {
                drop(channel);
                return Err(self
                    .poison(session, format!("bad export header {other:?}"))
                    .await);
            }
        };
        let mut archive = vec![
            0_u8;
            usize::try_from(bytes)
                .map_err(|_| HelperError::Internal("export too large".into()))?
        ];
        let read = timeout(deadline, channel.stream.read_exact(&mut archive)).await;
        if !matches!(read, Ok(Ok(_))) {
            channel.broken = true;
            let error = HelperError::Unavailable("export stream failed".into());
            if !poison {
                return Err(error);
            }
            return Err(self.channel_failed(session, channel, error).await);
        }
        drop(channel);
        session.last_used_ms.store(self.now_ms(), Ordering::Relaxed);
        #[cfg(feature = "fault-injection")]
        self.damage(&mut archive, &session.handle.sandbox_id);
        tokio::task::spawn_blocking(move || {
            let received_sha256 = sha256_hex(&archive);
            Fetched {
                archive,
                runner_sha256: sha256,
                received_sha256,
            }
        })
        .await
        .map_err(|error| HelperError::Internal(error.to_string()))
    }

    pub async fn destroy(&self, caller: u32, sandbox_id: &str) -> Result<(), HelperError> {
        let session = self.owned(caller, sandbox_id).await?;
        self.sessions.lock().await.remove(sandbox_id);
        teardown(&self.backend, &session).await;
        tracing::info!(sandbox = %sandbox_id, "sandbox destroyed");
        Ok(())
    }

    pub async fn list(&self, caller: u32) -> Vec<SandboxHandle> {
        self.sessions
            .lock()
            .await
            .values()
            .filter(|session| session.handle.owner_uid == caller)
            .map(|session| session.handle.clone())
            .collect()
    }

    /// Destroys sandboxes idle longer than `idle_timeout_ms`, so a crashed
    /// connector cannot leave VMs running forever. Its connector syncs a
    /// sandbox back and destroys it before then; one it did not, that ran a
    /// command, is first exported to a fresh directory under `export_root`,
    /// never into its workspace source, where a stale copy could replace newer
    /// work. A sandbox that cannot be exported is kept, and that is logged at
    /// every tick until its owner destroys it.
    pub async fn reap_idle(&self) {
        if self.config.idle_timeout_ms == 0 {
            return;
        }
        let now = self.now_ms();
        let idle: Vec<Arc<Session>> = {
            let mut sessions = self.sessions.lock().await;
            let expired: Vec<String> = sessions
                .iter()
                .filter(|(_, session)| {
                    now.saturating_sub(session.last_used_ms.load(Ordering::Relaxed))
                        > self.config.idle_timeout_ms
                        && !session.harness_alive.load(Ordering::Relaxed)
                        && session.services().is_empty()
                        && session.channel.try_lock().is_ok()
                })
                .map(|(id, _)| id.clone())
                .collect();
            expired
                .iter()
                .filter_map(|id| sessions.remove(id))
                .collect()
        };
        for session in idle {
            if session.ran_exec.load(Ordering::Relaxed) {
                match self.export_session(&session, false).await {
                    Ok(export) => tracing::warn!(
                        sandbox = %session.handle.sandbox_id,
                        path = %export.path,
                        files = export.files,
                        "idle sandbox was not closed by its connector; workspace exported before reaping"
                    ),
                    Err(error) => {
                        tracing::error!(
                            sandbox = %session.handle.sandbox_id,
                            %error,
                            "idle sandbox kept: its workspace could not be exported"
                        );
                        let id = session.handle.sandbox_id.clone();
                        self.sessions.lock().await.insert(id, session);
                        continue;
                    }
                }
            }
            tracing::info!(sandbox = %session.handle.sandbox_id, "reaping idle sandbox");
            teardown(&self.backend, &session).await;
        }
    }

    pub async fn shutdown_all(&self) {
        let sessions: Vec<Arc<Session>> =
            self.sessions.lock().await.drain().map(|(_, s)| s).collect();
        for session in sessions {
            teardown(&self.backend, &session).await;
        }
    }

    async fn owned(&self, caller: u32, sandbox_id: &str) -> Result<Arc<Session>, HelperError> {
        self.sessions
            .lock()
            .await
            .get(sandbox_id)
            .filter(|session| session.handle.owner_uid == caller)
            .cloned()
            .ok_or_else(|| HelperError::NotFound(format!("sandbox {sandbox_id:?}")))
    }

    /// A runner channel that broke (timeout, I/O, a malformed reply) cannot be used
    /// again: destroy the sandbox now instead of at the idle reap.
    async fn channel_failed(
        &self,
        session: &Arc<Session>,
        channel: tokio::sync::MutexGuard<'_, RunnerChannel>,
        error: HelperError,
    ) -> HelperError {
        let broken = channel.broken;
        drop(channel);
        if broken {
            self.poison(session, error.to_string()).await
        } else {
            error
        }
    }

    async fn poison(&self, session: &Arc<Session>, message: String) -> HelperError {
        tracing::warn!(sandbox = %session.handle.sandbox_id, %message, "runner protocol violation; destroying");
        self.sessions
            .lock()
            .await
            .remove(&session.handle.sandbox_id);
        teardown(&self.backend, session).await;
        HelperError::Unavailable(message)
    }

    fn resolve_workspace(&self, caller: u32, source: &str) -> Result<PathBuf, HelperError> {
        let canonical = fs::canonicalize(source)
            .map_err(|error| HelperError::InvalidRequest(format!("workspace_source: {error}")))?;
        let allowed = self
            .config
            .workspace_roots
            .iter()
            .any(|root| fs::canonicalize(root).is_ok_and(|root| canonical.starts_with(root)));
        if !allowed {
            return Err(HelperError::Rejected(
                "workspace_source is outside the configured workspace_roots".into(),
            ));
        }
        let metadata = fs::metadata(&canonical)
            .map_err(|error| HelperError::InvalidRequest(format!("workspace_source: {error}")))?;
        if !metadata.is_dir() {
            return Err(HelperError::InvalidRequest(
                "workspace_source is not a directory".into(),
            ));
        }
        if metadata.uid() != caller {
            return Err(HelperError::Rejected(
                "workspace_source is not owned by the caller".into(),
            ));
        }
        Ok(canonical)
    }

    fn now_ms(&self) -> u64 {
        millis(self.started.elapsed())
    }
}

/// Kills leftovers from a previous helper run (sandboxes and the snapshot
/// template, which is rebuilt) and removes their state.
fn sweep_orphans(state_dir: &Path) {
    let Ok(entries) = fs::read_dir(state_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("sbx-") {
            continue;
        }
        let dir = entry.path();
        if let Some(pid) = fs::read_to_string(dir.join("pid"))
            .ok()
            .and_then(|pid| pid.trim().parse::<i32>().ok())
        {
            let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            if String::from_utf8_lossy(&cmdline).contains(&name) {
                let _ = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(pid),
                    nix::sys::signal::Signal::SIGKILL,
                );
                tracing::warn!(sandbox = %name, pid, "killed orphaned sandbox");
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

async fn read_hello(stream: &mut BufReader<UnixStream>) -> Result<RunnerHello, HelperError> {
    let line = read_json_line(stream, 64 * 1024)
        .await
        .map_err(|error| HelperError::Unavailable(format!("runner hello: {error}")))?;
    serde_json::from_slice(&line)
        .map_err(|error| HelperError::Rejected(format!("runner hello: {error}")))
}

/// A runner built from another protocol version is refused before the
/// sandbox serves anything, so the mismatch never surfaces mid-session.
fn check_hello(hello: &RunnerHello, token: &str, mode: AxisMode) -> Result<(), HelperError> {
    if hello.version != RUNNER_PROTOCOL_VERSION {
        tracing::warn!(version = hello.version, "runner speaks another protocol version");
        return Err(HelperError::Rejected(format!(
            "runner protocol {}, helper protocol {RUNNER_PROTOCOL_VERSION}: rebuild the guest image and the helper from one tree",
            hello.version
        )));
    }
    let probe = &hello.enforcement;
    let consistent = match mode {
        AxisMode::PerCall => true, // The existing require_enforcement check applies.
        AxisMode::PerLease => {
            crate::config::is_sha256(&probe.axis_sha256) && crate::config::is_sha256(&probe.policy_sha256)
        }
        AxisMode::None => !probe.probed && !probe.canary_blocked && probe.degraded.is_empty()
            && probe.axis_sha256.is_empty() && probe.policy_sha256.is_empty(),
    };
    if hello.axis_mode != mode || !consistent {
        return Err(HelperError::Rejected("runner AXIS mode or probe mismatch".into()));
    }
    // First line only: older guests copied the whole token drive
    // (`<token>\n<host time>\n`) into the hello token.
    let presented = presented_token(&hello.token);
    if !tokens_match(presented, token) {
        tracing::warn!(
            hello_len = hello.token.len(),
            presented_len = presented.len(),
            expect_len = token.len(),
            "runner failed authentication"
        );
        return Err(HelperError::Rejected("runner failed authentication".into()));
    }
    Ok(())
}

async fn round_trip(
    channel: &mut RunnerChannel,
    request: &RunnerRequest,
    deadline: Duration,
) -> Result<RunnerResponse, HelperError> {
    round_trip_until(channel, request, deadline, std::future::pending()).await
}

/// `round_trip`, which writes the request `cancel` yields while it waits,
/// then waits on for the answer to `request`.
async fn round_trip_until(
    channel: &mut RunnerChannel,
    request: &RunnerRequest,
    deadline: Duration,
    cancel: impl std::future::Future<Output = RunnerRequest>,
) -> Result<RunnerResponse, HelperError> {
    if channel.broken {
        return Err(HelperError::Unavailable("runner channel is broken".into()));
    }
    let result = timeout(deadline, async {
        write_json_line(&mut channel.stream, request).await?;
        let mut frames = FrameReader::default();
        let cancel = std::pin::pin!(cancel);
        let mut cancel = Some(cancel);
        loop {
            tokio::select! {
                line = frames.next(&mut channel.stream, MAX_RUNNER_FRAME) => return line,
                frame = async { cancel.as_mut().expect("guarded").await }, if cancel.is_some() => {
                    cancel = None;
                    write_json_line(&mut channel.stream, &frame).await?;
                }
            }
        }
    })
    .await;
    let line = match result {
        Ok(Ok(line)) => line,
        Ok(Err(error)) => {
            channel.broken = true;
            return Err(HelperError::Unavailable(format!("runner channel: {error}")));
        }
        Err(_) => {
            channel.broken = true;
            return Err(HelperError::Unavailable(
                "runner did not answer in time".into(),
            ));
        }
    };
    serde_json::from_slice(reply_line(&line)).map_err(|error| {
        channel.broken = true;
        HelperError::Unavailable(format!("runner response: {error}"))
    })
}

/// A runner reply without the NUL bytes before it. A transport that repeats a
/// block can repeat one of an export's zero tail; the export still reads and
/// matches its digest, and the surplus zeros arrive before the next reply,
/// which never starts with NUL.
fn reply_line(line: &[u8]) -> &[u8] {
    let start = line.iter().position(|&b| b != 0).unwrap_or(line.len());
    &line[start..]
}

/// An export as it came off the runner channel, before its digest is checked.
struct Fetched {
    archive: Vec<u8>,
    runner_sha256: String,
    received_sha256: String,
}

impl Fetched {
    /// The archive, if it arrived as the runner sent it.
    fn checked(self) -> Result<Vec<u8>, HelperError> {
        if self.received_sha256.eq_ignore_ascii_case(&self.runner_sha256) {
            return Ok(self.archive);
        }
        Err(HelperError::Internal(format!(
            "extract: archive arrived as sha256 {}, the runner sent {}",
            self.received_sha256, self.runner_sha256
        )))
    }
}

/// An export that did not arrive as the runner sent it, or does not extract.
fn is_corrupt(error: &HelperError) -> bool {
    matches!(error, HelperError::Internal(message) if message.starts_with("extract:"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn next_request_id(channel: &mut RunnerChannel) -> String {
    let id = channel.next_request;
    channel.next_request += 1;
    format!("r{id}")
}

async fn teardown(backend: &Backend, session: &Session) {
    // A call still running holds the channel: do not wait for it (a tool can
    // run for max_timeout_ms), kill the sandbox under it.
    if let Ok(mut channel) = session.channel.try_lock() {
        if !channel.broken {
            let request = RunnerRequest::Shutdown {
                version: RUNNER_PROTOCOL_VERSION,
                request_id: next_request_id(&mut channel),
            };
            let _ = round_trip(&mut channel, &request, SHUTDOWN_GRACE).await;
        }
    }
    // Nothing in the sandbox outlives it (the workspace disk is deleted
    // below), so once the runner has stopped its tools the VMM is killed
    // rather than waiting for the guest's reboot path.
    let mut process = session.process.lock().await;
    let _ = process.kill().await;
    drop(process);
    drop(
        session
            .harness_relay
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take(),
    );
    backend.cleanup(&session.handle.sandbox_id).await;
    let _ = fs::remove_dir_all(&session.dir);
}

async fn abort(backend: &Backend, sandbox_id: &str, process: &mut Child, dir: &Path) {
    let _ = process.kill().await;
    backend.cleanup(sandbox_id).await;
    remove_dir_keep_console(dir);
}

/// Keeps only the console log of a failed boot for debugging.
fn remove_dir_keep_console(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_name() != "console.log" {
            let path = entry.path();
            let _ = if path.is_dir() {
                fs::remove_dir_all(path)
            } else {
                fs::remove_file(path)
            };
        }
    }
    tracing::warn!(dir = %dir.display(), "sandbox failed to start; console.log kept");
}

fn validate_id(name: &str, value: &str) -> Result<(), HelperError> {
    if value.is_empty()
        || value.len() > MAX_ID_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
        || value.starts_with('.')
    {
        return Err(HelperError::InvalidRequest(format!(
            "{name} must be 1..={MAX_ID_BYTES} of [A-Za-z0-9._:-]"
        )));
    }
    Ok(())
}

fn workspace_source(session: &Session) -> Result<PathBuf, HelperError> {
    session
        .handle
        .workspace_source
        .as_deref()
        .map(PathBuf::from)
        .ok_or_else(|| HelperError::InvalidRequest("sandbox has no workspace_source".into()))
}

/// Where a harness on a `tty` is relayed: it is detached, its size is one a
/// terminal has, and the sandbox's backend has a terminal port.
fn terminal_for(session: &Session, wait: bool, size: TtySize) -> Result<Arc<Terminal>, HelperError> {
    if wait {
        return Err(HelperError::InvalidRequest(
            "a harness on a terminal is detached: wait must be false".into(),
        ));
    }
    if !size.is_valid() {
        return Err(HelperError::InvalidRequest(format!(
            "tty must have 1..={MAX_TTY_SIDE} rows and columns"
        )));
    }
    session.terminal.clone().ok_or_else(|| {
        HelperError::Rejected(format!(
            "the {} backend has no terminal for a harness",
            session.handle.backend
        ))
    })
}

/// How the sandbox's services are reached, where its backend has a service port.
fn service_route(session: &Session) -> Result<ServiceRoute, HelperError> {
    session.service_route.ok_or_else(|| {
        HelperError::Rejected(format!("the {} backend has no service port", session.handle.backend))
    })
}

/// The exec cwd for the runner: the workspace, an absolute guest path (the
/// runner checks it), or a path relative to the workspace.
/// A harness works in its home or its tree; one with the view works in the
/// view, at the project path, and nowhere else.
fn guest_harness_cwd(cwd: Option<&str>, view: bool) -> Result<String, HelperError> {
    let under = |cwd: &str, dir: &str| cwd == dir || cwd.starts_with(&format!("{dir}/"));
    if view {
        let cwd = cwd.unwrap_or(GUEST_PROJECT_PATH);
        if !under(cwd, GUEST_PROJECT_PATH) {
            return Err(HelperError::InvalidRequest(format!(
                "a harness with the view works under {GUEST_PROJECT_PATH}"
            )));
        }
        if cwd.contains("..") || cwd.contains("//") {
            return Err(HelperError::InvalidRequest(format!("invalid cwd {cwd:?}")));
        }
        return Ok(cwd.to_owned());
    }
    let cwd = cwd.unwrap_or(GUEST_HARNESS_HOME);
    if !(under(cwd, GUEST_HARNESS_HOME) || under(cwd, GUEST_HARNESS_ROOT)) {
        return Err(HelperError::InvalidRequest(format!(
            "harness cwd must be under {GUEST_HARNESS_HOME} or {GUEST_HARNESS_ROOT}"
        )));
    }
    if cwd.contains("..") || cwd.contains("//") {
        return Err(HelperError::InvalidRequest(format!("invalid cwd {cwd:?}")));
    }
    Ok(cwd.to_owned())
}

fn guest_cwd(workspace: &str, cwd: Option<&str>) -> Result<String, HelperError> {
    match cwd {
        None => Ok(workspace.to_owned()),
        Some(cwd) if cwd.starts_with('/') => Ok(cwd.to_owned()),
        Some(cwd) => relative_normal(Path::new(cwd))
            .filter(|relative| !relative.as_os_str().is_empty())
            .map(|relative| Path::new(workspace).join(relative).to_string_lossy().into_owned())
            .ok_or_else(|| HelperError::InvalidRequest(format!("invalid cwd {cwd:?}"))),
    }
}

/// A receipted exec runs in one lease's directory, named by the lease id the
/// broker checks the receipt against.
fn receipt_lease(cwd: Option<&str>) -> Result<&str, HelperError> {
    let cwd = cwd.ok_or_else(|| {
        HelperError::Rejected("a receipted exec runs in its lease directory".into())
    })?;
    validate_id("cwd", cwd)
        .map_err(|_| HelperError::Rejected(format!("cwd {cwd:?} is not a lease directory")))?;
    Ok(cwd)
}

/// A non-empty relative path that export does not refuse (`what`: the
/// operation, for the error).
pub(crate) fn sandbox_relative(what: &str, path: &str) -> Result<PathBuf, HelperError> {
    relative_normal(Path::new(path))
        .filter(|relative| !relative.as_os_str().is_empty() && !is_refused_path(relative))
        .ok_or_else(|| HelperError::InvalidRequest(format!("invalid {what} path {path:?}")))
}

/// `base/relative`, which must be a directory not reached through a symlink.
pub(crate) fn real_dir_below(base: &Path, relative: &Path) -> Result<PathBuf, HelperError> {
    let target = base.join(relative);
    let invalid = || HelperError::InvalidRequest(format!("{} is not a directory of the workspace source", relative.display()));
    let real_base = std::fs::canonicalize(base).map_err(|_| invalid())?;
    let real_target = std::fs::canonicalize(&target).map_err(|_| invalid())?;
    if real_target != real_base.join(relative) || !real_target.is_dir() {
        return Err(invalid());
    }
    Ok(target)
}

pub(crate) fn validate_top_level(name: &str) -> Result<(), HelperError> {
    let ok = relative_normal(Path::new(name))
        .is_some_and(|path| path.components().count() == 1 && !is_refused_path(&path));
    if ok {
        Ok(())
    } else {
        Err(HelperError::InvalidRequest(format!(
            "keep entry {name:?} must be one top-level name"
        )))
    }
}

fn validate_lease(lease: &LeaseRef) -> Result<(), HelperError> {
    validate_id("lease_id", &lease.lease_id)?;
    if let Some(campaign) = &lease.campaign_id {
        validate_id("campaign_id", campaign)?;
    }
    Ok(())
}

fn random_hex(bytes: usize) -> Result<String, HelperError> {
    let mut buffer = vec![0_u8; bytes];
    getrandom::getrandom(&mut buffer)
        .map_err(|error| HelperError::Internal(format!("getrandom: {error}")))?;
    Ok(buffer.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    }))
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    left.len() == right.len()
        && left
            .bytes()
            .zip(right.bytes())
            .fold(0_u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

fn presented_token(raw: &str) -> &str {
    raw.lines().next().unwrap_or("").trim_end_matches('\0')
}

/// Older guests stripped newlines from the token drive, concatenating
/// `<token>` (64 hex chars) with `<secs>.<nanos>` (20 chars) into 84.
fn tokens_match(presented: &str, expected: &str) -> bool {
    let n = expected.len();
    if presented.len() >= n {
        constant_time_eq(&presented[..n], expected)
    } else {
        constant_time_eq(presented, expected)
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, millis)
}

/// A runner's error for an exec that did not time out. Only an error that
/// says the runner itself failed counts as a lost sandbox.
fn exec_refusal(kind: sandbox_protocol::RunnerErrorKind, message: String) -> HelperError {
    use sandbox_protocol::RunnerErrorKind;
    match kind {
        RunnerErrorKind::InvalidRequest => HelperError::InvalidRequest(message),
        // The call's own doing: its output, its spawn, or a call the runner
        // will not run as asked (limits it cannot apply).
        RunnerErrorKind::OutputTooLarge | RunnerErrorKind::SpawnFailed | RunnerErrorKind::Rejected => {
            HelperError::Rejected(message)
        }
        _ => HelperError::Unavailable(message),
    }
}

impl HelperError {
    #[must_use]
    pub const fn kind(&self) -> ControlErrorKind {
        match self {
            Self::InvalidRequest(_) => ControlErrorKind::InvalidRequest,
            Self::NotFound(_) => ControlErrorKind::NotFound,
            Self::Rejected(_) => ControlErrorKind::Rejected,
            Self::Unavailable(_) => ControlErrorKind::Unavailable,
            Self::NotEnforcing(_) => ControlErrorKind::NotEnforcing,
            Self::Config(_) | Self::Internal(_) => ControlErrorKind::Internal,
        }
    }
}

#[cfg(test)]
#[allow(clippy::pedantic)]
mod tests {
    use super::*;
    use crate::backend::GUEST_WORKSPACE;
    use sandbox_protocol::{EnforcementReport, ImageRef};

    #[test]
    fn axis_mode_runner_cannot_downgrade_the_helpers_startup_pin() {
        let hello = RunnerHello {
            version: RUNNER_PROTOCOL_VERSION, token: "t".into(),
            axis_mode: AxisMode::None, enforcement: EnforcementReport::default(),
        };
        assert!(check_hello(&hello, "t", AxisMode::PerCall).is_err());
    }

    #[test]
    fn axis_mode_none_has_no_startup_probe_policy() {
        let mut hello = RunnerHello {
            version: RUNNER_PROTOCOL_VERSION, token: "t".into(),
            axis_mode: AxisMode::None, enforcement: EnforcementReport::default(),
        };
        check_hello(&hello, "t", AxisMode::None).unwrap();
        hello.enforcement.policy_sha256 = "b".repeat(64);
        assert!(check_hello(&hello, "t", AxisMode::None).is_err());
    }

    #[test]
    fn axis_mode_per_lease_requires_both_probe_digests() {
        let mut hello = RunnerHello {
            version: RUNNER_PROTOCOL_VERSION, token: "t".into(),
            axis_mode: AxisMode::PerLease,
            enforcement: EnforcementReport {
                probed: true, canary_blocked: true,
                axis_sha256: "a".repeat(64), policy_sha256: "b".repeat(64),
                ..EnforcementReport::default()
            },
        };
        check_hello(&hello, "t", AxisMode::PerLease).unwrap();
        for (axis, policy) in [(String::new(), "b".repeat(64)), ("a".repeat(64), "unknown".into())] {
            hello.enforcement.axis_sha256 = axis;
            hello.enforcement.policy_sha256 = policy;
            assert!(check_hello(&hello, "t", AxisMode::PerLease).is_err());
        }
    }

    #[test]
    fn a_runner_of_another_protocol_version_is_refused_by_name() {
        let hello = |version, token: &str| RunnerHello {
            version,
            axis_mode: AxisMode::PerCall,
            token: token.into(),
            enforcement: EnforcementReport::default(),
        };
        assert!(check_hello(&hello(RUNNER_PROTOCOL_VERSION, "t\n12345\n"), "t", AxisMode::PerCall).is_ok());
        let Err(HelperError::Rejected(stale)) = check_hello(&hello(1, "t"), "t", AxisMode::PerCall) else {
            panic!("a version 1 runner was accepted");
        };
        assert!(stale.contains("runner protocol 1"), "{stale}");
        let Err(HelperError::Rejected(forged)) =
            check_hello(&hello(RUNNER_PROTOCOL_VERSION, "u"), "t", AxisMode::PerCall)
        else {
            panic!("a wrong token was accepted");
        };
        assert_eq!(forged, "runner failed authentication");
    }

    #[test]
    fn an_exec_the_runner_refuses_does_not_lose_the_sandbox() {
        use sandbox_protocol::RunnerErrorKind as Kind;
        for kind in [Kind::OutputTooLarge, Kind::SpawnFailed, Kind::Rejected] {
            assert_eq!(exec_refusal(kind, "x".into()).kind(), ControlErrorKind::Rejected, "{kind:?}");
        }
        assert_eq!(exec_refusal(Kind::InvalidRequest, "x".into()).kind(), ControlErrorKind::InvalidRequest);
        for kind in [Kind::Io, Kind::Internal, Kind::UnsupportedVersion] {
            assert_eq!(exec_refusal(kind, "x".into()).kind(), ControlErrorKind::Unavailable, "{kind:?}");
        }
    }

    #[test]
    fn ids_are_restricted() {
        for bad in ["", "../x", "a/b", ".hidden", "a b", &"x".repeat(129)] {
            assert!(validate_id("id", bad).is_err(), "{bad}");
        }
        for good in ["cc-2f1e", "session_1", "L1:epoch.3"] {
            assert!(validate_id("id", good).is_ok(), "{good}");
        }
    }

    #[test]
    fn token_compare_is_exact() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "abcd"));
        assert_eq!(presented_token("abc\n1759240000.000000005\n"), "abc");
        assert_eq!(presented_token("abc"), "abc");
        assert!(tokens_match("abc1759240000.000000005", "abc"));
        assert!(!tokens_match("abd1759240000.000000005", "abc"));
        assert!(!tokens_match("ab", "abc"));
    }

    #[test]
    fn harness_cwd_is_not_the_lease_tree() {
        assert_eq!(guest_harness_cwd(None, false).unwrap(), GUEST_HARNESS_HOME);
        assert_eq!(
            guest_harness_cwd(Some(GUEST_HARNESS_ROOT), false).unwrap(),
            GUEST_HARNESS_ROOT
        );
        for bad in ["/work/session", "/tmp", "/home/harness/../etc", "", GUEST_PROJECT_PATH] {
            assert!(guest_harness_cwd(Some(bad), false).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_harness_with_the_view_works_in_it() {
        assert_eq!(guest_harness_cwd(None, true).unwrap(), GUEST_PROJECT_PATH);
        assert_eq!(guest_harness_cwd(Some("/work/project/src"), true).unwrap(), "/work/project/src");
        for bad in [GUEST_HARNESS_HOME, "/work/session", "/work/projectx", "/work/project/../session", "/work/project//x"] {
            assert!(guest_harness_cwd(Some(bad), true).is_err(), "{bad}");
        }
    }

    #[test]
    fn exec_cwd_is_the_workspace_or_below_it() {
        let ws = "/work/session";
        assert_eq!(guest_cwd(ws, None).unwrap(), ws);
        assert_eq!(guest_cwd(ws, Some("L1")).unwrap(), "/work/session/L1");
        assert_eq!(guest_cwd(ws, Some("./L1/sub")).unwrap(), "/work/session/L1/sub");
        // Absolute paths go to the runner, which checks they are inside.
        assert_eq!(guest_cwd(ws, Some("/work/session/L1")).unwrap(), "/work/session/L1");
        for bad in ["", ".", "../x", "L1/../../x"] {
            assert!(guest_cwd(ws, Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_receipted_exec_names_one_lease_directory() {
        assert_eq!(receipt_lease(Some("L1")).unwrap(), "L1");
        for bad in [None, Some(""), Some("L1/sub"), Some("/work/session/L1"), Some("..")] {
            assert!(
                matches!(receipt_lease(bad), Err(HelperError::Rejected(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn sync_back_path_must_be_a_real_directory_of_the_source() {
        let root = std::env::temp_dir().join(format!("helper-sync-path-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("state/L1")).unwrap();
        std::fs::create_dir_all(root.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(root.join("elsewhere"), root.join("state/L2")).unwrap();
        std::fs::write(root.join("state/file"), "x").unwrap();
        let state = root.join("state");
        assert_eq!(real_dir_below(&state, Path::new("L1")).unwrap(), state.join("L1"));
        for bad in ["L2", "file", "missing"] {
            assert!(real_dir_below(&state, Path::new(bad)).is_err(), "{bad}");
        }
        std::fs::remove_dir_all(&root).ok();
    }

    /// How the stand-in runner damages one export on its way to the helper.
    #[derive(Clone, Copy)]
    enum Damage {
        None,
        /// A 32 KiB run sent twice, as Firecracker before 1.14 does with 6.17+
        /// guests: the archive reads wrong and its tail is left on the stream.
        RepeatedRun,
        /// One byte of file content changed: the tar still reads.
        FlippedByte,
        /// A block of the zero tail sent twice: the archive arrives whole and
        /// matches its digest, and a zero block is left on the stream.
        RepeatedZeroTail,
    }

    fn big_archive() -> (Vec<u8>, Vec<u8>) {
        let big = vec![b'A'; 200 * 1024];
        let mut builder = tar::Builder::new(Vec::new());
        for (name, body) in [("big.txt", big.as_slice()), ("small.txt", b"tail".as_slice())] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o644);
            header.set_size(body.len() as u64);
            builder.append_data(&mut header, name, body).unwrap();
        }
        (builder.into_inner().unwrap(), big)
    }

    /// Answers every export with `big_archive`, damaged as `plan` says, one
    /// entry per export, then undamaged.
    fn stand_in_runner(stream: UnixStream, plan: Vec<Damage>) -> tokio::task::JoinHandle<usize> {
        tokio::spawn(async move {
            let mut stream = BufReader::new(stream);
            let (archive, _) = big_archive();
            let sha256 = sha256_hex(&archive);
            let mut exports = 0;
            while let Ok(line) = read_json_line(&mut stream, MAX_RUNNER_FRAME).await {
                let RunnerRequest::Export { request_id, .. } = serde_json::from_slice(&line).unwrap() else {
                    panic!("expected export: {}", String::from_utf8_lossy(&line));
                };
                let header = RunnerResponse::ExportReady {
                    version: RUNNER_PROTOCOL_VERSION,
                    request_id,
                    bytes: archive.len() as u64,
                    sha256: sha256.clone(),
                };
                let wire = match plan.get(exports).copied().unwrap_or(Damage::None) {
                    Damage::None => archive.clone(),
                    Damage::RepeatedRun => {
                        let at = 96 * 1024;
                        let mut wire = archive[..at].to_vec();
                        wire.extend_from_slice(&archive[at - 32 * 1024..]);
                        wire
                    }
                    Damage::FlippedByte => {
                        let mut wire = archive.clone();
                        wire[4096] = b'B';
                        wire
                    }
                    Damage::RepeatedZeroTail => {
                        let mut wire = archive.clone();
                        assert!(archive[archive.len() - 512..].iter().all(|&b| b == 0));
                        wire.extend_from_slice(&archive[archive.len() - 512..]);
                        wire
                    }
                };
                exports += 1;
                write_json_line(&mut stream, &header).await.unwrap();
                stream.get_mut().write_all(&wire).await.unwrap();
            }
            exports
        })
    }

    /// A local_dev config for `root`, with `extra` (`"key": value, `) first.
    fn config_text(root: &Path, extra: &str) -> String {
        format!(
            r#"{{{extra}"control_socket": "{root}/s", "state_dir": "{root}/state", "export_root": "{root}/export",
                "profile": "standard", "backend": {{"kind": "local_dev", "runner_bin": "/bin/false",
                "axis": "/bin/false", "policy": "/dev/null", "i_understand_this_is_not_isolated": true}}}}"#,
            root = root.display()
        )
    }

    async fn helper_with_session(root: &Path, stream: UnixStream) -> (Helper, PathBuf) {
        helper_with_session_config(root, stream, "").await
    }

    async fn helper_with_session_config(root: &Path, stream: UnixStream, extra: &str) -> (Helper, PathBuf) {
        helper_with_mode(root, stream, extra, AxisMode::PerCall).await
    }

    async fn helper_with_mode(root: &Path, stream: UnixStream, extra: &str, mode: AxisMode) -> (Helper, PathBuf) {
        let source = root.join("source");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("old.txt"), "before").unwrap();
        let text = config_text(root, extra);
        let mut helper = Helper::new(serde_json::from_str(&text).unwrap()).await.unwrap();
        // Substitute only the Firecracker process and its already-authenticated channel.
        helper.config.axis_mode = mode;
        let experiment = mode != AxisMode::PerCall || helper.config.broker.is_some();
        let process = tokio::process::Command::new("sleep")
            .arg("60")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let session = Arc::new(Session {
            handle: SandboxHandle {
                sandbox_id: "sbx-1".into(),
                axis_mode: mode,
                helper_axis_mode: mode,
                runner_axis_mode: mode,
                session_id: "s1".into(),
                backend: if experiment { "firecracker" } else { "local_dev" }.into(),
                assurance: if experiment { "high" } else { "none" }.into(),
                owner_uid: 1000,
                created_at_ms: 0,
                boot_ms: 0,
                image: ImageRef::default(),
                enforcement: EnforcementReport {
                    probed: experiment && mode != AxisMode::None,
                    canary_blocked: experiment && mode != AxisMode::None,
                    ..EnforcementReport::default()
                },
                lease: None,
                workspace_source: Some(source.to_string_lossy().into_owned()),
                receipts: helper.config.broker.is_some(),
            },
            dir: root.join("state/sbx-1"),
            workspace_path: GUEST_WORKSPACE.into(),
            channel: Mutex::new(RunnerChannel {
                stream: BufReader::new(stream),
                next_request: 1,
                broken: false,
            }),
            process: Mutex::new(process),
            last_used_ms: AtomicU64::new(0),
            ran_exec: AtomicBool::new(true),
            harness_alive: AtomicBool::new(false),
            host_tree: Mutex::new(()),
            terminal: None,
            harness_relay: std::sync::Mutex::default(),
            service_route: Some(ServiceRoute::Local),
            service_proof: crate::service::proof("secret"),
            services: std::sync::Mutex::default(),
        });
        helper.sessions.lock().await.insert("sbx-1".into(), session);
        (helper, source)
    }

    fn exec_spec(mode: AxisMode, receipt: &str) -> ExecSpec {
        serde_json::from_value(serde_json::json!({
            "axis_mode":mode,"sandbox_id":"sbx-1","lease_id":"L1","cwd":"L1","argv":["true"],
            "timeout_ms":500,"receipt":receipt,"policy":"test\n","limits":{"tasks":10,"memory_mb":64,"cpu_millis":1000}
        })).unwrap()
    }

    #[tokio::test]
    async fn axis_mode_redeems_every_call_and_acknowledges_release_on_the_runner() {
        use sandbox_protocol::{ControlOperation, ControlRequest, ControlResponse, ControlResult, CONTROL_PROTOCOL_VERSION};
        use serde_json::json;
        for mode in [AxisMode::PerCall, AxisMode::PerLease, AxisMode::None] {
            let root = temp_root(mode.as_str());
            let (client, server) = UnixStream::pair().unwrap();
            let sock = root.join("broker.sock");
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let extra = format!(r#""broker":{{"uid":{},"socket":"{}"}},"#, nix::unistd::geteuid(), sock.display());
            let (helper, _) = helper_with_mode(&root, client, &extra, mode).await;
            let peers = tokio::spawn(async move {
                let mut runner = BufReader::new(server);
                for (i, receipt) in ["r1", "r2", "r1"].iter().enumerate() {
                    let mut broker = BufReader::new(listener.accept().await.unwrap().0);
                    let req: serde_json::Value = serde_json::from_slice(&read_json_line(&mut broker, 4096).await.unwrap()).unwrap();
                    assert_eq!(req["op"], "receipt.redeem");
                    assert_eq!(req["command_id"], *receipt);
                    assert_eq!(req["lease_id"], "L1");
                    let digest = policy_digest("test\n");
                    assert_eq!(req["policy_sha256"], digest);
                    if i == 2 {
                        write_json_line(&mut broker, &json!({"id":1,"ok":false,"error":"receipt_spent"})).await.unwrap();
                        break;
                    }
                    write_json_line(&mut broker, &json!({"id":1,"ok":true,"ledger_ok":true,
                        "lease_id":"L1","policy_digest":digest,"envelope":"ReadOnly"})).await.unwrap();
                    let frame: RunnerRequest = serde_json::from_slice(&read_json_line(&mut runner, 4096).await.unwrap()).unwrap();
                    assert!(matches!(&frame, RunnerRequest::Exec { lease_id, axis_mode, .. } if lease_id == "L1" && *axis_mode == mode));
                    let invoked = mode == AxisMode::PerCall || (mode == AxisMode::PerLease && i == 0);
                    write_json_line(&mut runner, &json!({"status":"executed","version":RUNNER_PROTOCOL_VERSION,
                        "request_id":frame.request_id(),"exit_code":0,"stdout":"","stderr":"","degraded":[],"duration_ms":1,
                        "timed_out":false,"execution":{"lease_id":"L1","axis_mode":mode,"axis_invoked":invoked,
                        "axis_enforced":mode!=AxisMode::None,"axis_starts":u32::from(invoked),"policy_digest":digest}})).await.unwrap();
                }
                let frame: RunnerRequest = serde_json::from_slice(&read_json_line(&mut runner, 4096).await.unwrap()).unwrap();
                assert!(matches!(&frame, RunnerRequest::ReleaseLease { lease_id, axis_mode, .. } if lease_id == "L1" && *axis_mode == mode));
                write_json_line(&mut runner, &RunnerResponse::LeaseReleased {
                    version: RUNNER_PROTOCOL_VERSION, request_id: frame.request_id().into(), lease_id: "L1".into(), axis_mode: mode,
                }).await.unwrap();
            });
            for id in ["r1", "r2"] {
                let result = helper.exec(1000, exec_spec(mode, id)).await.unwrap();
                assert_eq!(result.execution.axis_mode, mode);
            }
            let replay = helper.exec(1000, exec_spec(mode, "r1")).await.unwrap_err();
            assert!(replay.to_string().contains("receipt_spent"));
            let reply = crate::server::dispatch(&helper, 1000, ControlRequest {
                version: CONTROL_PROTOCOL_VERSION,
                op: ControlOperation::ReleaseLease { sandbox_id:"sbx-1".into(), lease_id:"L1".into(), axis_mode:mode },
            }).await;
            assert!(matches!(reply, ControlResponse::Ok { body: ControlResult::LeaseReleased { .. }, .. }), "{reply:?}");
            peers.await.unwrap();
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[tokio::test]
    async fn axis_mode_false_runner_report_does_not_reach_the_client() {
        let root = temp_root("false-runner-mode");
        let (client, server) = UnixStream::pair().unwrap();
        let (helper, _) = helper_with_session(&root, client).await;
        let peer = tokio::spawn(async move {
            let mut runner = BufReader::new(server);
            let req: RunnerRequest = serde_json::from_slice(&read_json_line(&mut runner, 4096).await.unwrap()).unwrap();
            write_json_line(&mut runner, &serde_json::json!({"status":"executed","version":RUNNER_PROTOCOL_VERSION,
                "request_id":req.request_id(),"exit_code":0,"stdout":"unexpected","stderr":"","degraded":[],"duration_ms":1,
                "timed_out":false,"execution":{"lease_id":"L1","axis_mode":"none","axis_invoked":false,
                "axis_enforced":false,"axis_starts":0,"policy_digest":policy_digest("test\n")}})).await.unwrap();
        });
        assert!(helper.exec(1000, exec_spec(AxisMode::PerCall, "r1")).await.is_err());
        peer.await.unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    fn executed(request_id: &str, timed_out: bool) -> serde_json::Value {
        serde_json::json!({"status":"executed","version":RUNNER_PROTOCOL_VERSION,
            "request_id":request_id,"exit_code":if timed_out { -1 } else { 0 },"stdout":"","stderr":"","degraded":[],
            "duration_ms":1,"timed_out":timed_out,"execution":{"lease_id":"L1","axis_mode":"per_call","axis_invoked":true,
            "axis_enforced":false,"axis_starts":1,"policy_digest":policy_digest("test\n")}})
    }

    #[tokio::test]
    async fn a_cancelled_exec_has_the_runner_kill_it_and_waits_for_its_answer() {
        let root = temp_root("cancel-exec");
        let (client, server) = UnixStream::pair().unwrap();
        let (helper, _) = helper_with_session(&root, client).await;
        let (started, cancel) = tokio::sync::oneshot::channel();
        let peer = tokio::spawn(async move {
            let mut runner = BufReader::new(server);
            let exec: RunnerRequest = serde_json::from_slice(&read_json_line(&mut runner, 4096).await.unwrap()).unwrap();
            started.send(()).unwrap();
            let cancel: RunnerRequest = serde_json::from_slice(&read_json_line(&mut runner, 4096).await.unwrap()).unwrap();
            let RunnerRequest::Cancel { cancels, request_id, .. } = cancel else { panic!("{cancel:?}") };
            assert_eq!(cancels, exec.request_id());
            assert_ne!(request_id, exec.request_id());
            write_json_line(&mut runner, &executed(exec.request_id(), true)).await.unwrap();
            let next: RunnerRequest = serde_json::from_slice(&read_json_line(&mut runner, 4096).await.unwrap()).unwrap();
            assert!(matches!(next, RunnerRequest::Exec { .. }), "{next:?}");
            write_json_line(&mut runner, &executed(next.request_id(), false)).await.unwrap();
        });
        let cancelled = async {
            cancel.await.unwrap();
        };
        let mut spec = exec_spec(AxisMode::PerCall, "r1");
        spec.timeout_ms = 60_000;
        let result = tokio::time::timeout(Duration::from_secs(5), helper.exec_until(1000, spec, cancelled))
            .await
            .expect("the cancel reached the runner")
            .unwrap();
        assert!(result.timed_out && result.exit_code == -1, "{result:?}");
        assert!(!helper.exec(1000, exec_spec(AxisMode::PerCall, "r2")).await.unwrap().timed_out);
        peer.await.unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn an_exec_cancelled_while_it_waits_for_the_runner_never_runs() {
        let root = temp_root("cancel-queued");
        let (client, mut server) = UnixStream::pair().unwrap();
        let (helper, _) = helper_with_session(&root, client).await;
        let session = helper.sessions.lock().await["sbx-1"].clone();
        let busy = session.channel.lock().await;
        let error = helper.exec_until(1000, exec_spec(AxisMode::PerCall, "r1"), async {}).await.unwrap_err();
        assert!(error.to_string().contains("cancelled before it ran"), "{error}");
        drop(busy);
        drop(helper);
        drop(session);
        let mut sent = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut server, &mut sent).await.unwrap();
        assert!(sent.is_empty(), "{}", String::from_utf8_lossy(&sent));
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn axis_mode_and_explicit_lease_are_checked_before_redemption() {
        let root = temp_root("mismatch");
        let (client, _server) = UnixStream::pair().unwrap();
        let (helper, _) = helper_with_mode(&root, client, r#""broker":{"uid":9,"socket":"/no-broker"},"#, AxisMode::None).await;
        let mut wrong_id = exec_spec(AxisMode::None, "r1");
        wrong_id.lease_id = "L2".into();
        let mut missing_limits = exec_spec(AxisMode::None, "r1");
        missing_limits.limits = None;
        for (spec, why) in [(wrong_id, "lease"), (missing_limits, "limits"), (exec_spec(AxisMode::PerCall, "r1"), "mode")] {
            let err = helper.exec(1000, spec).await.unwrap_err().to_string();
            assert!(err.contains(why) && !err.contains("broker unavailable"), "{err}");
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn destroy_closes_the_harness_relay_and_its_connections() {
        use std::os::unix::fs::PermissionsExt;
        let root = temp_root("relay-destroy");
        let (ours, theirs) = UnixStream::pair().unwrap();
        drop(theirs);
        let (helper, _) = helper_with_session(&root, ours).await;
        let dir = root.join("state/sbx-1");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let gateway_path = root.join("gateway.sock");
        let gateway = tokio::net::UnixListener::bind(&gateway_path).unwrap();
        tokio::spawn(async move {
            let (stream, _) = gateway.accept().await.unwrap();
            let (mut read, mut write) = stream.into_split();
            let _ = tokio::io::copy(&mut read, &mut write).await;
        });
        let relay = crate::harness_forward::start(
            &crate::backend::SocketDir::open(&dir).unwrap(),
            &gateway_path,
        )
        .unwrap();
        *helper.sessions.lock().await["sbx-1"].harness_relay.lock().unwrap() = Some(relay);
        let guest_path = dir.join(format!("vsock.sock_{}", sandbox_protocol::HARNESS_VSOCK_PORT));
        let mut guest = UnixStream::connect(&guest_path).await.unwrap();
        guest.write_all(b"ping").await.unwrap();
        let mut got = [0_u8; 4];
        timeout(Duration::from_secs(2), guest.read_exact(&mut got)).await.unwrap().unwrap();
        assert_eq!(&got, b"ping");

        helper.destroy(1000, "sbx-1").await.unwrap();
        let read = timeout(Duration::from_secs(2), guest.read(&mut got)).await;
        assert!(matches!(read, Ok(Ok(0) | Err(_))), "a relayed connection outlived its sandbox: {read:?}");
        fs::remove_dir_all(root).unwrap();
    }

    fn temp_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("helper-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[tokio::test]
    async fn sync_back_re_exports_a_repeated_run_and_leaves_the_stream_clean_when_it_gives_up() {
        let root = temp_root("sync-repeat");
        let (ours, theirs) = UnixStream::pair().unwrap();
        let runner = stand_in_runner(theirs, vec![Damage::RepeatedRun; SYNC_BACK_ATTEMPTS as usize]);
        let (helper, source) = helper_with_session(&root, ours).await;

        let error = helper.sync_back(1000, "sbx-1", vec![], None).await.unwrap_err();
        assert!(is_corrupt(&error), "{error:?}");
        assert_eq!(fs::read_to_string(source.join("old.txt")).unwrap(), "before");

        // Every tail was drained, so the next export reads its own header.
        let synced = helper.sync_back(1000, "sbx-1", vec![], None).await.unwrap();
        assert!(synced.retries.is_empty(), "{:?}", synced.retries);
        let (_, big) = big_archive();
        assert_eq!(fs::read(source.join("big.txt")).unwrap(), big);
        assert!(!source.join("old.txt").exists());

        helper.sessions.lock().await.clear();
        assert_eq!(runner.await.unwrap(), SYNC_BACK_ATTEMPTS as usize + 1);
        fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn a_repeated_block_of_the_zero_tail_does_not_break_the_next_reply() {
        let root = temp_root("sync-zero-tail");
        let (ours, theirs) = UnixStream::pair().unwrap();
        let runner = stand_in_runner(theirs, vec![Damage::RepeatedZeroTail]);
        let (helper, source) = helper_with_session(&root, ours).await;

        let synced = helper.sync_back(1000, "sbx-1", vec![], None).await.unwrap();
        assert!(synced.retries.is_empty(), "{:?}", synced.retries);
        // The surplus zero block comes before the next export's header.
        let synced = helper.sync_back(1000, "sbx-1", vec![], None).await.unwrap();
        assert!(synced.retries.is_empty(), "{:?}", synced.retries);
        let (_, big) = big_archive();
        assert_eq!(fs::read(source.join("big.txt")).unwrap(), big);

        helper.sessions.lock().await.clear();
        assert_eq!(runner.await.unwrap(), 2);
        fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn an_export_whose_digest_differs_is_re_exported_even_when_its_tar_reads() {
        let root = temp_root("sync-flip");
        let (ours, theirs) = UnixStream::pair().unwrap();
        let runner = stand_in_runner(theirs, vec![Damage::FlippedByte]);
        let (helper, source) = helper_with_session(&root, ours).await;

        let synced = helper.sync_back(1000, "sbx-1", vec![], None).await.unwrap();
        let (archive, big) = big_archive();
        assert_eq!(fs::read(source.join("big.txt")).unwrap(), big);
        // The digest pair says the bytes changed on the way, not in the guest.
        let [retry] = synced.retries.as_slice() else {
            panic!("one re-export: {:?}", synced.retries)
        };
        assert_eq!(retry.runner_sha256, sha256_hex(&archive));
        assert_ne!(retry.received_sha256, retry.runner_sha256);
        assert!(retry.error.contains("arrived as sha256"), "{}", retry.error);

        helper.sessions.lock().await.clear();
        assert_eq!(runner.await.unwrap(), 2);
        fs::remove_dir_all(&root).ok();
    }

    #[cfg(not(feature = "fault-injection"))]
    #[test]
    fn a_helper_built_without_fault_injection_refuses_damage_exports() {
        let root = Path::new("/tmp/helper-no-fault-injection");
        assert!(serde_json::from_str::<HelperConfig>(&config_text(root, "")).is_ok());
        let error = serde_json::from_str::<HelperConfig>(&config_text(root, r#""damage_exports": 1, "#)).unwrap_err();
        assert!(error.to_string().contains("damage_exports"), "{error}");
    }

    #[cfg(feature = "fault-injection")]
    #[tokio::test]
    async fn damage_exports_makes_the_first_exports_arrive_damaged_and_the_re_export_runs() {
        let root = temp_root("damage-one");
        let (ours, theirs) = UnixStream::pair().unwrap();
        let runner = stand_in_runner(theirs, vec![]);
        let (helper, source) = helper_with_session_config(&root, ours, r#""damage_exports": 1, "#).await;

        let synced = helper.sync_back(1000, "sbx-1", vec![], None).await.unwrap();
        let (archive, big) = big_archive();
        assert_eq!(fs::read(source.join("big.txt")).unwrap(), big);
        let [retry] = synced.retries.as_slice() else {
            panic!("one re-export: {:?}", synced.retries)
        };
        assert_eq!(retry.runner_sha256, sha256_hex(&archive));
        assert_ne!(retry.received_sha256, retry.runner_sha256);
        assert!(retry.error.contains("arrived as sha256"), "{}", retry.error);
        let synced = helper.sync_back(1000, "sbx-1", vec![], None).await.unwrap();
        assert!(synced.retries.is_empty(), "only the first export: {:?}", synced.retries);

        helper.sessions.lock().await.clear();
        assert_eq!(runner.await.unwrap(), 3);
        fs::remove_dir_all(&root).ok();
    }

    #[cfg(feature = "fault-injection")]
    #[tokio::test]
    async fn damage_exports_as_many_as_the_attempts_gives_up_and_leaves_the_host_tree() {
        let root = temp_root("damage-all");
        let (ours, theirs) = UnixStream::pair().unwrap();
        let runner = stand_in_runner(theirs, vec![]);
        let extra = format!(r#""damage_exports": {SYNC_BACK_ATTEMPTS}, "#);
        let (helper, source) = helper_with_session_config(&root, ours, &extra).await;

        let error = helper.sync_back(1000, "sbx-1", vec![], None).await.unwrap_err();
        assert!(is_corrupt(&error), "{error:?}");
        assert_eq!(fs::read_to_string(source.join("old.txt")).unwrap(), "before");
        let synced = helper.sync_back(1000, "sbx-1", vec![], None).await.unwrap();
        assert!(synced.retries.is_empty(), "{:?}", synced.retries);
        assert!(!source.join("old.txt").exists());

        helper.sessions.lock().await.clear();
        assert_eq!(runner.await.unwrap(), SYNC_BACK_ATTEMPTS as usize + 1);
        fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn fetch_path_gives_up_on_a_repeated_run_without_leaving_its_tail() {
        let root = temp_root("fetch-repeat");
        let (ours, theirs) = UnixStream::pair().unwrap();
        let runner = stand_in_runner(theirs, vec![Damage::RepeatedRun; SYNC_BACK_ATTEMPTS as usize]);
        let (helper, _) = helper_with_session(&root, ours).await;
        fs::create_dir_all(root.join("source/L1")).unwrap();

        let error = helper.fetch_path(1000, "sbx-1", "L1").await.unwrap_err();
        assert!(is_corrupt(&error), "{error:?}");
        let (archive, _) = big_archive();
        assert_eq!(helper.fetch_path(1000, "sbx-1", "L1").await.unwrap(), (archive, vec![]));

        helper.sessions.lock().await.clear();
        assert_eq!(runner.await.unwrap(), SYNC_BACK_ATTEMPTS as usize + 1);
        fs::remove_dir_all(&root).ok();
    }

    /// Answers service starts and stops as a runner does, and returns the
    /// requests it saw.
    fn service_runner(stream: UnixStream) -> tokio::task::JoinHandle<Vec<RunnerRequest>> {
        tokio::spawn(async move {
            let mut stream = BufReader::new(stream);
            let mut seen = Vec::new();
            while let Ok(line) = read_json_line(&mut stream, MAX_RUNNER_FRAME).await {
                let request: RunnerRequest = serde_json::from_slice(&line).unwrap();
                let report = |id: &str, running| ServiceReport {
                    service_id: id.into(),
                    lease: "L1".into(),
                    uid: sandbox_protocol::GUEST_SERVICE_UID_BASE,
                    pid: 7,
                    running,
                    log_tail: String::new(),
                };
                let response = match &request {
                    RunnerRequest::StartService { request_id, service_id, .. } => RunnerResponse::ServiceStarted {
                        version: RUNNER_PROTOCOL_VERSION,
                        request_id: request_id.clone(),
                        service: report(service_id, true),
                    },
                    RunnerRequest::StopService { request_id, service_id, .. } => RunnerResponse::ServiceStopped {
                        version: RUNNER_PROTOCOL_VERSION,
                        request_id: request_id.clone(),
                        service: report(service_id, false),
                    },
                    other => panic!("unexpected {other:?}"),
                };
                seen.push(request);
                write_json_line(&mut stream, &response).await.unwrap();
            }
            seen
        })
    }

    /// Plays the runner's service port: checks the proof, accepts `web`,
    /// echoes what follows.
    fn service_port(dir: &Path) {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new().mode(0o700).recursive(true).create(dir).unwrap();
        let listener = tokio::net::UnixListener::bind(dir.join("service.sock")).unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut stream = BufReader::new(stream);
                    let line = read_json_line(&mut stream, 4096).await.unwrap();
                    let hello: sandbox_protocol::ServiceHello = serde_json::from_slice(&line).unwrap();
                    let ok = hello.proof == crate::service::proof("secret") && hello.service_id == "web";
                    let accept = sandbox_protocol::ServiceAccept { ok, error: (!ok).then(|| "no".to_owned()) };
                    write_json_line(&mut stream, &accept).await.unwrap();
                    let mut buf = [0_u8; 4];
                    if ok && stream.read_exact(&mut buf).await.is_ok() {
                        stream.get_mut().write_all(&buf).await.unwrap();
                    }
                });
            }
        });
    }

    fn service_spec(id: &str) -> ServiceSpec {
        ServiceSpec {
            sandbox_id: "sbx-1".into(),
            service_id: id.into(),
            lease: "L1".into(),
            argv: vec!["uvicorn".into(), "app:app".into()],
            env: std::collections::BTreeMap::new(),
            policy: "version: 1\n".into(),
            limits: None,
            ready_ms: 5_000,
            receipt: None,
        }
    }

    #[tokio::test]
    async fn only_a_started_service_is_connected_to_and_its_stop_forgets_it() {
        let root = temp_root("service");
        let (ours, theirs) = UnixStream::pair().unwrap();
        let runner = service_runner(theirs);
        let (helper, _) = helper_with_session(&root, ours).await;
        service_port(&root.join("state/sbx-1"));

        let never = helper.connect_service(1000, "sbx-1", "web").await.unwrap_err();
        assert!(matches!(never, HelperError::NotFound(_)), "{never}");
        let other = helper.start_service(1001, service_spec("web")).await.unwrap_err();
        assert!(matches!(other, HelperError::NotFound(_)), "another uid's sandbox: {other}");
        for (what, spec) in [
            ("id", ServiceSpec { service_id: "../web".into(), ..service_spec("web") }),
            ("lease", ServiceSpec { lease: "../L1".into(), ..service_spec("web") }),
            ("policy", ServiceSpec { policy: " ".into(), ..service_spec("web") }),
            ("ready", ServiceSpec { ready_ms: 0, ..service_spec("web") }),
        ] {
            let refused = helper.start_service(1000, spec).await.unwrap_err();
            assert!(matches!(refused, HelperError::InvalidRequest(_)), "{what}: {refused}");
        }

        let started = helper.start_service(1000, service_spec("web")).await.unwrap();
        assert!(started.running);
        let mut stream = helper.connect_service(1000, "sbx-1", "web").await.unwrap();
        stream.get_mut().write_all(b"ping").await.unwrap();
        let mut back = [0_u8; 4];
        stream.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"ping");
        assert!(helper.connect_service(1001, "sbx-1", "web").await.is_err(), "only the owner connects");

        let stopped = helper.stop_service(1000, "sbx-1", "web").await.unwrap();
        assert!(!stopped.running);
        let gone = helper.connect_service(1000, "sbx-1", "web").await.unwrap_err();
        assert!(matches!(gone, HelperError::NotFound(_)), "{gone}");

        helper.sessions.lock().await.clear();
        let seen = runner.await.unwrap();
        assert_eq!(seen.len(), 2, "the refused starts never reached the runner: {seen:?}");
        assert!(matches!(&seen[0], RunnerRequest::StartService { policy, lease, .. } if policy == "version: 1\n" && lease == "L1"));
        fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn with_a_broker_a_service_start_needs_its_receipt() {
        let root = temp_root("service-broker");
        let (ours, theirs) = UnixStream::pair().unwrap();
        let runner = service_runner(theirs);
        let extra = r#""broker": {"socket": "/nonexistent/gas-broker/helper.sock", "uid": 0}, "#;
        let (helper, _) = helper_with_session_config(&root, ours, extra).await;
        let unreceipted = helper.start_service(1000, service_spec("web")).await.unwrap_err();
        assert!(unreceipted.to_string().contains("without a broker receipt"), "{unreceipted}");
        let receipted = ServiceSpec { receipt: Some("service:s1:web:0".into()), ..service_spec("web") };
        let unredeemed = helper.start_service(1000, receipted).await.unwrap_err();
        assert!(matches!(unredeemed, HelperError::Rejected(_)), "a broker that is not there redeems nothing: {unredeemed}");
        helper.sessions.lock().await.clear();
        assert!(runner.await.unwrap().is_empty(), "nothing reached the runner");
        fs::remove_dir_all(&root).ok();
    }
}
