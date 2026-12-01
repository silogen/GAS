// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Services: the runner's end ([`sandbox_protocol::service`]).
//!
//! A start runs the server as a service uid of its own, under AXIS with the
//! policy the start carries, detached, in a directory of its own that is
//! AXIS's `{workspace}`; a shell under AXIS then enters its lease, which the
//! service group may read and pass through and nothing else of the guest's
//! may (the harness is not in that group). The runner's kill after every call
//! is by the tool uid, so a service outlives calls; its stop kills every
//! process of its uid.
//!
//! The listener bound at boot takes the host's connections, and splices each
//! to the service its hello names once the hello proves the runner's token.

use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, File, OpenOptions},
    io,
    os::unix::{
        fs::{DirBuilderExt, FileExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
    time::{Duration, Instant},
};

use nix::{
    sys::signal::{kill, killpg, Signal},
    unistd::Pid,
};
use sandbox_protocol::{
    read_json_line, valid_service_id, write_json_line, CallLimits, ServiceAccept, ServiceHello, ServiceReport,
    MAX_SERVICES, MAX_SERVICE_LOG_TAIL, MAX_SERVICE_READY_MS, RUNNER_PROTOCOL_VERSION, SERVICE_LOG_NAME,
    SERVICE_PROOF_CONTEXT, SERVICE_SOCKET_NAME,
};
use tokio::{
    io::BufReader,
    net::{UnixListener, UnixStream},
    sync::Semaphore,
    time::{sleep, timeout},
};

use crate::{Channel, RunnerConfig, RunnerError, ToolCommandSpec, ToolUser, Transport, AXIS_TMPDIR_NAME, SH_PATH, TOOL_PATH};

/// Run under AXIS by `sh -c`: enter the lease (`$0`), then become the server.
const ENTER_LEASE_SCRIPT: &str = r#"cd -- "$0" && exec "$@""#;
const ENV_PATH: &str = "/usr/bin/env";
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HELLO: usize = 1024;
/// Connections whose hello is still awaited; more are dropped at once.
const PENDING_HELLOS: usize = 8;
const READY_POLL: Duration = Duration::from_millis(50);

/// The services of this sandbox, shared by the runner's requests and the
/// listener's connections.
pub(crate) struct Services {
    /// What a hello's `proof` must be.
    proof: String,
    /// Services run as `service_user` plus their slot; without it (tests),
    /// as the runner, each in a process group of its own.
    service_user: Option<ToolUser>,
    /// The host can reach services: the listener is bound.
    listening: bool,
    running: Mutex<BTreeMap<String, Running>>,
}

struct Running {
    slot: u32,
    uid: u32,
    pid: i32,
    lease: String,
    dir: PathBuf,
    /// Its log, opened by the runner: read through this, never by its path,
    /// which the service could replace.
    log: File,
    child: Child,
}

/// What a `start_service` carries.
pub(crate) struct Start {
    pub(crate) service_id: String,
    pub(crate) lease: String,
    pub(crate) argv: Vec<String>,
    pub(crate) env: BTreeMap<String, String>,
    pub(crate) policy: String,
    pub(crate) limits: Option<CallLimits>,
    pub(crate) ready_ms: u64,
}

/// `hex(sha256(SERVICE_PROOF_CONTEXT ++ token))`.
pub(crate) fn proof(token: &str) -> String {
    crate::sha256_hex(format!("{SERVICE_PROOF_CONTEXT}{token}").as_bytes())
}

impl Services {
    /// The services, taking the host's connections on `listener` until they
    /// are dropped. Without one, every start is refused.
    pub(crate) fn new(config: &RunnerConfig, token: &str, listener: Option<Listener>) -> Arc<Self> {
        let services = Arc::new(Self {
            proof: proof(token),
            service_user: config.service_user,
            listening: listener.is_some(),
            running: Mutex::default(),
        });
        if let Some(listener) = listener {
            tokio::spawn(accept_loop(Arc::downgrade(&services), listener));
        }
        services
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Running>> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Until setpriv takes the service's uid the child is still the runner's,
    /// and a server that forks away from it keeps only the uid.
    fn alive(&self, running: &mut Running) -> bool {
        matches!(running.child.try_wait(), Ok(None))
            || (self.service_user.is_some() && !crate::live_pids_of(running.uid).is_empty())
    }

    fn report(&self, id: &str, running: &mut Running) -> ServiceReport {
        let alive = self.alive(running);
        ServiceReport {
            service_id: id.to_owned(),
            lease: running.lease.clone(),
            uid: running.uid,
            pid: running.pid,
            running: alive,
            log_tail: log_tail(&running.log),
        }
    }

    /// A free slot for `id`, forgetting services that ended. An id already
    /// running is refused: a start never replaces a running service.
    fn claim(&self, id: &str) -> Result<u32, RunnerError> {
        let mut running = self.lock();
        let ended: Vec<String> = running
            .iter_mut()
            .filter_map(|(name, service)| (!self.alive(service)).then(|| name.clone()))
            .collect();
        for name in ended {
            if let Some(mut service) = running.remove(&name) {
                self.end(&mut service);
            }
        }
        if running.contains_key(id) {
            return Err(RunnerError::Rejected(format!("service {id:?} is already running")));
        }
        (0..MAX_SERVICES)
            .find(|slot| running.values().all(|service| service.slot != *slot))
            .ok_or_else(|| RunnerError::Rejected(format!("this sandbox already runs {MAX_SERVICES} services")))
    }

    /// Starts `start` and waits for its socket.
    pub(crate) async fn start(&self, config: &RunnerConfig, start: Start) -> Result<ServiceReport, RunnerError> {
        let Start { service_id, lease, argv, env, policy, limits, ready_ms } = start;
        if !self.listening {
            return Err(RunnerError::Rejected("service_unreachable: this runner has no service port".into()));
        }
        if !valid_service_id(&service_id) {
            return Err(RunnerError::InvalidRequest(format!("invalid service id {service_id:?}")));
        }
        if ready_ms == 0 || ready_ms > MAX_SERVICE_READY_MS {
            return Err(RunnerError::InvalidRequest(format!("ready_ms must be 1..={MAX_SERVICE_READY_MS}")));
        }
        crate::validate_argv(&argv)?;
        crate::validate_environment(&env, &config.env_allow)?;
        let lease_root = crate::lease_dir(config, &lease)?;
        let lease_text = lease_root
            .to_str()
            .ok_or_else(|| RunnerError::InvalidRequest("the lease's path is not UTF-8".into()))?
            .to_owned();
        let policy_path = crate::write_call_policy(&config.call_policy_dir, &policy)?;
        let slot = self.claim(&service_id)?;
        let user = self.service_user.map(|base| ToolUser { uid: base.uid + slot, gid: base.gid });
        let uid = user.map_or_else(|| nix::unistd::getuid().as_raw(), |user| user.uid);
        if let Some(user) = user {
            kill_uid(user.uid);
            open_to_services(&config.workspace_path, 0o010, user.gid)?;
            open_to_services(&lease_root, 0o050, user.gid)?;
        }
        let dir = service_dir(config, &service_id, user)?;
        let socket = dir.join(SERVICE_SOCKET_NAME);
        let log = OpenOptions::new()
            .read(true)
            .append(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join(SERVICE_LOG_NAME))
            .map_err(|error| RunnerError::SpawnFailed(format!("service log: {error}")))?;

        // `axis run` passes on only the variables it knows, so the service's
        // own are set inside the sandbox.
        let mut inner = vec![ENV_PATH.to_owned()];
        inner.push(format!("GAS_SERVICE_DIR={}", dir.display()));
        inner.push(format!("GAS_SERVICE_SOCKET={}", socket.display()));
        inner.extend(env.iter().map(|(key, value)| format!("{key}={value}")));
        inner.extend([SH_PATH.to_owned(), "-c".into(), ENTER_LEASE_SCRIPT.into(), lease_text]);
        inner.extend(argv);
        let mut spec = service_command(config, user, &policy_path, dir.clone(), inner);
        spec.env = env;
        if let Some(limits) = &limits {
            let cgroup = config.call_cgroup.with_file_name(format!("gas-service-{slot}"));
            spec = crate::in_cgroup(spec, &crate::limit_call(&cgroup, limits, config.memory_total_mb)?);
        }
        let child = spawn(&spec, &dir, &socket, &log)?;
        let pid = i32::try_from(child.id()).map_err(|_| RunnerError::SpawnFailed("pid overflow".into()))?;
        let mut running = Running { slot, uid, pid, lease, dir, log, child };

        let deadline = Instant::now() + Duration::from_millis(ready_ms);
        let not_ready = loop {
            if fs::symlink_metadata(&socket).is_ok_and(|meta| meta.file_type().is_socket()) {
                break None;
            }
            if !self.alive(&mut running) {
                break Some("the service ended before its socket was there".to_owned());
            }
            if Instant::now() >= deadline {
                break Some(format!("no socket at $GAS_SERVICE_SOCKET within {ready_ms} ms"));
            }
            sleep(READY_POLL).await;
        };
        if let Some(why) = not_ready {
            self.end(&mut running);
            let tail = log_tail(&running.log);
            return Err(RunnerError::Rejected(format!("service_not_ready: {why}; its log ends: {tail}")));
        }
        let report = self.report(&service_id, &mut running);
        tracing::info!(service = %service_id, lease = %running.lease, uid, pid, "service started");
        self.lock().insert(service_id, running);
        Ok(report)
    }

    /// Stops `id` and forgets it.
    pub(crate) fn stop(&self, id: &str) -> Result<ServiceReport, RunnerError> {
        let Some(mut running) = self.lock().remove(id) else {
            return Err(RunnerError::Rejected(format!("no service {id:?} in this sandbox")));
        };
        self.end(&mut running);
        let report = self.report(id, &mut running);
        tracing::info!(service = %id, "service stopped");
        Ok(report)
    }

    /// Stops every service, at shutdown.
    pub(crate) fn stop_all(&self) {
        let all = std::mem::take(&mut *self.lock());
        for (_, mut running) in all {
            self.end(&mut running);
        }
    }

    /// Kills a service's processes and removes its directory. Its log stays
    /// readable through the runner's handle.
    fn end(&self, running: &mut Running) {
        let _ = killpg(Pid::from_raw(running.pid), Signal::SIGKILL);
        if self.service_user.is_some() {
            kill_uid(running.uid);
        }
        let _ = running.child.kill();
        let _ = running.child.wait();
        let _ = fs::remove_dir_all(&running.dir);
    }

    /// The socket of `id` while it runs.
    fn socket_of(&self, id: &str) -> Result<PathBuf, String> {
        let mut running = self.lock();
        let service = running.get_mut(id).ok_or_else(|| format!("no service {id:?}"))?;
        if !self.alive(service) {
            return Err(format!("service {id:?} has ended"));
        }
        Ok(service.dir.join(SERVICE_SOCKET_NAME))
    }
}

/// `[setpriv ...] axis run --policy <policy> -- <inner>` in `dir`, as the
/// service's uid when it has one.
fn service_command(
    config: &RunnerConfig,
    user: Option<ToolUser>,
    policy: &Path,
    dir: PathBuf,
    inner: Vec<String>,
) -> ToolCommandSpec {
    let mut args = Vec::new();
    let program = if let Some(user) = user {
        args.extend([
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
    args.extend(["run".into(), "--policy".into(), policy.to_string_lossy().into_owned(), "--".into()]);
    args.extend(inner);
    ToolCommandSpec { program, args, cwd: dir, env: BTreeMap::new(), project: None }
}

fn spawn(spec: &ToolCommandSpec, dir: &Path, socket: &Path, log: &File) -> Result<Child, RunnerError> {
    let failed = |error: io::Error| RunnerError::SpawnFailed(format!("service: {error}"));
    let tmpdir = dir.join(AXIS_TMPDIR_NAME);
    Command::new(&spec.program)
        .args(&spec.args)
        .current_dir(&spec.cwd)
        .env_clear()
        .env("PATH", TOOL_PATH)
        .env("HOME", dir)
        .env("TMPDIR", &tmpdir)
        .env("TMP", &tmpdir)
        .env("TEMP", &tmpdir)
        .env("LANG", "C.UTF-8")
        .env("GAS_SERVICE_DIR", dir)
        .env("GAS_SERVICE_SOCKET", socket)
        .envs(&spec.env)
        .stdin(Stdio::null())
        .stdout(log.try_clone().map_err(failed)?)
        .stderr(log.try_clone().map_err(failed)?)
        .process_group(0)
        .spawn()
        .map_err(failed)
}

/// The service's own directory, fresh: `<services_root>/<id>`, 0700, its uid's.
fn service_dir(config: &RunnerConfig, id: &str, user: Option<ToolUser>) -> Result<PathBuf, RunnerError> {
    let failed = |what: &Path, error: &dyn std::fmt::Display| {
        RunnerError::SpawnFailed(format!("service dir {}: {error}", what.display()))
    };
    let root = &config.services_root;
    match DirBuilder::new().mode(0o711).create(root) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(failed(root, &error)),
        _ => {}
    }
    let meta = fs::symlink_metadata(root).map_err(|error| failed(root, &error))?;
    if !meta.is_dir() || meta.uid() != nix::unistd::geteuid().as_raw() || meta.mode() & 0o022 != 0 {
        return Err(failed(root, &"not a directory only the runner can write"));
    }
    let dir = root.join(id);
    let cleared = match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(&dir),
        Ok(_) => fs::remove_file(&dir),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    };
    cleared.map_err(|error| failed(&dir, &error))?;
    DirBuilder::new().mode(0o700).create(&dir).map_err(|error| failed(&dir, &error))?;
    if let Some(user) = user {
        std::os::unix::fs::lchown(&dir, Some(user.uid), Some(user.gid)).map_err(|error| failed(&dir, &error))?;
    }
    Ok(dir)
}

/// Lets the service group through `path` (`bits` of the group's): the
/// workspace to pass, a lease to read. The tool user still owns it.
fn open_to_services(path: &Path, bits: u32, gid: u32) -> Result<(), RunnerError> {
    let failed = |error: io::Error| RunnerError::SpawnFailed(format!("{}: {error}", path.display()));
    let meta = fs::symlink_metadata(path).map_err(failed)?;
    if !meta.is_dir() {
        return Err(RunnerError::InvalidRequest(format!("{} is not a directory", path.display())));
    }
    std::os::unix::fs::lchown(path, None, Some(gid)).map_err(failed)?;
    let mode = (meta.mode() & 0o7777 & !0o070) | bits;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(failed)
}

fn kill_uid(uid: u32) {
    if uid == nix::unistd::getuid().as_raw() {
        return;
    }
    for _ in 0..100 {
        let pids = crate::live_pids_of(uid);
        if pids.is_empty() {
            break;
        }
        for pid in pids {
            let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
        }
        crate::reap_orphans();
    }
}

/// The end of the log, at most `MAX_SERVICE_LOG_TAIL` bytes.
fn log_tail(log: &File) -> String {
    let len = log.metadata().map_or(0, |meta| meta.len());
    let start = len.saturating_sub(MAX_SERVICE_LOG_TAIL as u64);
    let mut bytes = vec![0_u8; usize::try_from(len - start).unwrap_or(0)];
    let read = log.read_at(&mut bytes, start).unwrap_or(0);
    bytes.truncate(read);
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Where the host's connections come in: the guest's service port, or
/// `service.sock` beside the runner's unix socket.
pub(crate) enum Listener {
    Unix(UnixListener),
    #[cfg(feature = "vsock")]
    Vsock(tokio_vsock::VsockListener),
}

impl Listener {
    pub(crate) fn bind(transport: &Transport) -> Result<Self, RunnerError> {
        let failed = |error: io::Error| RunnerError::Configuration(format!("service listener: {error}"));
        match transport {
            Transport::Unix(path) => {
                let path = path.with_file_name("service.sock");
                let _ = fs::remove_file(&path);
                UnixListener::bind(&path).map(Self::Unix).map_err(failed)
            }
            #[cfg(feature = "vsock")]
            Transport::Vsock { .. } => tokio_vsock::VsockListener::bind(tokio_vsock::VsockAddr::new(
                tokio_vsock::VMADDR_CID_ANY,
                sandbox_protocol::SERVICE_VSOCK_PORT,
            ))
            .map(Self::Vsock)
            .map_err(failed),
            #[cfg(not(feature = "vsock"))]
            Transport::Vsock { .. } => Err(RunnerError::Configuration("built without vsock support".into())),
        }
    }

    /// The next connection. On the vsock, only the host's.
    async fn accept(&self) -> io::Result<Box<dyn Channel>> {
        match self {
            Self::Unix(listener) => Ok(Box::new(listener.accept().await?.0)),
            #[cfg(feature = "vsock")]
            Self::Vsock(listener) => {
                let (stream, peer) = listener.accept().await?;
                if peer.cid() != tokio_vsock::VMADDR_CID_HOST {
                    return Err(io::Error::other(format!("a service connection from cid {}, not the host", peer.cid())));
                }
                Ok(Box::new(stream))
            }
        }
    }
}

async fn accept_loop(services: Weak<Services>, listener: Listener) {
    let pending = Arc::new(Semaphore::new(PENDING_HELLOS));
    loop {
        let stream = match listener.accept().await {
            Ok(stream) => stream,
            Err(error) => {
                tracing::warn!(%error, "service port: connection dropped");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(services) = services.upgrade() else {
            return;
        };
        let Ok(permit) = Arc::clone(&pending).try_acquire_owned() else {
            tracing::warn!("service port: too many connections awaiting their hello; dropped one");
            continue;
        };
        tokio::spawn(async move {
            let mut stream = BufReader::new(stream);
            let hello = match timeout(HELLO_TIMEOUT, read_json_line(&mut stream, MAX_HELLO)).await {
                Ok(Ok(line)) => serde_json::from_slice::<ServiceHello>(&line).ok(),
                _ => None,
            };
            drop(permit);
            let target = match &hello {
                Some(hello) if hello.version == RUNNER_PROTOCOL_VERSION && same(&hello.proof, &services.proof) => {
                    services.socket_of(&hello.service_id)
                }
                _ => {
                    tracing::warn!("service port: a connection without the runner's proof; dropped");
                    return;
                }
            };
            drop(services);
            let server = match target {
                Ok(socket) => UnixStream::connect(&socket).await.map_err(|error| format!("the service's socket: {error}")),
                Err(error) => Err(error),
            };
            let accept = match &server {
                Ok(_) => ServiceAccept { ok: true, error: None },
                Err(error) => ServiceAccept { ok: false, error: Some(error.clone()) },
            };
            if write_json_line(&mut stream, &accept).await.is_err() {
                return;
            }
            if let Ok(mut server) = server {
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut server).await;
            }
        });
    }
}

/// Equal proofs, compared in time that depends only on their length.
fn same(presented: &str, expected: &str) -> bool {
    presented.len() == expected.len()
        && presented.bytes().zip(expected.bytes()).fold(0_u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

#[cfg(test)]
#[allow(clippy::pedantic)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// A runner's world in a scratch dir: a workspace with lease `L1`, a
    /// per-call policy dir, an `axis` that runs what follows its `--`, and
    /// the service port beside a would-be runner socket.
    struct World {
        root: PathBuf,
        config: RunnerConfig,
        port: PathBuf,
    }

    fn world(name: &str) -> World {
        let root = std::env::temp_dir().join(format!("runner-service-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("ws/L1")).unwrap();
        let axis = root.join("axis");
        fs::write(&axis, "#!/bin/sh\n# run --policy <policy> -- argv...\nshift 4\nexec \"$@\"\n").unwrap();
        fs::set_permissions(&axis, fs::Permissions::from_mode(0o755)).unwrap();
        let policy_dir = root.join("call-policy");
        crate::prepare_call_policy_dir(&policy_dir).unwrap();
        let config = RunnerConfig {
            workspace_path: root.join("ws"),
            axis_path: axis,
            call_policy_dir: policy_dir,
            services_root: root.join("services"),
            ..RunnerConfig::default()
        };
        World { port: root.join("service.sock"), root, config }
    }

    fn services(world: &World) -> Arc<Services> {
        let listener = Listener::bind(&Transport::Unix(world.root.join("runner.sock"))).unwrap();
        Services::new(&world.config, "secret", Some(listener))
    }

    fn start(id: &str, argv: &[&str], ready_ms: u64) -> Start {
        Start {
            service_id: id.into(),
            lease: "L1".into(),
            argv: argv.iter().map(ToString::to_string).collect(),
            env: BTreeMap::new(),
            policy: "version: 1\n".into(),
            limits: None,
            ready_ms,
        }
    }

    /// Plays the server: once the service's directory is there, binds its
    /// socket and echoes every connection.
    fn serve_echo(world: &World, id: &str) {
        let dir = world.config.services_root.join(id);
        tokio::spawn(async move {
            while !dir.join(SERVICE_LOG_NAME).exists() {
                sleep(Duration::from_millis(10)).await;
            }
            let listener = UnixListener::bind(dir.join(SERVICE_SOCKET_NAME)).unwrap();
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut read, mut write) = stream.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
    }

    async fn dial(port: &Path, proof: &str, id: &str) -> (BufReader<UnixStream>, Option<ServiceAccept>) {
        let mut stream = BufReader::new(UnixStream::connect(port).await.unwrap());
        let hello = ServiceHello { version: RUNNER_PROTOCOL_VERSION, proof: proof.into(), service_id: id.into() };
        write_json_line(&mut stream, &hello).await.unwrap();
        let accept = match timeout(Duration::from_secs(5), read_json_line(&mut stream, 4096)).await {
            Ok(Ok(line)) => Some(serde_json::from_slice(&line).unwrap()),
            _ => None,
        };
        (stream, accept)
    }

    #[tokio::test]
    async fn a_started_service_is_reached_only_with_the_proof_and_ends_with_its_stop() {
        let world = world("reach");
        let services = services(&world);
        serve_echo(&world, "web");
        let report = services.start(&world.config, start("web", &["sh", "-c", "echo up; exec sleep 30"], 5_000)).await.unwrap();
        assert!(report.running, "{report:?}");
        assert_eq!((report.service_id.as_str(), report.lease.as_str()), ("web", "L1"));

        let (mut stream, accept) = dial(&world.port, &proof("secret"), "web").await;
        assert_eq!(accept, Some(ServiceAccept { ok: true, error: None }));
        stream.get_mut().write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut echoed = [0_u8; 18];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"GET / HTTP/1.1\r\n\r\n");

        let (_, wrong) = dial(&world.port, &proof("not-the-token"), "web").await;
        assert_eq!(wrong, None, "a connection without the proof is dropped unanswered");
        let (_, unknown) = dial(&world.port, &proof("secret"), "api").await;
        assert!(matches!(unknown, Some(ServiceAccept { ok: false, .. })), "{unknown:?}");

        let again = services.start(&world.config, start("web", &["sleep", "30"], 1_000)).await.unwrap_err();
        assert!(again.to_string().contains("already running"), "{again}");

        let stopped = services.stop("web").unwrap();
        assert!(!stopped.running, "{stopped:?}");
        assert!(stopped.log_tail.contains("up"), "{stopped:?}");
        assert!(!world.config.services_root.join("web").exists(), "its directory goes with it");
        let (_, gone) = dial(&world.port, &proof("secret"), "web").await;
        assert!(matches!(gone, Some(ServiceAccept { ok: false, .. })), "{gone:?}");
        assert!(services.stop("web").is_err(), "a stopped service is forgotten");
        let _ = fs::remove_dir_all(&world.root);
    }

    #[tokio::test]
    async fn a_service_without_its_socket_in_time_or_that_ends_is_refused_and_stopped() {
        let world = world("ready");
        let services = services(&world);
        let late = services.start(&world.config, start("slow", &["sh", "-c", "echo booting; exec sleep 30"], 300)).await.unwrap_err();
        assert!(late.to_string().contains("service_not_ready") && late.to_string().contains("booting"), "{late}");
        assert!(services.stop("slow").is_err(), "a start that failed leaves no service");
        let ended = services.start(&world.config, start("dies", &["sh", "-c", "echo bye >&2; exit 3"], 5_000)).await.unwrap_err();
        assert!(ended.to_string().contains("ended before its socket") && ended.to_string().contains("bye"), "{ended}");
        let _ = fs::remove_dir_all(&world.root);
    }

    #[tokio::test]
    async fn a_start_is_refused_without_the_port_a_lease_a_policy_or_a_good_id() {
        let world = world("refused");
        let unreachable = Services::new(&world.config, "secret", None);
        let error = unreachable.start(&world.config, start("web", &["sleep", "1"], 1_000)).await.unwrap_err();
        assert!(error.to_string().contains("service_unreachable"), "{error}");

        let services = services(&world);
        for (what, bad) in [
            ("id", start("Web/..", &["sleep", "1"], 1_000)),
            ("ready", start("web", &["sleep", "1"], MAX_SERVICE_READY_MS + 1)),
            ("argv", start("web", &[], 1_000)),
        ] {
            assert!(services.start(&world.config, bad).await.is_err(), "{what}");
        }
        let mut no_lease = start("web", &["sleep", "1"], 1_000);
        no_lease.lease = "../L1".into();
        assert!(services.start(&world.config, no_lease).await.is_err());
        let mut no_policy = start("web", &["sleep", "1"], 1_000);
        no_policy.policy = " \n".into();
        assert!(services.start(&world.config, no_policy).await.is_err(), "a service never runs under the baked policy");
        let mut env = start("web", &["sleep", "1"], 1_000);
        env.env.insert("LD_PRELOAD".into(), "/tmp/x.so".into());
        assert!(services.start(&world.config, env).await.is_err());
        let _ = fs::remove_dir_all(&world.root);
    }

    #[tokio::test]
    async fn at_most_max_services_run_at_once() {
        let world = world("slots");
        let services = services(&world);
        for n in 0..MAX_SERVICES {
            let id = format!("s{n}");
            serve_echo(&world, &id);
            services.start(&world.config, start(&id, &["sleep", "30"], 5_000)).await.unwrap();
        }
        let full = services.start(&world.config, start("one-more", &["sleep", "30"], 1_000)).await.unwrap_err();
        assert!(full.to_string().contains("already runs"), "{full}");
        services.stop_all();
        assert!(services.stop("s0").is_err());
        let _ = fs::remove_dir_all(&world.root);
    }

    #[test]
    fn the_proof_is_bound_to_the_token() {
        assert_eq!(proof("secret"), proof("secret"));
        assert_ne!(proof("secret"), proof("secreT"));
        assert_ne!(proof("secret"), crate::sha256_hex(b"secret"), "not the token's bare digest");
        assert!(!proof("secret").contains("secret"));
    }
}
