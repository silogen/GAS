// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Isolation backends. A backend only boots something that runs
//! `sandbox-runner` and hands back the runner's (not yet authenticated)
//! stream. Authentication, ownership, and lifecycle live in `helper`.

use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::Write,
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use sandbox_protocol::{
    read_json_line, ImageRef, RunnerTemplateReady, SkillSetSpec, GUEST_HARNESS_GID, GUEST_HARNESS_UID,
    GUEST_TOOL_GID, GUEST_TOOL_UID, RUNNER_PROTOCOL_VERSION, RUNNER_VSOCK_PORT,
    TERMINAL_VSOCK_PORT, VIEW_DRIVE_LABEL,
};
use serde_json::json;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    process::{Child, Command},
    time::{sleep, timeout},
};

use crate::{
    config::{BackendConfig, FirecrackerConfig, HugePages, LocalDevConfig, OciConfig, Profile},
    oci, service::ServiceRoute, sha256_file, HelperError,
};

/// Guest path of the session workspace for microVM backends.
pub const GUEST_WORKSPACE: &str = "/work/session";
const GUEST_CID: u32 = 3;
const TOKEN_DRIVE_BYTES: usize = 4096;
/// Swept like a sandbox, so a template left by a crashed helper is rebuilt.
const TEMPLATE_DIR: &str = "sbx-template";
/// Swept like a sandbox, so each helper start packs the harness tree afresh.
const HARNESS_DIR: &str = "sbx-harness";
/// Swept like a sandbox, so each helper start copies and hashes the skill set afresh.
const SKILLS_DIR: &str = "sbx-skills";
/// 519 is X86_FEATURE_SHSTK (CPUID 7.0 ECX bit 7). KVM exposes CET to guests
/// since Linux 6.18, but Firecracker 1.13 snapshots do not carry its state: a
/// clone whose kernel enabled shadow stacks faults on its first XRSTORS.
const TEMPLATE_BOOT_ARGS: &str = "sandbox.snapshot=template clearcpuid=519";
// Firecracker opens these relative to its working directory, the sandbox's
// own dir; that is what points each clone restored from the template's
// snapshot at its own drives and vsock socket.
const WORKSPACE_DRIVE: &str = "workspace.ext4";
/// The harness's view, with `view_drive`: the guest's `/work/view`.
const VIEW_DRIVE: &str = "view.ext4";
const TOKEN_DRIVE: &str = "token.img";
/// Read-only harness tree, one image for every VM like the rootfs.
/// Firecracker `is_read_only: true`; guest mounts `ro`.
const HARNESS_DRIVE: &str = "harness.ext4";
/// Read-only skill set, one image for every VM; only when `skills_source` is
/// set. With `developer_skills`, each sandbox's own, in its dir.
const SKILLS_DRIVE: &str = "skills.ext4";
/// The set is at most `skills::MAX_TOTAL_BYTES` in `skills::MAX_FILES` files.
const SKILLS_SIZE_MIB: u64 = 8;
const VSOCK_SOCKET: &str = "vsock.sock";
const API_TIMEOUT: Duration = Duration::from_secs(60);
// Where a jailed Firecracker sees its files (see `firecracker_command`).
const JAIL_FIRECRACKER: &str = "/firecracker";
const JAIL_KERNEL: &str = "/vmlinux";
const JAIL_ROOTFS: &str = "/rootfs.ext4";
const JAIL_HARNESS: &str = "/harness.ext4";
const JAIL_SKILLS: &str = "/skills.ext4";
const JAIL_SANDBOX: &str = "/sandbox";
const JAIL_TEMPLATE: &str = "/template";

/// Full snapshot of a VM whose runner has probed AXIS and waits for restore.
pub struct Template {
    snapshot: PathBuf,
    memory: PathBuf,
}

pub struct LaunchRequest<'a> {
    pub sandbox_id: &'a str,
    /// Private 0700 directory owned by this sandbox.
    pub dir: &'a Path,
    pub token: &'a str,
    pub workspace_source: Option<&'a Path>,
    pub boot_timeout: Duration,
    /// When set, splice guest harness vsock to this gateway HTTP unix socket.
    pub harness_http_unix: Option<&'a Path>,
    /// The developer's skill set for this sandbox's skills drive.
    pub developer_skills: Option<&'a SkillSetSpec>,
}

pub struct Launched {
    pub process: Child,
    pub stream: UnixStream,
    /// The terminal port a harness on a `tty` is relayed on; `None` where
    /// the backend has none (a container, the snapshot template).
    pub terminal: Option<UnixListener>,
    /// The harness relay, which must end with the sandbox; `None` where the
    /// request set no `harness_http_unix` or the backend has no relay.
    pub(crate) harness_relay: Option<crate::harness_forward::HarnessRelay>,
    /// What became of the request's developer skill set: its digest on the
    /// drive, or why it is not there. `None` where the backend takes none.
    pub developer_skills: Option<Result<String, String>>,
}

#[allow(clippy::large_enum_variant)]
pub enum Backend {
    Firecracker {
        config: FirecrackerConfig,
        image: ImageRef,
        template: Option<Template>,
    },
    Oci {
        config: OciConfig,
        image: ImageRef,
        /// Marks this helper's containers, so a restart removes only its own.
        label: String,
    },
    LocalDev {
        config: LocalDevConfig,
    },
}

impl Backend {
    /// Resolves artifacts and verifies pinned digests once at startup, and
    /// builds the snapshot template when configured. `auto` takes the first
    /// candidate that gets that far; under `high_assurance` only Firecracker
    /// candidates are tried.
    pub async fn new(
        config: &BackendConfig,
        profile: Profile,
        state_dir: &Path,
        boot_timeout: Duration,
    ) -> Result<Self, HelperError> {
        match config {
            BackendConfig::Auto(auto) => {
                let mut failed = Vec::new();
                for candidate in &auto.prefer {
                    let kind = candidate.kind();
                    if profile == Profile::HighAssurance
                        && !matches!(candidate, BackendConfig::Firecracker(_))
                    {
                        tracing::info!(backend = kind, "skipped: profile high_assurance");
                        continue;
                    }
                    match Box::pin(Self::new(candidate, profile, state_dir, boot_timeout)).await {
                        Ok(backend) => {
                            tracing::info!(
                                backend = backend.name(),
                                assurance = backend.assurance(),
                                "backend selected"
                            );
                            return Ok(backend);
                        }
                        Err(error) => {
                            tracing::warn!(backend = kind, %error, "backend unusable");
                            failed.push(format!("{kind}: {error}"));
                        }
                    }
                }
                Err(HelperError::Config(format!(
                    "no usable backend ({})",
                    failed.join("; ")
                )))
            }
            BackendConfig::Oci(config) => {
                let (image, label) = oci::prepare(config, state_dir).await?;
                Ok(Self::Oci {
                    config: config.clone(),
                    image,
                    label,
                })
            }
            BackendConfig::Firecracker(fc) => {
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open("/dev/kvm")
                    .map_err(|error| HelperError::Config(format!("/dev/kvm: {error}")))?;
                let mut fc = fc.clone();
                for (name, path) in [("kernel", &mut fc.kernel), ("rootfs", &mut fc.rootfs)] {
                    *path = fs::canonicalize(&*path).map_err(|error| {
                        HelperError::Config(format!("{name} {}: {error}", path.display()))
                    })?;
                }
                let kernel =
                    verify_digest("kernel", &fc.kernel, fc.kernel_sha256.as_deref()).await?;
                let rootfs =
                    verify_digest("rootfs", &fc.rootfs, fc.rootfs_sha256.as_deref()).await?;
                let bwrap = fc.jail.enabled.then(|| fc.jail.bwrap.clone());
                if !fc.jail.enabled {
                    tracing::warn!("firecracker jail disabled: each VMM runs with the desk user's full view of the host");
                }
                for (name, path) in [
                    ("firecracker_bin", Some(&fc.firecracker_bin)),
                    ("mkfs_ext4", Some(&fc.mkfs_ext4)),
                    ("jail.bwrap", bwrap.as_ref()),
                ]
                .into_iter()
                .filter_map(|(name, path)| path.map(|path| (name, path)))
                {
                    if !path.is_file() {
                        let hint = if name == "jail.bwrap" {
                            " (install bubblewrap, or set \"jail\": {\"enabled\": false})"
                        } else {
                            ""
                        };
                        return Err(HelperError::Config(format!(
                            "{name} {} not found{hint}",
                            path.display()
                        )));
                    }
                }
                let (template, (skills_digest, skills_refused)) =
                    build_candidate_state(&mut fc, state_dir, boot_timeout).await?;
                let developer_skills = fc.developer_skills;
                Ok(Self::Firecracker {
                    config: fc,
                    image: ImageRef {
                        kernel_sha256: Some(kernel),
                        rootfs_sha256: Some(rootfs),
                        skills_digest,
                        skills_refused,
                        developer_skills,
                        ..ImageRef::default()
                    },
                    template,
                })
            }
            BackendConfig::LocalDev(local) => {
                tracing::warn!("local_dev backend: sandboxes are NOT isolated (tests only)");
                Ok(Self::LocalDev {
                    config: local.clone(),
                })
            }
        }
    }

    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Firecracker { .. } => "firecracker",
            Self::Oci { .. } => "container",
            Self::LocalDev { .. } => "local_dev",
        }
    }

    /// What stands between a tool and the host kernel: `high` a guest kernel
    /// in a microVM, `low` the host kernel itself (a container), `none` not
    /// even that.
    #[must_use]
    pub fn assurance(&self) -> &'static str {
        match self.name() {
            "firecracker" => "high",
            "container" => "low",
            _ => "none",
        }
    }

    #[must_use]
    pub fn image(&self) -> ImageRef {
        match self {
            Self::Firecracker { image, .. } | Self::Oci { image, .. } => image.clone(),
            Self::LocalDev { .. } => ImageRef::default(),
        }
    }

    /// How this backend's services are reached; a container has no service port.
    #[must_use]
    pub(crate) const fn service_route(&self) -> Option<ServiceRoute> {
        match self {
            Self::Firecracker { .. } => Some(ServiceRoute::Vsock),
            Self::LocalDev { .. } => Some(ServiceRoute::Local),
            Self::Oci { .. } => None,
        }
    }

    /// Workspace path as seen by the runner.
    #[must_use]
    pub fn workspace_path(&self, dir: &Path) -> String {
        match self {
            Self::Firecracker { .. } | Self::Oci { .. } => GUEST_WORKSPACE.into(),
            Self::LocalDev { .. } => dir.join("workspace").to_string_lossy().into_owned(),
        }
    }

    pub async fn launch(&self, request: &LaunchRequest<'_>) -> Result<Launched, HelperError> {
        match self {
            Self::Firecracker {
                config,
                template: Some(template),
                ..
            } => restore_firecracker(config, template, request).await,
            Self::Firecracker { config, .. } => launch_firecracker(config, request).await,
            Self::Oci { config, label, .. } => oci::launch(config, label, request).await,
            Self::LocalDev { config } => launch_local(config, request).await,
        }
    }

    /// Removes what outlives the sandbox's process. A container keeps running
    /// when the engine client that started it is killed.
    pub async fn cleanup(&self, sandbox_id: &str) {
        if let Self::Oci { config, .. } = self {
            oci::remove(config, sandbox_id).await;
        }
    }
}

impl BackendConfig {
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Firecracker(_) => "firecracker",
            Self::Oci(_) => "oci",
            Self::Auto(_) => "auto",
            Self::LocalDev(_) => "local_dev",
        }
    }
}

async fn verify_digest(
    name: &str,
    path: &Path,
    expected: Option<&str>,
) -> Result<String, HelperError> {
    let actual = sha256_file(path)
        .await
        .map_err(|error| HelperError::Config(format!("{name} {}: {error}", path.display())))?;
    if let Some(expected) = expected {
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(HelperError::Config(format!(
                "{name} digest mismatch: expected {expected}, found {actual}"
            )));
        }
    }
    Ok(actual)
}

async fn launch_firecracker(
    config: &FirecrackerConfig,
    request: &LaunchRequest<'_>,
) -> Result<Launched, HelperError> {
    let terminal = terminal_listener(&SocketDir::open(request.dir)?)?;
    let mut launched = boot_firecracker(
        config,
        request.dir,
        request.sandbox_id,
        &vm_config(config, false),
        request,
    )
    .await?;
    launched.terminal = Some(terminal);
    Ok(launched)
}

async fn boot_firecracker(
    config: &FirecrackerConfig,
    dir: &Path,
    id: &str,
    vm_config: &serde_json::Value,
    request: &LaunchRequest<'_>,
) -> Result<Launched, HelperError> {
    let developer_skills = prepare_drives(config, request).await?;
    write_private(
        &dir.join("vm.json"),
        &serde_json::to_vec_pretty(vm_config).map_err(internal)?,
    )?;
    let sockets = SocketDir::open(dir)?;
    let (listener, listener_path) = runner_listener(&sockets, dir)?;
    let harness_relay = request
        .harness_http_unix
        .map(|http| crate::harness_forward::start(&sockets, http))
        .transpose()?;
    let mut command = firecracker_command(config, dir, id, None)?;
    command.arg("--config-file").arg("vm.json");
    let process = command
        .spawn()
        .map_err(|error| HelperError::Unavailable(format!("spawn firecracker: {error}")))?;
    let mut launched =
        accept_runner(listener, &listener_path, process, request.boot_timeout, dir).await?;
    launched.harness_relay = harness_relay;
    launched.developer_skills = developer_skills;
    Ok(launched)
}

/// Restores a fresh VM from the template's snapshot. Its memory is mapped
/// copy-on-write from the template's memory file, so pages load on first
/// touch and nothing one clone writes is visible to another.
async fn restore_firecracker(
    config: &FirecrackerConfig,
    template: &Template,
    request: &LaunchRequest<'_>,
) -> Result<Launched, HelperError> {
    let started = Instant::now();
    let dir = request.dir;
    let developer_skills = prepare_drives(config, request).await?;
    let sockets = SocketDir::open(dir)?;
    let (listener, listener_path) = runner_listener(&sockets, dir)?;
    let harness_relay = request
        .harness_http_unix
        .map(|http| crate::harness_forward::start(&sockets, http))
        .transpose()?;
    let terminal = terminal_listener(&sockets)?;
    let template_dir = template.snapshot.parent().unwrap_or(Path::new("/"));
    let mut process = firecracker_command(config, dir, request.sandbox_id, Some(template_dir))?
        .spawn()
        .map_err(|error| HelperError::Unavailable(format!("spawn firecracker: {error}")))?;
    let (snapshot, memory) = if config.jail.enabled {
        let inside =
            |file: &Path| Path::new(JAIL_TEMPLATE).join(file.file_name().unwrap_or_default());
        (inside(&template.snapshot), inside(&template.memory))
    } else {
        (template.snapshot.clone(), template.memory.clone())
    };
    let mut load = json!({
        "snapshot_path": snapshot,
        "mem_backend": {"backend_type": "File", "backend_path": memory},
        "resume_vm": true,
    });
    // A clone's memory is a private mapping of the template's memory file,
    // which transparent huge pages cannot back; advising it only slowed the
    // clone's first touches (WSL2, Firecracker 1.17).
    if config.huge_pages == HugePages::Transparent {
        load["huge_pages"] = "None".into();
    }
    let api = sockets.path("api.sock");
    let loaded = async {
        wait_for_api(&api, &mut process, request.boot_timeout).await?;
        api_call(&api, "PUT", "/snapshot/load", &load).await
    }
    .await;
    if let Err(error) = loaded {
        let _ = process.kill().await;
        return Err(error);
    }
    let remaining = request
        .boot_timeout
        .saturating_sub(started.elapsed())
        .max(Duration::from_secs(1));
    let mut launched = accept_runner(listener, &listener_path, process, remaining, dir).await?;
    launched.terminal = Some(terminal);
    launched.harness_relay = harness_relay;
    launched.developer_skills = developer_skills;
    Ok(launched)
}

/// Boots the template VM, waits for its runner to finish the AXIS probe, and
/// takes a full snapshot of it. The template never receives a token or a
/// workspace; its drives exist only so the snapshot has devices for them.
async fn build_template(
    config: &FirecrackerConfig,
    dir: &Path,
    boot_timeout: Duration,
) -> Result<Template, HelperError> {
    let started = Instant::now();
    DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(|error| HelperError::Config(format!("template dir: {error}")))?;
    let request = LaunchRequest {
        sandbox_id: TEMPLATE_DIR,
        dir,
        token: "template",
        workspace_source: None,
        boot_timeout,
        harness_http_unix: None,
        developer_skills: None,
    };
    let failed = |error: HelperError| {
        HelperError::Config(format!(
            "snapshot template: {error}; see {}",
            dir.join("console.log").display()
        ))
    };
    let Launched {
        mut process,
        stream,
        ..
    } = boot_firecracker(
        config,
        dir,
        TEMPLATE_DIR,
        &vm_config(config, true),
        &request,
    )
    .await
    .map_err(failed)?;
    let booted = started.elapsed();
    if let Some(pid) = process.id() {
        let _ = write_private(&dir.join("pid"), format!("{pid}\n").as_bytes());
    }
    let mut stream = BufReader::new(stream);
    let snapshot = dir.join("vm.snap");
    let memory = dir.join("vm.mem");
    let sockets = SocketDir::open(dir)?;
    let api = sockets.path("api.sock");
    let taken = async {
        let line = timeout(boot_timeout, read_json_line(&mut stream, 4096))
            .await
            .map_err(|_| HelperError::Unavailable("template runner never reported ready".into()))?
            .map_err(|error| HelperError::Unavailable(format!("template runner: {error}")))?;
        let ready: RunnerTemplateReady = serde_json::from_slice(&line)
            .map_err(|error| HelperError::Unavailable(format!("template runner: {error}")))?;
        if ready.version != RUNNER_PROTOCOL_VERSION {
            return Err(HelperError::Unavailable(format!(
                "template runner protocol {}, helper protocol {RUNNER_PROTOCOL_VERSION}: rebuild the guest image and the helper from one tree",
                ready.version
            )));
        }
        if !ready.template_ready || ready.axis_mode != config.axis_mode {
            return Err(HelperError::Unavailable(format!(
                "template runner does not match mode {:?}: {ready:?}", config.axis_mode
            )));
        }
        let ready = started.elapsed();
        api_call(&api, "PATCH", "/vm", &json!({"state": "Paused"})).await?;
        api_call(
            &api,
            "PUT",
            "/snapshot/create",
            // Relative to the template dir, which is Firecracker's cwd jailed or not.
            &json!({"snapshot_type": "Full", "snapshot_path": "vm.snap", "mem_file_path": "vm.mem"}),
        )
        .await
        .map(|()| ready)
    }
    .await;
    let _ = process.kill().await;
    drop(stream);
    let ready = taken.map_err(failed)?;
    for name in [
        WORKSPACE_DRIVE,
        VIEW_DRIVE,
        TOKEN_DRIVE,
        SKILLS_DRIVE,
        "pid",
        "api.sock",
        VSOCK_SOCKET,
    ] {
        let _ = fs::remove_file(dir.join(name));
    }
    tracing::info!(
        template = %dir.display(),
        boot_ms = booted.as_millis(),
        probe_ms = ready.saturating_sub(booted).as_millis(),
        snapshot_ms = started.elapsed().saturating_sub(ready).as_millis(),
        build_ms = started.elapsed().as_millis(),
        "snapshot template ready"
    );
    Ok(Template { snapshot, memory })
}

/// Writes the sandbox's own drives, and returns what became of the request's
/// developer skill set (see [`Launched::developer_skills`]).
async fn prepare_drives(
    config: &FirecrackerConfig,
    request: &LaunchRequest<'_>,
) -> Result<Option<Result<String, String>>, HelperError> {
    build_workspace_image(
        config,
        &request.dir.join(WORKSPACE_DRIVE),
        request.workspace_source,
    )
    .await?;
    if config.view_drive {
        build_view_image(config, &request.dir.join(VIEW_DRIVE)).await?;
    }
    let developer_skills = if config.developer_skills {
        build_session_skills(config, request.dir, request.developer_skills).await?
    } else {
        None
    };
    // The token travels on its own root-only block device rather than the
    // kernel command line, which every guest process can read. The host
    // time rides along: a clone's clock otherwise resumes at the moment the
    // template was snapshotted.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(internal)?;
    write_private(
        &request.dir.join(TOKEN_DRIVE),
        &token_drive(request.token, now),
    )?;
    Ok(developer_skills)
}

/// Packs this sandbox's skills drive: GAS's set, copied again from the copy
/// the helper hashed at start, at its root, and the developer's set under
/// [`crate::skills::DEVELOPER_DIR`]. A developer set that is refused or does
/// not hash to its digest stays off the drive, which then holds GAS's set
/// alone; only a failure to pack the drive stops the sandbox.
async fn build_session_skills(
    config: &FirecrackerConfig,
    dir: &Path,
    set: Option<&SkillSetSpec>,
) -> Result<Option<Result<String, String>>, HelperError> {
    let tree = dir.join("skills-tree");
    let source = dir.join("skills-developer");
    let staged = stage_session_skills(
        config.skills_tree.as_deref().map(|(tree, digest)| (tree.as_path(), digest.as_str())),
        set,
        &source,
        &tree,
    );
    let packed = match staged {
        Ok(outcome) => build_skills_image(config, &dir.join(SKILLS_DRIVE), &tree)
            .await
            .map(|()| outcome),
        Err(error) => Err(error),
    };
    let _ = fs::remove_dir_all(&tree);
    let _ = fs::remove_dir_all(&source);
    packed
}

/// The tree [`build_session_skills`] packs; see there.
fn stage_session_skills(
    gas: Option<(&Path, &str)>,
    set: Option<&SkillSetSpec>,
    source: &Path,
    tree: &Path,
) -> Result<Option<Result<String, String>>, HelperError> {
    if let Some((from, digest)) = gas {
        let copied = crate::skills::stage(from, tree)
            .map_err(|reason| HelperError::Unavailable(format!("GAS's skill set: {reason}")))?;
        if !copied.eq_ignore_ascii_case(digest) {
            return Err(HelperError::Unavailable(format!(
                "GAS's skill set changed since the helper started: {copied}, not {digest}"
            )));
        }
    } else {
        crate::skills::make_dir(tree).map_err(HelperError::Internal)?;
    }
    let Some(set) = set else {
        return Ok(None);
    };
    let developer = tree.join(crate::skills::DEVELOPER_DIR);
    if fs::symlink_metadata(&developer).is_ok() {
        return Ok(Some(Err(format!(
            "GAS's skill set has its own {}",
            crate::skills::DEVELOPER_DIR
        ))));
    }
    let outcome = if crate::config::is_tree_digest(&set.digest) {
        crate::skills::write_set(set, source)
            .and_then(|()| crate::skills::stage(source, &developer))
            .and_then(|digest| {
                if digest.eq_ignore_ascii_case(&set.digest) {
                    Ok(digest)
                } else {
                    Err(format!(
                        "developer skills digest mismatch: expected {}, found {digest}",
                        set.digest
                    ))
                }
            })
    } else {
        Err(format!(
            "developer skills digest must be sha256:<64 hex>, got {:?}",
            set.digest.chars().take(80).collect::<String>()
        ))
    };
    if outcome.is_err() {
        let _ = fs::remove_dir_all(&developer);
    }
    Ok(Some(outcome))
}

/// Builds the shared harness image, the skills image when configured, and,
/// when configured, the snapshot template, which then has the skills drive.
/// All live at fixed paths under `state_dir`, so a candidate that fails
/// clears them: `auto` may then try another Firecracker candidate. A failed
/// template moves to `sbx-template-failed-<n>`, keeping its `console.log`;
/// the next helper start sweeps it like any `sbx-` dir. Returns the template,
/// and the skill set's digest or the reason it was refused.
async fn build_candidate_state(
    fc: &mut FirecrackerConfig,
    state_dir: &Path,
    boot_timeout: Duration,
) -> Result<(Option<Template>, (Option<String>, Option<String>)), HelperError> {
    let built = async {
        fc.harness_image = build_shared_harness(fc, &state_dir.join(HARNESS_DIR)).await?;
        let skills = build_shared_skills(fc, &state_dir.join(SKILLS_DIR)).await?;
        let skills = match skills {
            Skills::Unset => (None, None),
            Skills::Packed { image, digest } => {
                fc.skills_image = Some(image);
                if fc.developer_skills {
                    fc.skills_tree = Some(Box::new((state_dir.join(SKILLS_DIR).join("tree"), digest.clone())));
                }
                (Some(digest), None)
            }
            Skills::Refused(reason) => (None, Some(reason)),
        };
        let template = if fc.snapshot_template {
            Some(build_template(fc, &state_dir.join(TEMPLATE_DIR), boot_timeout).await?)
        } else {
            None
        };
        Ok((template, skills))
    }
    .await;
    let Err(error) = built else {
        return built;
    };
    fc.skills_image = None;
    fc.skills_tree = None;
    let _ = fs::remove_dir_all(state_dir.join(HARNESS_DIR));
    let _ = fs::remove_dir_all(state_dir.join(SKILLS_DIR));
    let template = state_dir.join(TEMPLATE_DIR);
    if !template.exists() {
        return Err(error);
    }
    let Some(kept) = (1..=64)
        .map(|n| state_dir.join(format!("{TEMPLATE_DIR}-failed-{n}")))
        .find(|path| !path.exists())
    else {
        let _ = fs::remove_dir_all(&template);
        return Err(error);
    };
    if fs::rename(&template, &kept).is_err() {
        let _ = fs::remove_dir_all(&template);
        return Err(error);
    }
    Err(match error {
        HelperError::Config(message) => {
            HelperError::Config(format!("{message} (moved to {})", kept.display()))
        }
        other => other,
    })
}

/// Packs the harness tree once per helper start. Every VM reads the same
/// image, so packing it per sandbox cost a full `mkfs.ext4 -d` (about 1 s for
/// a Claude tree) on each create.
async fn build_shared_harness(
    config: &FirecrackerConfig,
    dir: &Path,
) -> Result<PathBuf, HelperError> {
    let started = Instant::now();
    DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(|error| HelperError::Config(format!("harness dir: {error}")))?;
    let image = dir.join(HARNESS_DRIVE);
    build_harness_image(config, &image, config.harness_source.as_deref())
        .await
        .map_err(|error| HelperError::Config(format!("harness image: {error}")))?;
    tracing::info!(
        image = %image.display(),
        build_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "harness image ready"
    );
    Ok(image)
}

/// The skill set as the helper found it at start.
enum Skills {
    /// No `skills_source`: no drive.
    Unset,
    /// Packed from a copy whose digest is the pin.
    Packed { image: PathBuf, digest: String },
    /// Configured but refused, and why. Every sandbox boots without the drive,
    /// and the handle and `describe` carry the reason, so a launcher can
    /// leave the set out of the model's prompt or stop.
    Refused(String),
}

/// Packs the skill set once per helper start, from a private copy whose
/// digest is the pin, so the drive holds exactly the bytes that were hashed.
/// A set that is refused or does not hash to its pin leaves no drive; only
/// a state dir the helper cannot create stops it.
async fn build_shared_skills(
    config: &FirecrackerConfig,
    dir: &Path,
) -> Result<Skills, HelperError> {
    let (Some(source), Some(pin)) = (&config.skills_source, &config.skills_digest) else {
        return Ok(Skills::Unset);
    };
    let started = Instant::now();
    DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(|error| HelperError::Config(format!("skills dir: {error}")))?;
    let tree = dir.join("tree");
    let packed = pack_skills(config, source, pin, dir, &tree).await;
    // With developer_skills each sandbox's drive is packed from this copy.
    if packed.is_err() || !config.developer_skills {
        let _ = fs::remove_dir_all(&tree);
    }
    match packed {
        Ok((image, digest)) => {
            tracing::info!(
                image = %image.display(),
                digest = %digest,
                build_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                "skills image ready"
            );
            Ok(Skills::Packed { image, digest })
        }
        Err(reason) => {
            tracing::error!(%reason, "skill set refused: sandboxes boot without the skills drive");
            Ok(Skills::Refused(reason))
        }
    }
}

/// Copies `source` into `tree`, checks the copy against `pin`, and packs it
/// into `dir`; the error is the reason the set is refused.
async fn pack_skills(
    config: &FirecrackerConfig,
    source: &Path,
    pin: &str,
    dir: &Path,
    tree: &Path,
) -> Result<(PathBuf, String), String> {
    let digest = crate::skills::stage(source, tree)
        .map_err(|reason| format!("skills_source {}: {reason}", source.display()))?;
    if !digest.eq_ignore_ascii_case(pin) {
        return Err(format!(
            "skills digest mismatch: expected {pin}, found {digest}"
        ));
    }
    let image = dir.join(SKILLS_DRIVE);
    build_skills_image(config, &image, tree)
        .await
        .map_err(|error| format!("skills image: {error}"))?;
    Ok((image, digest))
}

/// Guest connects to host CID 2 port P; Firecracker forwards it to `<uds>_<P>`.
fn runner_listener(
    sockets: &SocketDir,
    dir: &Path,
) -> Result<(UnixListener, PathBuf), HelperError> {
    let name = format!("{VSOCK_SOCKET}_{RUNNER_VSOCK_PORT}");
    Ok((bind_private(sockets, &name)?, dir.join(name)))
}

/// The terminal port, for a harness started on a `tty`. Unlike the runner's
/// channel it stays open, since any guest process can dial it until the
/// runner does; the terminal admits only the runner's hello.
fn terminal_listener(sockets: &SocketDir) -> Result<UnixListener, HelperError> {
    bind_private(sockets, &format!("{VSOCK_SOCKET}_{TERMINAL_VSOCK_PORT}"))
}

/// Runs Firecracker in the sandbox dir. Jailed (the default), bubblewrap first gives
/// it fresh user, mount, pid, network, ipc, uts and cgroup namespaces, no
/// capabilities and no environment, and a read-only root holding only its
/// binary, kernel, rootfs and `/dev/kvm`, plus the sandbox dir (and, for a
/// clone, the template read-only). A guest that escapes into the VMM then
/// reaches nothing of the desk user's but this sandbox's own files.
fn firecracker_command(
    config: &FirecrackerConfig,
    dir: &Path,
    id: &str,
    template_dir: Option<&Path>,
) -> Result<Command, HelperError> {
    let console = console_log(dir)?;
    let mut command = if config.jail.enabled {
        let mut command = Command::new(&config.jail.bwrap);
        command.args(jail_args(config, dir, template_dir));
        command
    } else {
        let mut command = Command::new(&config.firecracker_bin);
        command.current_dir(dir);
        command
    };
    command
        .arg("--api-sock")
        .arg("api.sock")
        .arg("--id")
        .arg(id)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(console.try_clone().map_err(internal)?)
        .stderr(console)
        .kill_on_drop(true);
    Ok(command)
}

fn jail_args(
    config: &FirecrackerConfig,
    dir: &Path,
    template_dir: Option<&Path>,
) -> Vec<std::ffi::OsString> {
    let mut args: Vec<std::ffi::OsString> = [
        // --unshare-all only tries the user and cgroup namespaces.
        "--unshare-all",
        "--unshare-user",
        "--unshare-cgroup",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--cap-drop",
        "ALL",
        "--dev",
        "/dev",
        "--dev-bind",
        "/dev/kvm",
        "/dev/kvm",
        "--proc",
        "/proc",
    ]
    .into_iter()
    .map(Into::into)
    .collect();
    let mut bind = |flag: &str, from: &Path, to: &str| {
        args.extend([flag.into(), from.into(), to.into()]);
    };
    bind("--ro-bind", &config.firecracker_bin, JAIL_FIRECRACKER);
    bind("--ro-bind", &config.kernel, JAIL_KERNEL);
    bind("--ro-bind", &config.rootfs, JAIL_ROOTFS);
    bind("--ro-bind", &config.harness_image, JAIL_HARNESS);
    if let Some(skills) = config.skills_image.as_ref().filter(|_| !config.developer_skills) {
        bind("--ro-bind", skills, JAIL_SKILLS);
    }
    bind("--bind", dir, JAIL_SANDBOX);
    if let Some(template) = template_dir {
        bind("--ro-bind", template, JAIL_TEMPLATE);
    }
    args.extend([
        "--remount-ro".into(),
        "/".into(),
        "--chdir".into(),
        JAIL_SANDBOX.into(),
    ]);
    args.extend(["--".into(), JAIL_FIRECRACKER.into()]);
    args
}

async fn wait_for_api(api: &Path, process: &mut Child, limit: Duration) -> Result<(), HelperError> {
    let deadline = Instant::now() + limit;
    while !api.exists() {
        if let Some(status) = process.try_wait().map_err(internal)? {
            return Err(HelperError::Unavailable(format!(
                "firecracker exited before its API was up ({status})"
            )));
        }
        if Instant::now() >= deadline {
            return Err(HelperError::Unavailable(
                "firecracker API never came up".into(),
            ));
        }
        sleep(Duration::from_millis(1)).await;
    }
    Ok(())
}

/// One request on Firecracker's API socket; any 2xx is success.
async fn api_call(
    api: &Path,
    method: &str,
    path: &str,
    body: &serde_json::Value,
) -> Result<(), HelperError> {
    let body = serde_json::to_vec(body).map_err(internal)?;
    let exchange = async {
        let mut stream = UnixStream::connect(api).await?;
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
             Accept: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(&body).await?;
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        let status: u16 = line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap_or(0);
        let mut length = 0_usize;
        loop {
            line.clear();
            if reader.read_line(&mut line).await? == 0 || line.trim_end().is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse().unwrap_or(0);
                }
            }
        }
        let mut reply = vec![0_u8; length.min(64 * 1024)];
        reader.read_exact(&mut reply).await?;
        Ok::<_, std::io::Error>((status, reply))
    };
    let (status, reply) = timeout(API_TIMEOUT, exchange)
        .await
        .map_err(|_| HelperError::Unavailable(format!("firecracker {method} {path} timed out")))?
        .map_err(|error| {
            HelperError::Unavailable(format!("firecracker {method} {path}: {error}"))
        })?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(HelperError::Unavailable(format!(
            "firecracker {method} {path}: HTTP {status} {}",
            String::from_utf8_lossy(&reply).trim()
        )))
    }
}

/// Firecracker `--config-file` body. No network interface is configured: the
/// only channel out of the guest is the vsock to this helper. Drive and vsock
/// paths are relative to the sandbox dir (see [`WORKSPACE_DRIVE`]).
fn vm_config(config: &FirecrackerConfig, template: bool) -> serde_json::Value {
    let template_arg = if template { TEMPLATE_BOOT_ARGS } else { "" };
    let (kernel, rootfs, harness) = if config.jail.enabled {
        (
            PathBuf::from(JAIL_KERNEL),
            PathBuf::from(JAIL_ROOTFS),
            PathBuf::from(JAIL_HARNESS),
        )
    } else {
        (
            config.kernel.clone(),
            config.rootfs.clone(),
            config.harness_image.clone(),
        )
    };
    let mut drives = vec![
        json!({"drive_id": "rootfs", "path_on_host": rootfs, "is_root_device": true, "is_read_only": true}),
        json!({"drive_id": "workspace", "path_on_host": WORKSPACE_DRIVE, "is_root_device": false, "is_read_only": false}),
        json!({"drive_id": "token", "path_on_host": TOKEN_DRIVE, "is_root_device": false, "is_read_only": true}),
        json!({"drive_id": "harness", "path_on_host": harness, "is_root_device": false, "is_read_only": true}),
    ];
    // With developer_skills every VM has the drive, each its own: relative to
    // the sandbox dir, so a clone of the template opens its own.
    let skills = if config.developer_skills {
        Some(PathBuf::from(SKILLS_DRIVE))
    } else if config.jail.enabled {
        config.skills_image.as_ref().map(|_| PathBuf::from(JAIL_SKILLS))
    } else {
        config.skills_image.clone()
    };
    if let Some(skills) = skills {
        drives.push(
            json!({"drive_id": "skills", "path_on_host": skills, "is_root_device": false, "is_read_only": true}),
        );
    }
    // Last, after the skill set when there is one: the guest finds the view by
    // its label, never by its place.
    if config.view_drive {
        drives.push(json!({"drive_id": "view", "path_on_host": VIEW_DRIVE, "is_root_device": false, "is_read_only": false}));
    }
    json!({
        "boot-source": {
            "kernel_image_path": kernel,
            // Setting boot_args replaces Firecracker's default command line, so
            // its i8042 flags are repeated here: without them the guest spends
            // ~450 ms probing the keyboard controller Firecracker emulates only
            // for the reboot=k reset. panic=-1: a failed init exits the VMM at
            // once instead of after a 1 s delay.
            "boot_args": format!(
                "console=ttyS0 reboot=k panic=-1 pci=off quiet ro \
                 i8042.noaux i8042.nomux i8042.dumbkbd \
                 init=/sbin/sandbox-init sandbox.axis_mode={} {template_arg} {}",
                config.axis_mode.as_str(),
                config.boot_args_extra
            ).split_whitespace().collect::<Vec<_>>().join(" "),
        },
        "drives": drives,
        "machine-config": machine_config(config),
        "vsock": {"guest_cid": GUEST_CID, "uds_path": VSOCK_SOCKET},
    })
}

fn machine_config(config: &FirecrackerConfig) -> serde_json::Value {
    let mut machine =
        json!({"vcpu_count": config.vcpus, "mem_size_mib": config.mem_mib, "smt": false});
    // Left out by default: Firecracker before 1.17 rejects the field.
    if config.huge_pages == HugePages::Transparent {
        machine["huge_pages"] = "Transparent".into();
    }
    machine
}

async fn build_workspace_image(
    config: &FirecrackerConfig,
    image: &Path,
    source: Option<&Path>,
) -> Result<(), HelperError> {
    build_drive_image(config, image, "workspace", (GUEST_TOOL_UID, GUEST_TOOL_GID), source).await
}

/// The view drive: empty, the harness's own, as large as the workspace drive.
async fn build_view_image(config: &FirecrackerConfig, image: &Path) -> Result<(), HelperError> {
    build_drive_image(config, image, VIEW_DRIVE_LABEL, (GUEST_HARNESS_UID, GUEST_HARNESS_GID), None).await
}

async fn build_drive_image(
    config: &FirecrackerConfig,
    image: &Path,
    label: &str,
    (uid, gid): (u32, u32),
    source: Option<&Path>,
) -> Result<(), HelperError> {
    let size = config
        .workspace_size_mib
        .checked_mul(1024 * 1024)
        .ok_or_else(|| HelperError::Config("workspace_size_mib too large".into()))?;
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(image)
        .map_err(internal)?;
    file.set_len(size).map_err(internal)?;
    drop(file);
    let mut command = Command::new(&config.mkfs_ext4);
    command.args([
        "-q",
        "-F",
        "-L",
        label,
        // Disposable per-session disk: no journal keeps creation fast and sparse.
        "-O",
        "^has_journal",
        "-E",
        &format!("root_owner={uid}:{gid},nodiscard"),
    ]);
    if let Some(source) = source {
        command.arg("-d").arg(source);
    }
    let output = command
        .arg(image)
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|error| HelperError::Unavailable(format!("mkfs.ext4: {error}")))?;
    if !output.status.success() {
        return Err(HelperError::Unavailable(format!(
            "mkfs.ext4 failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// Read-only Firecracker drive for the harness tree. Owner: this helper.
/// `is_read_only: true` in vm.json; guest mounts `-o ro`. Empty if `source` is
/// unset so snapshots still have a vdd.
async fn build_harness_image(
    config: &FirecrackerConfig,
    image: &Path,
    source: Option<&Path>,
) -> Result<(), HelperError> {
    let size = config
        .harness_size_mib
        .checked_mul(1024 * 1024)
        .ok_or_else(|| HelperError::Config("harness_size_mib too large".into()))?;
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(image)
        .map_err(internal)?;
    file.set_len(size).map_err(internal)?;
    drop(file);
    let mut command = Command::new(&config.mkfs_ext4);
    command.args([
        "-q",
        "-F",
        "-L",
        "harness",
        "-O",
        "^has_journal",
        "-E",
        &format!("root_owner={GUEST_HARNESS_UID}:{GUEST_HARNESS_GID},nodiscard"),
    ]);
    if let Some(source) = source {
        command.arg("-d").arg(source);
    }
    let output = command
        .arg(image)
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|error| HelperError::Unavailable(format!("mkfs.ext4 harness: {error}")))?;
    if !output.status.success() {
        return Err(HelperError::Unavailable(format!(
            "mkfs.ext4 harness failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// Read-only Firecracker drive for the skill set, from the staged copy.
/// `is_read_only: true` in vm.json; the guest mounts it `ro` at `/skills`.
async fn build_skills_image(
    config: &FirecrackerConfig,
    image: &Path,
    tree: &Path,
) -> Result<(), HelperError> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(image)
        .map_err(internal)?;
    file.set_len(SKILLS_SIZE_MIB * 1024 * 1024)
        .map_err(internal)?;
    drop(file);
    let output = Command::new(&config.mkfs_ext4)
        .args([
            "-q",
            "-F",
            "-L",
            "skills",
            "-O",
            "^has_journal",
            "-E",
            "root_owner=0:0,nodiscard",
            "-d",
        ])
        .arg(tree)
        .arg(image)
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|error| HelperError::Unavailable(format!("mkfs.ext4 skills: {error}")))?;
    if !output.status.success() {
        return Err(HelperError::Unavailable(format!(
            "mkfs.ext4 skills failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// `<token>\n<unix seconds>.<nanoseconds>\n`, zero-padded to one block.
fn token_drive(token: &str, now: Duration) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(TOKEN_DRIVE_BYTES);
    bytes.extend_from_slice(token.as_bytes());
    bytes.push(b'\n');
    bytes.extend_from_slice(format!("{}.{:09}\n", now.as_secs(), now.subsec_nanos()).as_bytes());
    bytes.resize(TOKEN_DRIVE_BYTES, 0);
    bytes
}

async fn launch_local(
    config: &LocalDevConfig,
    request: &LaunchRequest<'_>,
) -> Result<Launched, HelperError> {
    let dir = request.dir;
    let workspace = dir.join("workspace");
    fs::create_dir(&workspace).map_err(internal)?;
    if let Some(source) = request.workspace_source {
        let status = Command::new("cp")
            .arg("-a")
            .arg("--no-dereference")
            .arg(format!("{}/.", source.display()))
            .arg(&workspace)
            .status()
            .await
            .map_err(internal)?;
        if !status.success() {
            return Err(HelperError::Unavailable("copy workspace failed".into()));
        }
    }
    let token_path = dir.join("token");
    write_private(&token_path, request.token.as_bytes())?;
    let listener_path = dir.join("runner.sock");
    let sockets = SocketDir::open(dir)?;
    let listener = bind_private(&sockets, "runner.sock")?;
    // The runner dials the sibling of its own socket for a terminal.
    let terminal = bind_private(&sockets, "terminal.sock")?;
    let console = console_log(dir)?;
    let mut command = Command::new(&config.runner_bin);
    command
        .arg0(format!("sandbox-runner@{}", request.sandbox_id))
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env(
            "SANDBOX_RUNNER_TRANSPORT",
            format!("unix:{}", listener_path.display()),
        )
        .env("SANDBOX_RUNNER_TOKEN_FILE", &token_path)
        .env("SANDBOX_RUNNER_WORKSPACE", &workspace)
        .env("SANDBOX_RUNNER_AXIS", &config.axis)
        .env("SANDBOX_RUNNER_POLICY", &config.policy)
        .env("SANDBOX_RUNNER_CALL_POLICY_DIR", dir.join("call-policy"))
        .stdin(Stdio::null())
        .stdout(console.try_clone().map_err(internal)?)
        .stderr(console)
        .kill_on_drop(true);
    if let Some(canary) = &config.canary {
        command.env("SANDBOX_RUNNER_CANARY", canary);
    }
    let process = command
        .spawn()
        .map_err(|error| HelperError::Unavailable(format!("spawn runner: {error}")))?;
    let mut launched = accept_runner(listener, &listener_path, process, request.boot_timeout, dir).await?;
    launched.terminal = Some(terminal);
    Ok(launched)
}

/// Accepts exactly one connection, then removes the listener so nothing else
/// can ever reach this sandbox's channel.
pub(crate) async fn accept_runner(
    listener: UnixListener,
    listener_path: &Path,
    mut process: Child,
    boot_timeout: Duration,
    dir: &Path,
) -> Result<Launched, HelperError> {
    let accepted = timeout(boot_timeout, async {
        tokio::select! {
            accepted = listener.accept() => accepted.map(|(stream, _)| stream).map_err(internal),
            status = process.wait() => Err(HelperError::Unavailable(format!(
                "sandbox exited during boot ({}); see {}",
                status.map_or_else(|error| error.to_string(), |status| status.to_string()),
                dir.join("console.log").display()
            ))),
        }
    })
    .await;
    drop(listener);
    let _ = fs::remove_file(listener_path);
    match accepted {
        Ok(Ok(stream)) => Ok(Launched {
            process,
            stream,
            terminal: None,
            harness_relay: None,
            developer_skills: None,
        }),
        Ok(Err(error)) => {
            let _ = process.kill().await;
            Err(error)
        }
        Err(_) => {
            let _ = process.kill().await;
            Err(HelperError::Unavailable(format!(
                "runner did not connect within {} ms; see {}",
                boot_timeout.as_millis(),
                dir.join("console.log").display()
            )))
        }
    }
}

/// An open handle on a sandbox dir, for reaching the sockets in it. A dir
/// below a long `state_dir` can exceed the 107 bytes of `sun_path`;
/// `/proc/self/fd/<n>/<name>` stays short wherever the dir lives.
///
/// The dir is opened `O_DIRECTORY|O_NOFOLLOW` and checked on that handle:
/// mode 0700, our uid. Every `path` resolves through the handle, so a socket
/// lands in the dir that was checked.
pub(crate) struct SocketDir(fs::File);

impl SocketDir {
    pub(crate) fn open(dir: &Path) -> Result<Self, HelperError> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
            .open(dir)
            .map_err(|error| {
                HelperError::Internal(format!("open socket parent {}: {error}", dir.display()))
            })?;
        let meta = file.metadata().map_err(internal)?;
        let mode = meta.mode() & 0o777;
        if mode != 0o700 {
            return Err(HelperError::Internal(format!(
                "socket parent {} mode {mode:o} want 700",
                dir.display()
            )));
        }
        let uid = nix::unistd::Uid::current().as_raw();
        if meta.uid() != uid {
            return Err(HelperError::Internal(format!(
                "socket parent {} uid {} want {uid}",
                dir.display(),
                meta.uid()
            )));
        }
        Ok(Self(file))
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}/{name}", self.0.as_raw_fd()))
    }
}

/// Bind a Unix socket named `name` in a checked dir.
///
/// `bind(2)` takes no flags and Linux has no `bindat`, so this is not
/// `O_NOFOLLOW` on the socket path. Equivalent that holds: the bind goes
/// through the handle `SocketDir::open` checked, bind-to-temp-then-rename
/// (no missing-path window). This is the host-side listen path Firecracker
/// dials as `<uds_path>_<PORT>` — guest-initiated vsock has no CONNECT
/// handshake and no CID on the Unix peer.
pub(crate) fn bind_private(sockets: &SocketDir, name: &str) -> Result<UnixListener, HelperError> {
    let tmp = sockets.path(&format!(".{name}.bind-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let listener = UnixListener::bind(&tmp).map_err(internal)?;
    if let Err(error) = fs::rename(&tmp, sockets.path(name)) {
        let _ = fs::remove_file(&tmp);
        return Err(internal(error));
    }
    Ok(listener)
}

pub(crate) fn console_log(dir: &Path) -> Result<std::fs::File, HelperError> {
    OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(dir.join("console.log"))
        .map_err(internal)
}

pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<(), HelperError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(internal)?;
    file.write_all(bytes).map_err(internal)
}

pub(crate) fn internal(error: impl std::fmt::Display) -> HelperError {
    HelperError::Internal(error.to_string())
}

#[cfg(test)]
#[allow(clippy::pedantic)]
mod tests {
    use super::*;
    use sandbox_protocol::HARNESS_VSOCK_PORT;

    fn fc_config() -> FirecrackerConfig {
        FirecrackerConfig {
            axis_mode: sandbox_protocol::AxisMode::PerCall,
            firecracker_bin: "/opt/fc/firecracker".into(),
            kernel: "/opt/fc/vmlinux".into(),
            kernel_sha256: None,
            rootfs: "/opt/fc/rootfs.ext4".into(),
            rootfs_sha256: None,
            vcpus: 2,
            mem_mib: 512,
            workspace_size_mib: 64,
            harness_source: None,
            harness_size_mib: 64,
            harness_image: "/state/sbx-harness/harness.ext4".into(),
            view_drive: false,
            skills_source: None,
            skills_digest: None,
            skills_image: None,
            developer_skills: false,
            skills_tree: None,
            mkfs_ext4: "/usr/sbin/mkfs.ext4".into(),
            boot_args_extra: String::new(),
            snapshot_template: false,
            jail: crate::config::JailConfig {
                enabled: false,
                ..Default::default()
            },
            huge_pages: HugePages::None,
        }
    }

    #[test]
    fn axis_mode_guest_init_requires_a_single_known_pin() {
        let init = include_str!("../../../guest/sandbox-init");
        // Only run the setup between proc becoming available and the first
        // drive attach; replace all privileged operations at that boundary.
        let before_drives = init.split_once("case \" $(cat /proc/cmdline) \"").unwrap().0;
        let script = before_drives
            .replace("mount -t proc", "mount(){ :; }; mountpoint(){ :; }; mkdir(){ :; }; cat(){ printf '%s' \"$CMDLINE\"; }\nmount -t proc");
        let run = |line: &str| std::process::Command::new("/bin/sh")
            .args(["-c", &format!("{script}\nprintf '%s' \"${{GAS_EXPERIMENTAL_AXIS_MODE-}}\"")])
            .env_clear().env("CMDLINE", line).output().unwrap();
        for name in ["per_call", "per_lease", "none"] {
            let out = run(&format!("init=/sbin/sandbox-init sandbox.axis_mode={name} sandbox.snapshot=template"));
            assert!(out.status.success());
            assert_eq!(out.stdout, name.as_bytes());
        }
        for line in ["", "sandbox.axis_mode=", "sandbox.axis_mode=no", "sandbox.axis_mode=none sandbox.axis_mode=per_call"] {
            assert!(!run(line).status.success(), "{line}");
        }
    }

    #[test]
    fn axis_mode_is_pinned_on_both_cold_and_template_boot() {
        for mode in ["per_call", "per_lease", "none"] {
            let mut config = fc_config();
            config.axis_mode = sandbox_protocol::AxisMode::parse(mode).unwrap();
            for template in [false, true] {
                let vm = vm_config(&config, template);
                let args = vm["boot-source"]["boot_args"].as_str().unwrap();
                assert_eq!(args.split_whitespace().filter_map(|s| s.strip_prefix("sandbox.axis_mode=")).collect::<Vec<_>>(), [mode]);
            }
        }
    }

    #[test]
    fn vm_has_readonly_root_token_drive_vsock_and_no_network() {
        let vm = vm_config(&fc_config(), false);
        assert!(vm.get("network-interfaces").is_none());
        let drives = vm["drives"].as_array().unwrap();
        let ids: Vec<&str> = drives
            .iter()
            .map(|d| d["drive_id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ids,
            ["rootfs", "workspace", "token", "harness"],
            "sandbox-init relies on vda/vdb/vdc/vdd"
        );
        assert_eq!(drives[0]["is_read_only"], true);
        assert_eq!(drives[1]["is_read_only"], false);
        assert_eq!(drives[2]["is_read_only"], true);
        assert_eq!(drives[3]["is_read_only"], true);
        assert_eq!(
            drives[3]["path_on_host"], "/state/sbx-harness/harness.ext4",
            "one harness image shared by every VM, like the rootfs"
        );
        assert_eq!(
            [
                &drives[1]["path_on_host"],
                &drives[2]["path_on_host"],
                &vm["vsock"]["uds_path"]
            ],
            ["workspace.ext4", "token.img", "vsock.sock"],
            "relative to the sandbox dir, so snapshot clones open their own"
        );
        let boot_args = vm["boot-source"]["boot_args"].as_str().unwrap();
        assert!(boot_args.contains("init=/sbin/sandbox-init"));
        assert!(!boot_args.contains("token"));
        assert!(!boot_args.contains("sandbox.snapshot"));
        let template = vm_config(&fc_config(), true);
        assert!(template["boot-source"]["boot_args"]
            .as_str()
            .unwrap()
            .ends_with(TEMPLATE_BOOT_ARGS));
    }

    #[test]
    fn the_view_drive_comes_last_and_only_when_configured() {
        let ids = |config: &FirecrackerConfig| {
            vm_config(config, false)["drives"]
                .as_array()
                .unwrap()
                .iter()
                .map(|d| d["drive_id"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(&fc_config()), ["rootfs", "workspace", "token", "harness"]);
        let config = FirecrackerConfig { view_drive: true, ..fc_config() };
        assert_eq!(ids(&config), ["rootfs", "workspace", "token", "harness", "view"]);
        let vm = vm_config(&config, false);
        let view = &vm["drives"][4];
        assert_eq!(view["path_on_host"], "view.ext4", "relative to the sandbox dir, so each clone has its own");
        assert_eq!(view["is_read_only"], false);
        assert_eq!(vm_config(&config, true)["drives"][4]["drive_id"], "view", "the template has it too, for the snapshot");
        let both = FirecrackerConfig { view_drive: true, skills_image: Some("/state/sbx-skills/skills.ext4".into()), ..fc_config() };
        assert_eq!(ids(&both), ["rootfs", "workspace", "token", "harness", "skills", "view"], "the view stays last, after the skill set");
    }

    #[test]
    fn a_skill_set_is_a_fifth_read_only_drive_shared_by_every_vm() {
        let mut config = fc_config();
        config.skills_image = Some("/state/sbx-skills/skills.ext4".into());
        let vm = vm_config(&config, false);
        let drives = vm["drives"].as_array().unwrap();
        let ids: Vec<&str> = drives
            .iter()
            .map(|d| d["drive_id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ids,
            ["rootfs", "workspace", "token", "harness", "skills"],
            "sandbox-attach mounts vde at /skills"
        );
        assert_eq!(drives[4]["is_read_only"], true);
        assert_eq!(drives[4]["path_on_host"], "/state/sbx-skills/skills.ext4");
        let template = vm_config(&config, true);
        assert_eq!(
            template["drives"][4], vm["drives"][4],
            "the template's snapshot has the drive its clones open"
        );

        config.jail.enabled = true;
        assert_eq!(
            vm_config(&config, false)["drives"][4]["path_on_host"],
            "/skills.ext4"
        );
        let args = jail_args(&config, Path::new("/state/sbx-1"), None);
        let binds: Vec<String> = args
            .windows(3)
            .filter(|w| w[0] == "--ro-bind")
            .map(|w| format!("{} {}", w[1].to_string_lossy(), w[2].to_string_lossy()))
            .collect();
        assert!(
            binds.contains(&"/state/sbx-skills/skills.ext4 /skills.ext4".to_owned()),
            "{binds:?}"
        );
    }

    #[test]
    fn with_developer_skills_every_vm_has_its_own_skills_drive() {
        let config = FirecrackerConfig { developer_skills: true, view_drive: true, ..fc_config() };
        for template in [false, true] {
            let vm = vm_config(&config, template);
            let drives = vm["drives"].as_array().unwrap();
            let ids: Vec<&str> = drives.iter().map(|d| d["drive_id"].as_str().unwrap()).collect();
            assert_eq!(ids, ["rootfs", "workspace", "token", "harness", "skills", "view"], "vde, with no set of GAS's too");
            assert_eq!(drives[4]["path_on_host"], SKILLS_DRIVE, "relative to the sandbox dir, so each clone opens its own");
            assert_eq!(drives[4]["is_read_only"], true);
        }
        let jailed = FirecrackerConfig {
            developer_skills: true,
            skills_image: Some("/state/sbx-skills/skills.ext4".into()),
            jail: crate::config::JailConfig { enabled: true, ..Default::default() },
            ..fc_config()
        };
        assert_eq!(vm_config(&jailed, false)["drives"][4]["path_on_host"], SKILLS_DRIVE);
        let args = jail_args(&jailed, Path::new("/state/sbx-1"), None);
        assert!(!args.iter().any(|a| a == JAIL_SKILLS), "the shared image is not the VM's drive");
    }

    fn developer_set(dir: &Path, script: &str) -> SkillSetSpec {
        let spec = |digest: String| SkillSetSpec {
            digest,
            entries: vec![
                sandbox_protocol::SkillSetEntry { path: "lint".into(), dir: true, executable: false, text: None },
                sandbox_protocol::SkillSetEntry {
                    path: "lint/SKILL.md".into(),
                    dir: false,
                    executable: false,
                    text: Some("---\nname: lint\ndescription: Lint it.\n---\n".into()),
                },
                sandbox_protocol::SkillSetEntry { path: "lint/run.sh".into(), dir: false, executable: true, text: Some(script.into()) },
            ],
        };
        crate::skills::write_set(&spec(String::new()), &dir.join("probe")).unwrap();
        let digest = crate::skills::stage(&dir.join("probe"), &dir.join("probe-tree")).unwrap();
        spec(digest)
    }

    #[test]
    fn a_sandbox_s_skills_tree_holds_gas_s_set_and_the_developer_s_beside_it() {
        let dir = std::env::temp_dir().join(format!("sbx-session-skills-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("gas/review")).unwrap();
        fs::write(dir.join("gas/review/SKILL.md"), "---\nname: review\ndescription: Review it.\n---\n").unwrap();
        let gas = crate::skills::stage(&dir.join("gas"), &dir.join("gas-tree")).unwrap();
        let gas_tree = dir.join("gas-tree");
        let set = developer_set(&dir, "#!/bin/sh\necho lint\n");

        let tree = dir.join("t1");
        let out = stage_session_skills(Some((&gas_tree, &gas)), Some(&set), &dir.join("s1"), &tree).unwrap();
        assert_eq!(out, Some(Ok(set.digest.clone())));
        assert!(tree.join("review/SKILL.md").is_file() && tree.join(".developer/lint/run.sh").is_file());

        let mut wrong = set.clone();
        wrong.digest = gas.clone();
        let tree = dir.join("t2");
        let out = stage_session_skills(Some((&gas_tree, &gas)), Some(&wrong), &dir.join("s2"), &tree).unwrap();
        assert!(matches!(&out, Some(Err(why)) if why.contains("developer skills digest mismatch")), "{out:?}");
        assert!(tree.join("review/SKILL.md").is_file() && !tree.join(".developer").exists(), "GAS's set alone");

        let mut bad = set.clone();
        bad.entries.push(sandbox_protocol::SkillSetEntry { path: "../escape".into(), dir: false, executable: false, text: Some("x".into()) });
        let out = stage_session_skills(None, Some(&bad), &dir.join("s3"), &dir.join("t3")).unwrap();
        assert!(matches!(&out, Some(Err(why)) if why.contains("bad_name")), "{out:?}");
        assert!(!dir.join("escape").exists() && !dir.join("t3/.developer").exists());

        let out = stage_session_skills(None, None, &dir.join("s4"), &dir.join("t4")).unwrap();
        assert_eq!(out, None);
        assert!(dir.join("t4").is_dir(), "an empty drive still has its root");

        assert!(stage_session_skills(Some((&gas_tree, &set.digest)), None, &dir.join("s5"), &dir.join("t5")).is_err(),
            "a copy of GAS's set that no longer hashes to its digest stops the sandbox");
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_sandbox_s_skills_drive_is_packed_with_both_sets() {
        let mkfs = Path::new("/usr/sbin/mkfs.ext4");
        let debugfs = Path::new("/usr/sbin/debugfs");
        if !mkfs.exists() || !debugfs.exists() {
            eprintln!("skipping: e2fsprogs not installed");
            return;
        }
        let dir = std::env::temp_dir().join(format!("sbx-session-drive-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sbx")).unwrap();
        let set = developer_set(&dir, "#!/bin/sh\necho lint\n");
        let config = FirecrackerConfig { developer_skills: true, ..fc_config() };
        let out = build_session_skills(&config, &dir.join("sbx"), Some(&set)).await.unwrap();
        assert_eq!(out, Some(Ok(set.digest.clone())));
        let image = dir.join("sbx").join(SKILLS_DRIVE);
        let ask = |request: &str| {
            let out = std::process::Command::new(debugfs).args(["-R", request]).arg(&image).output().unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        assert!(ask("stats").contains("Filesystem volume name:   skills"), "{}", ask("stats"));
        assert!(ask("ls -l /.developer/lint").contains("run.sh"), "{}", ask("ls -l /.developer/lint"));
        assert!(!dir.join("sbx/skills-tree").exists() && !dir.join("sbx/skills-developer").exists(), "only the image stays");
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_view_image_is_empty_labelled_and_the_harness_s() {
        let mkfs = Path::new("/usr/sbin/mkfs.ext4");
        let debugfs = Path::new("/usr/sbin/debugfs");
        if !mkfs.exists() || !debugfs.exists() {
            eprintln!("skipping: e2fsprogs not installed");
            return;
        }
        let dir = std::env::temp_dir().join(format!("sbx-viewimg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let image = dir.join(VIEW_DRIVE);
        build_view_image(&fc_config(), &image).await.unwrap();
        let ask = |request: &str| {
            let out = std::process::Command::new(debugfs).args(["-R", request]).arg(&image).output().unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        assert!(ask("stats").contains(&format!("Filesystem volume name:   {VIEW_DRIVE_LABEL}")), "{}", ask("stats"));
        let root = ask("stat /");
        assert!(root.contains(&format!("User: {GUEST_HARNESS_UID}")) && root.contains(&format!("Group: {GUEST_HARNESS_GID}")), "{root}");
        let listing = ask("ls -l /");
        assert!(!listing.lines().any(|line| line.contains(".py") || line.contains("src")), "{listing}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn shared_skills_image_holds_the_pinned_set_and_a_refused_set_none() {
        use std::os::unix::fs::PermissionsExt;
        let mkfs = Path::new("/usr/sbin/mkfs.ext4");
        let debugfs = Path::new("/usr/sbin/debugfs");
        if !mkfs.exists() || !debugfs.exists() {
            eprintln!("skipping: e2fsprogs not installed");
            return;
        }
        let root = std::env::temp_dir().join(format!("sbx-skillsimg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("set/review/scripts")).unwrap();
        fs::write(
            root.join("set/review/SKILL.md"),
            "---\nname: review\ndescription: Review.\n---\n",
        )
        .unwrap();
        fs::write(
            root.join("set/review/scripts/check.sh"),
            "#!/bin/sh\necho checked\n",
        )
        .unwrap();
        fs::set_permissions(
            root.join("set/review/scripts/check.sh"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let pin = crate::skills::stage(&root.join("set"), &root.join("pin-tree")).unwrap();

        let mut config = fc_config();
        assert!(matches!(
            build_shared_skills(&config, &root.join("none"))
                .await
                .unwrap(),
            Skills::Unset
        ));
        assert!(!root.join("none").exists(), "no set, no drive");

        config.skills_source = Some(root.join("set"));
        config.skills_digest = Some(pin.to_uppercase().replacen("SHA256:", "sha256:", 1));
        let Skills::Packed { image, digest } = build_shared_skills(&config, &root.join(SKILLS_DIR))
            .await
            .unwrap()
        else {
            panic!("the pinned set is packed");
        };
        assert_eq!(image, root.join(SKILLS_DIR).join(SKILLS_DRIVE));
        assert_eq!(
            digest, pin,
            "the handle reports the digest the helper computed"
        );
        assert!(
            !root.join(SKILLS_DIR).join("tree").exists(),
            "only the image is kept"
        );
        let debug = |request: &str| {
            let out = std::process::Command::new(debugfs)
                .args(["-R", request])
                .arg(&image)
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        assert_eq!(
            debug("cat /review/scripts/check.sh"),
            "#!/bin/sh\necho checked\n"
        );
        assert!(debug("stat /review/scripts/check.sh").contains("Mode:  0755"));
        assert!(debug("stat /review/SKILL.md").contains("Mode:  0644"));

        config.skills_digest = Some(format!("sha256:{}", "0".repeat(64)));
        let Skills::Refused(reason) = build_shared_skills(&config, &root.join("sbx-skills-wrong"))
            .await
            .unwrap()
        else {
            panic!("a wrong pin is refused, not fatal");
        };
        assert!(
            reason.contains("skills digest mismatch") && reason.contains(&pin),
            "{reason}"
        );
        assert!(
            !root.join("sbx-skills-wrong").join(SKILLS_DRIVE).exists(),
            "nothing is packed"
        );
        assert!(!root.join("sbx-skills-wrong").join("tree").exists());

        std::os::unix::fs::symlink("/etc/shadow", root.join("set/review/shadow")).unwrap();
        config.skills_digest = Some(pin.clone());
        let Skills::Refused(reason) = build_shared_skills(&config, &root.join("sbx-skills-link"))
            .await
            .unwrap()
        else {
            panic!("a link is refused, not fatal");
        };
        assert!(reason.contains("symlink: review/shadow"), "{reason}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn huge_pages_reach_firecracker_only_when_asked_for() {
        let mut config = fc_config();
        assert!(vm_config(&config, false)["machine-config"]
            .get("huge_pages")
            .is_none());
        config.huge_pages = HugePages::Transparent;
        assert_eq!(
            vm_config(&config, false)["machine-config"]["huge_pages"],
            "Transparent"
        );
    }

    #[tokio::test]
    async fn sockets_bind_below_a_dir_longer_than_sun_path() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir()
            .join(format!("sbx-long-{}", std::process::id()))
            .join("d".repeat(120))
            .join("sbx-0123456789abcdef");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let sockets = SocketDir::open(&dir).unwrap();
        let (listener, path) = runner_listener(&sockets, &dir).unwrap();
        assert!(path.as_os_str().len() > 108 && path.exists());
        let name = path.file_name().unwrap().to_str().unwrap();
        let _client = UnixStream::connect(sockets.path(name)).await.unwrap();
        listener.accept().await.unwrap();
        let _ = fs::remove_dir_all(dir.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn jail_shows_the_vmm_only_its_own_files() {
        let mut config = fc_config();
        config.jail.enabled = true;
        let args = jail_args(
            &config,
            Path::new("/state/sbx-1"),
            Some(Path::new("/state/sbx-template")),
        );
        let line = args
            .iter()
            .map(|a| a.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(line.starts_with(
            "--unshare-all --unshare-user --unshare-cgroup --die-with-parent --new-session --clearenv --cap-drop ALL"
        ));
        let binds: Vec<String> = args
            .windows(3)
            .filter(|w| w[0] == "--bind" || w[0] == "--ro-bind" || w[0] == "--dev-bind")
            .map(|w| {
                format!(
                    "{} {} {}",
                    w[0].to_string_lossy(),
                    w[1].to_string_lossy(),
                    w[2].to_string_lossy()
                )
            })
            .collect();
        assert_eq!(
            binds,
            [
                "--dev-bind /dev/kvm /dev/kvm",
                "--ro-bind /opt/fc/firecracker /firecracker",
                "--ro-bind /opt/fc/vmlinux /vmlinux",
                "--ro-bind /opt/fc/rootfs.ext4 /rootfs.ext4",
                "--ro-bind /state/sbx-harness/harness.ext4 /harness.ext4",
                "--bind /state/sbx-1 /sandbox",
                "--ro-bind /state/sbx-template /template",
            ]
        );
        assert!(line.ends_with("--remount-ro / --chdir /sandbox -- /firecracker"));
        let vm = vm_config(&config, false);
        assert_eq!(vm["boot-source"]["kernel_image_path"], "/vmlinux");
        assert_eq!(vm["drives"][0]["path_on_host"], "/rootfs.ext4");
        assert_eq!(vm["drives"][3]["path_on_host"], "/harness.ext4");
    }

    #[tokio::test]
    async fn shared_harness_image_is_packed_once_with_the_tree() {
        let mkfs = Path::new("/usr/sbin/mkfs.ext4");
        let debugfs = Path::new("/usr/sbin/debugfs");
        if !mkfs.exists() || !debugfs.exists() {
            eprintln!("skipping: e2fsprogs not installed");
            return;
        }
        let root = std::env::temp_dir().join(format!("sbx-harnessimg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("tree/bin")).unwrap();
        fs::write(root.join("tree/bin/claude"), "#!/bin/sh\n").unwrap();
        let mut config = fc_config();
        config.harness_source = Some(root.join("tree"));
        let image = build_shared_harness(&config, &root.join(HARNESS_DIR))
            .await
            .unwrap();
        assert_eq!(image, root.join(HARNESS_DIR).join(HARNESS_DRIVE));
        let listing = std::process::Command::new(debugfs)
            .args(["-R", "cat /bin/claude"])
            .arg(&image)
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&listing.stdout), "#!/bin/sh\n");
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_candidate_failing_after_the_pack_leaves_the_next_one_a_clean_state_dir() {
        let mkfs = Path::new("/usr/sbin/mkfs.ext4");
        let debugfs = Path::new("/usr/sbin/debugfs");
        if !mkfs.exists() || !debugfs.exists() {
            eprintln!("skipping: e2fsprogs not installed");
            return;
        }
        let root = std::env::temp_dir().join(format!("sbx-candidates-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("tree/bin")).unwrap();
        fs::create_dir_all(root.join("state")).unwrap();
        fs::write(root.join("tree/bin/claude"), "#!/bin/sh\n").unwrap();
        let state = root.join("state");

        let mut first = fc_config();
        first.harness_source = Some(root.join("tree"));
        first.firecracker_bin = "/bin/false".into();
        first.snapshot_template = true;
        let Err(error) = build_candidate_state(&mut first, &state, Duration::from_secs(5)).await
        else {
            panic!("a template booting /bin/false built");
        };
        assert!(error.to_string().contains("snapshot template"), "{error}");
        assert!(!state.join(HARNESS_DIR).exists());
        assert!(!state.join(TEMPLATE_DIR).exists());
        let kept = state.join(format!("{TEMPLATE_DIR}-failed-1"));
        assert!(kept.join("console.log").is_file(), "the failed boot's log is kept");
        assert!(error.to_string().contains(&*kept.to_string_lossy()), "{error}");

        let mut second = fc_config();
        second.harness_source = Some(root.join("tree"));
        let (template, skills) = build_candidate_state(&mut second, &state, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(template.is_none());
        assert_eq!(skills, (None, None));
        assert_eq!(
            second.harness_image,
            state.join(HARNESS_DIR).join(HARNESS_DRIVE)
        );
        let listing = std::process::Command::new(debugfs)
            .args(["-R", "cat /bin/claude"])
            .arg(&second.harness_image)
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&listing.stdout), "#!/bin/sh\n");
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn workspace_image_contains_the_source_tree() {
        let mkfs = Path::new("/usr/sbin/mkfs.ext4");
        let debugfs = Path::new("/usr/sbin/debugfs");
        if !mkfs.exists() || !debugfs.exists() {
            eprintln!("skipping: e2fsprogs not installed");
            return;
        }
        let dir = std::env::temp_dir().join(format!("sbx-wsimg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src/pkg")).unwrap();
        fs::write(dir.join("src/pkg/lib.py"), "print('hi')\n").unwrap();
        let image = dir.join("workspace.ext4");
        build_workspace_image(&fc_config(), &image, Some(&dir.join("src")))
            .await
            .unwrap();
        let listing = std::process::Command::new(debugfs)
            .args(["-R", "cat /pkg/lib.py"])
            .arg(&image)
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&listing.stdout), "print('hi')\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn token_drive_is_one_padded_block() {
        let drive = token_drive("abc", Duration::new(1_759_240_000, 5));
        assert_eq!(drive.len(), TOKEN_DRIVE_BYTES);
        let text = b"abc\n1759240000.000000005\n";
        assert_eq!(&drive[..text.len()], text);
        assert!(drive[text.len()..].iter().all(|&byte| byte == 0));
    }

    fn bind_names() -> [String; 2] {
        [
            format!("vsock.sock_{RUNNER_VSOCK_PORT}"),
            format!("vsock.sock_{HARNESS_VSOCK_PORT}"),
        ]
    }

    #[test]
    fn bind_private_refuses_a_world_readable_parent() {
        use std::os::unix::fs::PermissionsExt;
        for name in bind_names() {
            let dir = std::env::temp_dir().join(format!("sbx-bind-open-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
            let err = SocketDir::open(&dir)
                .and_then(|sockets| bind_private(&sockets, &name))
                .unwrap_err();
            let text = err.to_string();
            assert!(text.contains("mode"), "{name}: {text}");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn bind_private_binds_in_a_0700_parent() {
        use std::os::unix::fs::PermissionsExt;
        for name in bind_names() {
            let dir = std::env::temp_dir().join(format!("sbx-bind-ok-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            let sock = dir.join(&name);
            let listener = SocketDir::open(&dir)
                .and_then(|sockets| bind_private(&sockets, &name))
                .expect("0700 parent");
            assert!(sock.exists(), "{name}");
            drop(listener);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn bind_private_refuses_a_symlink_parent() {
        use std::os::unix::fs::PermissionsExt;
        for name in bind_names() {
            let root = std::env::temp_dir().join(format!("sbx-bind-link-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let real = root.join("real");
            fs::create_dir_all(&real).unwrap();
            fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
            let link = root.join("link");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            let err = SocketDir::open(&link)
                .and_then(|sockets| bind_private(&sockets, &name))
                .unwrap_err();
            let text = err.to_string();
            assert!(text.contains("open socket parent"), "{name}: {text}");
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn bind_private_refuses_a_parent_owned_by_someone_else() {
        use std::os::unix::fs::{PermissionsExt, MetadataExt};
        if nix::unistd::Uid::current().as_raw() != 0 {
            eprintln!("skipping: chown needs root");
            return;
        }
        let dir = std::env::temp_dir().join(format!("sbx-bind-uid-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::chown(&dir, Some(65534), None).unwrap();
        assert_ne!(fs::metadata(&dir).unwrap().uid(), 0);
        let err = SocketDir::open(&dir)
            .and_then(|sockets| bind_private(&sockets, &format!("vsock.sock_{HARNESS_VSOCK_PORT}")))
            .unwrap_err();
        let text = err.to_string();
        assert!(text.contains("uid"), "{text}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn bind_private_replaces_an_existing_socket_via_rename_not_unlink_bind() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("sbx-bind-rename-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let name = format!("vsock.sock_{HARNESS_VSOCK_PORT}");
        let sock = dir.join(&name);
        let sockets = SocketDir::open(&dir).unwrap();
        let first = bind_private(&sockets, &name).expect("first bind");
        drop(first);
        assert!(sock.exists());
        let second = bind_private(&sockets, &name).expect("rename over existing");
        assert!(sock.exists());
        drop(second);
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy().contains(".bind-"))
            .collect();
        assert!(leftovers.is_empty(), "temp bind sockets left: {leftovers:?}");
        let _ = fs::remove_dir_all(&dir);
    }
}
