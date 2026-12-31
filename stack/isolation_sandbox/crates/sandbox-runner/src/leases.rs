// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! One registry per authenticated runner connection, never part of a template.
//! The runner is serial: an active supervisor is idle between requests. Once a
//! lease is poisoned or released it cannot acquire another supervisor.

use std::{collections::{BTreeMap, BTreeSet}, fs, os::unix::fs::MetadataExt, path::{Path, PathBuf}, time::Instant};

use super::{
    build_tool_command, check_project_mountpoint, check_real_cwd, clear_axis_tmpdir, degradation_markers,
    elapsed_ms, ensure_real_dir, execute_under, lease_dir, project_mount, relative_normal, run_tool_with_input, sha256_hex,
    validate_argv, validate_environment, validate_timeout, AxisMode, CallLimits, Cancel, CommandOutput, ExecutionReport,
    ProjectMount, RunnerConfig, RunnerError, RunnerRequest, RunnerResponse, ToolUser, AXIS_TMPDIR_NAME,
    RUNNER_PROTOCOL_VERSION,
};

mod supervisor;
pub use supervisor::run_supervisor;
use supervisor::Supervisor;

#[derive(PartialEq, Eq)]
struct Binding {
    id: String,
    // Both the pinned policy and the exact bytes matter (including CRLF).
    policy: String,
    limits: CallLimits,
    workspace: PathBuf,
    directory: PathBuf,
    directory_identity: (u64, u64),
    project: Option<ProjectMount>,
    tool: ToolUser,
}

struct Active {
    binding: Binding,
    process: Supervisor,
}

fn same_directory(dir: &Path, identity: (u64, u64)) -> bool {
    fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir() && (meta.dev(), meta.ino()) == identity)
}

impl Active {
    fn intact(&mut self) -> bool {
        let binding = &self.binding;
        self.process.verify_idle().is_ok()
            && same_directory(&binding.directory, binding.directory_identity)
            && binding.project.as_ref().is_none_or(|p| check_project_mountpoint(&p.target).is_ok())
    }
}

pub(super) struct Leases {
    enforcing: bool,
    active: BTreeMap<String, Active>,
    released: BTreeSet<String>,
    poisoned: BTreeSet<String>,
    cleanup_failed: bool,
}

fn refuse(reason: &str) -> RunnerError {
    RunnerError::Rejected(reason.into())
}

fn check_id(id: &str) -> Result<(), RunnerError> {
    if id.is_empty() || id.len() > 128 || id.starts_with('.')
        || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
    {
        return Err(refuse("invalid lease_id"));
    }
    Ok(())
}

impl Leases {
    pub(super) fn new(enforcing: bool) -> Self {
        Self { enforcing, active: BTreeMap::new(), released: BTreeSet::new(), poisoned: BTreeSet::new(), cleanup_failed: false }
    }

    fn check(&self, lease: &str) -> Result<(), RunnerError> {
        check_id(lease)?;
        if self.cleanup_failed || self.poisoned.contains(lease) {
            return Err(refuse("lease poisoned: supervisor or cleanup failed"));
        }
        Ok(())
    }

    pub(super) async fn check_import(&mut self, dest: &str) -> Result<(), RunnerError> {
        let path = relative_normal(Path::new(dest)).ok_or_else(|| refuse("invalid import path"))?;
        let mut components = path.iter();
        let Some(id) = components.next().and_then(|p| p.to_str()) else {
            return self.check_export(None);
        };
        if self.cleanup_failed || self.poisoned.contains(id) {
            return Err(refuse("lease poisoned; import refused"));
        }
        // An inbox can be refreshed, but never replace the supervisor's cwd.
        if let Some(active) = self.active.get_mut(id) {
            if !active.intact() {
                self.cleanup_failed |= active.process.stop().await.is_err();
                self.active.remove(id);
                self.poisoned.insert(id.into());
                return Err(refuse("lease poisoned: supervisor lost before import"));
            }
            if components.next().is_none() {
                return Err(refuse("release the lease before replacing its workspace"));
            }
        }
        Ok(())
    }

    pub(super) fn check_export(&self, path: Option<&str>) -> Result<(), RunnerError> {
        let normalized = path.and_then(|p| relative_normal(Path::new(p)));
        let target = normalized.as_ref().and_then(|p| p.iter().next()?.to_str());
        if self.cleanup_failed || target.map_or_else(|| !self.poisoned.is_empty(), |id| self.poisoned.contains(id)) {
            return Err(refuse("lease poisoned; export refused"));
        }
        if target.map_or_else(|| !self.active.is_empty(), |id| self.active.contains_key(id)) {
            return Err(refuse("release the lease before export"));
        }
        Ok(())
    }

    async fn release(&mut self, lease: &str) -> Result<(), RunnerError> {
        self.check(lease)?;
        if let Some(mut active) = self.active.remove(lease) {
            let intact = active.intact();
            let stopped = active.process.stop().await.is_ok();
            if !stopped || !intact || clear_axis_tmpdir(&active.binding.directory).await.is_err() {
                self.cleanup_failed |= !stopped;
                self.poisoned.insert(lease.into());
                return Err(refuse("lease poisoned: supervisor release or cleanup failed"));
            }
            self.released.insert(lease.into());
        }
        Ok(())
    }

    pub(super) async fn shutdown(&mut self) -> Result<(), RunnerError> {
        for (_, mut lease) in std::mem::take(&mut self.active) {
            self.cleanup_failed |= lease.process.stop().await.is_err();
        }
        if self.cleanup_failed {
            return Err(refuse("lease poisoned: cleanup failed"));
        }
        Ok(())
    }

    pub(super) async fn handle(
        &mut self, config: &RunnerConfig, request: RunnerRequest, cancel: &Cancel,
    ) -> Result<RunnerResponse, RunnerError> {
        let started = Instant::now();
        if let RunnerRequest::ReleaseLease { request_id, lease_id, axis_mode, .. } = request {
            if axis_mode != config.axis_mode {
                return Err(refuse("release AXIS mode mismatch"));
            }
            self.release(&lease_id).await?;
            return Ok(RunnerResponse::LeaseReleased { version: RUNNER_PROTOCOL_VERSION, request_id, lease_id, axis_mode });
        }
        let RunnerRequest::Exec { request_id, lease_id, axis_mode, argv, cwd, env, timeout_ms, policy, limits, stable_path, .. } = request else {
            return Err(refuse("not a lease operation"));
        };
        if axis_mode != config.axis_mode {
            return Err(refuse("execution AXIS mode mismatch"));
        }
        self.check(&lease_id)?;
        if self.released.contains(&lease_id) {
            return Err(refuse("lease supervisor already released"));
        }
        let directory = Path::new(&cwd);
        // Only legacy, unreceipted per-call probes run at the workspace root.
        let lease_path = config.workspace_path.join(&lease_id);
        if directory != lease_path
            && !(axis_mode == AxisMode::PerCall && (directory == config.workspace_path || directory.starts_with(lease_path)))
        {
            return Err(refuse("cwd does not name the explicit lease"));
        }
        let selected = match &policy {
            Some(text) => text.clone(),
            None if axis_mode == AxisMode::PerCall => fs::read_to_string(&config.policy_path)
                .map_err(|_| refuse("baked policy unavailable"))?,
            None => return Err(refuse("missing lease policy")),
        };
        let canonical = selected.replace("\r\n", "\n").replace('\r', "\n");
        let policy_digest = format!("sha256:{}", sha256_hex(canonical.as_bytes()));
        let invoked = match axis_mode {
            AxisMode::PerCall => true,
            AxisMode::PerLease => !self.active.contains_key(&lease_id),
            AxisMode::None => false,
        };
        let outcome = if axis_mode == AxisMode::PerCall {
            let (command, ms) = build_tool_command(config, argv, &cwd, env, timeout_ms, policy.as_deref(), limits.as_ref(), stable_path)?;
            run_tool_with_input(config, &command, config.max_output_bytes, ms, None, cancel).await
        } else {
            validate_argv(&argv)?;
            validate_environment(&env, &config.env_allow)?;
            validate_timeout(timeout_ms, config.max_timeout_ms)?;
            let tool = config.tool_user.ok_or_else(|| refuse("missing tool identity"))?;
            let limits = limits.ok_or_else(|| refuse("missing lease limits"))?;
            let root = lease_dir(config, &lease_id)?;
            let meta = fs::symlink_metadata(&root).map_err(|e| RunnerError::Io(e.to_string()))?;
            let directory_identity = (meta.dev(), meta.ino());
            if axis_mode == AxisMode::None {
                let (command, ms) = build_tool_command(config, argv, &cwd, env, timeout_ms, Some(&selected), Some(&limits), stable_path)?;
                if let Some(mount) = &command.project {
                    check_project_mountpoint(&mount.target).map_err(RunnerError::Configuration)?;
                }
                if supervisor::kill_group(&config.call_cgroup).is_err() {
                    self.cleanup_failed = true;
                    return Err(refuse("lease poisoned: missing cgroup cleanup control"));
                }
                // AXIS normally creates this scratch directory. Preserve it
                // and remove it without following a planted link.
                clear_axis_tmpdir(&root).await?;
                ensure_real_dir(&root, Path::new(AXIS_TMPDIR_NAME), Some(tool))
                    .map_err(|e| RunnerError::Io(e.to_string()))?;
                let result = execute_under(&command, config.max_output_bytes, ms, None, None, cancel).await;
                if supervisor::empty_group(&config.call_cgroup).await.is_err()
                    || !same_directory(&root, directory_identity)
                    || command.project.as_ref().is_some_and(|p| check_project_mountpoint(&p.target).is_err())
                    || clear_axis_tmpdir(&root).await.is_err()
                {
                    self.cleanup_failed = true;
                    return Err(refuse("lease poisoned: tool cleanup failed"));
                }
                result
            } else {
                if !self.enforcing {
                    return Err(refuse("AXIS supervisor requires verified enforcement"));
                }
                let binding = Binding {
                    id: lease_id.clone(), policy: selected, limits, workspace: config.workspace_path.clone(),
                    directory_identity,
                    project: stable_path.then(|| project_mount(config, &root)).transpose()?,
                    directory: root, tool,
                };
                self.supervised(config, binding, argv, env, timeout_ms, cancel).await
            }
        };
        // A cancelled command a signal ended reports as one that timed out.
        let (output, timed_out) = match outcome {
            Ok(output) if !(cancel.requested() && output.exit_code == -1) => (output, false),
            Ok(_) | Err(RunnerError::TimedOut) => {
                let reason: &[u8] = if cancel.requested() { b"request cancelled" } else { b"request timed out" };
                (CommandOutput { exit_code: -1, stdout: vec![], stderr: reason.to_vec() }, true)
            }
            Err(error) => return Err(error),
        };
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        // Only a per-call process mixes AXIS's own tracing with tool output.
        let degraded = if axis_mode == AxisMode::PerCall { degradation_markers(&[&stdout, &stderr]) } else { vec![] };
        Ok(RunnerResponse::Executed {
            version: RUNNER_PROTOCOL_VERSION, request_id,
            execution: ExecutionReport {
                lease_id, axis_mode, axis_invoked: invoked, axis_starts: u32::from(invoked),
                axis_enforced: axis_mode != AxisMode::None && self.enforcing && degraded.is_empty(), policy_digest,
            },
            timed_out, exit_code: output.exit_code, stdout, stderr, degraded, duration_ms: elapsed_ms(started),
        })
    }

    async fn supervised(
        &mut self, config: &RunnerConfig, binding: Binding, argv: Vec<String>, env: BTreeMap<String, String>, timeout_ms: u64,
        cancel: &Cancel,
    ) -> Result<CommandOutput, RunnerError> {
        let id = binding.id.clone();
        if let Some(running) = self.active.get(&id) {
            if running.binding != binding {
                return Err(refuse("lease supervisor binding mismatch"));
            }
        } else {
            check_real_cwd(&binding.directory, &binding.workspace)?;
            if let Some(project) = &binding.project {
                check_project_mountpoint(&project.target).map_err(RunnerError::Configuration)?;
            }
            let mut fixed = config.clone();
            let base = config.call_cgroup.file_name().and_then(|s| s.to_str()).ok_or_else(|| refuse("invalid cgroup"))?;
            fixed.call_cgroup.set_file_name(format!("{base}-{id}"));
            let exe = std::env::current_exe().map_err(|e| RunnerError::SpawnFailed(e.to_string()))?;
            let (command, _) = build_tool_command(
                &fixed, vec![exe.to_string_lossy().into_owned(), "--lease-supervisor".into()],
                binding.directory.to_str().ok_or_else(|| refuse("invalid lease path"))?, BTreeMap::new(),
                timeout_ms, Some(&binding.policy), Some(&binding.limits), binding.project.is_some(),
            )?;
            let process = match Supervisor::start(&command, &fixed).await {
                Ok(child) => child,
                Err(error) => {
                    self.poisoned.insert(id);
                    self.cleanup_failed |= supervisor::empty_group(&fixed.call_cgroup).await.is_err();
                    return Err(RunnerError::Rejected(format!("lease poisoned: supervisor startup: {error}")));
                }
            };
            self.active.insert(id.clone(), Active { binding, process });
        }
        let active = self.active.get_mut(&id).ok_or_else(|| refuse("missing supervisor"))?;
        match active.process.command(argv, env, timeout_ms, config.max_output_bytes, cancel).await {
            Ok(outcome) => outcome,
            Err(error) => {
                self.cleanup_failed |= active.process.stop().await.is_err();
                self.active.remove(&id);
                self.poisoned.insert(id);
                Err(RunnerError::Rejected(format!("lease poisoned: {error}")))
            }
        }
    }
}
