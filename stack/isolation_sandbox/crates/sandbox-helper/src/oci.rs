// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Container backend: the microVM's guest image and runner, with a container
//! around them instead of a VM. The host kernel is shared.
//!
//! The workspace is never bind-mounted. It is streamed in as a tar before the
//! runner starts and lives in the container's anonymous volume, so the host
//! tree only changes through export and sync-back, which filter what comes
//! out, exactly as for the microVM.

use std::{
    ffi::OsString, fs::DirBuilder, os::unix::fs::DirBuilderExt, path::Path, process::Stdio,
    time::Duration,
};

use sandbox_protocol::{ImageRef, GUEST_TOOL_GID, GUEST_TOOL_UID};
use tokio::{process::Command, time::timeout};

use crate::{
    backend::{
        accept_runner, bind_private, console_log, internal, write_private, LaunchRequest, Launched,
        SocketDir, GUEST_WORKSPACE,
    },
    config::OciConfig,
    HelperError,
};

const LABEL: &str = "io.amd.session-sandbox.state";
/// Denied to tools by the guest AXIS policy, as in the microVM.
const RUN_DIR: &str = "/run/session-sandbox";
const ENGINE_TIMEOUT: Duration = Duration::from_secs(60);

/// PID 1 of the container: unpack the workspace (if any) from stdin, hand it
/// to the tool user, and become the runner.
fn init_script() -> String {
    format!(
        "set -eu\n\
        if [ \"${{SANDBOX_SEED:-0}}\" = 1 ]; then tar -x -f - -C {GUEST_WORKSPACE} --no-same-owner; fi\n\
        chown -R -h {GUEST_TOOL_UID}:{GUEST_TOOL_GID} {GUEST_WORKSPACE}\n\
        exec /usr/local/bin/sandbox-runner </dev/null"
    )
}

fn is_docker(config: &OciConfig) -> bool {
    config
        .engine
        .file_name()
        .is_some_and(|name| name.to_string_lossy().starts_with("docker"))
}

/// Resolves and pins the image, removes containers left by a previous helper
/// with the same state dir, and proves the runtime can start a container.
pub async fn prepare(
    config: &OciConfig,
    state_dir: &Path,
) -> Result<(ImageRef, String), HelperError> {
    let label = state_dir.display().to_string();
    let id = engine(
        config,
        ["image", "inspect", "--format", "{{.Id}}", &config.image],
    )
    .await
    .map_err(|error| HelperError::Config(format!("oci image {}: {error}", config.image)))?;
    let id = id.trim().trim_start_matches("sha256:").to_owned();
    if let Some(expected) = &config.image_sha256 {
        if !id.eq_ignore_ascii_case(expected) {
            return Err(HelperError::Config(format!(
                "oci image digest mismatch: expected {expected}, found {id}"
            )));
        }
    }
    sweep(config, &label).await;
    let mut smoke: Vec<OsString> = vec![
        "run".into(),
        "--rm".into(),
        "--network".into(),
        "none".into(),
    ];
    smoke.extend(runtime_args(config));
    smoke.extend([
        "--entrypoint".into(),
        "/bin/true".into(),
        config.image.clone().into(),
    ]);
    engine(config, smoke)
        .await
        .map_err(|error| HelperError::Config(format!("oci runtime smoke test: {error}")))?;
    Ok((
        ImageRef {
            kernel_sha256: None,
            rootfs_sha256: Some(id),
            skills_digest: None,
            skills_refused: None,
        },
        label,
    ))
}

pub async fn launch(
    config: &OciConfig,
    label: &str,
    request: &LaunchRequest<'_>,
) -> Result<Launched, HelperError> {
    let dir = request.dir;
    let run = dir.join("run");
    DirBuilder::new()
        .mode(0o700)
        .create(&run)
        .map_err(internal)?;
    // The runner deletes the token after reading it, before any tool runs.
    write_private(&run.join("token"), request.token.as_bytes())?;
    let listener_path = run.join("runner.sock");
    let listener = bind_private(&SocketDir::open(&run)?, "runner.sock")?;
    let console = console_log(dir)?;

    let seed = match request.workspace_source {
        Some(source) => Some(
            std::process::Command::new(&config.tar)
                .arg("-C")
                .arg(source)
                .args(["-c", "-f", "-", "."])
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(console.try_clone().map_err(internal)?)
                .spawn()
                .map_err(|error| HelperError::Unavailable(format!("spawn tar: {error}")))?,
        ),
        None => None,
    };
    let mut command = Command::new(&config.engine);
    command
        .args(run_args(
            config,
            label,
            request.sandbox_id,
            &run,
            seed.is_some(),
        ))
        .stdout(console.try_clone().map_err(internal)?)
        .stderr(console)
        .kill_on_drop(true);
    let mut seed = seed;
    match seed.as_mut().and_then(|tar| tar.stdout.take()) {
        Some(stdout) => command.stdin(Stdio::from(stdout)),
        None => command.stdin(Stdio::null()),
    };
    let process = command.spawn().map_err(|error| {
        HelperError::Unavailable(format!("spawn {}: {error}", config.engine.display()))
    })?;
    if let Some(mut tar) = seed {
        tokio::task::spawn_blocking(move || tar.wait());
    }
    let launched =
        accept_runner(listener, &listener_path, process, request.boot_timeout, dir).await;
    if launched.is_err() {
        remove(config, request.sandbox_id).await;
    }
    launched
}

/// Kills and removes the container and its workspace volume.
pub async fn remove(config: &OciConfig, sandbox_id: &str) {
    let mut args = vec!["rm", "-f", "-v"];
    if !is_docker(config) {
        args.extend(["-t", "0"]);
    }
    args.push(sandbox_id);
    if let Err(error) = engine(config, args).await {
        tracing::debug!(sandbox = %sandbox_id, %error, "container already gone");
    }
}

async fn sweep(config: &OciConfig, label: &str) {
    let filter = format!("label={LABEL}={label}");
    let Ok(ids) = engine(config, ["ps", "-a", "-q", "--filter", &filter]).await else {
        return;
    };
    for id in ids.split_whitespace() {
        tracing::warn!(container = %id, "removing orphaned sandbox container");
        remove(config, id).await;
    }
}

fn runtime_args(config: &OciConfig) -> Vec<OsString> {
    let mut args = Vec::new();
    if let Some(runtime) = &config.runtime {
        args.extend(["--runtime".into(), runtime.into()]);
    }
    // podman adds the leading dashes itself.
    for flag in &config.runtime_flags {
        args.extend(["--runtime-flag".into(), flag.trim_start_matches('-').into()]);
    }
    args
}

fn run_args(
    config: &OciConfig,
    label: &str,
    sandbox_id: &str,
    run: &Path,
    seed: bool,
) -> Vec<OsString> {
    let mem = format!("{}m", config.mem_mib);
    let mut args: Vec<OsString> = [
        "run",
        "--rm",
        "-i",
        "--name",
        sandbox_id,
        "--label",
        &format!("{LABEL}={label}"),
        "--network",
        "none",
        "--hostname",
        "session-sandbox",
        "--memory",
        &mem,
        "--memory-swap",
        &mem,
        "--cpus",
        &config.vcpus.to_string(),
        "--pids-limit",
        &config.pids_limit.to_string(),
        "--read-only",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,mode=1777",
        "--security-opt",
        "no-new-privileges",
        "--cap-drop",
        "ALL",
        // SETPCAP: setpriv clears the bounding set before dropping to the tool user.
        "--cap-add",
        "CHOWN,DAC_OVERRIDE,DAC_READ_SEARCH,FOWNER,SETUID,SETGID,SETPCAP,KILL",
        "--user",
        "0:0",
        "-v",
        GUEST_WORKSPACE,
        "-v",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    let mut mount = OsString::from(run);
    mount.push(format!(":{RUN_DIR}"));
    args.push(mount);
    for (name, value) in [
        (
            "SANDBOX_RUNNER_TRANSPORT",
            format!("unix:{RUN_DIR}/runner.sock"),
        ),
        ("SANDBOX_RUNNER_TOKEN_FILE", format!("{RUN_DIR}/token")),
        (
            "SANDBOX_RUNNER_TOOL_USER",
            format!("{GUEST_TOOL_UID}:{GUEST_TOOL_GID}"),
        ),
        // The root filesystem is read-only; the runner makes this before any tool runs.
        ("SANDBOX_RUNNER_CALL_POLICY_DIR", "/tmp/axis-call-policy".into()),
        (
            "SANDBOX_RUNNER_CANARY",
            "/var/lib/session-sandbox/canary".into(),
        ),
        ("SANDBOX_SEED", if seed { "1" } else { "0" }.into()),
    ] {
        args.extend(["-e".into(), format!("{name}={value}").into()]);
    }
    args.extend(runtime_args(config));
    args.extend([
        "--entrypoint".into(),
        "/bin/sh".into(),
        config.image.clone().into(),
        "-c".into(),
        init_script().into(),
    ]);
    args
}

async fn engine<I, S>(config: &OciConfig, args: I) -> Result<String, String>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let output = timeout(
        ENGINE_TIMEOUT,
        Command::new(&config.engine)
            .args(&args)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| format!("{} timed out", config.engine.display()))?
    .map_err(|error| format!("{}: {error}", config.engine.display()))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oci(runtime: Option<&str>) -> OciConfig {
        OciConfig {
            engine: "/usr/bin/podman".into(),
            runtime: runtime.map(Into::into),
            runtime_flags: Vec::new(),
            image: "localhost/session-sandbox-guest:latest".into(),
            image_sha256: None,
            vcpus: 2,
            mem_mib: 1024,
            pids_limit: 4096,
            tar: "/usr/bin/tar".into(),
        }
    }

    fn joined(args: &[OsString]) -> String {
        args.iter()
            .map(|arg| arg.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn container_has_no_network_no_host_workspace_and_a_private_run_dir() {
        let args = run_args(
            &oci(None),
            "/state",
            "sbx-1",
            Path::new("/state/sbx-1/run"),
            true,
        );
        let line = joined(&args);
        assert!(line.contains("--network none"));
        assert!(line.contains("--read-only"));
        assert!(line.contains("--cap-drop ALL"));
        assert!(line.contains("no-new-privileges"));
        assert!(line.contains("-v /work/session -v /state/sbx-1/run:/run/session-sandbox"));
        assert!(line.contains("SANDBOX_SEED=1"));
        assert!(!line.contains("--runtime"));
        let mounts: Vec<_> = args
            .windows(2)
            .filter(|pair| pair[0] == "-v")
            .map(|pair| pair[1].to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            mounts,
            ["/work/session", "/state/sbx-1/run:/run/session-sandbox"]
        );
    }

    #[test]
    fn passes_runtime_and_runtime_flags() {
        let mut crun = oci(Some("crun"));
        crun.runtime_flags.push("--debug".into());
        let line = joined(&run_args(
            &crun,
            "/s",
            "sbx-2",
            Path::new("/s/run"),
            false,
        ));
        assert!(line.contains("--runtime crun --runtime-flag debug"));
        assert!(line.contains("SANDBOX_SEED=0"));
    }
}
