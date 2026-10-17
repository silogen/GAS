// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::HelperError;

/// `sun_path` holds 108 bytes including the terminating NUL, on Linux and Windows.
pub(crate) const SOCKET_PATH_MAX: usize = 107;
/// The longest socket the helper binds below `state_dir`: the runner's vsock
/// listener, `/sbx-<16 hex>/vsock.sock_<port>`.
pub(crate) const STATE_SOCKET_SUFFIX_MAX: usize = 38;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperConfig {
    pub control_socket: PathBuf,
    /// Per-sandbox private directories (0700). Swept on startup.
    pub state_dir: PathBuf,
    /// Exports land in fresh subdirectories here, never in the source tree.
    pub export_root: PathBuf,
    /// Kernel uids allowed on the control socket. Empty means the helper's own uid.
    #[serde(default)]
    pub allowed_uids: Vec<u32>,
    /// A workspace source must resolve below one of these and be owned by the caller.
    #[serde(default)]
    pub workspace_roots: Vec<PathBuf>,
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,
    /// Refuse a sandbox whose AXIS probe did not prove enforcement.
    #[serde(default = "default_true")]
    pub require_enforcement: bool,
    #[serde(default = "default_idle_timeout_ms")]
    pub idle_timeout_ms: u64,
    #[serde(default = "default_boot_timeout_ms")]
    pub boot_timeout_ms: u64,
    #[serde(default = "default_max_timeout_ms")]
    pub max_timeout_ms: u64,
    #[serde(default = "default_max_export_bytes")]
    pub max_export_bytes: u64,
    #[serde(default)]
    pub profile: Profile,
    pub backend: BackendConfig,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// Firecracker only. The helper refuses to start rather than fall back.
    #[default]
    HighAssurance,
    /// Any backend, in the configured order of preference.
    Standard,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BackendConfig {
    Firecracker(FirecrackerConfig),
    /// A container per sandbox, sharing the host kernel.
    Oci(OciConfig),
    /// The first candidate that works on this host.
    Auto(AutoConfig),
    /// Runs the runner as a plain host process. No isolation: tests only.
    LocalDev(LocalDevConfig),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoConfig {
    pub prefer: Vec<BackendConfig>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciConfig {
    /// `podman` or `docker`.
    pub engine: PathBuf,
    /// OCI runtime passed as `--runtime` (e.g. `crun`). Unset means the
    /// engine's default, normally runc or crun.
    #[serde(default)]
    pub runtime: Option<String>,
    /// Passed as `--runtime-flag` (podman only), e.g. `host-uds=open`.
    #[serde(default)]
    pub runtime_flags: Vec<String>,
    /// Image built from `guest/Containerfile --target guest`.
    pub image: String,
    #[serde(default)]
    pub image_sha256: Option<String>,
    #[serde(default = "default_vcpus")]
    pub vcpus: u8,
    #[serde(default = "default_mem_mib")]
    pub mem_mib: u32,
    #[serde(default = "default_pids_limit")]
    pub pids_limit: u32,
    #[serde(default = "default_tar")]
    pub tar: PathBuf,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirecrackerConfig {
    pub firecracker_bin: PathBuf,
    /// Uncompressed guest kernel (vmlinux).
    pub kernel: PathBuf,
    #[serde(default)]
    pub kernel_sha256: Option<String>,
    /// Read-only ext4 root filesystem built by `guest/build-rootfs.sh`.
    pub rootfs: PathBuf,
    #[serde(default)]
    pub rootfs_sha256: Option<String>,
    #[serde(default = "default_vcpus")]
    pub vcpus: u8,
    #[serde(default = "default_mem_mib")]
    pub mem_mib: u32,
    #[serde(default = "default_workspace_mib")]
    pub workspace_size_mib: u64,
    #[serde(default = "default_mkfs")]
    pub mkfs_ext4: PathBuf,
    #[serde(default)]
    pub boot_args_extra: String,
    /// Boot one template VM at startup, snapshot it once its AXIS probe is
    /// done, and restore every sandbox from that snapshot instead of booting.
    /// On unless `"snapshot_template": false`.
    #[serde(default = "default_true")]
    pub snapshot_template: bool,
    /// Confines each Firecracker process (see `backend::firecracker_command`).
    /// On unless `"jail": {"enabled": false}`.
    #[serde(default)]
    pub jail: JailConfig,
}

/// Rootless stand-in for Firecracker's jailer, which needs root.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JailConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_bwrap")]
    pub bwrap: PathBuf,
}

impl Default for JailConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bwrap: default_bwrap(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalDevConfig {
    pub runner_bin: PathBuf,
    pub axis: PathBuf,
    pub policy: PathBuf,
    #[serde(default)]
    pub canary: Option<PathBuf>,
    /// Must be `true`; the local-dev backend isolates nothing beyond AXIS.
    pub i_understand_this_is_not_isolated: bool,
}

const fn default_max_sessions() -> usize {
    8
}
const fn default_true() -> bool {
    true
}
const fn default_idle_timeout_ms() -> u64 {
    30 * 60 * 1000
}
const fn default_boot_timeout_ms() -> u64 {
    20_000
}
const fn default_max_timeout_ms() -> u64 {
    900_000
}
const fn default_max_export_bytes() -> u64 {
    2 * 1024 * 1024 * 1024
}
const fn default_vcpus() -> u8 {
    2
}
const fn default_mem_mib() -> u32 {
    1024
}
const fn default_workspace_mib() -> u64 {
    2048
}
fn default_mkfs() -> PathBuf {
    "/usr/sbin/mkfs.ext4".into()
}
const fn default_pids_limit() -> u32 {
    4096
}
fn default_bwrap() -> PathBuf {
    "/usr/bin/bwrap".into()
}
fn default_tar() -> PathBuf {
    "/usr/bin/tar".into()
}

fn is_sha256(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())
}

impl BackendConfig {
    fn may_use_firecracker(&self) -> bool {
        match self {
            Self::Firecracker(_) => true,
            Self::Auto(auto) => auto.prefer.iter().any(Self::may_use_firecracker),
            Self::Oci(_) | Self::LocalDev(_) => false,
        }
    }

    fn validate(&self, profile: Profile) -> Result<(), HelperError> {
        match self {
            Self::Firecracker(fc) => {
                if fc.vcpus == 0 || fc.mem_mib < 128 || fc.workspace_size_mib < 16 {
                    return Err(HelperError::Config(
                        "firecracker needs vcpus>=1, mem_mib>=128, workspace_size_mib>=16".into(),
                    ));
                }
                for digest in [&fc.kernel_sha256, &fc.rootfs_sha256].into_iter().flatten() {
                    if !is_sha256(digest) {
                        return Err(HelperError::Config(format!("invalid sha256 {digest:?}")));
                    }
                }
            }
            Self::Oci(oci) => {
                if profile == Profile::HighAssurance {
                    return Err(HelperError::Config(
                        "profile high_assurance allows only the firecracker backend".into(),
                    ));
                }
                if oci.vcpus == 0 || oci.mem_mib < 128 || oci.pids_limit == 0 {
                    return Err(HelperError::Config(
                        "oci needs vcpus>=1, mem_mib>=128, pids_limit>=1".into(),
                    ));
                }
                if oci.image.is_empty() || oci.image.starts_with('-') {
                    return Err(HelperError::Config("oci image is invalid".into()));
                }
                if oci
                    .image_sha256
                    .as_deref()
                    .is_some_and(|digest| !is_sha256(digest))
                {
                    return Err(HelperError::Config("invalid oci image_sha256".into()));
                }
            }
            Self::Auto(auto) => {
                if auto.prefer.is_empty() {
                    return Err(HelperError::Config("auto backend needs candidates".into()));
                }
                let candidates = auto.prefer.iter().filter(|candidate| {
                    profile == Profile::Standard || matches!(candidate, Self::Firecracker(_))
                });
                let mut any = false;
                for candidate in candidates {
                    if matches!(candidate, Self::Auto(_)) {
                        return Err(HelperError::Config("auto backends do not nest".into()));
                    }
                    candidate.validate(profile)?;
                    any = true;
                }
                if !any {
                    return Err(HelperError::Config(
                        "profile high_assurance: auto has no firecracker candidate".into(),
                    ));
                }
            }
            Self::LocalDev(local) => {
                if profile == Profile::HighAssurance {
                    return Err(HelperError::Config(
                        "profile high_assurance allows only the firecracker backend".into(),
                    ));
                }
                if !local.i_understand_this_is_not_isolated {
                    return Err(HelperError::Config(
                        "local_dev backend requires i_understand_this_is_not_isolated=true".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl HelperConfig {
    pub fn load(path: &Path) -> Result<Self, HelperError> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| HelperError::Config(format!("read {}: {error}", path.display())))?;
        let config: Self = serde_json::from_str(&text)
            .map_err(|error| HelperError::Config(format!("parse {}: {error}", path.display())))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), HelperError> {
        for (name, path) in [
            ("control_socket", &self.control_socket),
            ("state_dir", &self.state_dir),
            ("export_root", &self.export_root),
        ] {
            if !path.is_absolute() {
                return Err(HelperError::Config(format!("{name} must be absolute")));
            }
        }
        // Otherwise binding fails only at the first create, as an opaque boot error.
        let control = self.control_socket.as_os_str().len();
        if control > SOCKET_PATH_MAX {
            return Err(HelperError::Config(format!(
                "control_socket is {control} bytes; AF_UNIX paths are limited to {SOCKET_PATH_MAX}"
            )));
        }
        let state = self.state_dir.as_os_str().len();
        if self.backend.may_use_firecracker() && state + STATE_SOCKET_SUFFIX_MAX > SOCKET_PATH_MAX {
            return Err(HelperError::Config(format!(
                "state_dir is {state} bytes; sandbox sockets below it need at most {} \
                 (AF_UNIX paths are limited to {SOCKET_PATH_MAX}); use a shorter state_dir",
                SOCKET_PATH_MAX - STATE_SOCKET_SUFFIX_MAX
            )));
        }
        if self.workspace_roots.iter().any(|root| !root.is_absolute()) {
            return Err(HelperError::Config(
                "workspace_roots must be absolute".into(),
            ));
        }
        if self.max_sessions == 0 || self.boot_timeout_ms == 0 || self.max_timeout_ms == 0 {
            return Err(HelperError::Config(
                "max_sessions, boot_timeout_ms, max_timeout_ms must be non-zero".into(),
            ));
        }
        self.backend.validate(self.profile)
    }

    #[must_use]
    pub fn uid_allowed(&self, uid: u32) -> bool {
        if self.allowed_uids.is_empty() {
            uid == nix::unistd::geteuid().as_raw()
        } else {
            self.allowed_uids.contains(&uid)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRECRACKER: &str = r#"{"kind": "firecracker", "firecracker_bin": "/fc",
        "kernel": "/vmlinux", "rootfs": "/rootfs.ext4"}"#;
    const CONTAINER: &str = r#"{"kind": "oci", "engine": "/usr/bin/podman",
        "image": "localhost/session-sandbox-guest"}"#;

    fn config(profile: Option<&str>, backend: &str) -> Result<HelperConfig, HelperError> {
        let profile = profile.map_or(String::new(), |p| format!(r#""profile": "{p}","#));
        let text = format!(
            r#"{{"control_socket": "/s", "state_dir": "/d", "export_root": "/e",
                {profile} "backend": {backend}}}"#
        );
        let config: HelperConfig = serde_json::from_str(&text).unwrap();
        config.validate().map(|()| config)
    }

    #[test]
    fn high_assurance_is_the_default_and_allows_only_firecracker() {
        assert_eq!(
            config(None, FIRECRACKER).unwrap().profile,
            Profile::HighAssurance
        );
        assert!(config(None, CONTAINER).is_err());
        assert!(config(Some("standard"), CONTAINER).is_ok());
    }

    #[test]
    fn socket_paths_must_fit_af_unix() {
        let with = |control: &str, state: &str| {
            let text = format!(
                r#"{{"control_socket": "{control}", "state_dir": "{state}", "export_root": "/e",
                    "backend": {FIRECRACKER}}}"#
            );
            serde_json::from_str::<HelperConfig>(&text)
                .unwrap()
                .validate()
        };
        let fits = format!(
            "/{}",
            "s".repeat(SOCKET_PATH_MAX - STATE_SOCKET_SUFFIX_MAX - 1)
        );
        assert!(with("/s", &fits).is_ok());
        let err = with("/s", &format!("{fits}x")).unwrap_err().to_string();
        assert!(err.contains("state_dir"), "{err}");
        let err = with(&format!("/{}", "c".repeat(SOCKET_PATH_MAX)), "/d")
            .unwrap_err()
            .to_string();
        assert!(err.contains("control_socket"), "{err}");
        let oci = format!(
            r#"{{"control_socket": "/s", "state_dir": "{fits}x", "export_root": "/e",
                "profile": "standard", "backend": {CONTAINER}}}"#
        );
        let oci: HelperConfig = serde_json::from_str(&oci).unwrap();
        assert!(oci.validate().is_ok(), "the budget is the vsock listener's");
    }

    #[test]
    fn firecracker_is_jailed_unless_disabled() {
        let BackendConfig::Firecracker(fc) = config(None, FIRECRACKER).unwrap().backend else {
            panic!("firecracker");
        };
        assert!(fc.jail.enabled);
        assert_eq!(fc.jail.bwrap, Path::new("/usr/bin/bwrap"));
        let off = FIRECRACKER.replace('}', r#", "jail": {"enabled": false}}"#);
        let BackendConfig::Firecracker(fc) = config(None, &off).unwrap().backend else {
            panic!("firecracker");
        };
        assert!(!fc.jail.enabled);
    }

    #[test]
    fn firecracker_restores_from_a_snapshot_unless_disabled() {
        let BackendConfig::Firecracker(fc) = config(None, FIRECRACKER).unwrap().backend else {
            panic!("firecracker");
        };
        assert!(fc.snapshot_template);
        let off = FIRECRACKER.replace('}', r#", "snapshot_template": false}"#);
        let BackendConfig::Firecracker(fc) = config(None, &off).unwrap().backend else {
            panic!("firecracker");
        };
        assert!(!fc.snapshot_template);
    }

    #[test]
    fn auto_needs_a_firecracker_candidate_under_high_assurance() {
        let both = format!(r#"{{"kind": "auto", "prefer": [{FIRECRACKER}, {CONTAINER}]}}"#);
        let only_container = format!(r#"{{"kind": "auto", "prefer": [{CONTAINER}]}}"#);
        assert!(config(None, &both).is_ok());
        assert!(config(None, &only_container).is_err());
        assert!(config(Some("standard"), &only_container).is_ok());
        let nested = format!(r#"{{"kind": "auto", "prefer": [{both}]}}"#);
        assert!(config(Some("standard"), &nested).is_err());
    }
}
