// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

use std::path::{Path, PathBuf};

use sandbox_protocol::AxisMode;
use serde::Deserialize;

use crate::HelperError;

/// `sun_path` holds 108 bytes including the terminating NUL, on Linux and Windows.
pub(crate) const SOCKET_PATH_MAX: usize = 107;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperConfig {
    #[serde(skip)]
    pub axis_mode: AxisMode,
    pub control_socket: PathBuf,
    /// Group the control socket is opened to (0660), for a caller with
    /// another uid; the helper must be a member. Unset: 0600, this uid only.
    #[serde(default)]
    pub control_socket_group: Option<u32>,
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
    /// The broker that redeems each exec's receipt. Unset, execs need none;
    /// the gateway's production profile runs with a broker.
    #[serde(default)]
    pub broker: Option<BrokerConfig>,
    pub backend: BackendConfig,
    /// Host path of the unified gateway's unix HTTP socket. When set, each
    /// Firecracker sandbox splices guest vsock `HARNESS_VSOCK_PORT` to it.
    #[serde(default)]
    pub harness_http_unix: Option<PathBuf>,
    /// The first this many exports the helper reads, whatever asked for
    /// them, arrive with one byte changed, so their digest check fails and
    /// the re-export runs as it does on a damaged vsock stream. Only with the
    /// `fault-injection` feature; any other build refuses the field.
    #[cfg(feature = "fault-injection")]
    #[serde(default)]
    pub damage_exports: u32,
}

/// The broker's helper socket and the uid that must be on the other end.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerConfig {
    pub socket: PathBuf,
    /// Kernel uid of the broker process. A socket answered by any other uid
    /// is refused, so a principal that can replace the socket cannot answer.
    pub uid: u32,
    #[serde(default = "default_broker_timeout_ms")]
    pub timeout_ms: u64,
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
    #[serde(skip)]
    pub axis_mode: AxisMode,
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
    /// Host directory packed into the read-only harness drive (`vdd`). Node /
    /// `claude` live here; they are not baked into rootfs. Empty drive if unset.
    #[serde(default)]
    pub harness_source: Option<PathBuf>,
    #[serde(default = "default_harness_mib")]
    pub harness_size_mib: u64,
    /// Attach one more drive, empty, owned by the harness uid and labelled
    /// `gas-view`, which the guest mounts at `/work/view`: the harness's copy of
    /// the current lease, for `start_harness` with `view`. As large as the
    /// workspace drive. Off unless `"view_drive": true`.
    #[serde(default)]
    pub view_drive: bool,
    /// The harness drive built from `harness_source` at startup and shared
    /// read-only by every VM. Set by `Backend::new`, never by the config file.
    #[serde(skip)]
    pub harness_image: PathBuf,
    /// Host directory of GAS's skill set, packed at startup into a read-only
    /// drive (`vde`) that every VM mounts at `/skills`. No drive if unset.
    #[serde(default)]
    pub skills_source: Option<PathBuf>,
    /// The set's pin, `sha256:<hex>` over its tree (README, "Skill set").
    /// The helper does not start when the set does not hash to it.
    #[serde(default)]
    pub skills_digest: Option<String>,
    /// The skills drive built from `skills_source` at startup. Set by
    /// `Backend::new`, never by the config file.
    #[serde(skip)]
    pub skills_image: Option<PathBuf>,
    /// Build the skills drive per sandbox instead of once: GAS's set (when
    /// `skills_source` is set) at its root, and the developer's set a create
    /// request carries under `.developer`. Every VM then has the drive, empty
    /// without either. Off unless `"developer_skills": true`.
    #[serde(default)]
    pub developer_skills: bool,
    /// The copy of GAS's set the helper made at startup and its digest, which
    /// each sandbox's drive is packed from with `developer_skills`. Set by
    /// `Backend::new`, never by the config file.
    #[serde(skip)]
    pub skills_tree: Option<Box<(PathBuf, String)>>,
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
    #[serde(default)]
    pub huge_pages: HugePages,
}

/// Host pages behind guest memory. Under nested virtualization (WSL2) the
/// first touch of each 4 KiB guest page is a costly fault; 2 MiB pages take
/// 512 times fewer.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HugePages {
    #[default]
    None,
    /// `madvise(MADV_HUGEPAGE)` on guest memory; needs Firecracker 1.17 or
    /// later and `mem_mib` a multiple of 2.
    Transparent,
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
const fn default_broker_timeout_ms() -> u64 {
    5_000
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
const fn default_harness_mib() -> u64 {
    512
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

pub(crate) fn is_sha256(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `sha256:` and 64 hex digits, the form the skill set's pin takes.
pub(crate) fn is_tree_digest(digest: &str) -> bool {
    digest.strip_prefix("sha256:").is_some_and(is_sha256)
}

impl BackendConfig {
    fn validate(&self, profile: Profile) -> Result<(), HelperError> {
        match self {
            Self::Firecracker(fc) => {
                if fc.boot_args_extra.contains("sandbox.axis_mode") || fc.boot_args_extra.contains(AxisMode::SETTING) {
                    return Err(HelperError::Config("boot_args_extra cannot choose the AXIS mode".into()));
                }
                if fc.vcpus == 0
                    || fc.mem_mib < 128
                    || fc.workspace_size_mib < 16
                    || fc.harness_size_mib < 16
                {
                    return Err(HelperError::Config(
                        "firecracker needs vcpus>=1, mem_mib>=128, workspace_size_mib>=16, harness_size_mib>=16".into(),
                    ));
                }
                if fc.huge_pages == HugePages::Transparent && fc.mem_mib % 2 != 0 {
                    return Err(HelperError::Config(
                        "huge_pages needs mem_mib to be a multiple of 2".into(),
                    ));
                }
                for digest in [&fc.kernel_sha256, &fc.rootfs_sha256].into_iter().flatten() {
                    if !is_sha256(digest) {
                        return Err(HelperError::Config(format!("invalid sha256 {digest:?}")));
                    }
                }
                match (&fc.skills_source, &fc.skills_digest) {
                    (None, None) => {}
                    (Some(source), Some(digest)) => {
                        if !source.is_absolute() {
                            return Err(HelperError::Config(
                                "skills_source must be absolute".into(),
                            ));
                        }
                        if !is_tree_digest(digest) {
                            return Err(HelperError::Config(format!(
                                "skills_digest must be sha256:<64 hex>, got {digest:?}"
                            )));
                        }
                    }
                    _ => {
                        return Err(HelperError::Config(
                            "skills_source and skills_digest go together".into(),
                        ));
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
        let mut config: Self = serde_json::from_str(&text)
            .map_err(|error| HelperError::Config(format!("parse {}: {error}", path.display())))?;
        if let Some(value) = std::env::var_os(AxisMode::SETTING) {
            let profile = std::env::var_os("GAS_PROFILE").unwrap_or_default();
            if !matches!(profile.to_str().map(str::trim), Some("dev" | ""))
                || std::env::var("GAS_LAYOUT").as_deref() != Ok("user")
            {
                return Err(HelperError::Config(format!("{} requires a dev checkout (GAS_LAYOUT=user)", AxisMode::SETTING)));
            }
            config.axis_mode = AxisMode::parse(value.to_str().unwrap_or_default())
                .map_err(|why| HelperError::Config(why.into()))?;
            if let BackendConfig::Firecracker(fc) = &mut config.backend {
                fc.axis_mode = config.axis_mode;
            }
        }
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), HelperError> {
        if self.axis_mode != AxisMode::PerCall
            && (self.profile != Profile::HighAssurance || self.broker.is_none()
                || !self.require_enforcement || !matches!(&self.backend, BackendConfig::Firecracker(_)))
        {
            return Err(HelperError::Config(
                "experimental AXIS modes require high_assurance Firecracker with a broker and enforcement checks".into(),
            ));
        }
        if let BackendConfig::Firecracker(fc) = &self.backend {
            if fc.axis_mode != self.axis_mode || (self.axis_mode != AxisMode::PerCall && fc.view_drive) {
                return Err(HelperError::Config("Firecracker mode mismatch or unsupported view drive".into()));
            }
        }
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
        if let Some(broker) = &self.broker {
            if !broker.socket.is_absolute() || broker.timeout_ms == 0 {
                return Err(HelperError::Config(
                    "broker needs an absolute socket and a non-zero timeout_ms".into(),
                ));
            }
        }
        if let Some(path) = &self.harness_http_unix {
            if !path.is_absolute() {
                return Err(HelperError::Config(
                    "harness_http_unix must be absolute".into(),
                ));
            }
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
#[allow(clippy::pedantic)]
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
    fn axis_mode_needs_explicit_high_firecracker_receipts_and_one_boot_pin() {
        for mode in [AxisMode::PerLease, AxisMode::None] {
            let mut fc = config(None, FIRECRACKER).unwrap();
            fc.axis_mode = mode;
            assert!(fc.validate().is_err(), "no broker");
            fc.broker = Some(BrokerConfig { socket: "/s".into(), uid: 9, timeout_ms: 5 });
            assert!(fc.validate().is_err(), "backend mode disagrees");
            if let BackendConfig::Firecracker(backend) = &mut fc.backend {
                backend.axis_mode = mode;
            }
            fc.validate().unwrap();
            let mut standard = fc.clone();
            standard.profile = Profile::Standard;
            assert!(standard.validate().is_err());
            let mut auto = fc.clone();
            auto.backend = BackendConfig::Auto(AutoConfig { prefer: vec![fc.backend.clone()] });
            assert!(auto.validate().is_err());
            if let BackendConfig::Firecracker(backend) = &mut fc.backend {
                backend.boot_args_extra = "sandbox.axis_mode=per_call".into();
            }
            assert!(fc.validate().is_err());
        }
    }

    #[test]
    fn axis_mode_load_is_dev_checkout_only_and_not_a_json_setting() {
        // Use a subprocess so startup environment cannot leak to another test.
        if let Some(path) = std::env::var_os("TEST_HELPER_INPUT") {
            let result = HelperConfig::load(Path::new(&path));
            match std::env::var("EXPECT_MODE").unwrap().as_str() {
                "reject" => assert!(result.is_err()),
                expected => assert_eq!(result.unwrap().axis_mode.as_str(), expected),
            }
            return;
        }
        let file = std::env::temp_dir().join(format!("pin-{}.json", std::process::id()));
        let json = format!(r#"{{"control_socket":"/s","state_dir":"/d","export_root":"/e",
            "broker":{{"socket":"/broker","uid":9}},"backend":{FIRECRACKER}}}"#);
        std::fs::write(&file, &json).unwrap();
        let run = |profile, layout, mode: Option<&str>, expected| {
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            cmd.args(["--exact", "config::tests::axis_mode_load_is_dev_checkout_only_and_not_a_json_setting"])
                .env("TEST_HELPER_INPUT", &file).env("EXPECT_MODE", expected)
                .env("GAS_PROFILE", profile).env("GAS_LAYOUT", layout).env_remove(AxisMode::SETTING);
            if let Some(value) = mode {
                cmd.env(AxisMode::SETTING, value);
            }
            let out = cmd.output().unwrap();
            assert!(out.status.success(), "{mode:?}: {}", String::from_utf8_lossy(&out.stdout));
        };
        run("production", "system", None, "per_call");
        for name in ["per_call", "per_lease", "none"] {
            run("dev", "user", Some(name), name);
            run("production", "user", Some(name), "reject");
            run("dev", "system", Some(name), "reject");
        }
        for bad in ["", " none", "off"] {
            run("dev", "user", Some(bad), "reject");
        }
        std::fs::write(&file, json.replace("\"backend\"", "\"axis_mode\":\"none\",\"backend\"")).unwrap();
        run("dev", "user", None, "reject");
        std::fs::remove_file(file).unwrap();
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
    fn control_socket_must_fit_af_unix() {
        let with = |control: &str| {
            let text = format!(
                r#"{{"control_socket": "{control}", "state_dir": "/{}", "export_root": "/e",
                    "backend": {FIRECRACKER}}}"#,
                "s".repeat(SOCKET_PATH_MAX)
            );
            serde_json::from_str::<HelperConfig>(&text)
                .unwrap()
                .validate()
        };
        assert!(
            with("/s").is_ok(),
            "sandbox sockets are reached through a dir handle"
        );
        let err = with(&format!("/{}", "c".repeat(SOCKET_PATH_MAX)))
            .unwrap_err()
            .to_string();
        assert!(err.contains("control_socket"), "{err}");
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
    fn broker_is_optional_and_validated() {
        assert!(config(None, FIRECRACKER).unwrap().broker.is_none());
        let with = |broker: &str| {
            let text = format!(
                r#"{{"control_socket": "/s", "state_dir": "/d", "export_root": "/e",
                    "broker": {broker}, "backend": {FIRECRACKER}}}"#
            );
            let config: HelperConfig = serde_json::from_str(&text).unwrap();
            config.validate().map(|()| config)
        };
        let broker = with(r#"{"socket": "/run/gas-broker/helper.sock", "uid": 991}"#)
            .unwrap()
            .broker
            .unwrap();
        assert_eq!(broker.uid, 991);
        assert_eq!(broker.timeout_ms, 5_000);
        assert!(with(r#"{"socket": "helper.sock", "uid": 991}"#).is_err());
        assert!(with(r#"{"socket": "/s.sock", "uid": 991, "timeout_ms": 0}"#).is_err());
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

    #[test]
    fn skill_set_comes_with_its_pin_on_firecracker_only() {
        let pin = format!("sha256:{}", "a".repeat(64));
        let with = |fields: &str| config(None, &FIRECRACKER.replace('}', &format!(", {fields}}}")));
        let BackendConfig::Firecracker(fc) = config(None, FIRECRACKER).unwrap().backend else {
            panic!("firecracker");
        };
        assert!(fc.skills_source.is_none() && fc.skills_image.is_none());
        let BackendConfig::Firecracker(fc) = with(&format!(
            r#""skills_source": "/opt/gas-skills", "skills_digest": "{pin}""#
        ))
        .unwrap()
        .backend
        else {
            panic!("firecracker");
        };
        assert_eq!(
            fc.skills_source.as_deref(),
            Some(Path::new("/opt/gas-skills"))
        );
        let upper = format!("sha256:{}", "A".repeat(64));
        assert!(with(&format!(
            r#""skills_source": "/s", "skills_digest": "{upper}""#
        ))
        .is_ok());
        for (fields, why) in [
            (
                r#""skills_source": "/opt/gas-skills""#.to_owned(),
                "together",
            ),
            (format!(r#""skills_digest": "{pin}""#), "together"),
            (
                format!(r#""skills_source": "skills", "skills_digest": "{pin}""#),
                "absolute",
            ),
            (
                format!(
                    r#""skills_source": "/s", "skills_digest": "{}""#,
                    "a".repeat(64)
                ),
                "sha256:",
            ),
            (
                r#""skills_source": "/s", "skills_digest": "sha256:abc""#.to_owned(),
                "sha256:",
            ),
        ] {
            let err = with(&fields).unwrap_err().to_string();
            assert!(err.contains(why), "{fields}: {err}");
        }
        let container = CONTAINER.replace(
            '}',
            &format!(r#", "skills_source": "/s", "skills_digest": "{pin}"}}"#),
        );
        let text = format!(
            r#"{{"control_socket": "/s", "state_dir": "/d", "export_root": "/e",
                "profile": "standard", "backend": {container}}}"#
        );
        assert!(
            serde_json::from_str::<HelperConfig>(&text).is_err(),
            "only the firecracker backend mounts a skills drive"
        );
    }

    #[test]
    fn developer_skills_is_off_unless_asked_and_firecracker_only() {
        let BackendConfig::Firecracker(fc) = config(None, FIRECRACKER).unwrap().backend else {
            panic!("firecracker");
        };
        assert!(!fc.developer_skills && fc.skills_tree.is_none());
        let on = FIRECRACKER.replace('}', r#", "developer_skills": true}"#);
        let BackendConfig::Firecracker(fc) = config(None, &on).unwrap().backend else {
            panic!("firecracker");
        };
        assert!(fc.developer_skills);
        let container = CONTAINER.replace('}', r#", "developer_skills": true}"#);
        let text = format!(
            r#"{{"control_socket": "/s", "state_dir": "/d", "export_root": "/e",
                "profile": "standard", "backend": {container}}}"#
        );
        assert!(serde_json::from_str::<HelperConfig>(&text).is_err());
    }

    #[test]
    fn harness_http_unix_must_be_absolute() {
        let text = format!(
            r#"{{"control_socket": "/s", "state_dir": "/d", "export_root": "/e",
                "harness_http_unix": "relative.sock", "backend": {FIRECRACKER}}}"#
        );
        let parsed: HelperConfig = serde_json::from_str(&text).unwrap();
        assert!(parsed.validate().is_err());
        let text = format!(
            r#"{{"control_socket": "/s", "state_dir": "/d", "export_root": "/e",
                "harness_http_unix": "/tmp/axis-channel/http.sock", "backend": {FIRECRACKER}}}"#
        );
        let parsed: HelperConfig = serde_json::from_str(&text).unwrap();
        parsed.validate().unwrap();
        assert_eq!(
            parsed.harness_http_unix.as_deref(),
            Some(Path::new("/tmp/axis-channel/http.sock"))
        );
    }
}
