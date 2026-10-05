// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Fd-relative workspace archive.
//!
//! A packer that follows a symlink serializes the target as regular tar
//! members, so helper `extract_untrusted` skip-symlink is not a control for
//! this case. Every component is opened from a directory fd: `openat2` with
//! `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS`, or `openat`/`O_NOFOLLOW` plus a
//! `/proc/self/fd` beneath check. `ELOOP` is a symlink component;
//! `EXDEV` is an escape. `SANDBOX_PACK_RESOLVE=openat` forces the fallback.

use std::{
    ffi::OsString,
    fs::{File, OpenOptions},
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::{OpenOptionsExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
};

use libc::{ENOSYS, O_CLOEXEC, O_DIRECTORY, O_NOFOLLOW, O_RDONLY};
use nix::{
    errno::Errno,
    fcntl::{openat, openat2, OFlag, OpenHow, ResolveFlag},
    sys::stat::Mode,
};
use tar::Header;

use super::RunnerError;

/// Inode cap for one export. Cheap archive abuse is a tree of empty files.
pub const DEFAULT_MAX_EXPORT_ENTRIES: u64 = 100_000;

pub const EXPORT_ESCAPE: &str = "export_escape";
pub const EXPORT_SYMLINK: &str = "export_symlink";
pub const EXPORT_TOO_MANY: &str = "export_too_many";

fn open_flags() -> OFlag {
    OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResolveMode {
    /// `openat2`. `allow_fallback` is production (`ENOSYS` → openat).
    Openat2 { allow_fallback: bool },
    /// Per-component `openat`/`O_NOFOLLOW` and `/proc/self/fd` anchor.
    Openat,
}

impl ResolveMode {
    #[must_use]
    pub fn from_env() -> Self {
        match std::env::var("SANDBOX_PACK_RESOLVE") {
            Ok(value) if value.eq_ignore_ascii_case("openat") => Self::Openat,
            Ok(value) if value.eq_ignore_ascii_case("openat2") => Self::Openat2 {
                allow_fallback: false,
            },
            _ => Self::Openat2 {
                allow_fallback: true,
            },
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PackError {
    #[error("export_escape")]
    Escape,
    #[error("export_symlink")]
    Symlink,
    #[error("export_too_many")]
    TooMany,
    #[error("output exceeded {0} bytes")]
    TooLarge(u64),
    #[error("export: {0}")]
    Io(#[from] io::Error),
}

impl PackError {
    pub fn into_runner(self) -> RunnerError {
        match self {
            Self::Escape => RunnerError::Rejected(EXPORT_ESCAPE.into()),
            Self::Symlink => RunnerError::Rejected(EXPORT_SYMLINK.into()),
            Self::TooMany => RunnerError::Rejected(EXPORT_TOO_MANY.into()),
            Self::TooLarge(limit) => RunnerError::OutputTooLarge(limit),
            Self::Io(error) => RunnerError::Io(error.to_string()),
        }
    }
}

struct Limits {
    max_bytes: u64,
    max_entries: u64,
    bytes: u64,
    entries: u64,
}

impl Limits {
    fn add(&mut self, bytes: u64) -> Result<(), PackError> {
        if self.entries >= self.max_entries {
            return Err(PackError::TooMany);
        }
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .filter(|total| *total <= self.max_bytes)
            .ok_or(PackError::TooLarge(self.max_bytes))?;
        self.entries += 1;
        Ok(())
    }
}

/// Packs `root` without following links. `root` is the lease directory.
pub fn pack_workspace(
    root: &Path,
    max_bytes: u64,
    max_entries: u64,
    mode: ResolveMode,
) -> Result<Vec<u8>, PackError> {
    let dir = open_root(root)?;
    let anchor = fd_path(&dir)?;
    let mut builder = tar::Builder::new(Vec::new());
    let mut limits = Limits {
        max_bytes,
        max_entries,
        bytes: 0,
        entries: 0,
    };
    pack_dir(
        &mut builder,
        &dir,
        Path::new(""),
        &anchor,
        mode,
        &mut limits,
    )?;
    Ok(builder.into_inner()?)
}

fn open_root(root: &Path) -> Result<File, PackError> {
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECTORY)
        .open(root)?)
}

fn pack_dir(
    builder: &mut tar::Builder<Vec<u8>>,
    dir: &File,
    relative: &Path,
    anchor: &Path,
    mode: ResolveMode,
    limits: &mut Limits,
) -> Result<(), PackError> {
    for name in list_names(dir)? {
        let child_rel = if relative.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            relative.join(&name)
        };
        let child = match open_beneath(dir, Path::new(&name), mode, anchor) {
            Err(PackError::Io(error)) if error.kind() == io::ErrorKind::NotFound => continue,
            other => other?,
        };
        let meta = child.metadata()?;
        if meta.is_dir() {
            limits.add(0)?;
            let mut header = Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_mode(0o755);
            header.set_size(0);
            builder.append_data(&mut header, &child_rel, io::empty())?;
            pack_dir(builder, &child, &child_rel, anchor, mode, limits)?;
        } else if meta.is_file() {
            limits.add(meta.len())?;
            let mut header = Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(if meta.permissions().mode() & 0o100 != 0 {
                0o755
            } else {
                0o644
            });
            header.set_size(meta.len());
            builder.append_data(&mut header, &child_rel, child)?;
        }
    }
    Ok(())
}

fn list_names(dir: &File) -> Result<Vec<OsString>, PackError> {
    let mut names: Vec<OsString> = Vec::new();
    for entry in std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))? {
        let name = entry?.file_name();
        if name == "." || name == ".." {
            continue;
        }
        names.push(name);
    }
    names.sort();
    Ok(names)
}

/// Opens `name` under `dir`. `..` and absolute paths are escapes (`EXDEV`).
/// A symlink component is `ELOOP`.
pub fn open_beneath(
    dir: &File,
    name: &Path,
    mode: ResolveMode,
    anchor: &Path,
) -> Result<File, PackError> {
    match mode {
        ResolveMode::Openat2 { allow_fallback } => match open_with_openat2(dir, name) {
            Err(PackError::Io(error))
                if allow_fallback && error.raw_os_error() == Some(ENOSYS) =>
            {
                open_with_openat(dir, name, anchor)
            }
            other => other,
        },
        ResolveMode::Openat => open_with_openat(dir, name, anchor),
    }
}

fn open_with_openat2(dir: &File, name: &Path) -> Result<File, PackError> {
    let how = OpenHow::new()
        .flags(open_flags())
        .mode(Mode::empty())
        .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS);
    match openat2(dir.as_raw_fd(), name, how) {
        Ok(fd) => Ok(file_from_fd(fd)),
        Err(Errno::ELOOP) => Err(PackError::Symlink),
        Err(Errno::EXDEV) => Err(PackError::Escape),
        Err(errno) => Err(PackError::Io(io::Error::from_raw_os_error(errno as i32))),
    }
}

fn open_with_openat(dir: &File, name: &Path, anchor: &Path) -> Result<File, PackError> {
    let file = match openat(Some(dir.as_raw_fd()), name, open_flags(), Mode::empty()) {
        Ok(fd) => file_from_fd(fd),
        Err(Errno::ELOOP) => return Err(PackError::Symlink),
        Err(Errno::EXDEV) => return Err(PackError::Escape),
        Err(errno) => return Err(PackError::Io(io::Error::from_raw_os_error(errno as i32))),
    };
    ensure_beneath(anchor, &file)?;
    Ok(file)
}

fn ensure_beneath(anchor: &Path, file: &File) -> Result<(), PackError> {
    let got = fd_path(file)?;
    if path_is_beneath(anchor, &got) {
        Ok(())
    } else {
        Err(PackError::Escape)
    }
}

fn path_is_beneath(root: &Path, candidate: &Path) -> bool {
    if candidate == root {
        return true;
    }
    let Ok(rel) = candidate.strip_prefix(root) else {
        return false;
    };
    rel.components()
        .all(|component| matches!(component, Component::Normal(_)))
}

fn fd_path(file: &File) -> io::Result<PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

#[allow(unsafe_code)]
fn file_from_fd(fd: std::os::fd::RawFd) -> File {
    // Safety: `fd` is a new descriptor from openat(2) or openat2(2).
    File::from(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn pack_workspace_env(root: &Path, max_bytes: u64) -> Result<Vec<u8>, PackError> {
    pack_workspace(
        root,
        max_bytes,
        DEFAULT_MAX_EXPORT_ENTRIES,
        ResolveMode::from_env(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn suite(mode: ResolveMode) {
        sibling_link_is_not_in_the_tar(mode);
        open_dotdot_is_escape(mode);
        open_absolute_is_escape(mode);
        leaf_symlink_is_component(mode);
        regular_tree_packs(mode);
        entry_cap_stops_inode_abuse(mode);
    }

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sbx-pack-{name}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn tar_names(bytes: &[u8]) -> Vec<String> {
        tar::Archive::new(bytes)
            .entries()
            .unwrap()
            .map(|entry| entry.unwrap().path().unwrap().display().to_string())
            .collect()
    }

    fn sibling_link_is_not_in_the_tar(mode: ResolveMode) {
        let session = temp("sib");
        let writer = session.join("L-TEST");
        let sibling = session.join("L102");
        std::fs::create_dir_all(&writer).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();
        std::fs::write(writer.join("MARKER"), b"ok\n").unwrap();
        std::fs::write(sibling.join("secret"), b"sibling\n").unwrap();
        symlink("../L102", writer.join("sub")).unwrap();
        let error = pack_workspace(&writer, 1 << 20, DEFAULT_MAX_EXPORT_ENTRIES, mode).unwrap_err();
        assert!(
            matches!(error, PackError::Symlink),
            "intermediate link must be ELOOP so sub/secret never enters the tar, got {error:?}"
        );
        let _ = std::fs::remove_dir_all(&session);
    }

    fn open_dotdot_is_escape(mode: ResolveMode) {
        let session = temp("exdev");
        let writer = session.join("L-TEST");
        std::fs::create_dir_all(&writer).unwrap();
        std::fs::write(writer.join("MARKER"), b"ok\n").unwrap();
        let dir = open_root(&writer).unwrap();
        let anchor = fd_path(&dir).unwrap();
        let error = open_beneath(&dir, Path::new(".."), mode, &anchor).unwrap_err();
        assert!(
            matches!(error, PackError::Escape),
            "opening .. must be EXDEV, got {error:?}"
        );
        let _ = std::fs::remove_dir_all(&session);
    }

    fn open_absolute_is_escape(mode: ResolveMode) {
        let session = temp("abs");
        let writer = session.join("L-TEST");
        std::fs::create_dir_all(&writer).unwrap();
        let dir = open_root(&writer).unwrap();
        let anchor = fd_path(&dir).unwrap();
        let error = open_beneath(&dir, Path::new("/etc/passwd"), mode, &anchor).unwrap_err();
        assert!(
            matches!(error, PackError::Escape),
            "absolute path must be EXDEV, got {error:?}"
        );
        let _ = std::fs::remove_dir_all(&session);
    }

    fn leaf_symlink_is_component(mode: ResolveMode) {
        let session = temp("leaf");
        let writer = session.join("L-TEST");
        let sibling = session.join("L102");
        std::fs::create_dir_all(&writer).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();
        std::fs::write(sibling.join("secret"), b"sibling\n").unwrap();
        symlink("../L102/secret", writer.join("MARKER")).unwrap();
        let error = pack_workspace(&writer, 1 << 20, DEFAULT_MAX_EXPORT_ENTRIES, mode).unwrap_err();
        assert!(
            matches!(error, PackError::Symlink),
            "leaf symlink must be ELOOP, got {error:?}"
        );
        let _ = std::fs::remove_dir_all(&session);
    }

    fn regular_tree_packs(mode: ResolveMode) {
        let session = temp("ok");
        let writer = session.join("L-TEST");
        std::fs::create_dir_all(writer.join("sub")).unwrap();
        std::fs::write(writer.join("MARKER"), b"ok\n").unwrap();
        std::fs::write(writer.join("sub/a.txt"), b"a\n").unwrap();
        let bytes = pack_workspace(&writer, 1 << 20, DEFAULT_MAX_EXPORT_ENTRIES, mode).unwrap();
        let names = tar_names(&bytes);
        assert!(
            names.iter().any(|name| name == "MARKER" || name.ends_with("/MARKER")),
            "{names:?}"
        );
        assert!(
            names.iter().any(|name| name.contains("a.txt")),
            "{names:?}"
        );
        assert!(!names.iter().any(|name| name.contains("secret")));
        let _ = std::fs::remove_dir_all(&session);
    }

    fn entry_cap_stops_inode_abuse(mode: ResolveMode) {
        let session = temp("cap");
        let writer = session.join("L-TEST");
        std::fs::create_dir_all(&writer).unwrap();
        std::fs::write(writer.join("a"), b"a").unwrap();
        std::fs::write(writer.join("b"), b"b").unwrap();
        std::fs::write(writer.join("c"), b"c").unwrap();
        let error = pack_workspace(&writer, 1 << 20, 2, mode).unwrap_err();
        assert!(matches!(error, PackError::TooMany), "got {error:?}");
        let _ = std::fs::remove_dir_all(&session);
    }

    #[test]
    fn pack_walk_openat2() {
        suite(ResolveMode::Openat2 {
            allow_fallback: false,
        });
    }

    #[test]
    fn pack_walk_openat_fallback() {
        suite(ResolveMode::Openat);
    }
}
