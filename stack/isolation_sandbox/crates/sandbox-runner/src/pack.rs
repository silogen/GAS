// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Fd-relative workspace archive. Containment only — not publish policy.
//!
//! This is not a return to the old packer. The old walk used `append_dir_all`
//! with `follow_symlinks(false)`: it packed a *symlink member*, and host
//! `extract_untrusted` dropped that member. An intermediate directory link was
//! still walked *by name*, so anything beyond it was packed as regular files —
//! that is the cross-lease hole. Skip-and-record here is the old *outcome*
//! (the host does not get the link) with containment fixed: classify, then
//! omit the dirent; never walk through it.
//!
//! Walk: every component from a directory fd with `openat2`
//! `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS`, or `openat`/`O_NOFOLLOW` plus a
//! `/proc/self/fd` beneath check. `..` / absolute / mount `EXDEV` fail the
//! archive (`export_escape`).
//!
//! Classify by kernel, not by string. Do not read `readlink` and ask "would
//! this target resolve inside the lease?" — `sub/../../L102/x` looks relative
//! and is not, and a target can transit another link. Use
//! `openat2(RESOLVE_BENEATH)` *without* `RESOLVE_NO_SYMLINKS` (fallback:
//! follow once, then `ensure_beneath`). Success = confined, `EXDEV` = escape.
//! Drop that fd. Skip regardless. Never pack through it.
//! `SANDBOX_PACK_RESOLVE=openat` forces the fallback.
//!
//! Skipping an in-tree link loses the link, not the data: the target's
//! contents are already packed at their real path. A restored workspace has
//! no `node_modules/.bin` until something recreates it. That is intended.
//! An escaping link is omitted so sibling bytes never enter the tar; failing
//! the whole archive for that link would drop legitimate files (session-end /
//! revoke).
//!
//! Skipped names are written as `.gas-pack-skipped` for the host extract to
//! record. Freeze, not this packer, refuses a named export path that is or
//! crosses a symlink.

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
pub const EXPORT_TOO_MANY: &str = "export_too_many";
/// Sidecar the host extract turns into `skipped`. Not a guest workspace file.
pub const PACK_SKIPPED_MEMBER: &str = ".gas-pack-skipped";

fn walk_flags() -> OFlag {
    OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK
}

fn classify_flags() -> OFlag {
    OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK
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
            Self::TooMany => RunnerError::Rejected(EXPORT_TOO_MANY.into()),
            Self::TooLarge(limit) => RunnerError::OutputTooLarge(limit),
            Self::Io(error) => RunnerError::Io(error.to_string()),
        }
    }
}

#[derive(Debug)]
pub struct PackOutput {
    pub archive: Vec<u8>,
    /// Also written into the tar as `.gas-pack-skipped`. Tests read this field;
    /// production extract consumes the sidecar.
    #[allow(dead_code)]
    pub skipped: Vec<String>,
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

#[derive(Debug)]
pub(crate) enum Opened {
    File(File),
    SkippedLink,
}

struct PackWalk<'a> {
    builder: &'a mut tar::Builder<Vec<u8>>,
    anchor: &'a Path,
    mode: ResolveMode,
    limits: &'a mut Limits,
    skipped: &'a mut Vec<String>,
}

/// Packs `root` without following links. `root` is the lease directory.
pub fn pack_workspace(
    root: &Path,
    max_bytes: u64,
    max_entries: u64,
    mode: ResolveMode,
) -> Result<PackOutput, PackError> {
    let dir = open_root(root)?;
    let anchor = fd_path(&dir)?;
    let mut builder = tar::Builder::new(Vec::new());
    let mut limits = Limits {
        max_bytes,
        max_entries,
        bytes: 0,
        entries: 0,
    };
    let mut skipped = Vec::new();
    pack_dir(
        PackWalk {
            builder: &mut builder,
            anchor: &anchor,
            mode,
            limits: &mut limits,
            skipped: &mut skipped,
        },
        &dir,
        Path::new(""),
    )?;
    if !skipped.is_empty() {
        let body = skipped.join("\n");
        let mut header = Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o644);
        header.set_size(body.len() as u64);
        builder.append_data(&mut header, PACK_SKIPPED_MEMBER, body.as_bytes())?;
    }
    Ok(PackOutput {
        archive: builder.into_inner()?,
        skipped,
    })
}

fn open_root(root: &Path) -> Result<File, PackError> {
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECTORY)
        .open(root)?)
}

fn pack_dir(walk: PackWalk<'_>, dir: &File, relative: &Path) -> Result<(), PackError> {
    for name in list_names(dir)? {
        if name == PACK_SKIPPED_MEMBER {
            continue;
        }
        let child_rel = if relative.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            relative.join(&name)
        };
        let child = match open_beneath(dir, Path::new(&name), walk.mode, walk.anchor) {
            Err(PackError::Io(error)) if error.kind() == io::ErrorKind::NotFound => continue,
            Ok(Opened::SkippedLink) => {
                walk.skipped.push(child_rel.to_string_lossy().into_owned());
                continue;
            }
            other => other?,
        };
        let Opened::File(child) = child else {
            continue;
        };
        let meta = child.metadata()?;
        if meta.is_dir() {
            walk.limits.add(0)?;
            let mut header = Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_mode(0o755);
            header.set_size(0);
            walk.builder
                .append_data(&mut header, &child_rel, io::empty())?;
            pack_dir(
                PackWalk {
                    builder: walk.builder,
                    anchor: walk.anchor,
                    mode: walk.mode,
                    limits: walk.limits,
                    skipped: walk.skipped,
                },
                &child,
                &child_rel,
            )?;
        } else if meta.is_file() {
            walk.limits.add(meta.len())?;
            let mut header = Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(if meta.permissions().mode() & 0o100 != 0 {
                0o755
            } else {
                0o644
            });
            header.set_size(meta.len());
            walk.builder.append_data(&mut header, &child_rel, child)?;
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
/// A symlink dirent is classified then skipped — never packed through.
pub fn open_beneath(
    dir: &File,
    name: &Path,
    mode: ResolveMode,
    anchor: &Path,
) -> Result<Opened, PackError> {
    match walk_open(dir, name, mode, anchor) {
        Err(PackError::Io(error))
            if error.raw_os_error() == Some(nix::libc::ELOOP) =>
        {
            classify_then_skip(dir, name, mode, anchor)
        }
        other => other,
    }
}

fn walk_open(
    dir: &File,
    name: &Path,
    mode: ResolveMode,
    anchor: &Path,
) -> Result<Opened, PackError> {
    match mode {
        ResolveMode::Openat2 { allow_fallback } => match open_walk_openat2(dir, name) {
            Err(PackError::Io(error))
                if allow_fallback && error.raw_os_error() == Some(ENOSYS) =>
            {
                open_walk_openat(dir, name, anchor)
            }
            other => other,
        },
        ResolveMode::Openat => open_walk_openat(dir, name, anchor),
    }
}

fn classify_then_skip(
    dir: &File,
    name: &Path,
    mode: ResolveMode,
    anchor: &Path,
) -> Result<Opened, PackError> {
    // Classify by kernel, not by reading the target string. openat2 with
    // RESOLVE_BENEATH and without RESOLVE_NO_SYMLINKS (fallback: follow once,
    // then ensure_beneath). Success = confined; EXDEV = escape. Drop the fd.
    // Skip either way — do not walk through this name.
    classify_link(dir, name, mode, anchor)?;
    Ok(Opened::SkippedLink)
}

fn classify_link(
    dir: &File,
    name: &Path,
    mode: ResolveMode,
    anchor: &Path,
) -> Result<(), PackError> {
    match mode {
        ResolveMode::Openat2 { allow_fallback } => match classify_openat2(dir, name) {
            Err(PackError::Io(error))
                if allow_fallback && error.raw_os_error() == Some(ENOSYS) =>
            {
                classify_openat(dir, name, anchor)
            }
            other => other,
        },
        ResolveMode::Openat => classify_openat(dir, name, anchor),
    }
}

fn open_walk_openat2(dir: &File, name: &Path) -> Result<Opened, PackError> {
    let how = OpenHow::new()
        .flags(walk_flags())
        .mode(Mode::empty())
        .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS);
    match openat2(dir.as_raw_fd(), name, how) {
        Ok(fd) => Ok(Opened::File(file_from_fd(fd))),
        Err(Errno::ELOOP) => Err(PackError::Io(io::Error::from_raw_os_error(nix::libc::ELOOP))),
        Err(Errno::EXDEV) => Err(PackError::Escape),
        Err(errno) => Err(PackError::Io(io::Error::from_raw_os_error(errno as i32))),
    }
}

fn classify_openat2(dir: &File, name: &Path) -> Result<(), PackError> {
    let how = OpenHow::new()
        .flags(classify_flags())
        .mode(Mode::empty())
        .resolve(ResolveFlag::RESOLVE_BENEATH);
    match openat2(dir.as_raw_fd(), name, how) {
        Ok(fd) => {
            drop(file_from_fd(fd));
            Ok(())
        }
        Err(Errno::EXDEV | Errno::ELOOP) => Ok(()),
        Err(errno) => Err(PackError::Io(io::Error::from_raw_os_error(errno as i32))),
    }
}

fn open_walk_openat(dir: &File, name: &Path, anchor: &Path) -> Result<Opened, PackError> {
    let file = match openat(Some(dir.as_raw_fd()), name, walk_flags(), Mode::empty()) {
        Ok(fd) => file_from_fd(fd),
        Err(Errno::ELOOP) => {
            return Err(PackError::Io(io::Error::from_raw_os_error(nix::libc::ELOOP)))
        }
        Err(Errno::EXDEV) => return Err(PackError::Escape),
        Err(errno) => return Err(PackError::Io(io::Error::from_raw_os_error(errno as i32))),
    };
    ensure_beneath(anchor, &file)?;
    Ok(Opened::File(file))
}

fn classify_openat(dir: &File, name: &Path, anchor: &Path) -> Result<(), PackError> {
    let file = match openat(Some(dir.as_raw_fd()), name, classify_flags(), Mode::empty()) {
        Ok(fd) => file_from_fd(fd),
        Err(Errno::EXDEV | Errno::ELOOP) => return Ok(()),
        Err(errno) => return Err(PackError::Io(io::Error::from_raw_os_error(errno as i32))),
    };
    let _ = ensure_beneath(anchor, &file);
    drop(file);
    Ok(())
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
    Ok(pack_workspace(
        root,
        max_bytes,
        DEFAULT_MAX_EXPORT_ENTRIES,
        ResolveMode::from_env(),
    )?
    .archive)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn suite(mode: ResolveMode) {
        sibling_link_is_not_in_the_tar(mode);
        in_tree_link_is_skipped_rest_packs(mode);
        open_dotdot_is_escape(mode);
        open_absolute_is_escape(mode);
        leaf_escape_link_is_skipped(mode);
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
        let out = pack_workspace(&writer, 1 << 20, DEFAULT_MAX_EXPORT_ENTRIES, mode).unwrap();
        let names = tar_names(&out.archive);
        assert!(
            names.iter().any(|name| name == "MARKER" || name.ends_with("/MARKER")),
            "legitimate file must still pack, got {names:?}"
        );
        assert!(
            !names.iter().any(|name| name.contains("secret")),
            "sibling bytes must not enter the tar, got {names:?}"
        );
        assert!(
            out.skipped.iter().any(|name| name == "sub"),
            "escaping link recorded, got {:?}",
            out.skipped
        );
        let _ = std::fs::remove_dir_all(&session);
    }

    fn in_tree_link_is_skipped_rest_packs(mode: ResolveMode) {
        let session = temp("intree");
        let writer = session.join("L-TEST");
        std::fs::create_dir_all(writer.join("otherdir")).unwrap();
        std::fs::write(writer.join("MARKER"), b"ok\n").unwrap();
        std::fs::write(writer.join("otherdir/a.txt"), b"a\n").unwrap();
        symlink("otherdir", writer.join("venv")).unwrap();
        let out = pack_workspace(&writer, 1 << 20, DEFAULT_MAX_EXPORT_ENTRIES, mode).unwrap();
        let names = tar_names(&out.archive);
        assert!(
            names.iter().any(|name| name.contains("MARKER")),
            "{names:?}"
        );
        assert!(
            names.iter().any(|name| name.contains("a.txt")),
            "real path still packed, got {names:?}"
        );
        assert!(
            !names.iter().any(|name| name == "venv" || name.starts_with("venv/")),
            "link itself is not packed, got {names:?}"
        );
        assert!(
            out.skipped.iter().any(|name| name == "venv"),
            "{:?}",
            out.skipped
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

    fn leaf_escape_link_is_skipped(mode: ResolveMode) {
        let session = temp("leaf");
        let writer = session.join("L-TEST");
        let sibling = session.join("L102");
        std::fs::create_dir_all(&writer).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();
        std::fs::write(writer.join("notes.txt"), b"ok\n").unwrap();
        std::fs::write(sibling.join("secret"), b"sibling\n").unwrap();
        symlink("../L102/secret", writer.join("MARKER")).unwrap();
        let out = pack_workspace(&writer, 1 << 20, DEFAULT_MAX_EXPORT_ENTRIES, mode).unwrap();
        let names = tar_names(&out.archive);
        assert!(
            names.iter().any(|name| name.contains("notes.txt")),
            "{names:?}"
        );
        assert!(!names.iter().any(|name| name.contains("secret")));
        assert!(out.skipped.iter().any(|name| name == "MARKER"), "{:?}", out.skipped);
        let _ = std::fs::remove_dir_all(&session);
    }

    fn regular_tree_packs(mode: ResolveMode) {
        let session = temp("ok");
        let writer = session.join("L-TEST");
        std::fs::create_dir_all(writer.join("sub")).unwrap();
        std::fs::write(writer.join("MARKER"), b"ok\n").unwrap();
        std::fs::write(writer.join("sub/a.txt"), b"a\n").unwrap();
        let out = pack_workspace(&writer, 1 << 20, DEFAULT_MAX_EXPORT_ENTRIES, mode).unwrap();
        let names = tar_names(&out.archive);
        assert!(
            names.iter().any(|name| name == "MARKER" || name.ends_with("/MARKER")),
            "{names:?}"
        );
        assert!(
            names.iter().any(|name| name.contains("a.txt")),
            "{names:?}"
        );
        assert!(!names.iter().any(|name| name.contains("secret")));
        assert!(out.skipped.is_empty(), "{:?}", out.skipped);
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
