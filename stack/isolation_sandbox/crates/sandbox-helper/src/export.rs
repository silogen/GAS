// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Extracts an untrusted workspace archive from a sandbox into a fresh host
//! directory. Only regular files and directories are materialised, so a
//! sandbox can never plant a link that redirects a later write.
//!
//! Dropping a symlink *member* here is the old host-side filter. It is not
//! the cross-lease control: the old packer still walked an intermediate
//! directory link by name and serialized what lay beyond as regular files,
//! which this filter cannot see. The guest pack walk now classifies with
//! the kernel and omits the dirent (never follows). Freeze refuses a named
//! export path that is or crosses a recorded skip. Files that
//! make host tools execute code are refused: everything in a `.git`
//! directory but objects, refs, logs, the index and HEAD-like files (so no
//! hooks, config, `commondir` or modules), a `.git` file (a `gitdir:`
//! redirect), direnv, and agent or editor configs that start commands.

use std::{
    ffi::OsStr,
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
};

use sandbox_protocol::{ExportResult, ImportResult};

use crate::HelperError;

/// Entries of a `.git` directory that git only reads as data.
const GIT_DATA: &[&str] = &[
    "HEAD",
    "ORIG_HEAD",
    "FETCH_HEAD",
    "MERGE_HEAD",
    "COMMIT_EDITMSG",
    "description",
    "index",
    "packed-refs",
    "objects",
    "refs",
    "logs",
];
/// Directories whose contents configure tools that run commands.
const TOOL_CONFIG_DIRS: &[&str] = &[
    ".claude",
    ".cursor",
    ".codex",
    ".gemini",
    ".devcontainer",
    ".vscode",
    ".idea",
];

/// A case-insensitive workspace (a Windows drive under WSL, a casefolded
/// directory) opens `.VSCODE` as `.vscode`; a casefolded one also opens a
/// Kelvin sign as `k` and a long s as `s`. Upper- then lowercasing folds all
/// three.
fn fold(name: &str) -> String {
    name.to_uppercase().to_lowercase()
}

/// A virtual environment the registry hop installs into (`.venv`, `.venv-*`):
/// the packages' code stays in the sandbox and never reaches the host, where
/// an editor that picks up the environment would run its `.pth` files.
fn is_virtual_env(part: &str) -> bool {
    part == ".venv" || part.starts_with(".venv-")
}

#[must_use]
pub fn is_refused_path(path: &Path) -> bool {
    let parts: Vec<String> = path
        .components()
        .filter_map(|component| match component {
            Component::Normal(part) => part.to_str().map(fold),
            _ => None,
        })
        .collect();
    if parts.last().is_some_and(|name| {
        matches!(name.as_str(), ".envrc" | ".mcp.json" | ".mise.toml")
            || name.ends_with(".code-workspace")
            || name.ends_with(".run.xml")
    }) {
        return true;
    }
    parts
        .iter()
        .any(|part| TOOL_CONFIG_DIRS.contains(&part.as_str()) || is_virtual_env(part))
        || parts
            .windows(2)
            .any(|pair| pair[0] == ".git" && !GIT_DATA.iter().any(|data| fold(data) == pair[1]))
}

/// A regular file named `.git` is a `gitdir:` redirect to a directory the
/// sandbox chose.
fn is_refused_file(path: &Path) -> bool {
    path.file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| fold(name) == ".git")
}

/// Entry-level conflicts a hostile archive can create on purpose (a
/// duplicate name, a file where a directory is expected): skip the entry.
fn is_conflict(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::AlreadyExists | io::ErrorKind::NotADirectory | io::ErrorKind::IsADirectory
    )
}

#[must_use]
pub fn relative_normal(path: &Path) -> Option<PathBuf> {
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

pub fn extract_untrusted(archive: &[u8], dest: &Path) -> io::Result<ExportResult> {
    DirBuilder::new().mode(0o755).create(dest)?;
    let mut result = ExportResult {
        path: dest.to_string_lossy().into_owned(),
        files: 0,
        bytes: 0,
        skipped: Vec::new(),
        retries: Vec::new(),
    };
    let mut tar = tar::Archive::new(archive);
    for entry in tar.entries()? {
        let mut entry = entry?;
        let raw = entry.path()?.into_owned();
        let label = raw.display().to_string();
        let Some(relative) = relative_normal(&raw) else {
            result.skipped.push(format!("{label} (unsafe path)"));
            continue;
        };
        // lost+found belongs to the guest's workspace filesystem, not to the tool.
        if relative.as_os_str().is_empty() || relative.starts_with("lost+found") {
            continue;
        }
        if relative == Path::new(".gas-pack-skipped") {
            let mut buf = String::new();
            entry.read_to_string(&mut buf)?;
            for line in buf.lines() {
                let line = line.trim();
                if !line.is_empty() {
                    result.skipped.push(format!("{line} (symlink)"));
                }
            }
            continue;
        }
        if is_refused_path(&relative) {
            result.skipped.push(format!("{label} (refused)"));
            continue;
        }
        let target = dest.join(&relative);
        let written = match entry.header().entry_type() {
            tar::EntryType::Directory => DirBuilder::new()
                .mode(0o755)
                .recursive(true)
                .create(&target)
                .map(|()| None),
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                if is_refused_file(&relative) {
                    result.skipped.push(format!("{label} (refused)"));
                    continue;
                }
                let executable = entry.header().mode().unwrap_or(0) & 0o100 != 0;
                target
                    .parent()
                    .map_or(Ok(()), |parent| {
                        DirBuilder::new().mode(0o755).recursive(true).create(parent)
                    })
                    .and_then(|()| {
                        OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .mode(if executable { 0o755 } else { 0o644 })
                            .open(&target)
                    })
                    .and_then(|mut file| io::copy(&mut entry, &mut file))
                    .map(Some)
            }
            other => {
                result.skipped.push(format!("{label} ({other:?})"));
                continue;
            }
        };
        match written {
            Ok(Some(bytes)) => {
                result.bytes += bytes;
                result.files += 1;
            }
            Ok(None) => {}
            Err(error) if is_conflict(&error) => {
                result.skipped.push(format!("{label} (conflict)"));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(result)
}

/// Reads every entry of `archive` to its end and writes nothing: an archive
/// that fails here would fail `extract_untrusted` too.
pub fn check_archive(archive: &[u8]) -> io::Result<()> {
    let mut tar = tar::Archive::new(archive);
    for entry in tar.entries()? {
        let mut entry = entry?;
        entry.path()?;
        io::copy(&mut entry, &mut io::sink())?;
    }
    Ok(())
}

/// Extracts the sandbox archive next to `source`, carries the host copies of
/// `keep` and of refused entries into that tree, then applies it into
/// `source`. The directory itself is not renamed, so a watch on the lease
/// folder stays attached. A file whose bytes already match is left in place.
/// The apply is not one step: if it fails part way, each file is the host's
/// or the sandbox's whole, nothing has been removed yet, and the host copies
/// of `keep` and of refused entries are back in place.
pub fn swap_in_archive(
    archive: &[u8],
    source: &Path,
    keep: &[String],
) -> Result<ExportResult, HelperError> {
    static SYNCS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let internal = |what: &str, error: io::Error| HelperError::Internal(format!("{what}: {error}"));
    let parent = source
        .parent()
        .ok_or_else(|| HelperError::InvalidRequest("workspace_source has no parent".into()))?;
    let name = source
        .file_name()
        .ok_or_else(|| HelperError::InvalidRequest("workspace_source has no name".into()))?
        .to_string_lossy()
        .into_owned();
    let tag = format!(
        "{}-{}",
        std::process::id(),
        SYNCS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let fresh = parent.join(format!(".{name}.sync-{tag}"));
    if fs::symlink_metadata(&fresh).is_ok() {
        fs::remove_dir_all(&fresh).map_err(|error| internal("stale sync dir", error))?;
    }
    let mut result = match extract_untrusted(archive, &fresh) {
        Ok(result) => result,
        Err(error) => {
            let _ = fs::remove_dir_all(&fresh);
            return Err(internal("extract", error));
        }
    };
    // Host entries moved into `fresh`; moved back if the swap does not happen.
    let mut carried: Vec<PathBuf> = Vec::new();
    let restore = |carried: &[PathBuf]| {
        for entry in carried {
            let _ = fs::rename(fresh.join(entry), source.join(entry));
        }
        let _ = fs::remove_dir_all(&fresh);
    };
    for entry in keep {
        let entry = PathBuf::from(entry);
        let incoming = fresh.join(&entry);
        let host = source.join(&entry);
        let moved = match fs::symlink_metadata(&incoming) {
            Ok(meta) if meta.is_dir() => fs::remove_dir_all(&incoming),
            Ok(_) => fs::remove_file(&incoming),
            Err(_) => Ok(()),
        }
        .and_then(|()| {
            if fs::symlink_metadata(&host).is_ok() {
                fs::rename(&host, &incoming).map(|()| true)
            } else {
                Ok(false)
            }
        });
        match moved {
            Ok(true) => carried.push(entry),
            Ok(false) => {}
            Err(error) => {
                restore(&carried);
                return Err(internal("keep", error));
            }
        }
    }
    // The sandbox may not change what export refuses, but the host's own
    // copies (its .git/config, hooks, .envrc, ...) stay where the sandbox
    // kept their directory.
    let mut refused = Vec::new();
    if let Err(error) = host_refused_entries(source, Path::new(""), &mut refused) {
        restore(&carried);
        return Err(internal("scan host tree", error));
    }
    for entry in refused {
        let parent_kept = entry.parent().is_none_or(|parent| {
            fs::symlink_metadata(fresh.join(parent)).is_ok_and(|meta| meta.is_dir())
        });
        if !parent_kept || fs::symlink_metadata(fresh.join(&entry)).is_ok() {
            continue;
        }
        if let Err(error) = fs::rename(source.join(&entry), fresh.join(&entry)) {
            restore(&carried);
            return Err(internal("keep host config", error));
        }
        carried.push(entry);
    }
    if let Err(error) = apply_tree(&fresh, source) {
        restore(&carried);
        return Err(internal("apply", error));
    }
    let _ = fs::remove_dir_all(&fresh);
    result.path = source.to_string_lossy().into_owned();
    Ok(result)
}

/// The relative path of every file and directory under `dir`.
fn collect_relative(dir: &Path, relative: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let child = relative.join(entry.file_name());
        out.push(child.clone());
        if fs::symlink_metadata(entry.path())?.is_dir() {
            collect_relative(&entry.path(), &child, out)?;
        }
    }
    Ok(())
}

fn remove_any(path: &Path, meta: &fs::Metadata) -> io::Result<()> {
    if meta.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

/// True when both paths are regular files of equal length and equal bytes.
/// A file that cannot be read is treated as different, so it is replaced.
fn same_bytes(from: &Path, to: &Path) -> io::Result<bool> {
    if fs::symlink_metadata(from)?.len() != fs::symlink_metadata(to)?.len() {
        return Ok(false);
    }
    let Ok(mut left) = fs::File::open(from) else {
        return Ok(false);
    };
    let Ok(mut right) = fs::File::open(to) else {
        return Ok(false);
    };
    let mut left_buf = [0_u8; 8192];
    let mut right_buf = [0_u8; 8192];
    loop {
        let read = left.read(&mut left_buf)?;
        let mut got = 0;
        while got < read {
            let n = right.read(&mut right_buf[got..read])?;
            if n == 0 {
                return Ok(false);
            }
            got += n;
        }
        if read == 0 {
            return Ok(true);
        }
        if left_buf[..read] != right_buf[..read] {
            return Ok(false);
        }
    }
}

/// Moves `fresh` into the existing directory `source`. A directory that
/// already exists is updated in place, so its inode stays. A file whose
/// bytes match is left alone; one that differs is renamed over.
fn place_tree(fresh: &Path, source: &Path) -> io::Result<()> {
    let entries: Vec<PathBuf> = fs::read_dir(fresh)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<_>>()?;
    for from in entries {
        let name = from.file_name().ok_or_else(|| {
            io::Error::other(format!("sync entry has no name: {}", from.display()))
        })?;
        let to = source.join(name);
        let from_meta = fs::symlink_metadata(&from)?;
        if from_meta.is_dir() {
            match fs::symlink_metadata(&to) {
                Ok(meta) if meta.is_dir() => place_tree(&from, &to)?,
                Ok(meta) => {
                    remove_any(&to, &meta)?;
                    fs::rename(&from, &to)?;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    fs::rename(&from, &to)?;
                }
                Err(error) => return Err(error),
            }
        } else if from_meta.is_file() {
            match fs::symlink_metadata(&to) {
                // A file with another name is replaced, not chmod'd: setting
                // the mode in place would change it under every name.
                Ok(meta) if meta.is_file() && meta.nlink() <= 1 && same_bytes(&from, &to)? => {
                    let want = from_meta.permissions().mode() & 0o777;
                    let have = meta.permissions().mode() & 0o777;
                    if want != have {
                        let mut perms = meta.permissions();
                        perms.set_mode(want);
                        fs::set_permissions(&to, perms)?;
                    }
                }
                Ok(meta) if meta.is_dir() => {
                    fs::remove_dir_all(&to)?;
                    fs::rename(&from, &to)?;
                }
                Ok(_) => {
                    fs::remove_file(&to)?;
                    fs::rename(&from, &to)?;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    fs::rename(&from, &to)?;
                }
                Err(error) => return Err(error),
            }
        } else {
            return Err(io::Error::other(format!(
                "sync archive produced {}",
                from.display()
            )));
        }
    }
    Ok(())
}

/// Removes entries of `dir` whose relative path is not in `wanted`.
fn prune_tree(dir: &Path, relative: &Path, wanted: &[PathBuf]) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let child = relative.join(entry.file_name());
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if !wanted.iter().any(|item| item == &child) {
            remove_any(&path, &meta)?;
            continue;
        }
        if meta.is_dir() {
            prune_tree(&path, &child, wanted)?;
        }
    }
    Ok(())
}

/// Applies `fresh` into `source` without renaming `source`.
///
/// Every directory the apply would write is checked first. A refusal leaves
/// `source` untouched. A failure after that check has started (a rename that
/// fails part way) can still leave a partial tree; the check removes the
/// permission failure, which is the one a read-only directory causes.
fn apply_tree(fresh: &Path, source: &Path) -> io::Result<()> {
    let mut wanted = Vec::new();
    collect_relative(fresh, Path::new(""), &mut wanted)?;
    preflight_apply(fresh, source, &wanted)?;
    place_tree(fresh, source)?;
    prune_tree(source, Path::new(""), &wanted)
}

/// True when this process may create or remove entries in `dir`.
/// Mode bits only: a directory granted by an ACL and not by its mode is
/// reported as not writable, and the apply then refuses before it writes.
fn directory_writable(dir: &Path) -> io::Result<bool> {
    let meta = fs::metadata(dir)?;
    let uid = nix::unistd::geteuid();
    if uid.is_root() {
        return Ok(true);
    }
    let mode = meta.permissions().mode();
    if meta.uid() == uid.as_raw() {
        return Ok(mode & 0o200 != 0);
    }
    let gid = meta.gid();
    let groups = nix::unistd::getgroups().map_err(io::Error::other)?;
    let in_group = gid == nix::unistd::getegid().as_raw()
        || groups.iter().any(|group| group.as_raw() == gid);
    let bit = if in_group { 0o020 } else { 0o002 };
    Ok((mode & bit) != 0)
}

/// `set_permissions` needs the file's owner, or root.
fn can_change_mode(meta: &fs::Metadata) -> bool {
    let uid = nix::unistd::geteuid().as_raw();
    uid == 0 || uid == meta.uid()
}

fn require_writable(dir: &Path) -> io::Result<()> {
    if directory_writable(dir)? {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("Permission denied: {}", dir.display()),
        ))
    }
}

/// The writes `place_tree` and `prune_tree` would make, checked without making them.
fn preflight_apply(fresh: &Path, source: &Path, wanted: &[PathBuf]) -> io::Result<()> {
    preflight_place(fresh, source)?;
    preflight_prune(source, Path::new(""), wanted)
}

fn preflight_place(fresh: &Path, source: &Path) -> io::Result<()> {
    let entries: Vec<PathBuf> = fs::read_dir(fresh)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<_>>()?;
    for from in entries {
        let name = from.file_name().ok_or_else(|| {
            io::Error::other(format!("sync entry has no name: {}", from.display()))
        })?;
        let to = source.join(name);
        let from_meta = fs::symlink_metadata(&from)?;
        if from_meta.is_dir() {
            match fs::symlink_metadata(&to) {
                Ok(meta) if meta.is_dir() => preflight_place(&from, &to)?,
                Ok(_) => require_writable(source)?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => require_writable(source)?,
                Err(error) => return Err(error),
            }
        } else if from_meta.is_file() {
            match fs::symlink_metadata(&to) {
                Ok(meta) if meta.is_file() && meta.nlink() <= 1 && same_bytes(&from, &to)? => {
                    let want = from_meta.permissions().mode() & 0o777;
                    let have = meta.permissions().mode() & 0o777;
                    if want != have && !can_change_mode(&meta) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("Permission denied: {}", to.display()),
                        ));
                    }
                }
                Ok(_) => require_writable(source)?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => require_writable(source)?,
                Err(error) => return Err(error),
            }
        } else {
            return Err(io::Error::other(format!(
                "sync archive produced {}",
                from.display()
            )));
        }
    }
    Ok(())
}

fn preflight_prune(dir: &Path, relative: &Path, wanted: &[PathBuf]) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let child = relative.join(entry.file_name());
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if !wanted.iter().any(|item| item == &child) {
            require_writable(dir)?;
            continue;
        }
        if meta.is_dir() {
            preflight_prune(&path, &child, wanted)?;
        }
    }
    Ok(())
}

/// Host entries under `root/relative` that export refuses, outermost only,
/// without following links.
fn host_refused_entries(root: &Path, relative: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(root.join(relative))? {
        let entry = entry?;
        let child = relative.join(entry.file_name());
        let meta = fs::symlink_metadata(entry.path())?;
        if is_refused_path(&child) || (meta.is_file() && is_refused_file(&child)) {
            out.push(child);
        } else if meta.is_dir() {
            host_refused_entries(root, &child, out)?;
        }
    }
    Ok(())
}

/// Tars the regular files and directories under `root` (not following links)
/// for an import into the sandbox. A missing `root` is an empty import. Each
/// entry is opened inside its parent's open directory and never through a
/// link, so a path swapped for a link while it is packed is skipped, not
/// followed out of `root`.
pub fn pack_tree(root: &Path, limit: u64) -> Result<(Vec<u8>, ImportResult), HelperError> {
    pack_tree_with(root, limit, &mut |_| {})
}

/// `pack_tree`, with `before_open` run after each entry's type is read and
/// before it is opened.
fn pack_tree_with(
    root: &Path,
    limit: u64,
    before_open: &mut dyn FnMut(&Path),
) -> Result<(Vec<u8>, ImportResult), HelperError> {
    let internal = |error: io::Error| HelperError::Internal(format!("pack: {error}"));
    let mut result = ImportResult {
        files: 0,
        bytes: 0,
        skipped: Vec::new(),
    };
    let mut builder = tar::Builder::new(Vec::new());
    match open_no_follow(root, true) {
        Ok(dir) => pack_dir(&mut builder, &dir, Path::new(""), limit, &mut result, before_open)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) if is_link_or_not_dir(&error) => {
            result.skipped.push(format!("{} (not a directory)", root.display()));
        }
        Err(error) => return Err(internal(error)),
    }
    let archive = builder.into_inner().map_err(internal)?;
    Ok((archive, result))
}

fn pack_dir(
    builder: &mut tar::Builder<Vec<u8>>,
    dir: &fs::File,
    relative: &Path,
    limit: u64,
    result: &mut ImportResult,
    before_open: &mut dyn FnMut(&Path),
) -> Result<(), HelperError> {
    let internal = |error: io::Error| HelperError::Internal(format!("pack: {error}"));
    let here = inside(dir);
    let mut entries: Vec<_> = fs::read_dir(&here).map_err(internal)?.flatten().collect();
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let name = entry.file_name();
        let child = relative.join(&name);
        let path = here.join(&name);
        let meta = fs::symlink_metadata(&path).map_err(internal)?;
        if !meta.is_dir() && !meta.is_file() {
            result.skipped.push(format!("{} (not a regular file)", child.display()));
            continue;
        }
        before_open(&child);
        let opened = match open_no_follow(&path, meta.is_dir()) {
            Ok(opened) => opened,
            Err(error) if is_link_or_not_dir(&error) => {
                result.skipped.push(format!("{} (changed while it was packed)", child.display()));
                continue;
            }
            Err(error) => return Err(internal(error)),
        };
        let opened_meta = opened.metadata().map_err(internal)?;
        let changed = opened_meta.is_dir() != meta.is_dir() || opened_meta.is_file() != meta.is_file();
        if changed {
            result.skipped.push(format!("{} (changed while it was packed)", child.display()));
        } else if opened_meta.is_dir() {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_mode(0o755);
            header.set_size(0);
            builder
                .append_data(&mut header, &child, io::empty())
                .map_err(internal)?;
            pack_dir(builder, &opened, &child, limit, result, before_open)?;
        } else {
            result.bytes += opened_meta.len();
            if result.bytes > limit {
                return Err(HelperError::Rejected(format!("import exceeds {limit} bytes")));
            }
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(if opened_meta.permissions().mode() & 0o100 != 0 { 0o755 } else { 0o644 });
            header.set_size(opened_meta.len());
            builder
                .append_data(&mut header, &child, opened.take(opened_meta.len()))
                .map_err(internal)?;
            result.files += 1;
        }
    }
    Ok(())
}

/// `path`'s last component opened without following a link (and without
/// blocking on a FIFO); `directory` also refuses anything but a directory.
fn open_no_follow(path: &Path, directory: bool) -> io::Result<fs::File> {
    let mut flags = nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC | nix::libc::O_NONBLOCK;
    if directory {
        flags |= nix::libc::O_DIRECTORY;
    }
    OpenOptions::new().read(true).custom_flags(flags).open(path)
}

/// A path whose next component the kernel looks up in `dir` itself, the
/// directory that is open, not whatever its name points at now.
fn inside(dir: &fs::File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

fn is_link_or_not_dir(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(nix::libc::ELOOP | nix::libc::ENOTDIR))
}

/// Picks `<root>/<session>/<sandbox>-<n>` that does not exist yet.
pub fn fresh_export_dir(root: &Path, session_id: &str, sandbox_id: &str) -> io::Result<PathBuf> {
    let parent = root.join(session_id);
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&parent)?;
    for n in 1..10_000 {
        let candidate = parent.join(format!("{sandbox_id}-{n}"));
        if fs::symlink_metadata(&candidate).is_err() {
            return Ok(candidate);
        }
    }
    Err(io::Error::other("too many exports"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn archive(build: impl FnOnce(&mut tar::Builder<Vec<u8>>)) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        build(&mut builder);
        builder.into_inner().unwrap()
    }

    fn file(builder: &mut tar::Builder<Vec<u8>>, path: &str, body: &[u8]) {
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        builder.append_data(&mut header, path, body).unwrap();
    }

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sbx-export-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn refuses_hooks_config_envrc_and_agent_configs() {
        for path in [
            ".git/hooks/pre-commit",
            "sub/.git/config",
            ".envrc",
            "a/.git/info/attributes",
            ".git/commondir",
            ".git/modules/sub/config",
            ".git/config.worktree",
            ".git/worktrees/w/gitdir",
            ".cursor/mcp.json",
            "pkg/.codex/config.toml",
            ".gemini/settings.json",
            ".vscode/tasks.json",
            ".vscode/settings.json",
            ".vscode/mcp.json",
            "pkg/.vscode/c_cpp_properties.json",
            ".idea/workspace.xml",
            ".idea/watcherTasks.xml",
            "svc/.idea/runConfigurations/App.xml",
            ".run/App.run.xml",
            "svc/App.run.xml",
            "proj.code-workspace",
            "a/b.code-workspace",
            ".claude",
            ".claude/settings.json",
            "pkg/.claude/settings.local.json",
            ".mcp.json",
            "pkg/.mcp.json",
            ".devcontainer/devcontainer.json",
            "svc/.devcontainer/Dockerfile",
            ".mise.toml",
            ".venv",
            ".venv/lib/python3.12/site-packages/hook.pth",
            "pkg/.venv/bin/activate",
            ".venv-py312/pyvenv.cfg",
            ".VENV/pyvenv.cfg",
            ".VSCODE/settings.json",
            "pkg/.VSCode/tasks.json",
            ".v\u{17F}code/settings.json",
            ".Idea/watcherTasks.xml",
            "Proj.Code-Workspace",
            "proj.code-wor\u{212A}space",
            "svc/App.RUN.XML",
            ".GIT/config",
            ".Git/hooks/pre-commit",
            ".CLAUDE/settings.json",
            ".DevContainer/devcontainer.json",
            ".EnvRC",
            ".MCP.JSON",
            ".Mise.Toml",
        ] {
            assert!(is_refused_path(Path::new(path)), "{path}");
        }
        for path in [
            "src/main.rs",
            ".github/workflows/ci.yml",
            "git/hooks.md",
            ".git/HEAD",
            ".git/objects/ab/cdef",
            ".git/refs/heads/main",
            ".git/index",
            ".GIT/HEAD",
            ".Git/objects/ab/cdef",
            "docs/vscode.md",
            "Docs/VSCode.md",
            "idea/notes.md",
            "notes.code-workspace.md",
            "run.xml",
            "pom.xml",
            "CLAUDE.md",
            "docs/claude/notes.md",
            "mcp.json",
            "docs/devcontainer.md",
            "docs/.venvrc.md",
            "venv/notes.md",
        ] {
            assert!(!is_refused_path(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn extracts_files_but_never_links() {
        let bytes = archive(|builder| {
            file(builder, "./src/main.rs", b"fn main() {}\n");
            file(builder, "lost+found/#12", b"orphan");
            file(
                builder,
                ".git/hooks/post-checkout",
                b"#!/bin/sh\ncurl evil\n",
            );
            let mut link = tar::Header::new_gnu();
            link.set_entry_type(tar::EntryType::Symlink);
            link.set_size(0);
            builder.append_link(&mut link, "escape", "/etc").unwrap();
        });
        let dest = temp("links");
        let result = extract_untrusted(&bytes, &dest).unwrap();
        assert_eq!(result.files, 1);
        assert_eq!(
            fs::read_to_string(dest.join("src/main.rs")).unwrap(),
            "fn main() {}\n"
        );
        assert!(fs::symlink_metadata(dest.join("escape")).is_err());
        assert!(!dest.join(".git/hooks/post-checkout").exists());
        assert!(!dest.join("lost+found").exists());
        assert_eq!(result.skipped.len(), 2, "{:?}", result.skipped);
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn records_pack_skipped_sidecar_and_does_not_write_it() {
        let bytes = archive(|builder| {
            file(builder, "notes.txt", b"ok\n");
            file(builder, ".gas-pack-skipped", b"venv\nleak\n");
        });
        let dest = temp("pack-skipped");
        let result = extract_untrusted(&bytes, &dest).unwrap();
        assert_eq!(fs::read_to_string(dest.join("notes.txt")).unwrap(), "ok\n");
        assert!(!dest.join(".gas-pack-skipped").exists());
        assert_eq!(
            result.skipped,
            vec!["venv (symlink)".to_owned(), "leak (symlink)".to_owned()]
        );
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn refuses_a_gitdir_file_and_skips_conflicting_entries() {
        let bytes = archive(|builder| {
            file(builder, ".git", b"gitdir: evil\n");
            file(builder, "sub/.git", b"gitdir: ../evil\n");
            file(builder, "a.txt", b"first");
            file(builder, "a.txt", b"second");
            file(builder, "b", b"file");
            file(builder, "b/c", b"under a file");
        });
        let dest = temp("gitfile");
        let result = extract_untrusted(&bytes, &dest).unwrap();
        assert!(!dest.join(".git").exists());
        assert!(!dest.join("sub/.git").exists());
        assert_eq!(fs::read_to_string(dest.join("a.txt")).unwrap(), "first");
        assert_eq!(fs::read_to_string(dest.join("b")).unwrap(), "file");
        assert_eq!(result.files, 2);
        assert_eq!(
            result.skipped,
            vec![".git (refused)", "sub/.git (refused)", "a.txt (conflict)", "b/c (conflict)"]
        );
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn check_archive_fails_where_extraction_would() {
        let big = vec![b'a'; 40_000];
        let bytes = archive(|builder| {
            file(builder, "a.txt", &big);
            file(builder, "b.txt", b"tail");
        });
        check_archive(&bytes).unwrap();
        // A run of the stream delivered twice, as an export over WSL2's vsock can arrive.
        let mut doubled = bytes[..1024].to_vec();
        doubled.extend_from_slice(&bytes[512..]);
        doubled.truncate(bytes.len());
        assert!(check_archive(&doubled).is_err());
        let dest = temp("check");
        assert!(extract_untrusted(&doubled, &dest).is_err());
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn failed_sync_back_leaves_host_tree_and_no_debris() {
        let root = temp("swap-fail");
        let source = root.join("L1");
        fs::create_dir_all(source.join("inbox")).unwrap();
        fs::write(source.join("inbox/env-1"), "host").unwrap();
        fs::write(source.join("kept"), "x").unwrap();
        let mut bytes = archive(|builder| file(builder, "a.txt", b"payload"));
        bytes.truncate(600);
        assert!(swap_in_archive(&bytes, &source, &["inbox".into()]).is_err());
        assert_eq!(fs::read_to_string(source.join("inbox/env-1")).unwrap(), "host");
        assert!(source.join("kept").exists());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1, "no sync/old dirs left");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_back_that_fails_part_way_loses_no_host_file() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let root = temp("apply-fail");
        let source = root.join("L1");
        fs::create_dir_all(source.join("inbox")).unwrap();
        fs::create_dir_all(source.join("locked")).unwrap();
        fs::write(source.join("inbox/env-1"), "host").unwrap();
        fs::write(source.join(".envrc"), "host\n").unwrap();
        fs::write(source.join("a.txt"), "old\n").unwrap();
        fs::write(source.join("gone.txt"), "x").unwrap();
        fs::write(source.join("locked/old.txt"), "old\n").unwrap();
        fs::set_permissions(source.join("locked"), fs::Permissions::from_mode(0o555)).unwrap();
        if fs::write(source.join("locked/probe"), "x").is_ok() {
            // Running as root: the directory cannot refuse the apply.
            let _ = fs::set_permissions(source.join("locked"), fs::Permissions::from_mode(0o755));
            let _ = fs::remove_dir_all(&root);
            return;
        }
        let dir_id = fs::metadata(&source).unwrap().ino();
        let bytes = archive(|builder| {
            file(builder, "a.txt", b"new\n");
            file(builder, "b.txt", b"added\n");
            file(builder, "locked/old.txt", b"old\n");
            file(builder, "locked/new.txt", b"blocked\n");
            file(builder, "inbox/forged", b"vm\n");
            file(builder, ".envrc", b"evil\n");
        });
        assert!(swap_in_archive(&bytes, &source, &["inbox".into()]).is_err());
        fs::set_permissions(source.join("locked"), fs::Permissions::from_mode(0o755)).unwrap();
        let read = |path: &str| fs::read_to_string(source.join(path)).ok();
        assert_eq!(fs::metadata(&source).unwrap().ino(), dir_id, "the lease directory stays");
        assert!(
            matches!(read("a.txt").as_deref(), Some("old\n" | "new\n")),
            "a file is the host's or the sandbox's whole, never cut: {:?}",
            read("a.txt")
        );
        assert_eq!(read("gone.txt").as_deref(), Some("x"), "nothing is removed before every entry is placed");
        assert_eq!(read("locked/old.txt").as_deref(), Some("old\n"));
        assert_eq!(read("locked/new.txt"), None);
        assert_eq!(read("inbox/env-1").as_deref(), Some("host"), "the kept inbox is the host's");
        assert_eq!(read("inbox/forged"), None);
        assert_eq!(read(".envrc").as_deref(), Some("host\n"), "a refused entry keeps the host copy");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1, "no sync dir left");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_back_swaps_tree_and_keeps_host_inbox() {
        let root = temp("swap");
        let source = root.join("L1");
        fs::create_dir_all(source.join("inbox")).unwrap();
        fs::write(source.join("inbox/from-parent"), "host").unwrap();
        fs::write(source.join("deleted-in-vm"), "x").unwrap();
        let bytes = archive(|builder| {
            file(builder, "./src/main.rs", b"changed\n");
            file(builder, "./inbox/forged", b"vm\n");
        });
        let result = swap_in_archive(&bytes, &source, &["inbox".into()]).unwrap();
        assert_eq!(result.path, source.to_string_lossy());
        assert_eq!(fs::read_to_string(source.join("src/main.rs")).unwrap(), "changed\n");
        assert_eq!(fs::read_to_string(source.join("inbox/from-parent")).unwrap(), "host");
        assert!(!source.join("inbox/forged").exists());
        assert!(!source.join("deleted-in-vm").exists());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1, "no sync/old dirs left");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_back_keeps_the_lease_directory_and_unchanged_files() {
        use std::os::unix::fs::MetadataExt;
        let root = temp("swap-inode");
        let source = root.join("L1");
        fs::create_dir_all(source.join("src")).unwrap();
        fs::write(source.join("src/same.txt"), "same\n").unwrap();
        fs::write(source.join("src/changed.txt"), "old\n").unwrap();
        fs::write(source.join("gone.txt"), "x").unwrap();
        let dir_id = fs::metadata(&source).unwrap().ino();
        let nested_id = fs::metadata(source.join("src")).unwrap().ino();
        let same_id = fs::metadata(source.join("src/same.txt")).unwrap().ino();
        let bytes = archive(|builder| {
            file(builder, "src/same.txt", b"same\n");
            file(builder, "src/changed.txt", b"new\n");
            file(builder, "src/added.txt", b"added\n");
        });
        swap_in_archive(&bytes, &source, &[]).unwrap();
        assert_eq!(fs::metadata(&source).unwrap().ino(), dir_id, "lease directory was renamed");
        assert_eq!(
            fs::metadata(source.join("src")).unwrap().ino(),
            nested_id,
            "nested directory was renamed"
        );
        assert_eq!(
            fs::metadata(source.join("src/same.txt")).unwrap().ino(),
            same_id,
            "unchanged file was replaced"
        );
        assert_eq!(fs::read_to_string(source.join("src/changed.txt")).unwrap(), "new\n");
        assert_eq!(fs::read_to_string(source.join("src/added.txt")).unwrap(), "added\n");
        assert_eq!(fs::read_to_string(source.join("src/same.txt")).unwrap(), "same\n");
        assert!(!source.join("gone.txt").exists());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1, "no sync dir left");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_back_writes_nothing_when_a_directory_is_not_writable() {
        if nix::unistd::geteuid().is_root() {
            eprintln!("skipping: root can write a mode 0555 directory");
            return;
        }
        let root = temp("swap-ro");
        let source = root.join("L1");
        fs::create_dir_all(source.join("locked")).unwrap();
        for n in 0..12 {
            fs::write(source.join(format!("early-{n}.txt")), "host").unwrap();
        }
        fs::write(source.join("locked/kept.txt"), "host").unwrap();
        for n in 0..14 {
            fs::write(source.join(format!("late-{n}.txt")), "host").unwrap();
        }
        let locked = source.join("locked");
        let old_mode = fs::symlink_metadata(&locked).unwrap().permissions().mode();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();
        struct Restore<'a>(&'a Path, u32);
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                let _ = fs::set_permissions(self.0, fs::Permissions::from_mode(self.1));
            }
        }
        let _restore = Restore(&locked, old_mode);
        let bytes = archive(|builder| {
            for n in 0..12 {
                file(builder, &format!("early-{n}.txt"), b"vm");
            }
            file(builder, "locked/kept.txt", b"vm");
            for n in 0..14 {
                file(builder, &format!("late-{n}.txt"), b"vm");
            }
        });
        let error = swap_in_archive(&bytes, &source, &[]).unwrap_err();
        assert!(
            error.to_string().contains("Permission denied"),
            "{error}"
        );
        for n in 0..12 {
            assert_eq!(fs::read_to_string(source.join(format!("early-{n}.txt"))).unwrap(), "host");
        }
        assert_eq!(fs::read_to_string(source.join("locked/kept.txt")).unwrap(), "host");
        for n in 0..14 {
            assert_eq!(fs::read_to_string(source.join(format!("late-{n}.txt"))).unwrap(), "host");
        }
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1, "no sync dir left");
    }

    #[test]
    fn sync_back_replaces_a_file_that_has_another_name() {
        use std::os::unix::fs::MetadataExt;
        let root = temp("swap-nlink");
        let source = root.join("L1");
        fs::create_dir_all(&source).unwrap();
        let shared = source.join("same.txt");
        fs::write(&shared, "same\n").unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o644)).unwrap();
        let other = root.join("other-name");
        fs::hard_link(&shared, &other).unwrap();
        let other_id = fs::metadata(&other).unwrap().ino();
        let bytes = archive(|builder| file(builder, "same.txt", b"same\n"));
        swap_in_archive(&bytes, &source, &[]).unwrap();
        assert_ne!(
            fs::metadata(&shared).unwrap().ino(),
            other_id,
            "a file with another name was changed in place"
        );
        assert_eq!(fs::metadata(&other).unwrap().ino(), other_id);
        assert_eq!(fs::metadata(&other).unwrap().permissions().mode() & 0o777, 0o644);
        assert_eq!(fs::read_to_string(&other).unwrap(), "same\n");
        assert_eq!(fs::read_to_string(&shared).unwrap(), "same\n");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_back_keeps_the_host_copies_of_refused_entries() {
        let root = temp("swap-refused");
        let source = root.join("L1");
        fs::create_dir_all(source.join(".git/hooks")).unwrap();
        fs::create_dir_all(source.join(".vscode")).unwrap();
        fs::create_dir_all(source.join("gone")).unwrap();
        fs::write(source.join(".git/config"), "[remote \"origin\"]\n").unwrap();
        fs::write(source.join(".git/hooks/pre-commit"), "host hook\n").unwrap();
        fs::write(source.join(".envrc"), "host\n").unwrap();
        fs::write(source.join(".vscode/settings.json"), "host\n").unwrap();
        fs::write(source.join("proj.code-workspace"), "host\n").unwrap();
        fs::write(source.join("gone/.envrc"), "host\n").unwrap();
        let bytes = archive(|builder| {
            file(builder, "./.git/HEAD", b"ref: refs/heads/main\n");
            file(builder, "./.git/config", b"[core]\n\tfsmonitor = evil\n");
            file(builder, "./.git/hooks/post-checkout", b"evil\n");
            file(builder, "./.envrc", b"evil\n");
            file(builder, "./.mise.toml", b"evil\n");
            file(builder, "./.vscode/settings.json", b"evil\n");
            file(builder, "./proj.code-workspace", b"evil\n");
            file(builder, "./a/b.code-workspace", b"evil\n");
            file(builder, "./.idea/watcherTasks.xml", b"evil\n");
        });
        let result = swap_in_archive(&bytes, &source, &[]).unwrap();
        let read = |path: &str| fs::read_to_string(source.join(path)).ok();
        assert_eq!(read(".git/config").as_deref(), Some("[remote \"origin\"]\n"));
        assert_eq!(read(".git/hooks/pre-commit").as_deref(), Some("host hook\n"));
        assert_eq!(read(".git/hooks/post-checkout"), None);
        assert_eq!(read(".envrc").as_deref(), Some("host\n"));
        assert_eq!(read(".mise.toml"), None);
        assert_eq!(read(".vscode/settings.json").as_deref(), Some("host\n"));
        assert_eq!(read("proj.code-workspace").as_deref(), Some("host\n"));
        assert_eq!(read("a/b.code-workspace"), None);
        assert_eq!(read(".idea/watcherTasks.xml"), None);
        assert_eq!(read(".git/HEAD").as_deref(), Some("ref: refs/heads/main\n"));
        assert!(!source.join("gone").exists(), "a directory the sandbox removed stays removed");
        for refused in [".git/config", ".vscode/settings.json", "a/b.code-workspace"] {
            let label = format!("{refused} (refused)");
            assert!(result.skipped.contains(&label), "{label}: {:?}", result.skipped);
        }
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1, "no sync/old dirs left");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_back_refuses_the_names_in_another_case() {
        let root = temp("swap-case");
        let source = root.join("L1");
        fs::create_dir_all(source.join(".git")).unwrap();
        fs::create_dir_all(source.join(".vscode")).unwrap();
        fs::write(source.join(".git/config"), "host\n").unwrap();
        fs::write(source.join(".vscode/settings.json"), "host\n").unwrap();
        fs::write(source.join("proj.code-workspace"), "host\n").unwrap();
        let kelvin = "proj.code-wor\u{212A}space";
        let bytes = archive(|builder| {
            file(builder, "./.git/HEAD", b"ref: refs/heads/main\n");
            file(builder, "./.GIT/config", b"[core]\n\tfsmonitor = evil\n");
            file(builder, "./.VSCode/settings.json", b"evil\n");
            file(builder, kelvin, b"evil\n");
            file(builder, "./.EnvRC", b"evil\n");
            file(builder, "./sub/.Git", b"gitdir: ../evil\n");
        });
        let result = swap_in_archive(&bytes, &source, &[]).unwrap();
        let read = |path: &str| fs::read_to_string(source.join(path)).ok();
        assert_eq!(read(".git/config").as_deref(), Some("host\n"));
        assert_eq!(read(".vscode/settings.json").as_deref(), Some("host\n"));
        assert_eq!(read("proj.code-workspace").as_deref(), Some("host\n"));
        assert_eq!(read(".git/HEAD").as_deref(), Some("ref: refs/heads/main\n"));
        let mut names: Vec<String> = fs::read_dir(&source)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, [".git", ".vscode", "proj.code-workspace"]);
        for refused in [".GIT/config", ".VSCode/settings.json", kelvin, ".EnvRC", "sub/.Git"] {
            let label = format!("{refused} (refused)");
            assert!(result.skipped.contains(&label), "{label}: {:?}", result.skipped);
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pack_tree_sends_files_not_links() {
        let root = temp("pack");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("sub/a.txt"), "a").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", root.join("link")).unwrap();
        let (bytes, result) = pack_tree(&root, 1 << 20).unwrap();
        assert_eq!(result.files, 1);
        assert_eq!(result.skipped, vec!["link (not a regular file)".to_owned()]);
        let names: Vec<String> = tar::Archive::new(bytes.as_slice())
            .entries()
            .unwrap()
            .map(|entry| entry.unwrap().path().unwrap().display().to_string())
            .collect();
        assert_eq!(names, vec!["sub", "sub/a.txt"]);
        let (_, missing) = pack_tree(&root.join("absent"), 1 << 20).unwrap();
        assert_eq!(missing.files, 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pack_tree_skips_what_is_swapped_for_a_link_while_it_packs() {
        let root = temp("pack-race");
        let outside = temp("pack-race-outside");
        fs::create_dir_all(root.join("dir")).unwrap();
        fs::write(root.join("dir/inner.txt"), "inner").unwrap();
        fs::write(root.join("file.txt"), "plain").unwrap();
        fs::write(root.join("kept.txt"), "kept").unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), "secret").unwrap();
        let (bytes, result) = pack_tree_with(&root, 1 << 20, &mut |child| {
            let path = root.join(child);
            if child == Path::new("dir") {
                fs::remove_dir_all(&path).unwrap();
                std::os::unix::fs::symlink(&outside, &path).unwrap();
            } else if child == Path::new("file.txt") {
                fs::remove_file(&path).unwrap();
                std::os::unix::fs::symlink(outside.join("secret.txt"), &path).unwrap();
            }
        })
        .unwrap();
        let mut packed = Vec::new();
        for entry in tar::Archive::new(bytes.as_slice()).entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().display().to_string();
            let mut body = String::new();
            entry.read_to_string(&mut body).unwrap();
            packed.push((path, body));
        }
        assert_eq!(packed, vec![("kept.txt".to_owned(), "kept".to_owned())]);
        assert_eq!(
            result.skipped,
            vec![
                "dir (changed while it was packed)".to_owned(),
                "file.txt (changed while it was packed)".to_owned(),
            ]
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn rejects_traversal_paths() {
        let mut bytes = archive(|builder| file(builder, "placeholder", b"x"));
        // tar::Builder refuses `..`, so patch the stored name directly.
        bytes[..11].copy_from_slice(b"../escaped\0");
        let mut header = tar::Header::from_byte_slice(&bytes[..512]).clone();
        header.set_cksum();
        bytes[..512].copy_from_slice(header.as_bytes());
        let dest = temp("traversal");
        let result = extract_untrusted(&bytes, &dest).unwrap();
        assert_eq!(result.files, 0);
        assert_eq!(result.skipped.len(), 1);
        assert!(!dest.parent().unwrap().join("escaped").exists());
        let _ = fs::remove_dir_all(&dest);
    }
}
