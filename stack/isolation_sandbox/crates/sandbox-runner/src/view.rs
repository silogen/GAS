// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! The view: the harness's copy of the current lease, on its own drive at the
//! view path, which a harness started with the view sees at the project path.
//! The runner fills it from a lease, and walks it at each sync point.
//!
//! The harness owns the view and the runner is root, so the runner never
//! resolves a path in it by name. Each entry is classified by `fstatat`
//! without following it, and opened from a directory the runner holds, with
//! `openat2` beneath it and through no link or mount (`RESOLVE_BENEATH |
//! RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV`): a link the harness plants never
//! redirects a read or a write, and a FIFO is never waited on. A lease is
//! walked the same way.
//!
//! Paths GAS never syncs (`sandbox_protocol::paths`) are left as they are on
//! both sides: a fill neither copies nor clears them, and a scan reports
//! their changes as refused.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{File, OpenOptions},
    io::{self, Read, Seek, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Mutex, PoisonError,
    },
    time::Instant,
};

use nix::{
    errno::Errno,
    fcntl::{openat2, renameat, AtFlags, OFlag, OpenHow, ResolveFlag},
    sys::stat::{fstatat, mkdirat, Mode},
    unistd::{unlinkat, UnlinkatFlags},
};
use sandbox_protocol::{
    paths::{is_refused_file, is_refused_path},
    ViewChange, ViewFile, ViewFillReport, ViewIrregular, ViewScanReport,
};

use crate::{pack::file_from_fd, RunnerError, ToolUser};

/// The largest changed file a scan keeps; a larger one is `too_large`.
const MAX_KEPT_FILE: u64 = 64 * 1024 * 1024;
/// All the bytes one scan keeps.
const MAX_KEPT: u64 = 128 * 1024 * 1024;
/// Entries one walk takes: a tree of empty files costs nothing to make.
const MAX_ENTRIES: usize = 200_000;
const COPY_CHUNK: usize = 256 * 1024;

/// What the runner knows of the view between requests.
#[derive(Debug, Default)]
pub(crate) struct ViewState {
    /// What each file held at the last fill.
    files: BTreeMap<String, ViewFile>,
    /// The id of the last scan, and the bytes it kept by path.
    kept: Option<(u64, BTreeMap<String, Vec<u8>>)>,
    scans: u64,
}

impl ViewState {
    /// The bytes scan `scan_id` kept for `path`, while it is the last one.
    #[allow(dead_code)]
    pub(crate) fn kept(&self, scan_id: u64, path: &str) -> Option<&[u8]> {
        let (id, kept) = self.kept.as_ref()?;
        (*id == scan_id).then(|| kept.get(path).map(Vec::as_slice)).flatten()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Dir,
    File,
    Link,
    Fifo,
    Socket,
    Device,
    Other,
}

impl Kind {
    const fn of(mode: u32) -> Self {
        match mode & libc::S_IFMT {
            libc::S_IFDIR => Self::Dir,
            libc::S_IFREG => Self::File,
            libc::S_IFLNK => Self::Link,
            libc::S_IFIFO => Self::Fifo,
            libc::S_IFSOCK => Self::Socket,
            libc::S_IFBLK | libc::S_IFCHR => Self::Device,
            _ => Self::Other,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Dir => "directory",
            Self::File => "file",
            Self::Link => "symlink",
            Self::Fifo => "fifo",
            Self::Socket => "socket",
            Self::Device => "device",
            Self::Other => "other",
        }
    }
}

struct Entry {
    path: PathBuf,
    kind: Kind,
    nlink: u64,
}

/// A path GAS never syncs, or a regular file named `.git`.
fn refused(path: &Path, kind: Kind) -> bool {
    is_refused_path(path) || (kind == Kind::File && is_refused_file(path))
}

fn io_error(what: &str, path: &Path, error: impl Into<io::Error>) -> RunnerError {
    RunnerError::Io(format!("view: {what} {}: {}", path.display(), error.into()))
}

fn open_root(path: &Path) -> Result<File, RunnerError> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| io_error("open", path, error))
}

/// `path` beneath `dir`, through no link or mount; `dir` itself for "".
fn open_beneath(dir: &File, path: &Path, flags: OFlag, mode: Mode) -> io::Result<File> {
    if path.as_os_str().is_empty() {
        return dir.try_clone();
    }
    let how = OpenHow::new()
        .flags(flags | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW)
        .mode(mode)
        .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS | ResolveFlag::RESOLVE_NO_XDEV);
    Ok(file_from_fd(openat2(dir.as_raw_fd(), path, how)?))
}

fn open_dir(dir: &File, path: &Path) -> io::Result<File> {
    open_beneath(dir, path, OFlag::O_RDONLY | OFlag::O_DIRECTORY, Mode::empty())
}

fn list_names(dir: &File) -> io::Result<Vec<OsString>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))? {
        names.push(entry?.file_name());
    }
    names.sort();
    Ok(names)
}

/// Every entry under `root`, each directory before what it holds. A
/// directory `enter` turns down is listed but not walked.
fn walk(root: &File, enter: impl Fn(&Path) -> bool) -> Result<Vec<Entry>, RunnerError> {
    let mut entries = Vec::new();
    let mut dirs = vec![PathBuf::new()];
    while let Some(relative) = dirs.pop() {
        let dir = open_dir(root, &relative).map_err(|error| io_error("open", &relative, error))?;
        for name in list_names(&dir).map_err(|error| io_error("list", &relative, error))? {
            let path = relative.join(&name);
            let stat = match fstatat(Some(dir.as_raw_fd()), name.as_os_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                Err(Errno::ENOENT) => continue,
                Err(errno) => return Err(io_error("stat", &path, errno)),
            };
            if entries.len() >= MAX_ENTRIES {
                return Err(RunnerError::Rejected(format!("view: more than {MAX_ENTRIES} entries")));
            }
            let kind = Kind::of(stat.st_mode);
            if kind == Kind::Dir && enter(&path) {
                dirs.push(path.clone());
            }
            entries.push(Entry { path, kind, nlink: stat.st_nlink });
        }
    }
    Ok(entries)
}

/// `f` of each item, on a few threads, in the items' order.
fn par_map<T: Sync, R: Send>(items: &[T], f: impl Fn(usize, &T) -> R + Sync) -> Vec<R> {
    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .clamp(1, 8)
        .min(items.len().max(1));
    let next = AtomicUsize::new(0);
    let slots: Vec<Mutex<Option<R>>> = items.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(item) = items.get(index) else { break };
                let result = f(index, item);
                *slots[index].lock().unwrap_or_else(PoisonError::into_inner) = Some(result);
            });
        }
    });
    slots
        .into_iter()
        .map(|slot| slot.into_inner().unwrap_or_else(PoisonError::into_inner).expect("every item is mapped"))
        .collect()
}

fn hex(hash: &blake3::Hash) -> String {
    format!("blake3:{}", hash.to_hex())
}

/// A regular file with one name, opened beneath `root` without blocking,
/// or what it turned out to be.
fn open_regular(root: &File, path: &Path) -> io::Result<Result<(File, std::fs::Metadata), &'static str>> {
    let file = match open_beneath(root, path, OFlag::O_RDONLY | OFlag::O_NONBLOCK, Mode::empty()) {
        Ok(file) => file,
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => return Ok(Err("symlink")),
        Err(error) if error.raw_os_error() == Some(libc::ENXIO) => return Ok(Err("socket")),
        Err(error) => return Err(error),
    };
    let meta = file.metadata()?;
    match Kind::of(meta.mode()) {
        Kind::File if meta.nlink() > 1 => Ok(Err("hardlink")),
        Kind::File => Ok(Ok((file, meta))),
        kind => Ok(Err(kind.name())),
    }
}

enum Seen {
    /// Its state, and its bytes if it is small enough to keep.
    File(ViewFile, Option<Vec<u8>>),
    Irregular(&'static str),
}

fn read_file(root: &File, path: &Path) -> io::Result<Seen> {
    let (mut file, meta) = match open_regular(root, path)? {
        Ok(opened) => opened,
        Err(kind) => return Ok(Seen::Irregular(kind)),
    };
    let executable = meta.mode() & 0o100 != 0;
    if meta.len() > MAX_KEPT_FILE {
        let mut hasher = blake3::Hasher::new();
        let size = io::copy(&mut file, &mut hasher)?;
        return Ok(Seen::File(ViewFile { hash: hex(&hasher.finalize()), size, executable }, None));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.read_to_end(&mut bytes)?;
    let state = ViewFile { hash: hex(&blake3::hash(&bytes)), size: bytes.len() as u64, executable };
    Ok(Seen::File(state, Some(bytes)))
}

/// Walks the view and hashes every file against what it held at the last
/// fill. The bytes of each changed file are kept under the scan's id, and
/// what was hashed is what is kept.
pub(crate) fn scan(view_root: &Path, state: &mut ViewState) -> Result<ViewScanReport, RunnerError> {
    let started = Instant::now();
    let view = open_root(view_root)?;
    let entries = walk(&view, |_| true)?;
    let mut irregular = Vec::new();
    let mut files = Vec::new();
    for entry in entries {
        let Some(path) = entry.path.to_str() else {
            irregular.push(ViewIrregular { path: entry.path.to_string_lossy().into_owned(), kind: "name".into() });
            continue;
        };
        match entry.kind {
            Kind::Dir => {}
            Kind::File if entry.nlink > 1 => irregular.push(ViewIrregular { path: path.into(), kind: "hardlink".into() }),
            Kind::File => files.push(path.to_owned()),
            kind => irregular.push(ViewIrregular { path: path.into(), kind: kind.name().into() }),
        }
    }
    let known = &state.files;
    let kept_total = AtomicU64::new(0);
    let seen = par_map(&files, |_, path| -> Result<Seen, RunnerError> {
        let seen = read_file(&view, Path::new(path)).map_err(|error| io_error("read", Path::new(path), error))?;
        let Seen::File(file, bytes) = seen else {
            return Ok(seen);
        };
        if known.get(path) == Some(&file) {
            return Ok(Seen::File(file, None));
        }
        let Some(bytes) = bytes else {
            return Ok(Seen::Irregular("too_large"));
        };
        if kept_total.fetch_add(bytes.len() as u64, Ordering::Relaxed) + bytes.len() as u64 > MAX_KEPT {
            return Err(RunnerError::Rejected(format!("view: the changed files exceed {MAX_KEPT} bytes")));
        }
        Ok(Seen::File(file, Some(bytes)))
    });
    let mut changes = Vec::new();
    let mut kept = BTreeMap::new();
    let mut present = BTreeSet::new();
    let mut bytes = 0;
    for (path, seen) in files.into_iter().zip(seen) {
        match seen? {
            Seen::File(file, data) => {
                bytes += file.size;
                let before = known.get(&path);
                if before != Some(&file) {
                    let refused = refused(Path::new(&path), Kind::File);
                    changes.push(ViewChange { path: path.clone(), before: before.cloned(), after: Some(file), refused });
                    if let Some(data) = data {
                        kept.insert(path.clone(), data);
                    }
                }
                present.insert(path);
            }
            Seen::Irregular(kind) => irregular.push(ViewIrregular { path, kind: kind.into() }),
        }
    }
    for (path, before) in known {
        if !present.contains(path) {
            let refused = refused(Path::new(path), Kind::File);
            changes.push(ViewChange { path: path.clone(), before: Some(before.clone()), after: None, refused });
        }
    }
    changes.sort_by(|a, b| a.path.cmp(&b.path));
    irregular.sort_by(|a, b| a.path.cmp(&b.path));
    state.scans += 1;
    state.kept = Some((state.scans, kept));
    Ok(ViewScanReport {
        scan_id: state.scans,
        files: present.len() as u64,
        bytes,
        changes,
        irregular,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

fn chown(file: &File, owner: Option<ToolUser>) -> io::Result<()> {
    match owner {
        Some(user) => std::os::unix::fs::fchown(file, Some(user.uid), Some(user.gid)),
        None => Ok(()),
    }
}

fn split(path: &Path) -> (&Path, &std::ffi::OsStr) {
    (
        path.parent().unwrap_or(Path::new("")),
        path.file_name().expect("a walked entry has a name"),
    )
}

enum Filled {
    Same(ViewFile),
    Written(ViewFile),
    Skipped(&'static str),
}

/// One lease file into the view, unless the view's copy already matches.
/// It is written beside its place and renamed over it, so a reader sees
/// the old file or the new one.
fn fill_file(lease: &File, view: &File, path: &Path, in_view: bool, owner: Option<ToolUser>, index: usize) -> io::Result<Filled> {
    let (mut source, meta) = match open_regular(lease, path)? {
        Ok(opened) => opened,
        // A lease file with more names is still one file's bytes.
        Err("hardlink") => {
            let source = open_beneath(lease, path, OFlag::O_RDONLY | OFlag::O_NONBLOCK, Mode::empty())?;
            let meta = source.metadata()?;
            (source, meta)
        }
        Err(kind) => return Ok(Filled::Skipped(kind)),
    };
    let executable = meta.mode() & 0o100 != 0;
    let mut hasher = blake3::Hasher::new();
    let size = io::copy(&mut source, &mut hasher)?;
    let file = ViewFile { hash: hex(&hasher.finalize()), size, executable };
    if in_view {
        if let Seen::File(current, _) = read_file(view, path)? {
            if current == file {
                return Ok(Filled::Same(file));
            }
        }
    }
    let (parent, name) = split(path);
    let dir = open_dir(view, parent)?;
    let mut attempt = 0;
    let (temp, mut target) = loop {
        let temp = PathBuf::from(format!(".gas-fill-{}-{index}-{attempt}", std::process::id()));
        match open_beneath(&dir, &temp, OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL, Mode::from_bits_truncate(0o600)) {
            Ok(target) => break (temp, target),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists && attempt < 100 => attempt += 1,
            Err(error) => return Err(error),
        }
    };
    let written = (|| {
        source.rewind()?;
        let mut hasher = blake3::Hasher::new();
        let mut buffer = vec![0_u8; COPY_CHUNK];
        let mut size = 0;
        loop {
            let read = source.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
            target.write_all(&buffer[..read])?;
            size += read as u64;
        }
        target.set_permissions(std::fs::Permissions::from_mode(if executable { 0o755 } else { 0o644 }))?;
        chown(&target, owner)?;
        renameat(Some(dir.as_raw_fd()), &temp, Some(dir.as_raw_fd()), name)?;
        Ok::<_, io::Error>(ViewFile { hash: hex(&hasher.finalize()), size, executable })
    })();
    if written.is_err() {
        let _ = unlinkat(Some(dir.as_raw_fd()), &temp, UnlinkatFlags::NoRemoveDir);
    }
    written.map(Filled::Written)
}

/// Makes the view hold what the lease holds, in place: the view's own
/// directory is never replaced, and a file is written only where the view's
/// copy is missing or different. What the lease lacks is removed from the
/// view, and so is anything no native file tool makes. Paths GAS never
/// syncs are left alone on both sides. The view's files are then what the
/// next scan compares against.
pub(crate) fn fill(
    lease_root: &Path,
    view_root: &Path,
    owner: Option<ToolUser>,
    state: &mut ViewState,
) -> Result<ViewFillReport, RunnerError> {
    let started = Instant::now();
    let lease = open_root(lease_root)?;
    let view = open_root(view_root)?;
    let mut skipped = Vec::new();
    let mut want: BTreeMap<PathBuf, Kind> = BTreeMap::new();
    for entry in walk(&lease, |path| path.to_str().is_some() && !refused(path, Kind::Dir))? {
        let why = if entry.path.to_str().is_none() {
            Some("name")
        } else if refused(&entry.path, entry.kind) {
            Some("refused")
        } else if matches!(entry.kind, Kind::Dir | Kind::File) {
            None
        } else {
            Some(entry.kind.name())
        };
        match why {
            Some(why) => skipped.push(format!("{} ({why})", entry.path.to_string_lossy())),
            None => {
                want.insert(entry.path, entry.kind);
            }
        }
    }

    // What the lease lacks goes, each entry before the directory holding it.
    let mut present: BTreeMap<PathBuf, Kind> = BTreeMap::new();
    let mut removed = 0;
    for entry in walk(&view, |path| !refused(path, Kind::Dir))?.into_iter().rev() {
        if refused(&entry.path, entry.kind) || want.get(&entry.path) == Some(&entry.kind) {
            present.insert(entry.path, entry.kind);
            continue;
        }
        let (parent, name) = split(&entry.path);
        let dir = open_dir(&view, parent).map_err(|error| io_error("open", parent, error))?;
        let flag = if entry.kind == Kind::Dir { UnlinkatFlags::RemoveDir } else { UnlinkatFlags::NoRemoveDir };
        match unlinkat(Some(dir.as_raw_fd()), name, flag) {
            Ok(()) => removed += 1,
            Err(Errno::ENOENT) => {}
            // It holds paths GAS never syncs.
            Err(Errno::ENOTEMPTY | Errno::EEXIST) if entry.kind == Kind::Dir => {
                present.insert(entry.path, Kind::Dir);
            }
            Err(errno) => return Err(io_error("remove", &entry.path, errno)),
        }
    }

    for (path, kind) in &want {
        if *kind != Kind::Dir || present.get(path) == Some(&Kind::Dir) {
            continue;
        }
        let (parent, name) = split(path);
        let made = open_dir(&view, parent).and_then(|dir| {
            mkdirat(Some(dir.as_raw_fd()), name, Mode::from_bits_truncate(0o755))?;
            chown(&open_dir(&dir, Path::new(name))?, owner)
        });
        made.map_err(|error| io_error("make", path, error))?;
        present.insert(path.clone(), Kind::Dir);
    }

    let files: Vec<&PathBuf> = want.iter().filter(|(_, kind)| **kind == Kind::File).map(|(path, _)| path).collect();
    let results = par_map(&files, |index, path| {
        fill_file(&lease, &view, path, present.get(*path) == Some(&Kind::File), owner, index)
    });
    let mut filled: BTreeMap<String, ViewFile> = state
        .files
        .iter()
        .filter(|(path, _)| refused(Path::new(path), Kind::File))
        .map(|(path, file)| (path.clone(), file.clone()))
        .collect();
    let (mut written, mut bytes, mut count) = (0, 0, 0);
    for (path, result) in files.into_iter().zip(results) {
        let file = match result.map_err(|error| io_error("fill", path, error))? {
            Filled::Same(file) => file,
            Filled::Written(file) => {
                written += 1;
                file
            }
            Filled::Skipped(why) => {
                skipped.push(format!("{} ({why})", path.display()));
                continue;
            }
        };
        bytes += file.size;
        count += 1;
        filled.insert(path.to_string_lossy().into_owned(), file);
    }
    state.files = filled;
    state.kept = None;
    Ok(ViewFillReport {
        files: count,
        bytes,
        written,
        removed,
        skipped,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink};

    use super::*;

    fn scratch(name: &str) -> (PathBuf, PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!("runner-view-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (lease, view) = (root.join("L1"), root.join("view"));
        fs::create_dir_all(lease.join("src")).unwrap();
        fs::create_dir_all(&view).unwrap();
        fs::write(lease.join("which.txt"), "L1\n").unwrap();
        fs::write(lease.join("src/main.py"), "print('lease')\n").unwrap();
        fs::write(lease.join("run.sh"), "#!/bin/sh\n").unwrap();
        fs::set_permissions(lease.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        (root, lease, view)
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut all = Vec::new();
        let mut stack = vec![PathBuf::new()];
        while let Some(relative) = stack.pop() {
            for entry in fs::read_dir(dir.join(&relative)).unwrap() {
                let entry = entry.unwrap();
                let path = relative.join(entry.file_name());
                if entry.file_type().unwrap().is_dir() {
                    stack.push(path.clone());
                }
                all.push(path.to_string_lossy().into_owned());
            }
        }
        all.sort();
        all
    }

    fn change<'a>(scan: &'a ViewScanReport, path: &str) -> &'a ViewChange {
        scan.changes.iter().find(|change| change.path == path).unwrap_or_else(|| panic!("no change at {path}: {scan:?}"))
    }

    #[test]
    fn a_fill_copies_the_lease_s_files_and_nothing_gas_never_syncs() {
        let (root, lease, view) = scratch("fill");
        fs::create_dir_all(lease.join(".vscode")).unwrap();
        fs::write(lease.join(".vscode/settings.json"), "{}").unwrap();
        fs::create_dir_all(lease.join(".git/hooks")).unwrap();
        fs::write(lease.join(".git/hooks/pre-commit"), "x").unwrap();
        fs::write(lease.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(lease.join(".envrc"), "x").unwrap();
        symlink("/etc/passwd", lease.join("link")).unwrap();
        nix::unistd::mkfifo(&lease.join("pipe"), Mode::from_bits_truncate(0o600)).unwrap();
        let mut state = ViewState::default();
        let fill = fill(&lease, &view, None, &mut state).unwrap();
        assert_eq!(names(&view), [".git", ".git/HEAD", "run.sh", "src", "src/main.py", "which.txt"]);
        assert_eq!(fs::read_to_string(view.join("src/main.py")).unwrap(), "print('lease')\n");
        assert_eq!(fs::metadata(view.join("run.sh")).unwrap().mode() & 0o777, 0o755);
        assert_eq!(fs::metadata(view.join("which.txt")).unwrap().mode() & 0o777, 0o644);
        assert_eq!((fill.files, fill.written, fill.removed), (4, 4, 0), "{fill:?}");
        for skipped in [".vscode (refused)", ".git/hooks (refused)", ".envrc (refused)", "link (symlink)", "pipe (fifo)"] {
            assert!(fill.skipped.iter().any(|s| s == skipped), "{skipped} in {:?}", fill.skipped);
        }
        let again = super::fill(&lease, &view, None, &mut state).unwrap();
        assert_eq!((again.files, again.written, again.removed), (4, 0, 0), "nothing differs: {again:?}");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_fill_resets_the_view_in_place_and_leaves_what_gas_never_syncs() {
        let (root, lease, view) = scratch("reset");
        let mut state = ViewState::default();
        fill(&lease, &view, None, &mut state).unwrap();
        let outside = root.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(view.join("which.txt"), "edited\n").unwrap();
        fs::write(view.join("new.txt"), "new\n").unwrap();
        fs::create_dir_all(view.join("made/deep")).unwrap();
        fs::write(view.join("made/deep/x"), "x").unwrap();
        fs::create_dir_all(view.join(".claude")).unwrap();
        fs::write(view.join(".claude/settings.local.json"), "{}").unwrap();
        fs::create_dir_all(view.join("extra/.vscode")).unwrap();
        fs::write(view.join("extra/.vscode/settings.json"), "{}").unwrap();
        fs::remove_dir_all(view.join("src")).unwrap();
        symlink(&outside, view.join("src")).unwrap();
        symlink("/etc/passwd", view.join("escape")).unwrap();
        let fill = fill(&lease, &view, None, &mut state).unwrap();
        assert!(!outside.join("main.py").exists(), "a fill never writes through a link the harness planted");
        assert!(fs::symlink_metadata(view.join("src")).unwrap().is_dir());
        assert_eq!(fs::read_to_string(view.join("src/main.py")).unwrap(), "print('lease')\n");
        assert_eq!(fs::read_to_string(view.join("which.txt")).unwrap(), "L1\n");
        assert_eq!(
            names(&view),
            [".claude", ".claude/settings.local.json", "extra", "extra/.vscode", "extra/.vscode/settings.json", "run.sh", "src", "src/main.py", "which.txt"],
            "what GAS never syncs stays, and the directory holding it"
        );
        assert_eq!(fill.written, 2, "{fill:?}");
        assert!(fill.removed >= 5, "{fill:?}");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_scan_reports_each_change_against_the_fill_and_keeps_what_it_hashed() {
        let (root, lease, view) = scratch("scan");
        let mut state = ViewState::default();
        fill(&lease, &view, None, &mut state).unwrap();
        let clean = scan(&view, &mut state).unwrap();
        assert!(clean.changes.is_empty() && clean.irregular.is_empty(), "{clean:?}");
        assert_eq!((clean.files, clean.scan_id), (3, 1));

        fs::write(view.join("which.txt"), "edited\n").unwrap();
        fs::write(view.join("src/new.py"), "x = 1\n").unwrap();
        fs::remove_file(view.join("run.sh")).unwrap();
        fs::set_permissions(view.join("src/main.py"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::create_dir_all(view.join(".claude")).unwrap();
        fs::write(view.join(".claude/settings.local.json"), "{}").unwrap();
        let scanned = scan(&view, &mut state).unwrap();
        assert_eq!(scanned.changes.len(), 5, "{scanned:?}");
        let edited = change(&scanned, "which.txt");
        assert_eq!(edited.before.as_ref().unwrap().hash, hex(&blake3::hash(b"L1\n")));
        assert_eq!(edited.after.as_ref().unwrap().hash, hex(&blake3::hash(b"edited\n")));
        assert!(change(&scanned, "src/new.py").before.is_none());
        assert!(change(&scanned, "run.sh").after.is_none());
        let mode = change(&scanned, "src/main.py");
        assert_eq!(mode.before.as_ref().unwrap().hash, mode.after.as_ref().unwrap().hash);
        assert!(mode.after.as_ref().unwrap().executable && !mode.before.as_ref().unwrap().executable);
        assert!(change(&scanned, ".claude/settings.local.json").refused);
        assert!(!edited.refused);
        assert_eq!(state.kept(scanned.scan_id, "which.txt"), Some(&b"edited\n"[..]));
        assert_eq!(state.kept(scanned.scan_id, "src/new.py"), Some(&b"x = 1\n"[..]));
        assert_eq!(state.kept(scanned.scan_id, "src/missing"), None);
        assert_eq!(state.kept(clean.scan_id, "which.txt"), None, "only the last scan's bytes are kept");

        fs::write(view.join("which.txt"), "after the scan\n").unwrap();
        assert_eq!(state.kept(scanned.scan_id, "which.txt"), Some(&b"edited\n"[..]), "what was hashed is what is kept");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_scan_names_what_no_native_tool_makes_and_never_follows_or_blocks() {
        let (root, lease, view) = scratch("irregular");
        let mut state = ViewState::default();
        fill(&lease, &view, None, &mut state).unwrap();
        let outside = root.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret"), "secret\n").unwrap();
        symlink(outside.join("secret"), view.join("to-file")).unwrap();
        symlink(&outside, view.join("to-dir")).unwrap();
        nix::unistd::mkfifo(&view.join("pipe"), Mode::from_bits_truncate(0o600)).unwrap();
        fs::hard_link(view.join("which.txt"), view.join("src/twin")).unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(view.join("sock")).unwrap();
        let scanned = scan(&view, &mut state).unwrap();
        let kinds: BTreeMap<&str, &str> = scanned.irregular.iter().map(|i| (i.path.as_str(), i.kind.as_str())).collect();
        assert_eq!(
            kinds,
            BTreeMap::from([
                ("pipe", "fifo"),
                ("sock", "socket"),
                ("src/twin", "hardlink"),
                ("to-dir", "symlink"),
                ("to-file", "symlink"),
                ("which.txt", "hardlink"),
            ])
        );
        assert!(!scanned.changes.iter().any(|c| c.path.starts_with("to-dir/")), "a linked directory is not walked");
        assert!(state.kept.as_ref().unwrap().1.values().all(|bytes| bytes != b"secret\n"));
        assert!(change(&scanned, "which.txt").after.is_none(), "a file with two names is no longer the file the fill made");
        fs::remove_dir_all(&root).ok();
    }
}
