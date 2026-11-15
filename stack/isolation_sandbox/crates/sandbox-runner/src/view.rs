// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! The view: the harness's copy of the current lease, on its own drive at the
//! view path, which a harness started with the view sees at the project path.
//! The runner fills it from a lease, walks it at each sync point, and copies
//! into it what a tool call changed in the lease.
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
//!
//! Hashes are recorded by path with the stat they were read under, for each
//! lease and for the view. A fill and a copy back read a file again only
//! where its stat changed since; a scan always reads every file.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{File, Metadata, OpenOptions},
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
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use nix::{
    errno::Errno,
    fcntl::{openat2, renameat, AtFlags, OFlag, OpenHow, ResolveFlag},
    sys::stat::{fstatat, mkdirat, FileStat, Mode},
    unistd::{unlinkat, UnlinkatFlags},
};
use sandbox_protocol::{
    paths::{is_refused_file, is_refused_path},
    ViewApplyEntry, ViewApplyReport, ViewBytes, ViewChange, ViewConflict, ViewCopyReport, ViewFile, ViewFillReport,
    ViewIrregular, ViewLeaseFile, ViewScanReport,
};

use crate::{pack::file_from_fd, RunnerError, ToolUser};

/// The largest changed file a scan keeps; a larger one is `too_large`.
const MAX_KEPT_FILE: u64 = 64 * 1024 * 1024;
/// All the bytes one scan keeps.
const MAX_KEPT: u64 = 128 * 1024 * 1024;
/// Entries one walk takes: a tree of empty files costs nothing to make.
const MAX_ENTRIES: usize = 200_000;
/// Leases whose hashes are kept: each turn has its own.
const MAX_LEASE_RECORDS: usize = 8;
/// A write in the same step of the kernel's coarse clock as the stat that
/// was recorded can leave that stat as it was. A hash is trusted only for a
/// file last changed this long before its record was settled.
const RACY_NS: i128 = 50_000_000;
const COPY_CHUNK: usize = 256 * 1024;

/// What a walk saw of a file, enough to tell that it changed since.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Stat {
    ino: u64,
    size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
    executable: bool,
}

impl Stat {
    fn of(stat: &FileStat) -> Self {
        Self {
            ino: stat.st_ino,
            size: u64::try_from(stat.st_size).unwrap_or(0),
            mtime_ns: i128::from(stat.st_mtime) * 1_000_000_000 + i128::from(stat.st_mtime_nsec),
            ctime_ns: i128::from(stat.st_ctime) * 1_000_000_000 + i128::from(stat.st_ctime_nsec),
            executable: stat.st_mode & 0o100 != 0,
        }
    }

    pub(crate) fn of_meta(meta: &Metadata) -> Self {
        Self {
            ino: meta.ino(),
            size: meta.size(),
            mtime_ns: i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
            ctime_ns: i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec()),
            executable: meta.mode() & 0o100 != 0,
        }
    }
}

fn now_ns() -> i128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| i128::try_from(since.as_nanos()).unwrap_or(i128::MAX))
}

/// Files' hashes by path, each trusted while the file's stat is the one it
/// was read under and that stat was settled.
#[derive(Debug, Default)]
pub(crate) struct Hashes {
    entries: BTreeMap<String, Hashed>,
}

#[derive(Clone, Debug)]
struct Hashed {
    stat: Stat,
    file: ViewFile,
    settled_ns: i128,
}

/// What one operation read or wrote, settled into `Hashes` when it ends.
pub(crate) type Record = (String, Stat, ViewFile);

impl Hashes {
    fn get(&self, path: &str, stat: &Stat) -> Option<&ViewFile> {
        let hashed = self.entries.get(path)?;
        (hashed.stat == *stat && hashed.stat.ctime_ns + RACY_NS < hashed.settled_ns).then_some(&hashed.file)
    }

    /// Records what an operation hashed, as of its end: no other writer of
    /// the tree runs before then.
    fn settle(&mut self, read: impl IntoIterator<Item = Record>) {
        let settled_ns = now_ns();
        for (path, stat, file) in read {
            self.entries.insert(path, Hashed { stat, file, settled_ns });
        }
    }

    fn forget(&mut self, path: &str) {
        self.entries.remove(path);
    }
}

/// What the runner knows of the view between requests.
#[derive(Debug, Default)]
pub(crate) struct ViewState {
    /// What each file holds as of the last fill or copy back.
    files: BTreeMap<String, ViewFile>,
    /// The lease the view was last filled from.
    lease: Option<String>,
    view: Hashes,
    /// By lease, with when each was last used.
    leases: BTreeMap<String, (u64, Hashes)>,
    uses: u64,
    /// What the last scan saw, until a fill, copy back or apply.
    last: Option<LastScan>,
    scans: u64,
}

#[derive(Debug)]
struct LastScan {
    id: u64,
    /// By path, what each changed file holds; none for one deleted.
    changes: BTreeMap<String, Option<ViewFile>>,
    /// The bytes of each changed file small enough to keep.
    kept: BTreeMap<String, Vec<u8>>,
}

impl ViewState {
    /// The bytes scan `scan_id` kept for `path`, while it is the last one.
    #[cfg(test)]
    fn kept(&self, scan_id: u64, path: &str) -> Option<&[u8]> {
        let last = self.last.as_ref().filter(|last| last.id == scan_id)?;
        last.kept.get(path).map(Vec::as_slice)
    }

    /// `lease`'s hashes, taken out while an operation uses them.
    fn take_lease(&mut self, lease: &str) -> Hashes {
        self.leases.remove(lease).map(|(_, hashes)| hashes).unwrap_or_default()
    }

    fn put_lease(&mut self, lease: &str, hashes: Hashes) {
        self.uses += 1;
        self.leases.insert(lease.to_owned(), (self.uses, hashes));
        while self.leases.len() > MAX_LEASE_RECORDS {
            let oldest = self.leases.iter().min_by_key(|(_, (used, _))| *used).map(|(name, _)| name.clone());
            match oldest {
                Some(name) => self.leases.remove(&name),
                None => break,
            };
        }
    }

    /// What an import wrote into `dest` (a lease's directory, or one in it),
    /// relative to `dest`: the import's end is when it settles.
    pub(crate) fn record_import(&mut self, dest: &Path, written: Vec<Record>) {
        let mut parts = dest.components();
        let Some(lease) = parts.next().and_then(|part| part.as_os_str().to_str()).map(str::to_owned) else {
            return;
        };
        let below = parts.as_path().to_path_buf();
        let mut hashes = self.take_lease(&lease);
        hashes.settle(written.into_iter().filter_map(|(path, stat, file)| {
            below.join(&path).to_str().map(|path| (path.to_owned(), stat, file))
        }));
        self.put_lease(&lease, hashes);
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
    stat: Stat,
}

/// A path GAS never syncs, or a regular file named `.git`.
fn refused(path: &Path, kind: Kind) -> bool {
    is_refused_path(path) || (kind == Kind::File && is_refused_file(path))
}

fn io_error(what: &str, path: &Path, error: impl Into<io::Error>) -> RunnerError {
    RunnerError::Io(format!("view: {what} {}: {}", path.display(), error.into()))
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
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
            entries.push(Entry { path, kind, nlink: stat.st_nlink, stat: Stat::of(&stat) });
        }
    }
    Ok(entries)
}

/// The lease's files and directories a view holds, by path, and what it
/// leaves out, `<path> (<why>)`.
fn lease_tree(lease: &File) -> Result<(BTreeMap<PathBuf, Entry>, Vec<String>), RunnerError> {
    let mut want = BTreeMap::new();
    let mut skipped = Vec::new();
    for entry in walk(lease, |path| path.to_str().is_some() && !refused(path, Kind::Dir))? {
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
                want.insert(entry.path.clone(), entry);
            }
        }
    }
    Ok((want, skipped))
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

/// Copies `from` into `to`, hashing what passes: its size and hash.
pub(crate) fn copy_hashed(from: &mut impl Read, to: &mut impl Write) -> io::Result<(u64, String)> {
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0_u8; COPY_CHUNK];
    let mut size = 0;
    loop {
        let read = from.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        to.write_all(&buffer[..read])?;
        size += read as u64;
    }
    Ok((size, hex(&hasher.finalize())))
}

/// A regular file opened beneath `root` without blocking, or what it turned
/// out to be. A file with more names is `hardlink` unless `names` allows it.
fn open_regular(root: &File, path: &Path, names: bool) -> io::Result<Result<(File, Metadata), &'static str>> {
    let file = match open_beneath(root, path, OFlag::O_RDONLY | OFlag::O_NONBLOCK, Mode::empty()) {
        Ok(file) => file,
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => return Ok(Err("symlink")),
        Err(error) if error.raw_os_error() == Some(libc::ENXIO) => return Ok(Err("socket")),
        Err(error) => return Err(error),
    };
    let meta = file.metadata()?;
    match Kind::of(meta.mode()) {
        Kind::File if meta.nlink() > 1 && !names => Ok(Err("hardlink")),
        Kind::File => Ok(Ok((file, meta))),
        kind => Ok(Err(kind.name())),
    }
}

/// A regular file's stat and state, its bytes streamed through the hash.
fn hash_regular(root: &File, path: &Path, names: bool) -> io::Result<Result<(Stat, ViewFile), &'static str>> {
    let (mut file, meta) = match open_regular(root, path, names)? {
        Ok(opened) => opened,
        Err(kind) => return Ok(Err(kind)),
    };
    let mut hasher = blake3::Hasher::new();
    let size = io::copy(&mut file, &mut hasher)?;
    let stat = Stat::of_meta(&meta);
    Ok(Ok((stat, ViewFile { hash: hex(&hasher.finalize()), size, executable: stat.executable })))
}

enum Seen {
    /// Its stat and state, and its bytes if it is small enough to keep.
    File(Stat, ViewFile, Option<Vec<u8>>),
    Irregular(&'static str),
}

fn read_file(root: &File, path: &Path) -> io::Result<Seen> {
    let (mut file, meta) = match open_regular(root, path, false)? {
        Ok(opened) => opened,
        Err(kind) => return Ok(Seen::Irregular(kind)),
    };
    let stat = Stat::of_meta(&meta);
    if meta.len() > MAX_KEPT_FILE {
        let mut hasher = blake3::Hasher::new();
        let size = io::copy(&mut file, &mut hasher)?;
        return Ok(Seen::File(stat, ViewFile { hash: hex(&hasher.finalize()), size, executable: stat.executable }, None));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.read_to_end(&mut bytes)?;
    let state = ViewFile { hash: hex(&blake3::hash(&bytes)), size: bytes.len() as u64, executable: stat.executable };
    Ok(Seen::File(stat, state, Some(bytes)))
}

/// Walks the view and hashes every file against what it held at the last
/// fill or copy back. The bytes of each changed file are kept under the
/// scan's id, and what was hashed is what is kept.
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
        let Seen::File(stat, file, bytes) = seen else {
            return Ok(seen);
        };
        if known.get(path) == Some(&file) {
            return Ok(Seen::File(stat, file, None));
        }
        let Some(bytes) = bytes else {
            return Ok(Seen::Irregular("too_large"));
        };
        if kept_total.fetch_add(bytes.len() as u64, Ordering::Relaxed) + bytes.len() as u64 > MAX_KEPT {
            return Err(RunnerError::Rejected(format!("view: the changed files exceed {MAX_KEPT} bytes")));
        }
        Ok(Seen::File(stat, file, Some(bytes)))
    });
    let mut changes = Vec::new();
    let mut kept = BTreeMap::new();
    let mut read = Vec::new();
    let mut present = BTreeSet::new();
    let mut bytes = 0;
    for (path, seen) in files.into_iter().zip(seen) {
        match seen? {
            Seen::File(stat, file, data) => {
                bytes += file.size;
                let before = known.get(&path);
                if before != Some(&file) {
                    let refused = refused(Path::new(&path), Kind::File);
                    changes.push(ViewChange { path: path.clone(), before: before.cloned(), after: Some(file.clone()), refused });
                    if let Some(data) = data {
                        kept.insert(path.clone(), data);
                    }
                }
                read.push((path.clone(), stat, file));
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
    state.view.entries.retain(|path, _| present.contains(path));
    state.view.settle(read);
    state.scans += 1;
    let seen = changes.iter().map(|change| (change.path.clone(), change.after.clone())).collect();
    state.last = Some(LastScan { id: state.scans, changes: seen, kept });
    Ok(ViewScanReport {
        scan_id: state.scans,
        files: present.len() as u64,
        bytes,
        changes,
        irregular,
        duration_ms: elapsed_ms(started),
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

/// The view's directory at `path`, made (the harness's) where it is missing.
fn view_dir(view: &File, path: &Path, owner: Option<ToolUser>) -> io::Result<File> {
    let mut dir = view.try_clone()?;
    for part in path.components() {
        let name = Path::new(part.as_os_str());
        match open_dir(&dir, name) {
            Ok(next) => dir = next,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match mkdirat(Some(dir.as_raw_fd()), name, Mode::from_bits_truncate(0o755)) {
                    Ok(()) | Err(Errno::EEXIST) => {}
                    Err(errno) => return Err(errno.into()),
                }
                let next = open_dir(&dir, name)?;
                chown(&next, owner)?;
                dir = next;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(dir)
}

/// The lease's file at `path` into the view, beside its place and renamed
/// over it, so a reader sees the old file or the new one. Its state as
/// written, and its stat in the view.
fn write_into_view(
    lease: &File,
    view: &File,
    path: &Path,
    owner: Option<ToolUser>,
    index: usize,
) -> io::Result<Result<(ViewFile, Stat), &'static str>> {
    let (mut source, meta) = match open_regular(lease, path, true)? {
        Ok(opened) => opened,
        Err(kind) => return Ok(Err(kind)),
    };
    let executable = meta.mode() & 0o100 != 0;
    let (parent, name) = split(path);
    let dir = view_dir(view, parent, owner)?;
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
        let (size, hash) = copy_hashed(&mut source, &mut target)?;
        target.set_permissions(std::fs::Permissions::from_mode(if executable { 0o755 } else { 0o644 }))?;
        chown(&target, owner)?;
        renameat(Some(dir.as_raw_fd()), &temp, Some(dir.as_raw_fd()), name)?;
        let stat = Stat::of_meta(&target.metadata()?);
        Ok::<_, io::Error>((ViewFile { hash, size, executable }, stat))
    })();
    if written.is_err() {
        let _ = unlinkat(Some(dir.as_raw_fd()), &temp, UnlinkatFlags::NoRemoveDir);
    }
    written.map(Ok)
}

/// A lease file's state: its record's if its stat is the one recorded,
/// else read (and returned for the record).
fn lease_file(lease: &File, hashes: &Hashes, path: &Path, entry: &Entry) -> io::Result<Result<(ViewFile, Option<Record>), &'static str>> {
    let key = path.to_string_lossy();
    if let Some(file) = hashes.get(&key, &entry.stat) {
        return Ok(Ok((file.clone(), None)));
    }
    Ok(hash_regular(lease, path, true)?.map(|(stat, file)| (file.clone(), Some((key.into_owned(), stat, file)))))
}

struct FileOutcome {
    /// The file the view holds now, if the lease's could be read.
    file: Option<ViewFile>,
    written: bool,
    skipped: Option<&'static str>,
    lease_read: Option<Record>,
    view_read: Option<Record>,
}

impl FileOutcome {
    const fn skipped(why: &'static str, lease_read: Option<Record>) -> Self {
        Self { file: None, written: false, skipped: Some(why), lease_read, view_read: None }
    }
}

/// One lease file into the view, unless the view's file, by its record or
/// else read, already holds it.
#[allow(clippy::too_many_arguments)]
fn fill_file(
    lease: &File,
    view: &File,
    hashes: (&Hashes, &Hashes),
    path: &Path,
    entry: &Entry,
    in_view: Option<&Entry>,
    owner: Option<ToolUser>,
    index: usize,
) -> io::Result<FileOutcome> {
    let (lease_hashes, view_hashes) = hashes;
    let (file, lease_read) = match lease_file(lease, lease_hashes, path, entry)? {
        Ok(found) => found,
        Err(kind) => return Ok(FileOutcome::skipped(kind, None)),
    };
    let mut view_read = None;
    if let Some(current) = in_view {
        let key = path.to_string_lossy();
        let held = match view_hashes.get(&key, &current.stat) {
            Some(held) => Some(held.clone()),
            None => match hash_regular(view, path, false)? {
                Ok((stat, held)) => {
                    view_read = Some((key.into_owned(), stat, held.clone()));
                    Some(held)
                }
                Err(_) => None,
            },
        };
        if held.as_ref() == Some(&file) {
            return Ok(FileOutcome { file: Some(file), written: false, skipped: None, lease_read, view_read });
        }
    }
    match write_into_view(lease, view, path, owner, index)? {
        Ok((written, stat)) => {
            let key = path.to_string_lossy().into_owned();
            let lease_read = if written == file { lease_read } else { None };
            Ok(FileOutcome {
                file: Some(written.clone()),
                written: true,
                skipped: None,
                lease_read,
                view_read: Some((key, stat, written)),
            })
        }
        Err(kind) => Ok(FileOutcome::skipped(kind, lease_read)),
    }
}

/// Makes the view hold what the lease holds, in place: the view's own
/// directory is never replaced, and a file is written only where the view's
/// copy is missing or different. What the lease lacks is removed from the
/// view, and so is anything no native file tool makes. Paths GAS never
/// syncs are left alone on both sides. The view's files are then what the
/// next scan compares against.
pub(crate) fn fill(
    lease_name: &str,
    lease_root: &Path,
    view_root: &Path,
    owner: Option<ToolUser>,
    state: &mut ViewState,
) -> Result<ViewFillReport, RunnerError> {
    let started = Instant::now();
    let lease = open_root(lease_root)?;
    let view = open_root(view_root)?;
    let (want, mut skipped) = lease_tree(&lease)?;

    // What the lease lacks goes, each entry before the directory holding it.
    let mut present: BTreeMap<PathBuf, Entry> = BTreeMap::new();
    let mut removed = 0;
    for entry in walk(&view, |path| !refused(path, Kind::Dir))?.into_iter().rev() {
        if refused(&entry.path, entry.kind) || want.get(&entry.path).is_some_and(|wanted| wanted.kind == entry.kind) {
            present.insert(entry.path.clone(), entry);
            continue;
        }
        let (parent, name) = split(&entry.path);
        let dir = open_dir(&view, parent).map_err(|error| io_error("open", parent, error))?;
        let flag = if entry.kind == Kind::Dir { UnlinkatFlags::RemoveDir } else { UnlinkatFlags::NoRemoveDir };
        match unlinkat(Some(dir.as_raw_fd()), name, flag) {
            Ok(()) => {
                removed += 1;
                state.view.forget(&entry.path.to_string_lossy());
            }
            Err(Errno::ENOENT) => {}
            // It holds paths GAS never syncs.
            Err(Errno::ENOTEMPTY | Errno::EEXIST) if entry.kind == Kind::Dir => {
                present.insert(entry.path.clone(), entry);
            }
            Err(errno) => return Err(io_error("remove", &entry.path, errno)),
        }
    }

    for (path, entry) in &want {
        if entry.kind != Kind::Dir || present.get(path).is_some_and(|held| held.kind == Kind::Dir) {
            continue;
        }
        view_dir(&view, path, owner).map_err(|error| io_error("make", path, error))?;
    }

    let mut lease_hashes = state.take_lease(lease_name);
    let files: Vec<(&PathBuf, &Entry)> = want.iter().filter(|(_, entry)| entry.kind == Kind::File).collect();
    let results = par_map(&files, |index, (path, entry)| {
        let in_view = present.get(*path).filter(|held| held.kind == Kind::File);
        fill_file(&lease, &view, (&lease_hashes, &state.view), path, entry, in_view, owner, index)
    });
    let mut filled: BTreeMap<String, ViewFile> = state
        .files
        .iter()
        .filter(|(path, _)| refused(Path::new(path), Kind::File))
        .map(|(path, file)| (path.clone(), file.clone()))
        .collect();
    let (mut lease_read, mut view_read) = (Vec::new(), Vec::new());
    let (mut written, mut bytes, mut count) = (0, 0, 0);
    let mut failure = None;
    for ((path, _), result) in files.into_iter().zip(results) {
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(error) => {
                failure.get_or_insert(io_error("fill", path, error));
                continue;
            }
        };
        lease_read.extend(outcome.lease_read);
        view_read.extend(outcome.view_read);
        let Some(file) = outcome.file else {
            skipped.push(format!("{} ({})", path.display(), outcome.skipped.unwrap_or("unread")));
            continue;
        };
        written += u64::from(outcome.written);
        bytes += file.size;
        count += 1;
        filled.insert(path.to_string_lossy().into_owned(), file);
    }
    let hashed = (lease_read.len() + view_read.len()) as u64;
    lease_hashes.settle(lease_read);
    state.put_lease(lease_name, lease_hashes);
    state.view.settle(view_read);
    if let Some(failure) = failure {
        state.lease = None;
        return Err(failure);
    }
    state.files = filled;
    state.lease = Some(lease_name.to_owned());
    state.last = None;
    Ok(ViewFillReport { files: count, bytes, written, removed, hashed, skipped, duration_ms: elapsed_ms(started) })
}

/// One lease file in a copy back: what was read of it for the record, and
/// what was written into the view, if anything.
struct Copied {
    lease_read: Option<Record>,
    written: Option<Record>,
}

/// Copies into the view what a tool call changed in the lease the view was
/// filled from: each file whose content differs from what the view holds,
/// and each deletion of a file the view holds from the lease. Never a
/// mirror: what is only in the view stays. A file's stat says whether it
/// may have changed since its hash was recorded, and only such a file is
/// read: no tool runs while this does.
pub(crate) fn copy_back(
    lease_name: &str,
    lease_root: &Path,
    view_root: &Path,
    owner: Option<ToolUser>,
    state: &mut ViewState,
) -> Result<ViewCopyReport, RunnerError> {
    let started = Instant::now();
    match &state.lease {
        Some(filled) if filled == lease_name => {}
        Some(filled) => return Err(RunnerError::Rejected(format!("view: it holds lease {filled}, not {lease_name}"))),
        None => return Err(RunnerError::Rejected("view: it has not been filled".into())),
    }
    let lease = open_root(lease_root)?;
    let view = open_root(view_root)?;
    let (want, skipped) = lease_tree(&lease)?;
    let mut lease_hashes = state.take_lease(lease_name);
    let files: Vec<(&PathBuf, &Entry)> = want.iter().filter(|(_, entry)| entry.kind == Kind::File).collect();
    let known = &state.files;
    let results = par_map(&files, |index, (path, entry)| -> io::Result<Copied> {
        let Ok((file, lease_read)) = lease_file(&lease, &lease_hashes, path, entry)? else {
            return Ok(Copied { lease_read: None, written: None });
        };
        if known.get(&*path.to_string_lossy()) == Some(&file) {
            return Ok(Copied { lease_read, written: None });
        }
        Ok(match write_into_view(&lease, &view, path, owner, index)? {
            Ok((written, stat)) => Copied {
                lease_read: if written == file { lease_read } else { None },
                written: Some((path.to_string_lossy().into_owned(), stat, written)),
            },
            Err(_) => Copied { lease_read, written: None },
        })
    });
    let (mut lease_read, mut view_read, mut changes) = (Vec::new(), Vec::new(), Vec::new());
    let mut seen = BTreeSet::new();
    let mut failure = None;
    for ((path, _), result) in files.iter().zip(results) {
        let key = path.to_string_lossy().into_owned();
        seen.insert(key.clone());
        match result {
            Ok(copied) => {
                lease_read.extend(copied.lease_read);
                if let Some(written) = copied.written {
                    let before = known.get(&key).cloned();
                    changes.push(ViewChange { path: key, before, after: Some(written.2.clone()), refused: false });
                    view_read.push(written);
                }
            }
            Err(error) => {
                failure.get_or_insert(io_error("copy back", path, error));
            }
        }
    }
    let gone: Vec<String> = known
        .keys()
        .filter(|path| !seen.contains(*path) && !refused(Path::new(path), Kind::File))
        .cloned()
        .collect();
    for path in &gone {
        let (parent, name) = split(Path::new(path));
        let removed = open_dir(&view, parent).and_then(|dir| match unlinkat(Some(dir.as_raw_fd()), name, UnlinkatFlags::NoRemoveDir) {
            Ok(()) | Err(Errno::ENOENT) => Ok(()),
            Err(errno) => Err(errno.into()),
        });
        match removed {
            Ok(()) => changes.push(ViewChange { path: path.clone(), before: known.get(path).cloned(), after: None, refused: false }),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                changes.push(ViewChange { path: path.clone(), before: known.get(path).cloned(), after: None, refused: false });
            }
            Err(error) => {
                failure.get_or_insert(io_error("remove", Path::new(path), error));
            }
        }
    }
    let hashed = lease_read.len() as u64;
    lease_hashes.settle(lease_read);
    state.put_lease(lease_name, lease_hashes);
    state.view.settle(view_read);
    for change in &changes {
        if let Some(file) = &change.after {
            state.files.insert(change.path.clone(), file.clone());
        } else {
            state.view.forget(&change.path);
            state.files.remove(&change.path);
        }
    }
    changes.sort_by(|a, b| a.path.cmp(&b.path));
    if let Some(failure) = failure {
        return Err(failure);
    }
    state.last = None;
    Ok(ViewCopyReport { files: files.len() as u64, hashed, changes, skipped, duration_ms: elapsed_ms(started) })
}

/// The lease's file at `path`: its hash, what it is if it is no regular
/// file, or none if there is none.
fn lease_hash(lease: &File, path: &Path) -> io::Result<Option<String>> {
    match hash_regular(lease, path, true) {
        Ok(Ok((_, file))) => Ok(Some(file.hash)),
        Ok(Err(kind)) => Ok(Some(kind.to_owned())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) if error.raw_os_error() == Some(libc::ENOTDIR) => Ok(Some("not a directory".into())),
        Err(error) => Err(error),
    }
}

/// What an apply writes, each entry checked by the runner against the last
/// scan and the lease first.
pub(crate) struct ApplyPlan {
    /// `axis-channel apply`'s input: its header line, then the bytes.
    pub(crate) input: Vec<u8>,
    writes: Vec<(String, Option<ViewFile>)>,
    conflicts: Vec<ViewConflict>,
    baseline: Vec<(String, Option<ViewFile>)>,
    reset: Vec<String>,
}

impl ApplyPlan {
    pub(crate) fn writes(&self) -> impl Iterator<Item = &str> {
        self.writes.iter().map(|(path, _)| path.as_str())
    }
}

/// Checks each entry: a change scan `scan_id`, the last, saw, as it saw it,
/// to a lease file that is the one the entry names. One that is not is a
/// conflict. The rest are written from the scan's bytes: what was checked
/// is what is applied. `reset` names changes the gateway refused.
pub(crate) fn plan_apply(
    lease_name: &str,
    lease_root: &Path,
    state: &ViewState,
    scan_id: u64,
    entries: &[ViewApplyEntry],
    baseline: &[String],
    reset: &[String],
) -> Result<ApplyPlan, RunnerError> {
    match &state.lease {
        Some(filled) if filled == lease_name => {}
        Some(filled) => return Err(RunnerError::Rejected(format!("view: it holds lease {filled}, not {lease_name}"))),
        None => return Err(RunnerError::Rejected("view: it has not been filled".into())),
    }
    let last = state
        .last
        .as_ref()
        .filter(|last| last.id == scan_id)
        .ok_or_else(|| RunnerError::Rejected(format!("view: scan {scan_id} is not the last scan")))?;
    let lease = open_root(lease_root)?;
    let invalid = |message: String| RunnerError::InvalidRequest(format!("view: {message}"));
    let mut named = BTreeSet::new();
    let (mut header, mut bytes) = (Vec::new(), Vec::new());
    let (mut writes, mut conflicts) = (Vec::new(), Vec::new());
    for entry in entries {
        if !named.insert(entry.path.as_str()) {
            return Err(invalid(format!("{} is named twice", entry.path)));
        }
        let after = last
            .changes
            .get(&entry.path)
            .ok_or_else(|| invalid(format!("{} did not change in scan {scan_id}", entry.path)))?;
        if after.as_ref().map(|file| file.hash.as_str()) != entry.after.as_deref() {
            return Err(invalid(format!("scan {scan_id} saw {} otherwise", entry.path)));
        }
        let found = lease_hash(&lease, Path::new(&entry.path)).map_err(|error| io_error("read", Path::new(&entry.path), error))?;
        if found != entry.expect {
            conflicts.push(ViewConflict { path: entry.path.clone(), expected: entry.expect.clone(), found });
            continue;
        }
        match after {
            Some(file) => {
                let data = last
                    .kept
                    .get(&entry.path)
                    .ok_or_else(|| invalid(format!("scan {scan_id} kept no bytes of {}", entry.path)))?;
                header.push(serde_json::json!({ "path": entry.path, "size": data.len(), "executable": file.executable }));
                bytes.extend_from_slice(data);
            }
            None => header.push(serde_json::json!({ "path": entry.path, "size": null })),
        }
        writes.push((entry.path.clone(), after.clone()));
    }
    let mut accepted = Vec::new();
    for path in baseline {
        if !named.insert(path.as_str()) {
            return Err(invalid(format!("{path} is named twice")));
        }
        let after = last.changes.get(path).ok_or_else(|| invalid(format!("{path} did not change in scan {scan_id}")))?;
        accepted.push((path.clone(), after.clone()));
    }
    for path in reset {
        if !named.insert(path.as_str()) {
            return Err(invalid(format!("{path} is named twice")));
        }
        if !last.changes.contains_key(path) {
            return Err(invalid(format!("{path} did not change in scan {scan_id}")));
        }
    }
    let mut input = serde_json::to_vec(&serde_json::json!({ "entries": header })).map_err(|error| RunnerError::Internal(error.to_string()))?;
    input.push(b'\n');
    input.extend_from_slice(&bytes);
    Ok(ApplyPlan { input, writes, conflicts, baseline: accepted, reset: reset.to_vec() })
}

/// After the apply wrote its files: records them in the lease's record
/// before any other writer of the lease runs, resets the view's copy of
/// each conflict and each reset path to the lease's, and takes the
/// baseline as the view's own.
pub(crate) fn finish_apply(
    lease_name: &str,
    lease_root: &Path,
    view_root: &Path,
    owner: Option<ToolUser>,
    state: &mut ViewState,
    plan: ApplyPlan,
    started: Instant,
) -> Result<ViewApplyReport, RunnerError> {
    let lease = open_root(lease_root)?;
    let view = open_root(view_root)?;
    let mut lease_hashes = state.take_lease(lease_name);
    let mut lease_read = Vec::new();
    for (path, after) in &plan.writes {
        if let Some(file) = after {
            state.files.insert(path.clone(), file.clone());
            if let Ok(Ok((_, meta))) = open_regular(&lease, Path::new(path), true) {
                lease_read.push((path.clone(), Stat::of_meta(&meta), file.clone()));
            }
        } else {
            state.files.remove(path);
            lease_hashes.forget(path);
        }
    }
    lease_hashes.settle(lease_read);
    state.put_lease(lease_name, lease_hashes);
    let mut view_read = Vec::new();
    let resets = plan.conflicts.iter().map(|conflict| conflict.path.as_str()).chain(plan.reset.iter().map(String::as_str));
    for (index, reset) in resets.enumerate() {
        let path = Path::new(reset);
        match write_into_view(&lease, &view, path, owner, index) {
            Ok(Ok((file, stat))) => {
                state.files.insert(reset.to_owned(), file.clone());
                view_read.push((reset.to_owned(), stat, file));
            }
            Ok(Err(_)) => remove_from_view(&view, reset, state)?,
            Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {
                remove_from_view(&view, reset, state)?;
            }
            Err(error) => return Err(io_error("reset", path, error)),
        }
    }
    state.view.settle(view_read);
    for (path, after) in &plan.baseline {
        match after {
            Some(file) => state.files.insert(path.clone(), file.clone()),
            None => state.files.remove(path),
        };
    }
    state.last = None;
    Ok(ViewApplyReport {
        applied: plan.writes.into_iter().map(|(path, _)| path).collect(),
        conflicts: plan.conflicts,
        baseline: plan.baseline.into_iter().map(|(path, _)| path).collect(),
        reset: plan.reset,
        duration_ms: elapsed_ms(started),
    })
}

/// All the bytes one read hands over, before base64.
const MAX_READ: u64 = 32 * 1024 * 1024;

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            out.push(if i <= chunk.len() { char::from(ALPHABET[(n >> shift) as usize & 63]) } else { '=' });
        }
    }
    out
}

/// For each path: the bytes scan `scan_id` (the last) kept if it changed,
/// and the lease's file now, which the gateway checks an Edit against while
/// its hash is the scan's `before` (otherwise a call changed it: a
/// conflict). A path that did not change is read too: a call reported
/// successful that changed nothing is checked against the lease's file.
pub(crate) fn read_for_commit(
    lease_name: &str,
    lease_root: &Path,
    state: &ViewState,
    scan_id: u64,
    paths: &[String],
) -> Result<Vec<ViewBytes>, RunnerError> {
    match &state.lease {
        Some(filled) if filled == lease_name => {}
        Some(filled) => return Err(RunnerError::Rejected(format!("view: it holds lease {filled}, not {lease_name}"))),
        None => return Err(RunnerError::Rejected("view: it has not been filled".into())),
    }
    let last = state
        .last
        .as_ref()
        .filter(|last| last.id == scan_id)
        .ok_or_else(|| RunnerError::Rejected(format!("view: scan {scan_id} is not the last scan")))?;
    let lease = open_root(lease_root)?;
    let mut total = 0_u64;
    let mut count = |n: usize| -> Result<(), RunnerError> {
        total += n as u64;
        if total > MAX_READ {
            return Err(RunnerError::Rejected(format!("view: the files exceed {MAX_READ} bytes")));
        }
        Ok(())
    };
    let mut files = Vec::new();
    for path in paths {
        if refused(Path::new(path), Kind::File) || crate::relative_normal(Path::new(path)).is_none_or(|p| p.as_os_str().is_empty()) {
            return Err(RunnerError::InvalidRequest(format!("view: {path} is no path a commit reads")));
        }
        let after = match last.kept.get(path) {
            Some(bytes) => {
                count(bytes.len())?;
                Some(base64(bytes))
            }
            None => None,
        };
        let lease_file = match open_regular(&lease, Path::new(path), true) {
            Ok(Ok((mut file, meta))) => {
                if meta.len() > MAX_KEPT_FILE {
                    return Err(RunnerError::Rejected(format!("view: the lease's {path} is larger than {MAX_KEPT_FILE} bytes")));
                }
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes).map_err(|error| io_error("read", Path::new(path), error))?;
                count(bytes.len())?;
                Some(ViewLeaseFile { hash: hex(&blake3::hash(&bytes)), bytes: Some(base64(&bytes)) })
            }
            Ok(Err(kind)) => Some(ViewLeaseFile { hash: kind.to_owned(), bytes: None }),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) if error.raw_os_error() == Some(libc::ENOTDIR) => Some(ViewLeaseFile { hash: "not a directory".into(), bytes: None }),
            Err(error) => return Err(io_error("read", Path::new(path), error)),
        };
        files.push(ViewBytes { path: path.clone(), after, lease: lease_file });
    }
    Ok(files)
}

/// The view's file at `path` gone, as the lease has none there.
fn remove_from_view(view: &File, path: &str, state: &mut ViewState) -> Result<(), RunnerError> {
    let (parent, name) = split(Path::new(path));
    let removed = open_dir(view, parent).and_then(|dir| match unlinkat(Some(dir.as_raw_fd()), name, UnlinkatFlags::NoRemoveDir) {
        Ok(()) | Err(Errno::ENOENT) => Ok(()),
        Err(errno) => Err(errno.into()),
    });
    match removed {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_error("reset", Path::new(path), error)),
    }
    state.files.remove(path);
    state.view.forget(path);
    Ok(())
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

    fn change<'a>(changes: &'a [ViewChange], path: &str) -> &'a ViewChange {
        changes.iter().find(|change| change.path == path).unwrap_or_else(|| panic!("no change at {path}: {changes:?}"))
    }

    /// Lets every record settle: the files were written longer ago than
    /// the racy margin.
    fn settle() {
        std::thread::sleep(std::time::Duration::from_millis(2 * u64::try_from(RACY_NS / 1_000_000).unwrap()));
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
        let fill = fill("L1", &lease, &view, None, &mut state).unwrap();
        assert_eq!(names(&view), [".git", ".git/HEAD", "run.sh", "src", "src/main.py", "which.txt"]);
        assert_eq!(fs::read_to_string(view.join("src/main.py")).unwrap(), "print('lease')\n");
        assert_eq!(fs::metadata(view.join("run.sh")).unwrap().mode() & 0o777, 0o755);
        assert_eq!(fs::metadata(view.join("which.txt")).unwrap().mode() & 0o777, 0o644);
        assert_eq!((fill.files, fill.written, fill.removed), (4, 4, 0), "{fill:?}");
        for skipped in [".vscode (refused)", ".git/hooks (refused)", ".envrc (refused)", "link (symlink)", "pipe (fifo)"] {
            assert!(fill.skipped.iter().any(|s| s == skipped), "{skipped} in {:?}", fill.skipped);
        }
        let again = super::fill("L1", &lease, &view, None, &mut state).unwrap();
        assert_eq!((again.files, again.written, again.removed), (4, 0, 0), "nothing differs: {again:?}");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_fill_reads_again_only_what_changed_since_its_record_settled() {
        let (root, lease, view) = scratch("records");
        let mut state = ViewState::default();
        let first = fill("L1", &lease, &view, None, &mut state).unwrap();
        assert_eq!(first.hashed, 6, "three lease files read, three view files written: {first:?}");
        let racy = fill("L1", &lease, &view, None, &mut state).unwrap();
        assert!(racy.hashed > 0, "files written within the racy margin of their record are read again: {racy:?}");
        settle();
        let settled = fill("L1", &lease, &view, None, &mut state).unwrap();
        settle();
        let quiet = fill("L1", &lease, &view, None, &mut state).unwrap();
        assert_eq!((quiet.hashed, quiet.written), (0, 0), "every record settled: {settled:?} then {quiet:?}");

        fs::write(lease.join("which.txt"), "L2\n").unwrap();
        settle();
        let one = fill("L1", &lease, &view, None, &mut state).unwrap();
        assert_eq!((one.hashed, one.written), (2, 1), "the changed lease file, and the view file written: {one:?}");
        assert_eq!(fs::read_to_string(view.join("which.txt")).unwrap(), "L2\n");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_record_holds_only_for_the_stat_it_was_read_under_and_once_settled() {
        let file = ViewFile { hash: "blake3:aa".into(), size: 3, executable: false };
        let stat = Stat { ino: 7, size: 3, mtime_ns: 1_000, ctime_ns: 1_000, executable: false };
        let mut hashes = Hashes::default();
        hashes.entries.insert("a".into(), Hashed { stat, file: file.clone(), settled_ns: 1_000 + RACY_NS });
        assert_eq!(hashes.get("a", &stat), None, "changed in the step its record settled in: read it again");
        hashes.entries.insert("a".into(), Hashed { stat, file: file.clone(), settled_ns: 1_001 + RACY_NS });
        assert_eq!(hashes.get("a", &stat), Some(&file));
        for other in [
            Stat { ino: 8, ..stat },
            Stat { size: 4, ..stat },
            Stat { mtime_ns: 2_000, ..stat },
            Stat { ctime_ns: 2_000, ..stat },
            Stat { executable: true, ..stat },
        ] {
            assert_eq!(hashes.get("a", &other), None, "{other:?}");
        }
        assert_eq!(hashes.get("b", &stat), None);
    }

    #[test]
    fn a_fill_resets_the_view_in_place_and_leaves_what_gas_never_syncs() {
        let (root, lease, view) = scratch("reset");
        let mut state = ViewState::default();
        fill("L1", &lease, &view, None, &mut state).unwrap();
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
        let fill = fill("L1", &lease, &view, None, &mut state).unwrap();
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
        fill("L1", &lease, &view, None, &mut state).unwrap();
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
        let edited = change(&scanned.changes, "which.txt");
        assert_eq!(edited.before.as_ref().unwrap().hash, hex(&blake3::hash(b"L1\n")));
        assert_eq!(edited.after.as_ref().unwrap().hash, hex(&blake3::hash(b"edited\n")));
        assert!(change(&scanned.changes, "src/new.py").before.is_none());
        assert!(change(&scanned.changes, "run.sh").after.is_none());
        let mode = change(&scanned.changes, "src/main.py");
        assert_eq!(mode.before.as_ref().unwrap().hash, mode.after.as_ref().unwrap().hash);
        assert!(mode.after.as_ref().unwrap().executable && !mode.before.as_ref().unwrap().executable);
        assert!(change(&scanned.changes, ".claude/settings.local.json").refused);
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
        fill("L1", &lease, &view, None, &mut state).unwrap();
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
        assert!(state.last.as_ref().unwrap().kept.values().all(|bytes| bytes != b"secret\n"));
        assert!(change(&scanned.changes, "which.txt").after.is_none(), "a file with two names is no longer the file the fill made");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_copy_back_brings_a_tool_s_changes_into_the_view_and_is_never_a_mirror() {
        let (root, lease, view) = scratch("copy-back");
        let mut state = ViewState::default();
        fill("L1", &lease, &view, None, &mut state).unwrap();
        fs::create_dir_all(view.join(".claude")).unwrap();
        fs::write(view.join(".claude/settings.local.json"), "{}").unwrap();
        fs::write(view.join("only-in-view.txt"), "mine\n").unwrap();
        settle();
        let none = copy_back("L1", &lease, &view, None, &mut state).unwrap();
        assert!(none.changes.is_empty(), "{none:?}");

        fs::write(lease.join("which.txt"), "run\n").unwrap();
        fs::remove_file(lease.join("run.sh")).unwrap();
        fs::create_dir_all(lease.join("build/out")).unwrap();
        fs::write(lease.join("build/out/a.o"), "obj").unwrap();
        fs::create_dir_all(lease.join(".vscode")).unwrap();
        fs::write(lease.join(".vscode/settings.json"), "{}").unwrap();
        let copied = copy_back("L1", &lease, &view, None, &mut state).unwrap();
        let paths: Vec<&str> = copied.changes.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(paths, ["build/out/a.o", "run.sh", "which.txt"], "{copied:?}");
        assert_eq!(change(&copied.changes, "which.txt").before.as_ref().unwrap().hash, hex(&blake3::hash(b"L1\n")));
        assert!(change(&copied.changes, "run.sh").after.is_none());
        assert_eq!(fs::read_to_string(view.join("which.txt")).unwrap(), "run\n");
        assert_eq!(fs::read_to_string(view.join("build/out/a.o")).unwrap(), "obj");
        assert!(!view.join("run.sh").exists());
        assert!(!view.join(".vscode").exists(), "what GAS never syncs is not copied back");
        assert!(view.join("only-in-view.txt").exists() && view.join(".claude/settings.local.json").exists(), "never a mirror");

        let after = scan(&view, &mut state).unwrap();
        let paths: Vec<&str> = after.changes.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(paths, [".claude/settings.local.json", "only-in-view.txt"], "what was copied back is what the view holds: {after:?}");

        settle();
        let racy = copy_back("L1", &lease, &view, None, &mut state).unwrap();
        assert!(racy.changes.is_empty(), "files written just before a record are read again, and found the same: {racy:?}");
        settle();
        let quiet = copy_back("L1", &lease, &view, None, &mut state).unwrap();
        assert_eq!((quiet.hashed, quiet.changes.len()), (0, 0), "a call that changed nothing reads nothing: {quiet:?}");
        fs::write(lease.join("which.txt"), "ran\n").unwrap();
        let same_size = copy_back("L1", &lease, &view, None, &mut state).unwrap();
        assert_eq!(same_size.changes.len(), 1, "a rewrite of the same size is seen: {same_size:?}");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_copy_back_needs_the_lease_the_view_was_filled_from() {
        let (root, lease, view) = scratch("copy-back-lease");
        let mut state = ViewState::default();
        assert!(copy_back("L1", &lease, &view, None, &mut state).is_err(), "nothing filled yet");
        fill("L1", &lease, &view, None, &mut state).unwrap();
        let other = copy_back("L2", &lease, &view, None, &mut state).unwrap_err();
        assert!(other.to_string().contains("holds lease L1"), "{other}");
        fs::remove_dir_all(&root).ok();
    }

    /// What `axis-channel apply` does with a plan's input, in the lease.
    fn apply_input(lease: &Path, input: &[u8]) {
        let split = input.iter().position(|byte| *byte == b'\n').unwrap();
        let header: serde_json::Value = serde_json::from_slice(&input[..split]).unwrap();
        let mut bytes = &input[split + 1..];
        for entry in header["entries"].as_array().unwrap() {
            let path = lease.join(entry["path"].as_str().unwrap());
            if let Some(size) = entry["size"].as_u64() {
                let size = usize::try_from(size).unwrap();
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(&path, &bytes[..size]).unwrap();
                bytes = &bytes[size..];
            } else {
                fs::remove_file(&path).unwrap();
            }
        }
        assert!(bytes.is_empty(), "every byte belongs to an entry");
    }

    fn entry(path: &str, expect: Option<&ViewFile>, after: Option<&ViewFile>) -> ViewApplyEntry {
        ViewApplyEntry { path: path.into(), expect: expect.map(|f| f.hash.clone()), after: after.map(|f| f.hash.clone()) }
    }

    #[test]
    fn an_apply_writes_what_the_scan_kept_and_records_it() {
        let (root, lease, view) = scratch("apply");
        let mut state = ViewState::default();
        fill("L1", &lease, &view, None, &mut state).unwrap();
        fs::write(view.join("which.txt"), "edited\n").unwrap();
        fs::create_dir_all(view.join("src/new")).unwrap();
        fs::write(view.join("src/new/deep.py"), "x = 1\n").unwrap();
        fs::remove_file(view.join("run.sh")).unwrap();
        fs::create_dir_all(view.join(".claude")).unwrap();
        fs::write(view.join(".claude/settings.local.json"), "{}").unwrap();
        let scanned = scan(&view, &mut state).unwrap();
        let c = |path| change(&scanned.changes, path).clone();
        let (which, deep, run) = (c("which.txt"), c("src/new/deep.py"), c("run.sh"));
        let entries = [
            entry("which.txt", which.before.as_ref(), which.after.as_ref()),
            entry("src/new/deep.py", None, deep.after.as_ref()),
            entry("run.sh", run.before.as_ref(), None),
        ];
        let baseline = [".claude/settings.local.json".to_owned()];
        fs::write(view.join("which.txt"), "after the scan\n").unwrap();
        let plan = plan_apply("L1", &lease, &state, scanned.scan_id, &entries, &baseline, &[]).unwrap();
        assert_eq!(plan.writes().collect::<Vec<_>>(), ["which.txt", "src/new/deep.py", "run.sh"]);
        apply_input(&lease, &plan.input);
        assert_eq!(fs::read_to_string(lease.join("which.txt")).unwrap(), "edited\n", "what was hashed is what is applied");
        let report = finish_apply("L1", &lease, &view, None, &mut state, plan, Instant::now()).unwrap();
        assert_eq!((report.applied.len(), report.conflicts.len(), report.baseline.len()), (3, 0, 1), "{report:?}");
        assert!(!lease.join(".claude").exists(), "the baseline is never applied");

        let next = scan(&view, &mut state).unwrap();
        let paths: Vec<&str> = next.changes.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(paths, ["which.txt"], "only the write after the scan, for the next commit: {next:?}");
        settle();
        let copied = copy_back("L1", &lease, &view, None, &mut state).unwrap();
        assert!(!copied.changes.iter().any(|c| c.path == "src/new/deep.py"), "the apply's writes are not copied back: {copied:?}");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_lease_file_not_the_one_the_change_was_based_on_is_a_conflict() {
        let (root, lease, view) = scratch("conflict");
        let mut state = ViewState::default();
        fill("L1", &lease, &view, None, &mut state).unwrap();
        fs::write(view.join("which.txt"), "harness\n").unwrap();
        fs::write(view.join("src/made.py"), "made\n").unwrap();
        fs::write(lease.join("which.txt"), "tool\n").unwrap();
        fs::create_dir_all(lease.join("real")).unwrap();
        symlink("real", lease.join("linked")).unwrap();
        fs::create_dir_all(view.join("linked")).unwrap();
        fs::write(view.join("linked/x.py"), "x\n").unwrap();
        let scanned = scan(&view, &mut state).unwrap();
        let which = change(&scanned.changes, "which.txt").clone();
        let entries = [
            entry("which.txt", which.before.as_ref(), which.after.as_ref()),
            entry("src/made.py", None, change(&scanned.changes, "src/made.py").after.as_ref()),
            entry("linked/x.py", None, change(&scanned.changes, "linked/x.py").after.as_ref()),
        ];
        let plan = plan_apply("L1", &lease, &state, scanned.scan_id, &entries, &[], &[]).unwrap();
        assert_eq!(plan.writes().collect::<Vec<_>>(), ["src/made.py"]);
        assert_eq!(plan.conflicts[0].found.as_deref(), Some(hex(&blake3::hash(b"tool\n")).as_str()));
        assert_eq!(plan.conflicts[1].found.as_deref(), Some("symlink"), "a link in the lease is not the absent file the change was based on");
        apply_input(&lease, &plan.input);
        let report = finish_apply("L1", &lease, &view, None, &mut state, plan, Instant::now()).unwrap();
        assert_eq!(report.conflicts.len(), 2);
        assert_eq!(fs::read_to_string(view.join("which.txt")).unwrap(), "tool\n", "the view's copy is reset to the lease's");
        assert!(!view.join("linked/x.py").exists());
        assert!(!lease.join("real/x.py").exists(), "nothing went through the link");
        let next = scan(&view, &mut state).unwrap();
        assert!(next.changes.is_empty(), "{next:?}");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn an_apply_names_the_last_scan_and_what_it_saw() {
        let (root, lease, view) = scratch("apply-refusals");
        let mut state = ViewState::default();
        fill("L1", &lease, &view, None, &mut state).unwrap();
        fs::write(view.join("which.txt"), "edited\n").unwrap();
        let first = scan(&view, &mut state).unwrap();
        let which = change(&first.changes, "which.txt").clone();
        let good = entry("which.txt", which.before.as_ref(), which.after.as_ref());
        let second = scan(&view, &mut state).unwrap();
        let rejected = |result: Result<ApplyPlan, RunnerError>| result.err().map(|error| error.to_string()).unwrap_or_default();
        let one = std::slice::from_ref(&good);
        assert!(rejected(plan_apply("L1", &lease, &state, first.scan_id, one, &[], &[])).contains("not the last scan"));
        assert!(rejected(plan_apply("L2", &lease, &state, second.scan_id, one, &[], &[])).contains("holds lease L1"));
        assert!(rejected(plan_apply("L1", &lease, &state, second.scan_id, &[entry("run.sh", None, None)], &[], &[])).contains("did not change"));
        let otherwise = ViewApplyEntry { after: Some("blake3:00".into()), ..good.clone() };
        assert!(rejected(plan_apply("L1", &lease, &state, second.scan_id, &[otherwise], &[], &[])).contains("otherwise"));
        assert!(rejected(plan_apply("L1", &lease, &state, second.scan_id, &[good.clone(), good.clone()], &[], &[])).contains("twice"));
        assert!(rejected(plan_apply("L1", &lease, &state, second.scan_id, one, &["which.txt".into()], &[])).contains("twice"));
        assert!(rejected(plan_apply("L1", &lease, &state, second.scan_id, one, &[], &["which.txt".into()])).contains("twice"));
        assert!(rejected(plan_apply("L1", &lease, &state, second.scan_id, &[], &[], &["run.sh".into()])).contains("did not change"));
        assert!(plan_apply("L1", &lease, &state, second.scan_id, one, &[], &[]).is_ok());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_change_the_gateway_refused_is_reset_to_the_lease_s_copy() {
        let (root, lease, view) = scratch("reset-refused");
        let mut state = ViewState::default();
        fill("L1", &lease, &view, None, &mut state).unwrap();
        let held = fs::read(lease.join("which.txt")).unwrap();
        fs::write(view.join("which.txt"), "rewound\n").unwrap();
        fs::write(view.join("src/made.py"), "made\n").unwrap();
        let scanned = scan(&view, &mut state).unwrap();
        let reset = ["which.txt".to_owned(), "src/made.py".to_owned()];
        let plan = plan_apply("L1", &lease, &state, scanned.scan_id, &[], &[], &reset).unwrap();
        assert_eq!(plan.writes().count(), 0);
        let report = finish_apply("L1", &lease, &view, None, &mut state, plan, Instant::now()).unwrap();
        assert_eq!((report.applied.len(), report.conflicts.len(), report.reset.len()), (0, 0, 2), "{report:?}");
        assert_eq!(fs::read(view.join("which.txt")).unwrap(), held, "the view's copy is the lease's again");
        assert!(!view.join("src/made.py").exists(), "a file the lease has not is gone from the view");
        assert_eq!(fs::read(lease.join("which.txt")).unwrap(), held, "and the lease is untouched");
        let next = scan(&view, &mut state).unwrap();
        assert!(next.changes.is_empty(), "{next:?}");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_read_hands_over_what_the_scan_kept_and_the_lease_s_file_now() {
        assert_eq!([base64(b""), base64(b"f"), base64(b"fo"), base64(b"foo"), base64(b"foob")], ["", "Zg==", "Zm8=", "Zm9v", "Zm9vYg=="]);
        let (root, lease, view) = scratch("read");
        let mut state = ViewState::default();
        fill("L1", &lease, &view, None, &mut state).unwrap();
        fs::write(view.join("which.txt"), "edited\n").unwrap();
        fs::write(view.join("src/new.py"), "x\n").unwrap();
        fs::remove_file(view.join("run.sh")).unwrap();
        let scanned = scan(&view, &mut state).unwrap();
        let paths: Vec<String> = ["which.txt", "src/new.py", "run.sh"].map(String::from).to_vec();
        let read = read_for_commit("L1", &lease, &state, scanned.scan_id, &paths).unwrap();
        assert_eq!(read[0].after.as_deref(), Some(base64(b"edited\n").as_str()));
        assert_eq!(read[0].lease, Some(ViewLeaseFile { hash: hex(&blake3::hash(b"L1\n")), bytes: Some(base64(b"L1\n")) }), "the lease's file, as the view was filled with it");
        assert_eq!((read[1].after.as_deref(), read[1].lease.as_ref()), (Some(base64(b"x\n").as_str()), None), "a file the lease does not have");
        assert_eq!(read[2].after, None, "a delete keeps no bytes");
        let unchanged = read_for_commit("L1", &lease, &state, scanned.scan_id, &["src/main.py".into()]).unwrap();
        assert_eq!(unchanged[0].after, None, "a file that did not change: no bytes kept");
        assert_eq!(unchanged[0].lease.as_ref().unwrap().bytes.as_deref(), Some(base64(b"print('lease')\n").as_str()));
        for bad in ["../x", "", ".envrc"] {
            assert!(read_for_commit("L1", &lease, &state, scanned.scan_id, &[bad.into()]).is_err(), "{bad:?}");
        }
        assert!(read_for_commit("L1", &lease, &state, scanned.scan_id + 1, &paths).is_err());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn an_import_s_record_spares_the_next_fill_a_read() {
        let (root, lease, view) = scratch("import-record");
        let mut state = ViewState::default();
        let lease_dir = open_root(&lease).unwrap();
        let mut written = Vec::new();
        for path in ["which.txt", "src/main.py", "run.sh"] {
            let Ok((stat, file)) = hash_regular(&lease_dir, Path::new(path), true).unwrap() else { panic!() };
            written.push((path.to_owned(), stat, file));
        }
        settle();
        state.record_import(Path::new("L1"), written);
        let fill = fill("L1", &lease, &view, None, &mut state).unwrap();
        assert_eq!((fill.written, fill.hashed), (3, 3), "only the view's new files, none of the lease's: {fill:?}");
        state.record_import(Path::new("L1/inbox"), Vec::new());
        assert_eq!(state.leases.len(), 1);
        for n in 0..MAX_LEASE_RECORDS + 2 {
            state.record_import(Path::new(&format!("T{n}")), Vec::new());
        }
        assert_eq!(state.leases.len(), MAX_LEASE_RECORDS, "only the last leases' records are kept");
        fs::remove_dir_all(&root).ok();
    }
}
