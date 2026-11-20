// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! `axis-channel apply`: writes a commit's files into the lease it runs in,
//! as the tool user under the lease's AXIS policy (the runner's apply step).
//! The runner has already checked each file against what the lease held.
//!
//! Stdin is one JSON line, `{"entries":[{"path":P,"size":N|null,
//! "executable":B}]}`, then each written file's `size` bytes in order; a
//! `null` size deletes the file. Paths are relative to the working
//! directory. A parent that is missing is made; one that is not a real
//! directory is refused, so a link in the lease never redirects a write.
//!
//! All or nothing: every entry is checked, then every file written beside
//! its place, then each put in place with what it replaces kept aside until
//! all are. A refused step undoes the ones before it. One line per entry on
//! stdout, `GAS-APPLY {"path":P}`, or with `"error":E` when the commit was
//! not applied; `"landed":true` marks an entry that could not be undone, so
//! the lease holds it although the commit failed. The exit code is 0 only if
//! every entry was applied.
//!
//! Only path calls (`open`, `mkdir`, `rmdir`, `rename`, `unlink`, `chmod`,
//! `lstat`): AXIS's seccomp allowlist refuses some of their `*at` forms.

use std::{
    fs,
    io::{self, BufRead, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    path: String,
    size: Option<u64>,
    #[serde(default)]
    executable: bool,
}

/// What became of one entry.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Outcome {
    Applied,
    NotApplied(String),
    /// In the lease although the commit failed: undoing it was refused.
    Landed(String),
}

pub fn main() -> i32 {
    let mut input = io::stdin().lock();
    let mut line = String::new();
    let header: Header = match input.read_line(&mut line).map_err(|e| e.to_string()).and_then(|_| serde_json::from_str(&line).map_err(|e| e.to_string())) {
        Ok(header) => header,
        Err(error) => {
            eprintln!("apply: bad header: {error}");
            return 2;
        }
    };
    let mut files = Vec::with_capacity(header.entries.len());
    for entry in &header.entries {
        let mut bytes = Vec::new();
        if let Some(size) = entry.size {
            if let Err(error) = (&mut input).take(size).read_to_end(&mut bytes) {
                eprintln!("apply: input: {error}");
                return 2;
            }
            if bytes.len() as u64 != size {
                eprintln!("apply: input ended early");
                return 2;
            }
        }
        files.push(bytes);
    }
    let outcomes = apply_all(Path::new(""), &header.entries, &files);
    let mut failed = false;
    for (entry, outcome) in header.entries.iter().zip(&outcomes) {
        let line = match outcome {
            Outcome::Applied => serde_json::json!({ "path": entry.path }),
            Outcome::NotApplied(error) => serde_json::json!({ "path": entry.path, "error": error }),
            Outcome::Landed(error) => serde_json::json!({ "path": entry.path, "error": error, "landed": true }),
        };
        failed |= *outcome != Outcome::Applied;
        println!("GAS-APPLY {line}");
    }
    let _ = io::stdout().flush();
    i32::from(failed)
}

fn relative(path: &str) -> Result<PathBuf, String> {
    let path = Path::new(path);
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => out.push(part),
            _ => return Err("not a relative path".into()),
        }
    }
    if out.as_os_str().is_empty() {
        return Err("empty path".into());
    }
    Ok(out)
}

/// The parents of `path` below `base` that are missing, outermost first;
/// an error when one that is there is not a real directory.
fn missing_parents(base: &Path, path: &Path) -> Result<Vec<PathBuf>, String> {
    let mut current = PathBuf::new();
    let mut missing = Vec::new();
    let Some(parent) = path.parent() else {
        return Ok(missing);
    };
    for part in parent.components() {
        current.push(part);
        if !missing.is_empty() {
            missing.push(current.clone());
            continue;
        }
        match fs::symlink_metadata(base.join(&current)) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return Err(format!("{} is not a directory", current.display())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => missing.push(current.clone()),
            Err(error) => return Err(format!("{}: {error}", current.display())),
        }
    }
    Ok(missing)
}

/// One entry, checked: where it goes, what is there now, and the parents to make.
struct Checked {
    path: PathBuf,
    exists: bool,
    parents: Vec<PathBuf>,
}

/// Nothing is written: every entry's path below `base` and what is there.
fn check(base: &Path, entry: &Entry) -> Result<Checked, String> {
    let relative = relative(&entry.path)?;
    let parents = missing_parents(base, &relative)?;
    let path = base.join(&relative);
    let exists = match fs::symlink_metadata(&path) {
        Ok(meta) if entry.size.is_none() && !meta.is_file() => return Err("not a regular file".into()),
        Ok(meta) if meta.is_dir() => return Err("a directory is there".into()),
        Ok(_) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.to_string()),
    };
    Ok(Checked { path, exists, parents })
}

fn beside(path: &Path, what: &str, index: usize) -> PathBuf {
    path.with_file_name(format!(".gas-apply-{what}-{}-{index}", std::process::id()))
}

/// The entries below `base` (the working directory when it is ""), all or
/// nothing; `files[i]` is entry i's bytes.
fn apply_all(base: &Path, entries: &[Entry], files: &[Vec<u8>]) -> Vec<Outcome> {
    let not_applied = |errors: &[Option<String>]| -> Vec<Outcome> {
        let first = errors.iter().zip(entries).find_map(|(e, entry)| e.as_ref().map(|_| entry.path.clone())).unwrap_or_default();
        errors
            .iter()
            .map(|e| Outcome::NotApplied(e.clone().unwrap_or_else(|| format!("not applied: {first} was refused"))))
            .collect()
    };

    let checked: Vec<Result<Checked, String>> = entries.iter().map(|entry| check(base, entry)).collect();
    if checked.iter().any(Result::is_err) {
        return not_applied(&checked.iter().map(|c| c.as_ref().err().cloned()).collect::<Vec<_>>());
    }
    let checked: Vec<Checked> = checked.into_iter().map(Result::unwrap).collect();

    let mut made: Vec<PathBuf> = Vec::new();
    let mut staged: Vec<Option<PathBuf>> = vec![None; entries.len()];
    let unstage = |made: &[PathBuf], staged: &[Option<PathBuf>]| {
        for temp in staged.iter().flatten() {
            let _ = fs::remove_file(temp);
        }
        for dir in made.iter().rev() {
            let _ = fs::remove_dir(base.join(dir));
        }
    };
    for (index, (entry, c)) in entries.iter().zip(&checked).enumerate() {
        let fail = |error: String| {
            let mut errors = vec![None; entries.len()];
            errors[index] = Some(error);
            errors
        };
        for dir in &c.parents {
            if made.contains(dir) {
                continue;
            }
            match fs::create_dir(base.join(dir)) {
                Ok(()) => made.push(dir.clone()),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists && fs::symlink_metadata(base.join(dir)).is_ok_and(|m| m.is_dir()) => {}
                Err(error) => {
                    unstage(&made, &staged);
                    return not_applied(&fail(format!("mkdir {}: {error}", dir.display())));
                }
            }
        }
        if entry.size.is_none() {
            continue;
        }
        let temp = beside(&c.path, "new", index);
        let written = (|| {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW)
                .mode(0o600)
                .open(&temp)
                .map_err(|error| format!("open: {error}"))?;
            file.write_all(&files[index]).map_err(|error| format!("write: {error}"))?;
            drop(file);
            fs::set_permissions(&temp, fs::Permissions::from_mode(if entry.executable { 0o755 } else { 0o644 }))
                .map_err(|error| format!("chmod: {error}"))
        })();
        staged[index] = Some(temp);
        if let Err(error) = written {
            unstage(&made, &staged);
            return not_applied(&fail(error));
        }
    }

    // Each in place, what it replaces kept aside; a refusal puts back every
    // one before it.
    let mut aside: Vec<Option<PathBuf>> = vec![None; entries.len()];
    let mut placed = vec![false; entries.len()];
    for (index, c) in checked.iter().enumerate() {
        let step = (|| {
            if c.exists {
                let old = beside(&c.path, "old", index);
                fs::rename(&c.path, &old).map_err(|error| format!("rename aside: {error}"))?;
                aside[index] = Some(old);
            }
            if let Some(temp) = &staged[index] {
                fs::rename(temp, &c.path).map_err(|error| format!("rename: {error}"))?;
            }
            Ok::<(), String>(())
        })();
        if let Err(error) = step {
            let mut outcomes: Vec<Outcome> = Vec::with_capacity(entries.len());
            for (i, c) in checked.iter().enumerate() {
                let undone = if i < index || (i == index && aside[i].is_some()) {
                    undo(c, placed[i] || i < index, staged[i].is_some(), aside[i].as_deref())
                } else {
                    Ok(())
                };
                outcomes.push(match undone {
                    Err(why) => Outcome::Landed(format!("{}; undoing it: {why}", if i == index { error.clone() } else { format!("not applied: {} was refused", entries[index].path) })),
                    Ok(()) if i == index => Outcome::NotApplied(error.clone()),
                    Ok(()) => Outcome::NotApplied(format!("not applied: {} was refused", entries[index].path)),
                });
            }
            unstage(&made, &staged);
            return outcomes;
        }
        placed[index] = true;
    }
    for old in aside.iter().flatten() {
        let _ = fs::remove_file(old);
    }
    vec![Outcome::Applied; entries.len()]
}

/// Puts back what `c`'s place held before: the new file out (when it was put
/// in) and the old one back from aside.
fn undo(c: &Checked, put_in: bool, wrote: bool, old: Option<&Path>) -> Result<(), String> {
    if put_in && wrote {
        fs::remove_file(&c.path).map_err(|error| format!("unlink: {error}"))?;
    }
    if let Some(old) = old {
        fs::rename(old, &c.path).map_err(|error| format!("rename back: {error}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, size: Option<u64>, executable: bool) -> Entry {
        Entry { path: path.into(), size, executable }
    }

    fn scratch(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("axis-apply-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("lease")).unwrap();
        root
    }

    fn leftovers(dir: &Path) -> bool {
        fs::read_dir(dir).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with(".gas-apply"))
    }

    #[test]
    fn a_path_is_relative_and_below() {
        assert_eq!(relative("src/a.py").unwrap(), Path::new("src/a.py"));
        for bad in ["", "/etc/passwd", "../x", "src/../../x", "."] {
            assert!(relative(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn it_writes_makes_parents_deletes_and_never_writes_through_a_link() {
        let root = scratch("ok");
        fs::create_dir_all(root.join("outside")).unwrap();
        std::os::unix::fs::symlink(root.join("outside"), root.join("lease/linked")).unwrap();
        fs::write(root.join("lease/old.txt"), "old").unwrap();
        fs::write(root.join("lease/keep.txt"), "before").unwrap();
        let lease = root.join("lease");
        let applied = apply_all(
            &lease,
            &[entry("src/new/a.py", Some(3), true), entry("old.txt", None, false), entry("gone.txt", None, false), entry("keep.txt", Some(5), false)],
            &[b"x=1".to_vec(), vec![], vec![], b"after".to_vec()],
        );
        assert_eq!(applied, vec![Outcome::Applied; 4], "deleting what is not there is done");
        assert_eq!(fs::read_to_string(lease.join("src/new/a.py")).unwrap(), "x=1");
        assert_eq!(fs::metadata(lease.join("src/new/a.py")).unwrap().permissions().mode() & 0o777, 0o755);
        assert!(!lease.join("old.txt").exists());
        assert_eq!(fs::read_to_string(lease.join("keep.txt")).unwrap(), "after");
        assert!(!leftovers(&lease), "nothing kept aside stays");

        let linked = apply_all(&lease, &[entry("linked/x", Some(1), false)], &[b"x".to_vec()]);
        assert!(matches!(&linked[0], Outcome::NotApplied(e) if e.contains("not a directory")));
        assert!(!root.join("outside/x").exists(), "a link in the lease never redirects a write");
        let dir = apply_all(&lease, &[entry("src", Some(1), false)], &[b"x".to_vec()]);
        assert!(matches!(&dir[0], Outcome::NotApplied(e) if e.contains("directory")));
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn one_refused_entry_applies_none() {
        let root = scratch("none");
        let lease = root.join("lease");
        fs::write(lease.join("a.txt"), "a0").unwrap();
        fs::create_dir(lease.join("busy")).unwrap();
        let entries = [entry("a.txt", Some(2), false), entry("new/deep/b.txt", Some(2), false), entry("busy", None, false)];
        let out = apply_all(&lease, &entries, &[b"a1".to_vec(), b"b1".to_vec(), vec![]]);
        assert!(matches!(&out[2], Outcome::NotApplied(e) if e.contains("not a regular file")), "{out:?}");
        assert!(matches!(&out[0], Outcome::NotApplied(e) if e.contains("busy was refused")), "{out:?}");
        assert_eq!(fs::read_to_string(lease.join("a.txt")).unwrap(), "a0", "the entry before it is not applied");
        assert!(!lease.join("new").exists(), "no parent is made for a commit that is refused");
        assert!(!leftovers(&lease));
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_refusal_while_staging_undoes_the_files_and_parents_before_it() {
        let root = scratch("stage");
        let lease = root.join("lease");
        fs::write(lease.join("a.txt"), "a0").unwrap();
        fs::create_dir(lease.join("locked")).unwrap();
        fs::set_permissions(lease.join("locked"), fs::Permissions::from_mode(0o555)).unwrap();
        if fs::write(lease.join("locked/probe"), "").is_ok() {
            // Root ignores the mode: nothing here would be refused.
            fs::set_permissions(lease.join("locked"), fs::Permissions::from_mode(0o755)).unwrap();
            fs::remove_dir_all(&root).ok();
            return;
        }
        let entries = [entry("a.txt", Some(2), false), entry("fresh/b.txt", Some(2), false), entry("locked/c.txt", Some(2), false)];
        let out = apply_all(&lease, &entries, &[b"a1".to_vec(), b"b1".to_vec(), b"c1".to_vec()]);
        assert!(matches!(&out[2], Outcome::NotApplied(e) if e.starts_with("open")), "{out:?}");
        assert!(out.iter().all(|o| matches!(o, Outcome::NotApplied(_))));
        assert_eq!(fs::read_to_string(lease.join("a.txt")).unwrap(), "a0");
        assert!(!lease.join("fresh").exists(), "the parent it made is gone again");
        assert!(!leftovers(&lease));
        fs::set_permissions(lease.join("locked"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_dir_all(&root).ok();
    }
}
