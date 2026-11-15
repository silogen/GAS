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
//! directory is refused, so a link in the lease never redirects a write. A
//! file is written beside its place and renamed over it. One line per entry
//! on stdout, `GAS-APPLY {"path":P}` or `GAS-APPLY {"path":P,"error":E}`;
//! the exit code is 0 only if every entry was applied.
//!
//! Only path calls (`open`, `mkdir`, `rename`, `unlink`, `chmod`, `lstat`):
//! AXIS's seccomp allowlist refuses some of their `*at` forms.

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
    let mut failed = false;
    for (index, entry) in header.entries.iter().enumerate() {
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
        let outcome = apply(Path::new(""), entry, &bytes, index);
        failed |= outcome.is_err();
        let line = match outcome {
            Ok(()) => serde_json::json!({ "path": entry.path }),
            Err(error) => serde_json::json!({ "path": entry.path, "error": error }),
        };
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

/// Each parent of `path` below `base` a real directory, made where it is
/// missing.
fn parents(base: &Path, path: &Path) -> Result<(), String> {
    let mut current = PathBuf::new();
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    for part in parent.components() {
        current.push(part);
        let at = base.join(&current);
        match fs::symlink_metadata(&at) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return Err(format!("{} is not a directory", current.display())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&at).map_err(|error| format!("mkdir {}: {error}", current.display()))?;
            }
            Err(error) => return Err(format!("{}: {error}", current.display())),
        }
    }
    Ok(())
}

/// One entry, below `base` (the working directory when it is "").
fn apply(base: &Path, entry: &Entry, bytes: &[u8], index: usize) -> Result<(), String> {
    let relative = relative(&entry.path)?;
    parents(base, &relative)?;
    let path = base.join(&relative);
    let Some(_) = entry.size else {
        return match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => fs::remove_file(&path).map_err(|error| format!("unlink: {error}")),
            Ok(_) => Err("not a regular file".into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.to_string()),
        };
    };
    if fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir()) {
        return Err("a directory is there".into());
    }
    let temp = path.with_file_name(format!(".gas-apply-{}-{index}", std::process::id()));
    let written = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(&temp)
            .map_err(|error| format!("open: {error}"))?;
        file.write_all(bytes).map_err(|error| format!("write: {error}"))?;
        drop(file);
        fs::set_permissions(&temp, fs::Permissions::from_mode(if entry.executable { 0o755 } else { 0o644 }))
            .map_err(|error| format!("chmod: {error}"))?;
        fs::rename(&temp, &path).map_err(|error| format!("rename: {error}"))
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temp);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_relative_and_below() {
        assert_eq!(relative("src/a.py").unwrap(), Path::new("src/a.py"));
        for bad in ["", "/etc/passwd", "../x", "src/../../x", "."] {
            assert!(relative(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn it_writes_makes_parents_deletes_and_never_writes_through_a_link() {
        let root = std::env::temp_dir().join(format!("axis-apply-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("lease")).unwrap();
        fs::create_dir_all(root.join("outside")).unwrap();
        std::os::unix::fs::symlink(root.join("outside"), root.join("lease/linked")).unwrap();
        fs::write(root.join("lease/old.txt"), "old").unwrap();
        let lease = root.join("lease");
        let entry = |path: &str, size: Option<u64>, executable| Entry { path: path.into(), size, executable };
        assert_eq!(apply(&lease, &entry("src/new/a.py", Some(3), true), b"x=1", 0), Ok(()));
        assert_eq!(fs::read_to_string(lease.join("src/new/a.py")).unwrap(), "x=1");
        assert_eq!(fs::metadata(lease.join("src/new/a.py")).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(apply(&lease, &entry("old.txt", None, false), b"", 1), Ok(()));
        assert!(!lease.join("old.txt").exists());
        assert_eq!(apply(&lease, &entry("gone.txt", None, false), b"", 2), Ok(()), "deleting what is not there is done");
        assert!(apply(&lease, &entry("linked/x", Some(1), false), b"x", 3).unwrap_err().contains("not a directory"));
        assert!(!root.join("outside/x").exists(), "a link in the lease never redirects a write");
        assert!(apply(&lease, &entry("src", Some(1), false), b"x", 4).unwrap_err().contains("directory"));
        assert!(fs::read_dir(&lease).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().starts_with(".gas-apply")));
        fs::remove_dir_all(&root).ok();
    }
}
