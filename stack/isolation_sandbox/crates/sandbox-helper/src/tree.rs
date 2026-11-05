// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! `sandbox-helper tree pack|unpack`: the host side of `import` and
//! `sync_back`, for a caller that keeps its own tree while the helper runs
//! under another account and cannot open it. It runs as the caller, so the
//! kernel decides what it may read and write; the filtering and the
//! two-rename swap are the same code the helper uses.
//!
//! ```text
//! sandbox-helper tree pack <root> <path> [--max-bytes N]
//!     stdout: the tar of <root>/<path>; stderr: its ImportResult as JSON
//! sandbox-helper tree unpack <root> <path> [--keep NAME]... [--max-bytes N]
//!     stdin: the sandbox's tar of <path>; stdout: the ExportResult as JSON
//! ```
//!
//! On failure the exit code is 1 and stderr is a `ControlError` as JSON.

use std::{
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
};

use sandbox_protocol::{ControlError, ExportResult, ImportResult};

use crate::{
    export::{pack_tree, swap_in_archive},
    helper::{real_dir_below, sandbox_relative, validate_top_level},
    HelperError,
};

const DEFAULT_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// The tar of `root/path` (regular files and directories, links not followed).
pub fn pack(root: &Path, path: &str, limit: u64) -> Result<(Vec<u8>, ImportResult), HelperError> {
    let relative = sandbox_relative("import", path)?;
    pack_tree(&root.join(relative), limit)
}

/// Replaces `root/path`, a real directory, with the sandbox's `archive` of
/// it; `keep` entries directly below it stay as they are.
pub fn unpack(
    root: &Path,
    path: &str,
    keep: &[String],
    archive: &[u8],
) -> Result<ExportResult, HelperError> {
    let relative = sandbox_relative("sync_back", path)?;
    for name in keep {
        validate_top_level(name)?;
    }
    let target = real_dir_below(root, &relative)?;
    swap_in_archive(archive, &target, keep)
}

struct Args {
    command: String,
    root: String,
    path: String,
    keep: Vec<String>,
    max_bytes: u64,
}

fn parse(args: &[String]) -> Result<Args, HelperError> {
    let usage = || {
        HelperError::InvalidRequest(
            "usage: sandbox-helper tree pack|unpack <root> <path> [--keep NAME]... [--max-bytes N]"
                .into(),
        )
    };
    let [command, root, path, rest @ ..] = args else {
        return Err(usage());
    };
    if command != "pack" && command != "unpack" {
        return Err(usage());
    }
    let mut parsed = Args {
        command: command.clone(),
        root: root.clone(),
        path: path.clone(),
        keep: Vec::new(),
        max_bytes: DEFAULT_MAX_BYTES,
    };
    let mut rest = rest.iter();
    while let Some(flag) = rest.next() {
        let value = rest.next().ok_or_else(usage)?;
        match flag.as_str() {
            "--keep" if parsed.command == "unpack" => parsed.keep.push(value.clone()),
            "--max-bytes" => parsed.max_bytes = value.parse().map_err(|_| usage())?,
            _ => return Err(usage()),
        }
    }
    if !Path::new(&parsed.root).is_absolute() {
        return Err(HelperError::InvalidRequest(
            "tree root must be absolute".into(),
        ));
    }
    Ok(parsed)
}

fn json<T: serde::Serialize>(value: &T) -> Result<String, HelperError> {
    serde_json::to_string(value).map_err(|error| HelperError::Internal(error.to_string()))
}

fn run(args: &Args) -> Result<(), HelperError> {
    let root = Path::new(&args.root);
    if args.command == "pack" {
        let (archive, result) = pack(root, &args.path, args.max_bytes)?;
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(&archive)
            .and_then(|()| stdout.flush())
            .map_err(|error| HelperError::Internal(format!("write archive: {error}")))?;
        let summary = json(&result)?;
        let _ = writeln!(io::stderr(), "{summary}");
        return Ok(());
    }
    let mut archive = Vec::new();
    io::stdin()
        .lock()
        .take(args.max_bytes.saturating_add(1))
        .read_to_end(&mut archive)
        .map_err(|error| HelperError::InvalidRequest(format!("read archive: {error}")))?;
    if archive.len() as u64 > args.max_bytes {
        return Err(HelperError::Rejected(format!(
            "sync_back exceeds {} bytes",
            args.max_bytes
        )));
    }
    let result = unpack(root, &args.path, &args.keep, &archive)?;
    let summary = json(&result)?;
    let _ = writeln!(io::stdout(), "{summary}");
    Ok(())
}

/// `sandbox-helper tree ...`; `args` are the words after `tree`.
#[must_use]
pub fn main(args: &[String]) -> ExitCode {
    match parse(args).and_then(|args| run(&args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let error = ControlError {
                kind: error.kind(),
                message: error.to_string(),
            };
            let _ = writeln!(
                io::stderr(),
                "{}",
                serde_json::to_string(&error).unwrap_or_else(|_| error.message.clone())
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("helper-tree-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn pack_then_unpack_replaces_the_directory_and_keeps_the_host_inbox() {
        let src = scratch("src");
        fs::create_dir_all(src.join("L1/inbox")).unwrap();
        fs::write(src.join("L1/notes.txt"), "from the sandbox").unwrap();
        fs::write(src.join("L1/inbox/envelope"), "sandbox copy").unwrap();
        let (archive, packed) = pack(&src, "L1", DEFAULT_MAX_BYTES).unwrap();
        assert_eq!(packed.files, 2);

        let host = scratch("host");
        fs::create_dir_all(host.join("L1/inbox")).unwrap();
        fs::write(host.join("L1/old.txt"), "gone after the swap").unwrap();
        fs::write(host.join("L1/inbox/envelope"), "host copy").unwrap();
        let result = unpack(&host, "L1", &["inbox".to_owned()], &archive).unwrap();
        assert_eq!(result.path, host.join("L1").to_string_lossy());
        assert_eq!(
            fs::read_to_string(host.join("L1/notes.txt")).unwrap(),
            "from the sandbox"
        );
        assert_eq!(
            fs::read_to_string(host.join("L1/inbox/envelope")).unwrap(),
            "host copy"
        );
        assert!(!host.join("L1/old.txt").exists());
        fs::remove_dir_all(&src).ok();
        fs::remove_dir_all(&host).ok();
    }

    #[test]
    fn paths_and_keep_names_are_checked_as_the_helper_checks_them() {
        let root = scratch("checks");
        fs::create_dir_all(root.join("L1")).unwrap();
        std::os::unix::fs::symlink(root.join("L1"), root.join("L2")).unwrap();
        for bad in ["", "../x", "/etc", "L1/.git/hooks", "L1/.envrc"] {
            assert!(pack(&root, bad, DEFAULT_MAX_BYTES).is_err(), "pack {bad:?}");
            assert!(unpack(&root, bad, &[], &[]).is_err(), "unpack {bad:?}");
        }
        assert!(unpack(&root, "L2", &[], &[]).is_err(), "through a link");
        assert!(
            unpack(&root, "L1", &["a/b".to_owned()], &[]).is_err(),
            "keep below the top"
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn arguments() {
        let words = |s: &str| s.split(' ').map(str::to_owned).collect::<Vec<_>>();
        let args = parse(&words("unpack /state L1 --keep inbox --max-bytes 10")).unwrap();
        assert_eq!((args.keep, args.max_bytes), (vec!["inbox".to_owned()], 10));
        for bad in [
            "pack /state",
            "copy /state L1",
            "pack state L1",
            "pack /state L1 --keep inbox",
            "unpack /state L1 --keep",
        ] {
            assert!(parse(&words(bad)).is_err(), "{bad}");
        }
    }
}
