// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! GAS's skill set, copied into a private tree before it is packed. The copy
//! is hashed the way GAS's launcher pins the set (`GAS_SKILLS_DIGEST`), so the
//! drive holds the bytes that were hashed and nothing read later. Folders and
//! regular files only, within the launcher's limits: a link, a device or a set
//! past a limit is refused, never packed. The developer's set comes in the
//! create request instead ([`write_set`]) and is staged the same way.

use std::{
    fmt::Write as _,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

use sandbox_protocol::SkillSetSpec;
use sha2::{Digest, Sha256};

/// The launcher's limits: past them it refuses the set too.
pub const MAX_FILES: usize = 128;
pub const MAX_FILE_BYTES: u64 = 65_536;
pub const MAX_TOTAL_BYTES: u64 = 262_144;
pub const MAX_DEPTH: usize = 6;

/// Copies the set at `source` into `tree` and returns its digest: `sha256:`
/// over one line per folder (`d <path>`) and per file (`f <755|644> <sha256>
/// <path>`), each ending in a newline, depth first, the root as `.`. Names are
/// in UTF-16 order, as JavaScript sorts them. A file keeps only whether any
/// execute bit was set, as 0755 or 0644. The error names what was refused.
pub fn stage(source: &Path, tree: &Path) -> Result<String, String> {
    let root = fs::symlink_metadata(source).map_err(|_| "missing".to_owned())?;
    if root.file_type().is_symlink() {
        return Err("symlink: .".into());
    }
    if !root.is_dir() {
        return Err("not_a_directory".into());
    }
    make_dir(tree)?;
    let mut walk = Walk {
        lines: vec!["d .".into()],
        files: 0,
        total: 0,
    };
    walk.dir(source, tree, ".", 0)?;
    let mut text = walk.lines.join("\n");
    text.push('\n');
    Ok(format!("sha256:{}", hex(&Sha256::digest(text.as_bytes()))))
}

struct Walk {
    lines: Vec<String>,
    files: usize,
    total: u64,
}

impl Walk {
    fn dir(&mut self, from: &Path, to: &Path, rel: &str, depth: usize) -> Result<(), String> {
        let mut names = Vec::new();
        for entry in fs::read_dir(from).map_err(|_| format!("unreadable: {rel}"))? {
            let name = entry.map_err(|_| format!("unreadable: {rel}"))?.file_name();
            names.push(
                name.into_string().map_err(|name| {
                    format!("bad_name: {:?}", join(rel, &name.to_string_lossy()))
                })?,
            );
        }
        names.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
        for name in names {
            let path = join(rel, &name);
            if name.chars().any(|c| c <= '\u{1f}' || c == '\\') {
                return Err(format!("bad_name: {path:?}"));
            }
            let (from, to) = (from.join(&name), to.join(&name));
            let kind = fs::symlink_metadata(&from)
                .map_err(|_| format!("unreadable: {path}"))?
                .file_type();
            if kind.is_symlink() {
                return Err(format!("symlink: {path}"));
            }
            if kind.is_dir() {
                if depth + 1 > MAX_DEPTH {
                    return Err(format!("too_deep: {path}"));
                }
                self.lines.push(format!("d {path}"));
                make_dir(&to)?;
                self.dir(&from, &to, &path, depth + 1)?;
                continue;
            }
            if !kind.is_file() {
                return Err(format!("not_a_file: {path}"));
            }
            self.files += 1;
            if self.files > MAX_FILES {
                return Err("too_many_files".into());
            }
            self.file(&from, &to, &path)?;
        }
        Ok(())
    }

    /// Reads one file through `O_NOFOLLOW`, judges what it read, and writes
    /// those bytes to the copy.
    fn file(&mut self, from: &Path, to: &Path, path: &str) -> Result<(), String> {
        let unreadable = |_| format!("unreadable: {path}");
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(from)
            .map_err(unreadable)?;
        let meta = file.metadata().map_err(unreadable)?;
        if !meta.is_file() {
            return Err(format!("not_a_file: {path}"));
        }
        let mut bytes = Vec::new();
        file.take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(unreadable)?;
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if size > MAX_FILE_BYTES {
            return Err(format!("too_large: {path}"));
        }
        self.total += size;
        if self.total > MAX_TOTAL_BYTES {
            return Err("too_large".into());
        }
        let executable = (meta.permissions().mode() & 0o111) != 0;
        let mode = if executable { 0o755 } else { 0o644 };
        self.lines.push(format!(
            "f {} {} {path}",
            if executable { 755 } else { 644 },
            hex(&Sha256::digest(&bytes))
        ));
        let mut copy = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(to)
            .map_err(|error| format!("copy {path}: {error}"))?;
        copy.write_all(&bytes)
            .map_err(|error| format!("copy {path}: {error}"))?;
        set_mode(&copy, mode, path)
    }
}

/// The folder of the skills drive that holds the developer's set (GAS's
/// launcher's `DEVELOPER_DIR`).
pub const DEVELOPER_DIR: &str = ".developer";

/// Writes a set sent in a request into `root`, a folder this creates, so
/// [`stage`] can then copy and hash it like a set on disk. Every entry's
/// parent must come before it; a path that leaves the set, a name `stage`
/// would refuse, a file with no text or a folder with text is refused.
pub fn write_set(set: &SkillSetSpec, root: &Path) -> Result<(), String> {
    make_dir(root)?;
    for entry in &set.entries {
        let path = entry.path.as_str();
        let parts: Vec<&str> = path.split('/').collect();
        if path.is_empty()
            || parts.len() > MAX_DEPTH + 1
            || parts.iter().any(|p| {
                p.is_empty()
                    || *p == "."
                    || *p == ".."
                    || p.chars().any(|c| c <= '\u{1f}' || c == '\\')
            })
        {
            return Err(format!("bad_name: {path:?}"));
        }
        let to = root.join(path);
        if !to.parent().is_some_and(Path::is_dir) {
            return Err(format!("no_parent: {path}"));
        }
        match (entry.dir, &entry.text) {
            (true, None) => make_dir(&to)?,
            (false, Some(text)) => {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&to)
                    .map_err(|error| format!("copy {path}: {error}"))?;
                file.write_all(text.as_bytes())
                    .map_err(|error| format!("copy {path}: {error}"))?;
                set_mode(&file, if entry.executable { 0o755 } else { 0o644 }, path)?;
            }
            _ => return Err(format!("bad_entry: {path}")),
        }
    }
    Ok(())
}

/// A folder of the copy, 0755 whatever the umask: the guest's tool uid reads it.
pub fn make_dir(path: &Path) -> Result<(), String> {
    let what = |error| format!("copy {}: {error}", path.display());
    DirBuilder::new().mode(0o755).create(path).map_err(what)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).map_err(what)
}

fn set_mode(file: &File, mode: u32, path: &str) -> Result<(), String> {
    file.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|error| format!("copy {path}: {error}"))
}

fn join(rel: &str, name: &str) -> String {
    if rel == "." {
        name.to_owned()
    } else {
        format!("{rel}/{name}")
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

#[cfg(test)]
#[allow(clippy::pedantic)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sbx-skills-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("set")).unwrap();
        dir
    }

    fn put(root: &Path, path: &str, text: &str, mode: u32) {
        let file = root.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, text).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn mode_of(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    /// The same set and digest as GAS's launcher computes for it
    /// (`readSkillTree` and `treeDigest` in `stack/shared/skills.js`): names
    /// that JavaScript sorts by UTF-16, where U+1F600 comes before U+FF71.
    #[test]
    fn digest_is_the_launchers() {
        let dir = scratch("vector");
        let set = dir.join("set");
        put(&set, "B.txt", "B\n", 0o600);
        put(
            &set,
            "a-b/SKILL.md",
            "---\nname: a-b\ndescription: Dashes sort before dots.\n---\n",
            0o644,
        );
        put(&set, "a.txt", "a\n", 0o644);
        put(&set, "a_b/scripts/run.sh", "#!/bin/sh\necho run\n", 0o700);
        put(&set, "\u{e9}.txt", "e\n", 0o644);
        put(&set, "\u{ff71}.txt", "half-width katakana\n", 0o644);
        put(&set, "\u{1f600}.txt", "emoji\n", 0o444);
        let digest = stage(&set, &dir.join("tree")).unwrap();
        assert_eq!(
            digest,
            "sha256:a73574a92f526177a56891c1a5848b465049a66cd47f0a769c2e0cd011ae9ddf"
        );
        assert_eq!(
            fs::read_to_string(dir.join("tree/a_b/scripts/run.sh")).unwrap(),
            "#!/bin/sh\necho run\n"
        );
        assert_eq!(mode_of(&dir.join("tree/a_b/scripts/run.sh")), 0o755);
        assert_eq!(
            mode_of(&dir.join("tree/B.txt")),
            0o644,
            "the guest's tool uid reads it"
        );
        assert_eq!(mode_of(&dir.join("tree/a_b")), 0o755);
        assert_eq!(mode_of(&dir.join("tree")), 0o755);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_empty_set_hashes_its_root_alone() {
        let dir = scratch("empty");
        let digest = stage(&dir.join("set"), &dir.join("tree")).unwrap();
        assert_eq!(digest, format!("sha256:{}", hex(&Sha256::digest(b"d .\n"))));
        let _ = fs::remove_dir_all(&dir);
    }

    fn refused(name: &str, plant: impl Fn(&Path), want: &str) {
        let dir = scratch(name);
        let set = dir.join("set");
        put(&set, "a/SKILL.md", "ok\n", 0o644);
        plant(&set);
        let err = stage(&set, &dir.join("tree")).unwrap_err();
        assert!(err.contains(want), "{name}: {err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_link_a_device_or_a_bad_name_refuses_the_set() {
        use std::os::unix::fs::symlink;
        refused(
            "link",
            |set| symlink("/etc/passwd", set.join("a/passwd")).unwrap(),
            "symlink: a/passwd",
        );
        refused(
            "dirlink",
            |set| symlink("/etc", set.join("a/etc")).unwrap(),
            "symlink: a/etc",
        );
        refused(
            "fifo",
            |set| {
                let made = std::process::Command::new("mkfifo")
                    .arg(set.join("a/pipe"))
                    .status()
                    .unwrap();
                assert!(made.success());
            },
            "not_a_file: a/pipe",
        );
        refused("newline", |set| put(set, "a/x\ny", "x", 0o644), "bad_name");
        refused(
            "backslash",
            |set| put(set, "a/x\\y", "x", 0o644),
            "bad_name",
        );
    }

    #[test]
    fn a_set_past_a_limit_is_refused() {
        let dir = scratch("big-file");
        put(
            &dir.join("set"),
            "a/big",
            &"x".repeat(MAX_FILE_BYTES as usize + 1),
            0o644,
        );
        assert_eq!(
            stage(&dir.join("set"), &dir.join("tree")).unwrap_err(),
            "too_large: a/big"
        );
        let _ = fs::remove_dir_all(&dir);

        let dir = scratch("total");
        for i in 0..5 {
            put(
                &dir.join("set"),
                &format!("a/f{i}"),
                &"x".repeat(60_000),
                0o644,
            );
        }
        assert_eq!(
            stage(&dir.join("set"), &dir.join("tree")).unwrap_err(),
            "too_large"
        );
        let _ = fs::remove_dir_all(&dir);

        let dir = scratch("many");
        for i in 0..=MAX_FILES {
            put(&dir.join("set"), &format!("a/f{i:03}"), "x", 0o644);
        }
        assert_eq!(
            stage(&dir.join("set"), &dir.join("tree")).unwrap_err(),
            "too_many_files"
        );
        let _ = fs::remove_dir_all(&dir);

        let dir = scratch("deep");
        put(&dir.join("set"), "1/2/3/4/5/6/f", "x", 0o644);
        assert!(
            stage(&dir.join("set"), &dir.join("tree")).is_ok(),
            "six folders deep is within the limit"
        );
        let dir2 = scratch("deeper");
        put(&dir2.join("set"), "1/2/3/4/5/6/7/f", "x", 0o644);
        assert_eq!(
            stage(&dir2.join("set"), &dir2.join("tree")).unwrap_err(),
            "too_deep: 1/2/3/4/5/6/7"
        );
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    fn entry(path: &str, dir: bool, executable: bool, text: Option<&str>) -> sandbox_protocol::SkillSetEntry {
        sandbox_protocol::SkillSetEntry {
            path: path.into(),
            dir,
            executable,
            text: text.map(Into::into),
        }
    }

    /// A set sent in a request stages to the digest the same files on disk
    /// stage to, which is the digest GAS's launcher computes for them.
    #[test]
    fn a_set_sent_in_a_request_stages_like_the_same_files_on_disk() {
        let dir = scratch("written");
        let set = SkillSetSpec {
            digest: String::new(),
            entries: vec![
                entry("lint", true, false, None),
                entry("lint/SKILL.md", false, false, Some("---\nname: lint\ndescription: Lint it.\n---\n")),
                entry("lint/scripts", true, false, None),
                entry("lint/scripts/run.sh", false, true, Some("#!/bin/sh\necho lint\n")),
            ],
        };
        write_set(&set, &dir.join("sent")).unwrap();
        let sent = stage(&dir.join("sent"), &dir.join("tree-sent")).unwrap();
        let disk = dir.join("set");
        put(&disk, "lint/SKILL.md", "---\nname: lint\ndescription: Lint it.\n---\n", 0o644);
        put(&disk, "lint/scripts/run.sh", "#!/bin/sh\necho lint\n", 0o700);
        assert_eq!(sent, stage(&disk, &dir.join("tree-disk")).unwrap());
        assert_eq!(
            sent,
            "sha256:4bc5f19f76f933eedcaf64aa852fc0cdd36c76006dacfc9162d996f11b86386a",
            "the launcher's digest of this set (shared/developer_skills.test.js)"
        );
        assert_eq!(mode_of(&dir.join("tree-sent/lint/scripts/run.sh")), 0o755);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_set_sent_in_a_request_stays_in_its_folder() {
        for (name, entries, want) in [
            ("dotdot", vec![entry("../x", false, false, Some("x"))], "bad_name"),
            ("abs", vec![entry("/etc/x", false, false, Some("x"))], "bad_name"),
            ("dot", vec![entry("a/./b", false, false, Some("x"))], "bad_name"),
            ("nl", vec![entry("a\nb", false, false, Some("x"))], "bad_name"),
            ("orphan", vec![entry("a/b", false, false, Some("x"))], "no_parent: a/b"),
            ("no-text", vec![entry("a", false, false, None)], "bad_entry: a"),
            ("dir-text", vec![entry("a", true, false, Some("x"))], "bad_entry: a"),
            (
                "twice",
                vec![entry("a", false, false, Some("x")), entry("a", false, false, Some("y"))],
                "copy a",
            ),
        ] {
            let dir = scratch(name);
            let set = SkillSetSpec { digest: String::new(), entries };
            let err = write_set(&set, &dir.join("sent")).unwrap_err();
            assert!(err.contains(want), "{name}: {err}");
            assert!(!dir.join("x").exists() && !Path::new("/etc/x").exists());
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn the_source_must_be_a_real_folder() {
        let dir = scratch("root");
        assert_eq!(
            stage(&dir.join("nothing"), &dir.join("tree")).unwrap_err(),
            "missing"
        );
        put(&dir, "file", "x", 0o644);
        assert_eq!(
            stage(&dir.join("file"), &dir.join("tree")).unwrap_err(),
            "not_a_directory"
        );
        std::os::unix::fs::symlink(dir.join("set"), dir.join("link")).unwrap();
        assert_eq!(
            stage(&dir.join("link"), &dir.join("tree")).unwrap_err(),
            "symlink: ."
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
