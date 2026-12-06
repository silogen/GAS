// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Paths GAS never syncs, on either side: the helper's export refuses them,
//! and the runner's view neither fills nor clears them. Files that make host
//! tools execute code: everything in a `.git` directory but objects, refs,
//! logs, the index and HEAD-like files (so no hooks, config, `commondir` or
//! modules), a `.git` file (a `gitdir:` redirect), direnv, agent or editor
//! configs that start commands, the registry hop's virtual environments,
//! `node_modules` directories, and Python bytecode.

use std::{
    ffi::OsStr,
    path::{Component, Path},
};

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

/// Installed JavaScript packages: host `node`, `npm test` and editors run
/// their code (`.bin`, install output, `require` from the project), so what
/// the sandbox installed or changed there never reaches the host.
fn is_node_modules(part: &str) -> bool {
    part == "node_modules"
}

/// A Python bytecode file (`*.pyc`, `*.pyo`; refused in `__pycache__` too):
/// host Python runs an unchecked hash-based `.pyc` in place of the source
/// beside it, whatever the source says, and a lone `mod.pyc` where no
/// `mod.py` is.
fn is_bytecode_name(name: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(_, extension)| matches!(extension, "pyc" | "pyo"))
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
            || is_bytecode_name(name)
    }) {
        return true;
    }
    parts.iter().any(|part| {
        TOOL_CONFIG_DIRS.contains(&part.as_str())
            || is_virtual_env(part)
            || is_node_modules(part)
            || part == "__pycache__"
    })
        || parts
            .windows(2)
            .any(|pair| pair[0] == ".git" && !GIT_DATA.iter().any(|data| fold(data) == pair[1]))
}

/// A regular file named `.git` is a `gitdir:` redirect to a directory the
/// sandbox chose.
#[must_use]
pub fn is_refused_file(path: &Path) -> bool {
    path.file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| fold(name) == ".git")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The gateway's copy of this rule (stack/shared/refused_paths.js) is
    /// tested against the same vectors.
    #[test]
    fn the_paths_gas_never_syncs_are_the_gateway_s_the_shared_vectors() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!("../../../../shared/refused_paths.vectors.json")).unwrap();
        for (key, refused) in [("refused", true), ("allowed", false)] {
            let paths = vectors[key].as_array().unwrap();
            assert!(paths.len() > 10, "{key}");
            for path in paths {
                let path = path.as_str().unwrap();
                assert_eq!(is_refused_path(Path::new(path)), refused, "{path}");
            }
        }
    }
}
