// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Package hostfs moves workspace trees between the host and the guest: it
// packs a host directory for import and extracts an untrusted guest export
// back onto the host, with the refusal rules of sandbox-helper's export.rs.
//
// A Windows host needs more than a port of those rules. NTFS compares names
// without case, so ".GIT/hooks" is ".git/hooks"; it resolves 8.3 short names
// ("GIT~1"), alternate data streams ("a:b") and device names ("NUL", "con.txt").
// Every name from the guest is checked against all of these on every host OS,
// so the rules cannot drift between platforms.
package hostfs

import (
	"regexp"
	"strings"
)

// gitData are the entries of a .git directory git only reads as data.
var gitData = []string{"HEAD", "ORIG_HEAD", "FETCH_HEAD", "MERGE_HEAD", "COMMIT_EDITMSG",
	"description", "index", "packed-refs", "objects", "refs", "logs"}

// toolConfigDirs configure tools that run commands: agents, dev containers,
// and editors (a .vscode/settings.json can name an interpreter or a terminal
// profile, .idea/watcherTasks.xml runs a program when a file changes).
var toolConfigDirs = []string{".claude", ".cursor", ".codex", ".gemini", ".devcontainer", ".vscode", ".idea"}

var refusedFiles = []string{".envrc", ".mcp.json", ".mise.toml"}

// refusedSuffixes are files that carry editor tasks and run configurations of
// their own, at any depth.
var refusedSuffixes = []string{".code-workspace", ".run.xml"}

var (
	shortName = regexp.MustCompile(`~[0-9]`)
	device    = regexp.MustCompile(`(?i)^(con|prn|aux|nul|conin\$|conout\$|clock\$|(com|lpt)[0-9¹²³])(\..*)?$`)
)

// SplitRelative splits a guest path into normal components. It reports false
// for absolute paths, "..", and any component Windows would not store as the
// plain name it reads as.
func SplitRelative(p string) ([]string, bool) {
	if strings.HasPrefix(p, "/") || strings.ContainsRune(p, '\\') {
		return nil, false
	}
	var parts []string
	for _, part := range strings.Split(p, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			return nil, false
		}
		if !PortableName(part) {
			return nil, false
		}
		parts = append(parts, part)
	}
	return parts, true
}

// PortableName reports whether name means the same file on Linux and on NTFS.
func PortableName(name string) bool {
	if name == "" || strings.ContainsAny(name, `<>:"|?*\/`) || strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return false
	}
	for _, c := range name {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return !shortName.MatchString(name) && !device.MatchString(name)
}

// Refused mirrors export.rs is_refused_path, comparing names without case.
func Refused(parts []string) bool {
	if len(parts) > 0 {
		last := fold(parts[len(parts)-1])
		if anyFold(refusedFiles, last) {
			return true
		}
		for _, s := range refusedSuffixes {
			if strings.HasSuffix(last, s) {
				return true
			}
		}
	}
	for i, part := range parts {
		if anyFold(toolConfigDirs, part) || virtualEnv(part) {
			return true
		}
		if i+1 < len(parts) && strings.EqualFold(part, ".git") && !anyFold(gitData, parts[i+1]) {
			return true
		}
	}
	return false
}

// virtualEnv mirrors export.rs is_virtual_env: the registry hop installs into
// .venv or .venv-<name>, and its packages' code stays in the sandbox: on the
// host, an editor that picks up the environment would run its .pth files.
func virtualEnv(part string) bool {
	p := fold(part)
	return p == ".venv" || strings.HasPrefix(p, ".venv-")
}

// fold mirrors export.rs fold: upper- then lowercasing also folds a Kelvin
// sign to k and a long s to s, as a casefolded directory opens them.
func fold(name string) string {
	return strings.ToLower(strings.ToUpper(name))
}

// refusedFile mirrors export.rs is_refused_file: a regular file named .git
// is a gitdir redirect.
func refusedFile(parts []string) bool {
	return len(parts) > 0 && strings.EqualFold(parts[len(parts)-1], ".git")
}

func anyFold(set []string, name string) bool {
	for _, s := range set {
		if strings.EqualFold(s, name) {
			return true
		}
	}
	return false
}
