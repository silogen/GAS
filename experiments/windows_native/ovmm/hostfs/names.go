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

// agentConfigDirs configure tools that run commands.
var agentConfigDirs = []string{".claude", ".cursor", ".codex", ".gemini", ".devcontainer"}

var refusedFiles = []string{".envrc", ".mcp.json", ".mise.toml"}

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
	if len(parts) > 0 && anyFold(refusedFiles, parts[len(parts)-1]) {
		return true
	}
	for i, part := range parts {
		if anyFold(agentConfigDirs, part) {
			return true
		}
		if i+1 < len(parts) {
			next := parts[i+1]
			if strings.EqualFold(part, ".git") && !anyFold(gitData, next) {
				return true
			}
			if strings.EqualFold(part, ".vscode") && (strings.EqualFold(next, "tasks.json") || strings.EqualFold(next, "launch.json")) {
				return true
			}
		}
	}
	return false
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
