// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package hostfs

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type entry struct {
	name, body string
	typ        byte
}

func archive(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o644, Size: int64(len(e.body))}
		if typ != tar.TypeReg {
			h.Size = 0
			h.Linkname = e.body
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	return buf.Bytes()
}

func TestNamesWindowsWouldReinterpret(t *testing.T) {
	for _, bad := range []string{"../x", "/etc/passwd", `a\b`, "a/../../b", "f:stream", "C:/x",
		"NUL", "con.txt", "Com1", "lpt¹", "CONOUT$", "GIT~1/hooks/x", "trail.", "trail ", "a\x01b"} {
		if _, ok := SplitRelative(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, good := range []string{"a/b.txt", "./x", "nul.d/../", "console.log", "con-fig", "a b", "~/"} {
		_, ok := SplitRelative(good)
		if want := !strings.Contains(good, ".."); ok != want {
			t.Errorf("%q: ok=%v", good, ok)
		}
	}
}

// The lists of export.rs refuses_hooks_config_envrc_and_agent_configs, so the
// two helpers refuse the same names.
func TestRefusalMatchesExportRs(t *testing.T) {
	for _, p := range []string{".git/hooks/pre-commit", "sub/.git/config", ".envrc", "a/.git/info/attributes",
		".git/commondir", ".git/modules/sub/config", ".git/config.worktree", ".git/worktrees/w/gitdir",
		".cursor/mcp.json", "pkg/.codex/config.toml", ".gemini/settings.json",
		".vscode/tasks.json", ".vscode/settings.json", ".vscode/mcp.json", "pkg/.vscode/c_cpp_properties.json",
		".idea/workspace.xml", ".idea/watcherTasks.xml", "svc/.idea/runConfigurations/App.xml",
		".run/App.run.xml", "svc/App.run.xml", "proj.code-workspace", "a/b.code-workspace",
		".claude", ".claude/settings.json", "pkg/.claude/settings.local.json", ".mcp.json", "pkg/.mcp.json",
		".devcontainer/devcontainer.json", "svc/.devcontainer/Dockerfile", ".mise.toml",
		".venv", ".venv/lib/python3.12/site-packages/hook.pth", "pkg/.venv/bin/activate", ".venv-py312/pyvenv.cfg",
		".VENV/pyvenv.cfg", ".VSCODE/settings.json", "pkg/.VSCode/tasks.json", ".v\u017fcode/settings.json",
		".Idea/watcherTasks.xml", "Proj.Code-Workspace", "proj.code-wor\u212aspace", "svc/App.RUN.XML",
		".GIT/config", ".Git/hooks/pre-commit", ".CLAUDE/settings.json", ".DevContainer/devcontainer.json",
		".EnvRC", ".MCP.JSON", ".Mise.Toml", "x/.Claude/settings.json", "sub/.ENVRC"} {
		parts, _ := SplitRelative(p)
		if !Refused(parts) {
			t.Errorf("%q not refused", p)
		}
	}
	for _, p := range []string{"src/main.rs", ".github/workflows/ci.yml", "git/hooks.md", ".git/HEAD",
		".git/objects/ab/cdef", ".git/refs/heads/main", ".git/index", ".GIT/HEAD", ".Git/objects/ab/cdef",
		"docs/vscode.md", "Docs/VSCode.md", "idea/notes.md", "notes.code-workspace.md", "run.xml", "pom.xml",
		"CLAUDE.md", "docs/claude/notes.md", "mcp.json", "docs/devcontainer.md", "docs/.venvrc.md", "venv/notes.md",
		"src/git/hooks.py"} {
		parts, _ := SplitRelative(p)
		if Refused(parts) {
			t.Errorf("%q refused", p)
		}
	}
}

// Every character that export.rs fold (Rust's to_uppercase then
// to_lowercase) turns into ASCII, and what it turns it into: a name made of
// them must be refused here when export.rs refuses it.
func TestFoldIsExportRsFold(t *testing.T) {
	for in, want := range map[string]string{
		"\u00df": "ss", "\u0131": "i", "\u017f": "s", "\u212a": "k",
		"\ufb00": "ff", "\ufb01": "fi", "\ufb02": "fl", "\ufb03": "ffi", "\ufb04": "ffl", "\ufb05": "st", "\ufb06": "st",
		".VSCODE": ".vscode", "\u0130": "i\u0307",
	} {
		if got := fold(in); got != want {
			t.Errorf("fold(%q) = %q, want %q", in, got, want)
		}
	}
	parts, _ := SplitRelative(".\u0131dea/workspace.xml")
	if !Refused(parts) {
		t.Error("a dotless i in .idea is not refused")
	}
}

func TestExtractCreatesOnlyFilesAndDirsInside(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "out")
	res, err := Extract(archive(t,
		entry{name: "ok/a.txt", body: "a"},
		entry{name: "../escape", body: "x"},
		entry{name: "link", body: "/etc", typ: tar.TypeSymlink},
		entry{name: "ok/A.TXT", body: "dup on NTFS"},
		entry{name: ".Git/hooks/post-checkout", body: "evil"},
		entry{name: "GIT~1/hooks/post-checkout", body: "evil"},
		entry{name: "sub/.git", body: "gitdir: /x"},
		entry{name: "lost+found/x", body: "x"},
	), dest)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "ok", "a.txt")); string(b) != "a" {
		t.Fatalf("a.txt = %q", b)
	}
	for _, p := range []string{"link", ".Git", "GIT~1", "sub/.git", "lost+found", "../escape"} {
		if _, err := os.Lstat(filepath.Join(dest, p)); err == nil {
			t.Errorf("%s was created", p)
		}
	}
	if res.Files < 1 || len(res.Skipped) < 5 {
		t.Errorf("result %+v", res)
	}
}

func TestSwapInKeepsHostConfigAndInbox(t *testing.T) {
	src := filepath.Join(t.TempDir(), "lease")
	for p, body := range map[string]string{"old.txt": "old", "inbox/msg": "m", ".git/config": "host", ".git/HEAD": "ref: main"} {
		os.MkdirAll(filepath.Dir(filepath.Join(src, p)), 0o755)
		os.WriteFile(filepath.Join(src, p), []byte(body), 0o644)
	}
	res, discard, err := SwapIn(archive(t,
		entry{name: "new.txt", body: "new"},
		entry{name: "inbox/forged", body: "x"},
		entry{name: ".git/HEAD", body: "ref: guest"},
		entry{name: ".git/config", body: "guest"},
	), src, []string{"inbox"})
	if err != nil {
		t.Fatal(err)
	}
	discard()
	read := func(p string) string { b, _ := os.ReadFile(filepath.Join(src, p)); return string(b) }
	if read("new.txt") != "new" || read("inbox/msg") != "m" || read(".git/config") != "host" || read(".git/HEAD") != "ref: guest" {
		t.Fatalf("tree after swap: new=%q inbox=%q config=%q head=%q", read("new.txt"), read("inbox/msg"), read(".git/config"), read(".git/HEAD"))
	}
	for _, p := range []string{"old.txt", "inbox/forged"} {
		if _, err := os.Lstat(filepath.Join(src, p)); err == nil {
			t.Errorf("%s survived", p)
		}
	}
	if res.Path != src {
		t.Errorf("path %q", res.Path)
	}
	siblings, _ := os.ReadDir(filepath.Dir(src))
	if len(siblings) != 1 {
		t.Errorf("leftover sync dirs: %v", siblings)
	}
}

func TestSyncBackKeepsHostEditorConfigs(t *testing.T) {
	for _, mode := range []string{"swap", "inplace"} {
		src := filepath.Join(t.TempDir(), "lease")
		for p, body := range map[string]string{".vscode/settings.json": "host", "proj.code-workspace": "host", "a.txt": "old"} {
			os.MkdirAll(filepath.Dir(filepath.Join(src, p)), 0o755)
			os.WriteFile(filepath.Join(src, p), []byte(body), 0o644)
		}
		guest := archive(t,
			entry{name: "a.txt", body: "new"},
			entry{name: ".vscode/settings.json", body: "guest"},
			entry{name: ".vscode/mcp.json", body: "guest"},
			entry{name: "proj.code-workspace", body: "guest"},
			entry{name: ".idea/watcherTasks.xml", body: "guest"},
			entry{name: "svc/App.run.xml", body: "guest"},
			entry{name: ".venv/lib/hook.pth", body: "guest"},
		)
		var err error
		if mode == "swap" {
			var discard func()
			_, discard, err = SwapIn(guest, src, nil)
			if err == nil {
				discard()
			}
		} else {
			_, err = SyncInPlace(guest, src, nil)
		}
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		read := func(p string) string { b, _ := os.ReadFile(filepath.Join(src, p)); return string(b) }
		if read("a.txt") != "new" || read(".vscode/settings.json") != "host" || read("proj.code-workspace") != "host" {
			t.Errorf("%s: a=%q settings=%q workspace=%q", mode, read("a.txt"), read(".vscode/settings.json"), read("proj.code-workspace"))
		}
		for _, p := range []string{".vscode/mcp.json", ".idea", "svc/App.run.xml", ".venv"} {
			if _, err := os.Lstat(filepath.Join(src, p)); err == nil {
				t.Errorf("%s: the sandbox's %s reached the host", mode, p)
			}
		}
	}
}

func TestCorruptArchiveLeavesSourceAlone(t *testing.T) {
	src := filepath.Join(t.TempDir(), "lease")
	os.MkdirAll(src, 0o755)
	os.WriteFile(filepath.Join(src, "keep.txt"), []byte("k"), 0o644)
	good := archive(t, entry{name: "big.txt", body: strings.Repeat("x", 4096)})
	if _, _, err := SwapIn(good[:700], src, nil); err == nil || !strings.HasPrefix(err.Error(), "extract:") {
		t.Fatalf("err = %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(src, "keep.txt")); string(b) != "k" {
		t.Fatal("source changed")
	}
}

func TestPackSkipsLinksAndHonoursLimit(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "d"), 0o755)
	os.WriteFile(filepath.Join(root, "d", "run.sh"), []byte("#!/bin/sh\necho\n"), 0o755)
	os.WriteFile(filepath.Join(root, "f.txt"), []byte("hello"), 0o644)
	linked := os.Symlink(filepath.Join(root, "f.txt"), filepath.Join(root, "l")) == nil
	body, res, err := Pack(root, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if res.Files != 2 || (linked && len(res.Skipped) != 1) {
		t.Fatalf("result %+v", res)
	}
	tr := tar.NewReader(bytes.NewReader(body))
	modes := map[string]int64{}
	for h, err := tr.Next(); err == nil; h, err = tr.Next() {
		modes[h.Name] = h.Mode
	}
	if modes["d/run.sh"] != 0o755 || modes["f.txt"] != 0o644 {
		t.Fatalf("modes %v", modes)
	}
	if _, _, err := Pack(root, 3); err == nil {
		t.Fatal("limit not enforced")
	}
}

func TestSwapInLinksOnlyUnchangedFiles(t *testing.T) {
	src := filepath.Join(t.TempDir(), "lease")
	os.MkdirAll(filepath.Join(src, "d"), 0o755)
	os.WriteFile(filepath.Join(src, "same.txt"), []byte("same"), 0o644)
	os.WriteFile(filepath.Join(src, "d", "edited.txt"), []byte("before"), 0o644)
	os.WriteFile(filepath.Join(src, "resized.txt"), []byte("x"), 0o644)
	res, _, err := SwapIn(archive(t,
		entry{name: "same.txt", body: "same"},
		entry{name: "d/edited.txt", body: "after!"},
		entry{name: "resized.txt", body: "longer"},
		entry{name: "new.txt", body: "new"},
	), src, nil)
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]string{"same.txt": "same", "d/edited.txt": "after!", "resized.txt": "longer", "new.txt": "new"} {
		if b, _ := os.ReadFile(filepath.Join(src, p)); string(b) != want {
			t.Errorf("%s = %q, want %q", p, b, want)
		}
	}
	if res.Files != 4 || res.Phases["linked_files"] != 1 {
		t.Errorf("files=%d linked=%d skipped=%v", res.Files, res.Phases["linked_files"], res.Skipped)
	}
}

func TestSwapInDoesNotLinkThroughLinkedParent(t *testing.T) {
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "x"), []byte("secret"), 0o644)
	src := filepath.Join(t.TempDir(), "lease")
	os.MkdirAll(src, 0o755)
	if err := os.Symlink(outside, filepath.Join(src, "d")); err != nil {
		t.Skip("cannot create symlinks here:", err)
	}
	res, discard, err := SwapIn(archive(t, entry{name: "d/x", body: "secret"}), src, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer discard()
	in, err := os.Lstat(filepath.Join(src, "d", "x"))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := os.Lstat(filepath.Join(outside, "x"))
	if os.SameFile(in, out) || res.Phases["linked_files"] != 0 {
		t.Errorf("d/x linked to the file outside the lease (linked=%d)", res.Phases["linked_files"])
	}
}

func TestSyncInPlaceMatchesSwapIn(t *testing.T) {
	host := map[string]string{"old.txt": "old", "same.txt": "same", "inbox/msg": "m", ".git/config": "host",
		".git/HEAD": "ref: main", "gone/x.txt": "x", "d/edited.txt": "before", ".claude/settings.json": "host"}
	ar := archive(t,
		entry{name: "same.txt", body: "same"},
		entry{name: "d/edited.txt", body: "after"},
		entry{name: "new/deep/n.txt", body: "n"},
		entry{name: "inbox/forged", body: "x"},
		entry{name: ".git/HEAD", body: "ref: guest"},
		entry{name: ".git/config", body: "guest"},
		entry{name: ".claude/settings.json", body: "guest"},
		entry{name: "../escape", body: "x"},
	)
	trees := map[string]map[string]string{}
	for _, mode := range []string{"swap", "inplace"} {
		src := filepath.Join(t.TempDir(), "lease")
		for p, body := range host {
			os.MkdirAll(filepath.Dir(filepath.Join(src, p)), 0o755)
			os.WriteFile(filepath.Join(src, p), []byte(body), 0o644)
		}
		var err error
		if mode == "swap" {
			var discard func()
			_, discard, err = SwapIn(ar, src, []string{"inbox"})
			discard()
		} else {
			var res Result
			res, err = SyncInPlace(ar, src, []string{"inbox"})
			if res.Phases["written_files"] != 3 || res.Phases["unchanged_files"] != 1 {
				t.Errorf("inplace phases %v", res.Phases)
			}
		}
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		tree := map[string]string{}
		filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				rel, _ := filepath.Rel(src, p)
				b, _ := os.ReadFile(p)
				tree[filepath.ToSlash(rel)] = string(b)
			}
			return nil
		})
		trees[mode] = tree
	}
	want := map[string]string{"same.txt": "same", "d/edited.txt": "after", "new/deep/n.txt": "n", "inbox/msg": "m",
		".git/HEAD": "ref: guest", ".git/config": "host", ".claude/settings.json": "host"}
	for mode, tree := range trees {
		if len(tree) != len(want) {
			t.Errorf("%s tree %v", mode, tree)
		}
		for p, body := range want {
			if tree[p] != body {
				t.Errorf("%s: %s = %q, want %q", mode, p, tree[p], body)
			}
		}
	}
}

func TestSyncInPlaceReplacesLinksInsteadOfFollowing(t *testing.T) {
	outside := t.TempDir()
	src := filepath.Join(t.TempDir(), "lease")
	os.MkdirAll(src, 0o755)
	if err := os.Symlink(outside, filepath.Join(src, "d")); err != nil {
		t.Skip("cannot create symlinks here:", err)
	}
	os.Symlink(filepath.Join(outside, "f"), filepath.Join(src, "f"))
	if _, err := SyncInPlace(archive(t, entry{name: "d/x", body: "guest"}, entry{name: "f", body: "guest"}), src, nil); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(outside); len(left) != 0 {
		t.Fatalf("wrote through a link: %v", left)
	}
	for _, p := range []string{"d", "f"} {
		if meta, _ := os.Lstat(filepath.Join(src, p)); meta == nil || meta.Mode()&os.ModeSymlink != 0 {
			t.Errorf("%s still a link", p)
		}
	}
}

func TestSyncInPlaceCorruptArchiveChangesNothing(t *testing.T) {
	src := filepath.Join(t.TempDir(), "lease")
	os.MkdirAll(src, 0o755)
	os.WriteFile(filepath.Join(src, "keep.txt"), []byte("k"), 0o644)
	good := archive(t, entry{name: "a.txt", body: "a"}, entry{name: "big.txt", body: strings.Repeat("x", 4096)})
	if _, err := SyncInPlace(good[:1600], src, nil); err == nil || !strings.HasPrefix(err.Error(), "extract:") {
		t.Fatalf("err = %v", err)
	}
	if left, _ := os.ReadDir(src); len(left) != 1 {
		t.Fatalf("source changed: %v", left)
	}
}

func TestSyncInPlaceSkipsFileDirectoryConflicts(t *testing.T) {
	src := filepath.Join(t.TempDir(), "lease")
	os.MkdirAll(src, 0o755)
	res, err := SyncInPlace(archive(t,
		entry{name: "a", body: "file"},
		entry{name: "a/b", body: "under a file"},
		entry{name: "c/d", body: "d"},
		entry{name: "c", body: "file over a dir"},
	), src, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(src, "a")); string(b) != "file" {
		t.Errorf("a = %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(src, "c", "d")); string(b) != "d" {
		t.Errorf("c/d = %q", b)
	}
	if len(res.Skipped) != 2 {
		t.Errorf("skipped %v", res.Skipped)
	}
}
