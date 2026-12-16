// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package guest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// maxClaudeBytes bounds the executable read out of the npm package.
const maxClaudeBytes = 1 << 30

// ClaudePackage is Claude Code's Linux executable as its npm package
// (@anthropic-ai/claude-code-linux-x64) ships it: package/claude, one ELF.
type ClaudePackage struct {
	Version string
	ELF     []byte
}

// ReadClaudePackage reads the npm tarball at path.
func ReadClaudePackage(path string) (ClaudePackage, error) {
	f, err := os.Open(path)
	if err != nil {
		return ClaudePackage{}, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return ClaudePackage{}, err
	}
	var pkg ClaudePackage
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return ClaudePackage{}, err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		switch h.Name {
		case "package/claude":
			if h.Size > maxClaudeBytes {
				return ClaudePackage{}, fmt.Errorf("package/claude is %d bytes", h.Size)
			}
			if pkg.ELF, err = io.ReadAll(tr); err != nil {
				return ClaudePackage{}, err
			}
		case "package/package.json":
			var meta struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			}
			if err := json.NewDecoder(io.LimitReader(tr, 1<<20)).Decode(&meta); err != nil {
				return ClaudePackage{}, fmt.Errorf("package.json: %w", err)
			}
			if meta.Name != "@anthropic-ai/claude-code-linux-x64" {
				return ClaudePackage{}, fmt.Errorf("package is %q, not @anthropic-ai/claude-code-linux-x64", meta.Name)
			}
			pkg.Version = meta.Version
		}
	}
	if pkg.Version == "" || len(pkg.ELF) == 0 {
		return ClaudePackage{}, errors.New("no package/package.json or package/claude in the package")
	}
	if !bytes.HasPrefix(pkg.ELF, []byte("\x7fELF")) {
		return ClaudePackage{}, errors.New("package/claude is not an ELF executable")
	}
	return pkg, nil
}

// BuildHarness writes the harness drive to out: a copy of the empty workspace
// template that a VM fills with bin/claude, so the guest's /harness holds
// /harness/bin/claude as on Linux (pack_claude_harness_tree.sh). The guest
// owns the workspace as the tool user and keeps its root 0700, so the files
// are opened to the harness user before the VM stops. The template has no
// journal, so the drive mounts read-only without a replay.
func BuildHarness(img Image, vmDir string, pkg ClaudePackage, out string) error {
	tmp := out + ".tmp"
	os.Remove(tmp)
	if err := copySparse(img.Workspace, tmp); err != nil {
		return fmt.Errorf("harness disk: %w", err)
	}
	defer os.Remove(tmp)
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	if err := tw.WriteHeader(&tar.Header{Name: "claude", Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(pkg.ELF))}); err != nil {
		return err
	}
	if _, err := tw.Write(pkg.ELF); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	builder := img
	builder.WorkspaceDisk, builder.Harness, builder.HarnessDial = tmp, "", nil
	g, err := Boot(builder, vmDir)
	if err != nil {
		return fmt.Errorf("boot: %w", err)
	}
	err = fill(g, archive.Bytes())
	g.Close()
	if err != nil {
		return err
	}
	return renameRetrying(tmp, out)
}

func fill(g *Guest, archive []byte) error {
	if _, err := g.Import("bin", archive); err != nil {
		return fmt.Errorf("import: %w", err)
	}
	// The runner stops without a sync and the guest's AXIS seccomp list has
	// no sync(2), so each changed inode is written with fsync before the VM
	// is stopped, and writebackWait lets the kernel write the rest.
	paths := []string{Workspace + "/bin/claude", Workspace + "/bin", Workspace}
	fsync := "import os, sys\nfor p in sys.argv[1:]:\n    fd = os.open(p, os.O_RDONLY)\n    os.fsync(fd)\n    os.close(fd)\n"
	for _, argv := range [][]string{
		append([]string{"chmod", "0755"}, paths...),
		append([]string{"python3", "-c", fsync}, paths...),
	} {
		out, err := g.Exec("harness-disk", argv, Workspace, nil, time.Minute, "", nil)
		if err != nil {
			return fmt.Errorf("%s: %w", argv[0], err)
		}
		if out.ExitCode != 0 {
			return fmt.Errorf("%s exited %d: %s", argv[0], out.ExitCode, strings.TrimSpace(out.Stderr))
		}
	}
	if err := g.ReleaseLease("harness-disk"); err != nil {
		return err
	}
	time.Sleep(writebackWait)
	return nil
}

// writebackWait outlasts the guest kernel's writeback of what fsync leaves
// dirty (dirty_expire_centisecs 3000 plus dirty_writeback_centisecs 500):
// the descriptors and bitmaps of groups AXIS's own .axis-tmp took. Without
// it e2fsck finds an entry naming an uninitialised inode.
const writebackWait = 40 * time.Second

// VerifyHarness boots a VM with img's harness drive and runs
// /harness/bin/claude --version as the harness user, under its profile,
// returning what it printed.
func VerifyHarness(img Image, vmDir string) (string, error) {
	if img.Harness == "" {
		return "", errors.New("no harness drive")
	}
	check := img
	check.HarnessDial = nil
	g, err := Boot(check, vmDir)
	if err != nil {
		return "", fmt.Errorf("boot: %w", err)
	}
	defer g.Close()
	res, err := g.StartHarness(HarnessStart{
		Argv:      []string{"/harness/bin/claude", "--version"},
		Cwd:       "/home/harness",
		Env:       map[string]string{"HOME": "/home/harness", "DISABLE_AUTOUPDATER": "1"},
		Wait:      true,
		TimeoutMs: 60_000,
	}, nil)
	if err != nil {
		return "", err
	}
	if res.ExitCode == nil || *res.ExitCode != 0 {
		return "", fmt.Errorf("claude --version: exit %v: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return strings.TrimSpace(res.Stdout), nil
}

// renameRetrying retries for a moment: Windows releases a dead process's file
// handles asynchronously.
func renameRetrying(from, to string) (err error) {
	for i := 0; i < 40; i++ {
		os.Remove(to)
		if err = os.Rename(from, to); err == nil {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return err
}
