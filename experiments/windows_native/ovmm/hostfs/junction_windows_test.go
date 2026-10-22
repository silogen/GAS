// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package hostfs

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Unprivileged Windows users cannot make symlinks but can make junctions,
// so junctions are the links a Windows workspace actually contains.
func TestJunctionsAreReplacedNotFollowed(t *testing.T) {
	outside := t.TempDir()
	for _, mode := range []string{"pack", "swap", "inplace"} {
		src := filepath.Join(t.TempDir(), "lease")
		os.MkdirAll(src, 0o755)
		os.WriteFile(filepath.Join(outside, "secret"), []byte("s"), 0o644)
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(src, "j"), outside).CombinedOutput(); err != nil {
			t.Fatalf("mklink /J: %v %s", err, out)
		}
		ar := archive(t, entry{name: "j/x", body: "guest"})
		var err error
		switch mode {
		case "pack":
			var res Result
			_, res, err = Pack(src, 1<<20)
			if res.Files != 0 || len(res.Skipped) != 1 {
				t.Errorf("pack followed the junction: %+v", res)
			}
		case "swap":
			var discard func()
			_, discard, err = SwapIn(ar, src, nil)
			discard()
		case "inplace":
			_, err = SyncInPlace(ar, src, nil)
		}
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if left, _ := os.ReadDir(outside); len(left) != 1 {
			t.Errorf("%s changed the junction target: %v", mode, left)
		}
		if mode != "pack" {
			if b, _ := os.ReadFile(filepath.Join(src, "j", "x")); string(b) != "guest" {
				t.Errorf("%s: j/x = %q", mode, b)
			}
		}
	}
}

func TestSwapInDoesNotLinkThroughJunction(t *testing.T) {
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "x"), []byte("secret"), 0o644)
	src := filepath.Join(t.TempDir(), "lease")
	os.MkdirAll(src, 0o755)
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(src, "j"), outside).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
	res, discard, err := SwapIn(archive(t, entry{name: "j/x", body: "secret"}), src, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer discard()
	in, err := os.Stat(filepath.Join(src, "j", "x"))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := os.Stat(filepath.Join(outside, "x"))
	if os.SameFile(in, out) || res.Phases["linked_files"] != 0 {
		t.Errorf("j/x linked to the file outside the lease (linked=%d)", res.Phases["linked_files"])
	}
}
