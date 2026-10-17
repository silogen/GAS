// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package guest

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestCopySparseKeepsEveryByte(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.img")
	body := make([]byte, 5*blockSize+123)
	copy(body[10:], "superblock")
	copy(body[3*blockSize+7:], "inode table")
	body[len(body)-1] = 0xff
	if err := os.WriteFile(src, body, 0o644); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // the second copy uses the cached block map
		dst := filepath.Join(dir, "dst"+string(rune('a'+i)))
		if err := copySparse(src, dst); err != nil {
			t.Fatal(err)
		}
		got, _ := os.ReadFile(dst)
		if !bytes.Equal(got, body) {
			t.Fatalf("copy %d differs (len %d vs %d)", i, len(got), len(body))
		}
	}
	if n := len(templates[src].extents); n != 3 {
		t.Errorf("%d extents, want 3", n)
	}
}
