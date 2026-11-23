// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package guest

import (
	"os"
	"path/filepath"
	"testing"
)

// sockPath is a socket path under a short temporary directory. t.TempDir
// names the directory after the test, which on a Windows profile makes paths
// longer than the 108 bytes AF_UNIX allows.
func sockPath(t *testing.T, name string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "gt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, name)
	if len(path) > 107 {
		t.Fatalf("socket path %s is %d bytes; AF_UNIX allows 107", path, len(path))
	}
	return path
}
