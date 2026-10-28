// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package guest

import (
	"encoding/json"
	"testing"
)

// The runner refuses unknown CallLimits fields, so the names must match.
func TestLimitsMatchCallLimits(t *testing.T) {
	b, err := json.Marshal(Limits{Tasks: 256, MemoryMB: 8192, CPUMillis: 4000})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(b), `{"tasks":256,"memory_mb":8192,"cpu_millis":4000}`; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}
