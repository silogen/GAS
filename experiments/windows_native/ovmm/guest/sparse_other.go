// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//go:build !windows

package guest

import "os"

// markSparse is a no-op: Linux and macOS file systems leave unwritten ranges as holes.
func markSparse(*os.File) error { return nil }
