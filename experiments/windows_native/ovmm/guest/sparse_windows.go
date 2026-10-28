// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package guest

import (
	"os"

	"golang.org/x/sys/windows"
)

// markSparse sets the NTFS sparse attribute; without it, extending the file
// makes NTFS write zeros up to the new end.
func markSparse(f *os.File) error {
	var n uint32
	return windows.DeviceIoControl(windows.Handle(f.Fd()), windows.FSCTL_SET_SPARSE, nil, 0, nil, 0, &n, nil)
}
