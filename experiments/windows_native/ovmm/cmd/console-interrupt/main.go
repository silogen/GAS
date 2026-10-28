// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//go:build windows

// console-interrupt sends Ctrl+C to the console of a process. Windows has no
// SIGTERM: Node's process.kill("SIGTERM") and taskkill /F both terminate at
// once, so a GAS gateway skips its session end (sync-back, sandbox destroy,
// ledger release). A console Ctrl+C reaches Node as SIGINT, which the
// gateway handles like SIGTERM on Linux.
//
//	console-interrupt <pid>
package main

import (
	"fmt"
	"os"
	"strconv"

	"golang.org/x/sys/windows"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: console-interrupt <pid>")
		os.Exit(2)
	}
	pid, err := strconv.ParseUint(os.Args[1], 10, 32)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pid:", err)
		os.Exit(2)
	}
	k32 := windows.NewLazySystemDLL("kernel32.dll")
	attach := k32.NewProc("AttachConsole")
	free := k32.NewProc("FreeConsole")
	handler := k32.NewProc("SetConsoleCtrlHandler")
	generate := k32.NewProc("GenerateConsoleCtrlEvent")

	free.Call()
	if r, _, err := attach.Call(uintptr(pid)); r == 0 {
		fmt.Fprintln(os.Stderr, "AttachConsole:", err)
		os.Exit(1)
	}
	// Ignore the event ourselves; it goes to every process on that console.
	handler.Call(0, 1)
	if r, _, err := generate.Call(windows.CTRL_C_EVENT, 0); r == 0 {
		fmt.Fprintln(os.Stderr, "GenerateConsoleCtrlEvent:", err)
		os.Exit(1)
	}
}
