// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/windows"
)

// currentUser is the SID this helper runs as; only it may connect.
func currentUser() (*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return user.User.Sid.Copy()
}

// pipeSDDL grants the pipe to sid alone: no inherited ACEs, no SYSTEM, no
// Administrators. Remote clients are rejected by go-winio by default.
func pipeSDDL(sid *windows.SID) string {
	return "D:P(A;;GA;;;" + sid.String() + ")"
}

// peerSID is the Windows counterpart of SO_PEERCRED: the user of the process
// at the other end of the pipe, read from its token rather than trusted from
// the request.
func peerSID(conn net.Conn) (*windows.SID, uint32, error) {
	return pipeEndSID(conn, "client", windows.GetNamedPipeClientProcessId)
}

// serverSID is the user of the process serving the pipe conn is connected
// to, so a client does not talk to a pipe someone else created first.
func serverSID(conn net.Conn) (*windows.SID, uint32, error) {
	return pipeEndSID(conn, "server", windows.GetNamedPipeServerProcessId)
}

func pipeEndSID(conn net.Conn, end string, pidOf func(windows.Handle, *uint32) error) (*windows.SID, uint32, error) {
	fd, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return nil, 0, errors.New("pipe connection exposes no handle")
	}
	var pid uint32
	if err := pidOf(windows.Handle(fd.Fd()), &pid); err != nil {
		return nil, 0, fmt.Errorf("%s pid: %w", end, err)
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return nil, pid, fmt.Errorf("open %s: %w", end, err)
	}
	defer windows.CloseHandle(proc)
	var token windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &token); err != nil {
		return nil, pid, fmt.Errorf("%s token: %w", end, err)
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, pid, err
	}
	sid, err := user.User.Sid.Copy()
	return sid, pid, err
}

// ownedBy reports whether path's owner is sid, as the Linux helper requires
// the workspace source to belong to the caller's uid.
func ownedBy(path string, sid *windows.SID) (bool, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return false, err
	}
	return windows.EqualSid(owner, sid), nil
}
