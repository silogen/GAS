// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"unsafe"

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
// Administrators. Remote clients are rejected by go-winio by default. It
// keeps the default medium label, so a process at low integrity can neither
// open it nor serve an instance of its own under its name, which would take
// some of the connections meant for the helper.
func pipeSDDL(sid *windows.SID) string {
	return "D:P(A;;GA;;;" + sid.String() + ")"
}

// lowPipeSDDL is pipeSDDL with a low label, for the pipes only the gateway
// dials: gas.ps1 runs it at low integrity, so that it cannot write the ledger
// or reach the pipes it is not for. Another low process of the user can serve
// an instance of such a pipe too; it could already take over the gateway, so
// that gives it nothing more, and nothing above low dials these pipes.
func lowPipeSDDL(sid *windows.SID) string {
	return pipeSDDL(sid) + "S:(ML;;NW;;;LW)"
}

// pipeEnd is who is at one end of a pipe: the user and integrity level of
// that process, read from its token rather than trusted from the request.
type pipeEnd struct {
	sid       *windows.SID
	integrity uint32
	pid       uint32
}

// peer is the Windows counterpart of SO_PEERCRED: the process at the other
// end of the pipe.
func peer(conn net.Conn) (pipeEnd, error) {
	return pipeEndOf(conn, "client", windows.GetNamedPipeClientProcessId)
}

// server is the process serving the pipe conn is connected to, so a client
// does not talk to a pipe someone else created first.
func server(conn net.Conn) (pipeEnd, error) {
	return pipeEndOf(conn, "server", windows.GetNamedPipeServerProcessId)
}

func pipeEndOf(conn net.Conn, end string, pidOf func(windows.Handle, *uint32) error) (pipeEnd, error) {
	var e pipeEnd
	fd, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return e, errors.New("pipe connection exposes no handle")
	}
	if err := pidOf(windows.Handle(fd.Fd()), &e.pid); err != nil {
		return e, fmt.Errorf("%s pid: %w", end, err)
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, e.pid)
	if err != nil {
		return e, fmt.Errorf("open %s: %w", end, err)
	}
	defer windows.CloseHandle(proc)
	var token windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &token); err != nil {
		return e, fmt.Errorf("%s token: %w", end, err)
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return e, err
	}
	if e.sid, err = user.User.Sid.Copy(); err != nil {
		return e, err
	}
	e.integrity, err = integrityLevel(token)
	return e, err
}

// integrityLevel is the RID of token's mandatory label (0x1000 low, 0x2000
// medium, 0x3000 high).
func integrityLevel(token windows.Token) (uint32, error) {
	var n uint32
	windows.GetTokenInformation(token, windows.TokenIntegrityLevel, nil, 0, &n)
	if n < uint32(unsafe.Sizeof(windows.Tokenmandatorylabel{})) {
		return 0, errors.New("token has no integrity level")
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(token, windows.TokenIntegrityLevel, &buf[0], n, &n); err != nil {
		return 0, fmt.Errorf("integrity level: %w", err)
	}
	sid := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0])).Label.Sid
	count := sid.SubAuthorityCount()
	if count == 0 {
		return 0, errors.New("integrity label has no RID")
	}
	return sid.SubAuthority(uint32(count - 1)), nil
}

// ownDir fails unless dir is a folder, not a link, that sid owns.
func ownDir(dir string, sid *windows.SID) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 || !fi.IsDir() {
		return fmt.Errorf("%s is not a folder (a link?)", dir)
	}
	ok, err := ownedBy(dir, sid)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%s is not owned by %s", dir, sid)
	}
	return nil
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
