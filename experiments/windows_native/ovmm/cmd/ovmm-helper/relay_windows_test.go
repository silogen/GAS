// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"

	"ovmm/broker"
)

// The test binary run again at low integrity, as gas.ps1 runs the gateway:
// OVMM_TEST_LOW_SERVE serves that pipe and answers each line with "low";
// OVMM_TEST_LOW_DIAL dials each ';'-separated pipe and prints what happened;
// OVMM_TEST_LOW_INSTANCE tries to serve one more instance of each, as a fake
// helper would, and prints what happened.
func TestMain(m *testing.M) {
	if pipes := os.Getenv("OVMM_TEST_LOW_INSTANCE"); pipes != "" {
		for _, p := range strings.Split(pipes, ";") {
			name, _ := syscall.UTF16PtrFromString(p)
			h, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX, windows.PIPE_TYPE_BYTE, windows.PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, nil)
			if err != nil {
				fmt.Printf("%s: instance %v\n", p, err)
				continue
			}
			fmt.Printf("%s: instance served\n", p)
			windows.CloseHandle(h)
		}
		os.Exit(0)
	}
	if pipe := os.Getenv("OVMM_TEST_LOW_SERVE"); pipe != "" {
		ln, err := winio.ListenPipe(pipe, nil)
		if err != nil {
			fmt.Println("listen:", err)
			os.Exit(1)
		}
		go func() { time.Sleep(30 * time.Second); os.Exit(0) }()
		for {
			c, err := ln.Accept()
			if err == nil {
				go answer(c, "low")
			}
		}
	}
	if pipes := os.Getenv("OVMM_TEST_LOW_DIAL"); pipes != "" {
		for _, p := range strings.Split(pipes, ";") {
			timeout := 2 * time.Second
			c, err := winio.DialPipe(p, &timeout)
			if err != nil {
				fmt.Printf("%s: %v\n", p, err)
				continue
			}
			c.Write([]byte("hi\n"))
			line, _ := bufio.NewReader(c).ReadString('\n')
			fmt.Printf("%s: answered %s\n", p, strings.TrimSpace(line))
			c.Close()
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func answer(c net.Conn, reply string) {
	defer c.Close()
	r := bufio.NewReader(c)
	for {
		if _, err := r.ReadString('\n'); err != nil {
			return
		}
		c.Write([]byte(reply + "\n"))
	}
}

func testPipe(t *testing.T, what string) string {
	return fmt.Sprintf(`\\.\pipe\ovmm-test-%s-%d-%d`, what, os.Getpid(), time.Now().UnixNano())
}

// startLow runs this test binary at low integrity with env added, and
// returns its stdout once it exits (or the process, for a server).
func startLow(t *testing.T, env string, wait bool) (string, windows.Handle) {
	t.Helper()
	var self windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ADJUST_DEFAULT|windows.TOKEN_ASSIGN_PRIMARY, &self); err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	var low windows.Token
	if err := windows.DuplicateTokenEx(self, 0, nil, windows.SecurityImpersonation, windows.TokenPrimary, &low); err != nil {
		t.Fatal(err)
	}
	defer low.Close()
	sid, err := windows.CreateWellKnownSid(windows.WinLowLabelSid)
	if err != nil {
		t.Fatal(err)
	}
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: sid, Attributes: windows.SE_GROUP_INTEGRITY}}
	if err := windows.SetTokenInformation(low, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&label)), label.Size()); err != nil {
		t.Fatal(err)
	}
	out, err := os.CreateTemp(t.TempDir(), "low-out")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	exe, _ := os.Executable()
	block := utf16.Encode([]rune(strings.Join(append(os.Environ(), env), "\x00") + "\x00\x00"))
	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Flags: windows.STARTF_USESTDHANDLES,
		StdOutput: windows.Handle(out.Fd()), StdErr: windows.Handle(out.Fd())}
	windows.SetHandleInformation(si.StdOutput, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT)
	var pi windows.ProcessInformation
	cmd, _ := syscall.UTF16PtrFromString(`"` + exe + `" -test.run=^$`)
	if err := windows.CreateProcessAsUser(low, nil, cmd, nil, nil, true, windows.CREATE_UNICODE_ENVIRONMENT, &block[0], nil, &si, &pi); err != nil {
		t.Fatal(err)
	}
	windows.CloseHandle(pi.Thread)
	if !wait {
		t.Cleanup(func() { windows.TerminateProcess(pi.Process, 0); windows.CloseHandle(pi.Process) })
		return "", pi.Process
	}
	defer windows.CloseHandle(pi.Process)
	windows.WaitForSingleObject(pi.Process, 30_000)
	b, _ := os.ReadFile(out.Name())
	return string(b), pi.Process
}

func mediumServer(t *testing.T, pipe, reply string) {
	t.Helper()
	ln, err := winio.ListenPipe(pipe, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go answer(c, reply)
		}
	}()
}

func me(t *testing.T) *windows.SID {
	sid, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

// What the low child prints for a refused pipe, in this system's language.
var accessDenied = windows.ERROR_ACCESS_DENIED.Error()

func TestALowProcessReachesTheRelayButNotThePipeBehindIt(t *testing.T) {
	public, private := testPipe(t, "public"), testPipe(t, "private")
	mediumServer(t, private, "medium")
	if err := serveRelay(public, private, me(t)); err != nil {
		t.Fatal(err)
	}
	out, _ := startLow(t, "OVMM_TEST_LOW_DIAL="+public+";"+private, true)
	if !strings.Contains(out, public+": answered medium") {
		t.Errorf("a low process does not reach the relay:\n%s", out)
	}
	if !strings.Contains(out, private+": open") || !strings.Contains(out, accessDenied) {
		t.Errorf("a low process reaches the pipe behind the relay:\n%s", out)
	}
}

func listenSDDL(t *testing.T, pipe, sddl string) net.Listener {
	t.Helper()
	ln, err := winio.ListenPipe(pipe, &winio.PipeConfig{SecurityDescriptor: sddl})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// A low process, as the gateway is, can neither open the helper's pipe nor
// serve a fake helper under its name; the gateway's pipe it can do both on,
// which shows the check would catch it.
func TestALowProcessCannotServeOrOpenTheHelpersPipe(t *testing.T) {
	medium, low := testPipe(t, "helper"), testPipe(t, "helper-gateway")
	listenSDDL(t, medium, pipeSDDL(me(t)))
	listenSDDL(t, low, lowPipeSDDL(me(t)))
	out, _ := startLow(t, "OVMM_TEST_LOW_INSTANCE="+medium+";"+low, true)
	if !strings.Contains(out, medium+": instance "+accessDenied) {
		t.Errorf("a low process serves the helper's pipe:\n%s", out)
	}
	if !strings.Contains(out, low+": instance served") {
		t.Errorf("a low process cannot serve the gateway's pipe either, so this test shows nothing:\n%s", out)
	}
	out, _ = startLow(t, "OVMM_TEST_LOW_DIAL="+medium, true)
	if !strings.Contains(out, medium+": open") || !strings.Contains(out, accessDenied) {
		t.Errorf("a low process opens the helper's pipe:\n%s", out)
	}
}

func TestTheVMDirMustBeAFolderOfTheHelpersUser(t *testing.T) {
	dir := t.TempDir()
	if err := ownDir(dir, me(t)); err != nil {
		t.Fatalf("own folder: %v", err)
	}
	other, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	if err := ownDir(dir, other); err == nil || !strings.Contains(err.Error(), "is not owned by") {
		t.Fatalf("someone else's folder: %v", err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, dir).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	if err := ownDir(link, me(t)); err == nil || !strings.Contains(err.Error(), "not a folder") {
		t.Fatalf("a junction: %v", err)
	}
}

func TestTheGatewaysPipeRefusesAttachTerminal(t *testing.T) {
	pipe := testPipe(t, "helper-gateway")
	h := &helper{owner: me(t), sandboxes: map[string]*sandbox{}}
	go h.accept(listenSDDL(t, pipe, lowPipeSDDL(me(t))), true)
	timeout := 2 * time.Second
	c, err := winio.DialPipe(pipe, &timeout)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte(`{"version":1,"op":{"operation":"attach_terminal","sandbox_id":"sbx-0"}}` + "\n"))
	line, _ := bufio.NewReader(c).ReadString('\n')
	if !strings.Contains(line, "attach_terminal is not served on the gateway's pipe") {
		t.Fatalf("attach_terminal on the gateway's pipe: %s", line)
	}
}

func TestTheHelperRefusesABrokerPipeALowProcessServes(t *testing.T) {
	pipe := testPipe(t, "squat")
	startLow(t, "OVMM_TEST_LOW_SERVE="+pipe, false)
	deadline := time.Now().Add(10 * time.Second)
	for {
		timeout := 500 * time.Millisecond
		if c, err := winio.DialPipe(pipe, &timeout); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the low server did not start")
		}
		time.Sleep(100 * time.Millisecond)
	}
	h := &helper{owner: me(t), broker: pipe}
	err := h.redeem("receipt.redeem", broker.Redeem{CommandID: "c", Session: "s", LeaseID: "L", PolicySHA256: "sha256:00"})
	if err == nil || !strings.Contains(err.Error(), "integrity 0x1000") {
		t.Fatalf("redeem against a low server: %v", err)
	}
	// And a relay does not pass to it either.
	if _, err := dialMedium(pipe, me(t), time.Second); err == nil {
		t.Fatal("dialMedium accepted a low server")
	}
}

func TestTheHelperTakesTheBrokersAnswer(t *testing.T) {
	yes, no := testPipe(t, "yes"), testPipe(t, "no")
	mediumServer(t, yes, `{"id":1,"ok":true}`)
	mediumServer(t, no, `{"id":1,"ok":false,"error":"receipt_spent"}`)
	body := broker.Redeem{CommandID: "c", Session: "s", LeaseID: "L", PolicySHA256: "sha256:00"}
	if err := (&helper{owner: me(t), broker: yes}).redeem("receipt.redeem", body); err != nil {
		t.Errorf("a yes: %v", err)
	}
	err := (&helper{owner: me(t), broker: no}).redeem("receipt.redeem", body)
	if err == nil || !strings.Contains(err.Error(), "rejected: receipt refused: receipt_spent") {
		t.Errorf("a no: %v", err)
	}
	err = (&helper{owner: me(t), broker: testPipe(t, "absent")}).redeem("receipt.redeem", body)
	if err == nil || !strings.Contains(err.Error(), "broker unavailable") {
		t.Errorf("no broker: %v", err)
	}
}
