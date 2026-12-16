// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package guest

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

// These are sandbox-protocol's and sandbox-helper's terminal.rs tests.

func TestTerminalFramesRoundTrip(t *testing.T) {
	report := &TerminalReport{BytesOut: 12, BytesIn: 3, Dropped: map[string]uint64{"osc": 2}, Refused: 1}
	for _, f := range []Frame{
		{Kind: FrameData, Data: []byte("hello \x1b[31mred\x1b[0m")},
		{Kind: FrameData, Data: []byte{}},
		{Kind: FrameResize, Size: TTYSize{40, 120}},
		{Kind: FrameExit, Code: 0},
		{Kind: FrameExit, Code: 128 + 9},
		{Kind: FrameRefused, Count: 3},
		{Kind: FrameReport, Report: report},
	} {
		var buf bytes.Buffer
		if err := WriteFrame(&buf, f); err != nil {
			t.Fatal(err)
		}
		got, err := ReadFrame(&buf)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, f) {
			t.Errorf("%+v round-tripped as %+v", f, got)
		}
	}
}

func TestTerminalEndOfStreamBetweenFramesIsEOFAndInsideOneIsAnError(t *testing.T) {
	if _, err := ReadFrame(bytes.NewReader(nil)); err != io.EOF {
		t.Errorf("empty: %v", err)
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{FrameData, 0, 0, 0, 9, 'x'})); err != io.ErrUnexpectedEOF {
		t.Errorf("short: %v", err)
	}
}

func TestTerminalRefusesOversizedUnknownAndMalformedFrames(t *testing.T) {
	for _, b := range [][]byte{
		{FrameData, 0, 1, 0, 1},
		{6, 0, 0, 0, 0},
		{FrameResize, 0, 0, 0, 2, 0, 1},
		{FrameResize, 0, 0, 0, 4, 0, 0, 0, 80},
		{FrameResize, 0, 0, 0, 4, 0x27, 0x11, 0, 80},
		{FrameExit, 0, 0, 0, 1, 0},
		{FrameRefused, 0, 0, 0, 2, 0, 1},
		{FrameReport, 0, 0, 0, 2, '{', 'x'},
		append([]byte{FrameReport, 0, 0, 0, 59}, `{"bytes_out":0,"bytes_in":0,"dropped":{},"refused":0,"x":1}`...),
	} {
		if _, err := ReadFrame(bytes.NewReader(b)); err == nil || err == io.EOF || err == io.ErrUnexpectedEOF {
			t.Errorf("%v: %v", b, err)
		}
	}
	if err := WriteFrame(io.Discard, Frame{Kind: FrameData, Data: make([]byte, MaxTerminalFrame+1)}); err == nil {
		t.Error("an oversized frame was written")
	}
}

var size = TTYSize{24, 80}

func port(t *testing.T) (*Terminal, string) {
	t.Helper()
	path := sockPath(t, "terminal.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	term := ListenTerminal("secret", ln)
	t.Cleanup(term.Close)
	return term, path
}

func dialTerminal(t *testing.T, path, token, requestID string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	b, _ := json.Marshal(terminalHello{Version: runnerProtocol, Token: token, RequestID: requestID})
	c.Write(append(b, '\n'))
	return c
}

func closedConn(c net.Conn) bool {
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer c.SetReadDeadline(time.Time{})
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	return err != nil && !(errors.As(err, &ne) && ne.Timeout())
}

// client attaches on an in-memory pipe; the other end is the test's.
func client(term *Terminal) (net.Conn, error) {
	a, err := term.Attach(size)
	if err != nil {
		return nil, err
	}
	ours, theirs := net.Pipe()
	go func() { ServeClient(a, theirs); theirs.Close() }()
	return ours, nil
}

func next(t *testing.T, c net.Conn) Frame {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer c.SetReadDeadline(time.Time{})
	f, err := ReadFrame(c)
	if err != nil {
		t.Fatalf("a frame in time: %v", err)
	}
	return f
}

func write(t *testing.T, c net.Conn, f Frame) {
	t.Helper()
	if err := WriteFrame(c, f); err != nil {
		t.Fatal(err)
	}
}

func eventually(t *testing.T, term *Terminal) net.Conn {
	t.Helper()
	for i := 0; i < 250; i++ {
		if c, err := client(term); err == nil {
			return c
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no attach")
	return nil
}

func TestTerminalOnlyTheRunnerAnsweringTheWaitingStartIsTheTerminal(t *testing.T) {
	term, path := port(t)
	// Nothing is waiting yet: even the right token is dropped.
	if !closedConn(dialTerminal(t, path, "secret", "r1")) {
		t.Error("a hello with nothing waiting was kept")
	}
	if err := term.Expect("r1"); err != nil {
		t.Fatal(err)
	}
	for _, hello := range [][2]string{{"not-the-token", "r1"}, {"secret", "r2"}} {
		if !closedConn(dialTerminal(t, path, hello[0], hello[1])) {
			t.Errorf("hello %v was kept", hello)
		}
	}
	malformed, _ := net.Dial("unix", path)
	writeJSON(malformed, map[string]any{"version": runnerProtocol})
	if !closedConn(malformed) {
		t.Error("the malformed connection was kept")
	}
	extra, _ := net.Dial("unix", path)
	writeJSON(extra, map[string]any{"version": runnerProtocol, "token": "secret", "request_id": "r1", "uid": 0})
	if !closedConn(extra) {
		t.Error("a hello with an unknown field was kept")
	}
	term.mu.Lock()
	live := term.toGuest != nil
	term.mu.Unlock()
	if live {
		t.Fatal("a refused hello made the terminal live")
	}

	runner := dialTerminal(t, path, "secret", "r1")
	c := eventually(t, term)
	defer c.Close()
	_ = runner
	// A second runner for the same start is not the terminal either.
	if !closedConn(dialTerminal(t, path, "secret", "r1")) {
		t.Error("a second runner was kept")
	}
	if term.Expect("r3") == nil {
		t.Error("a live terminal took a second start")
	}
}

func TestTerminalOutputIsFilteredKeysAndSizesReachTheRunnerAndTheExitEndsIt(t *testing.T) {
	term, path := port(t)
	term.Expect("r1")
	term.Started(42)
	runner := dialTerminal(t, path, "secret", "r1")
	c := eventually(t, term)
	// The attach's size reaches the runner first, so the harness redraws.
	if f := next(t, runner); f.Kind != FrameResize || f.Size != size {
		t.Fatalf("first to the runner: %+v", f)
	}
	write(t, runner, Frame{Kind: FrameData, Data: []byte("\x1b]52;c;eA==\x07hi \x1b[31mred\x1b[0m")})
	if f := next(t, c); string(f.Data) != "hi \x1b[31mred\x1b[0m" {
		t.Errorf("client got %q", f.Data)
	}
	write(t, c, Frame{Kind: FrameData, Data: []byte("ls\r")})
	if f := next(t, runner); string(f.Data) != "ls\r" {
		t.Errorf("runner got %q", f.Data)
	}
	bigger := TTYSize{50, 200}
	write(t, c, Frame{Kind: FrameResize, Size: bigger})
	if f := next(t, runner); f.Kind != FrameResize || f.Size != bigger {
		t.Errorf("runner got %+v", f)
	}
	write(t, runner, Frame{Kind: FrameRefused, Count: 2})
	if f := next(t, c); f.Kind != FrameRefused || f.Count != 2 {
		t.Errorf("client got %+v", f)
	}
	write(t, runner, Frame{Kind: FrameExit, Code: 3})
	if f := next(t, c); f.Kind != FrameExit || f.Code != 3 {
		t.Errorf("client got %+v", f)
	}
	f := next(t, c)
	if f.Kind != FrameReport || f.Report.BytesIn != 3 || f.Report.Dropped["osc"] != 1 || f.Report.Refused != 2 {
		t.Errorf("report %+v %+v", f, f.Report)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := ReadFrame(c); err == nil {
		t.Error("the connection went on after the report")
	}
	if _, err := term.Attach(size); err == nil || !strings.Contains(err.Error(), "ended (exit 3)") {
		t.Errorf("attach after the end: %v", err)
	}
	// A harness that ended leaves room for another start.
	if err := term.Expect("r9"); err != nil {
		t.Error(err)
	}
}

func TestTerminalOneClientAtATimeAndALateOneGetsTheModesSetBeforeIt(t *testing.T) {
	term, path := port(t)
	term.Expect("r1")
	runner := dialTerminal(t, path, "secret", "r1")
	// Before anyone attaches, output is read and filtered, then discarded.
	write(t, runner, Frame{Kind: FrameData, Data: []byte("\x1b[?2004h\x1b[?25lbefore")})
	var first net.Conn
	for i := 0; i < 250; i++ {
		term.mu.Lock()
		read := term.bytesOut > 0
		term.mu.Unlock()
		if read {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	first = eventually(t, term)
	if f := next(t, first); string(f.Data) != "\x1b[?25l\x1b[?2004h" {
		t.Errorf("replay %q", f.Data)
	}
	if f := next(t, runner); f.Kind != FrameResize {
		t.Errorf("runner got %+v", f)
	}
	if _, err := client(term); err == nil || !strings.Contains(err.Error(), "another client") {
		t.Errorf("second client: %v", err)
	}
	first.Close()
	second := eventually(t, term)
	if f := next(t, second); string(f.Data) != "\x1b[?25l\x1b[?2004h" {
		t.Errorf("replay %q", f.Data)
	}
	write(t, runner, Frame{Kind: FrameData, Data: []byte("after")})
	if f := next(t, second); string(f.Data) != "after" {
		t.Errorf("got %q", f.Data)
	}
}

func TestTerminalAnAttachWaitsForAStartingHarnessAndRefusesWhenNoneWasStarted(t *testing.T) {
	term, path := port(t)
	var te *TerminalError
	if _, err := term.Attach(size); !errors.As(err, &te) || te.Kind != "not_found" {
		t.Errorf("nothing started: %v", err)
	}
	term.Expect("r1")
	got := make(chan int32, 1)
	go func() {
		a, err := term.Attach(size)
		if err != nil {
			got <- -1
			return
		}
		got <- a.Pid
	}()
	time.Sleep(200 * time.Millisecond)
	term.Started(7)
	dialTerminal(t, path, "secret", "r1")
	if pid := <-got; pid != 7 {
		t.Errorf("pid %d", pid)
	}

	failed, _ := port(t)
	failed.Expect("r1")
	failed.Cancel("r1")
	if _, err := failed.Attach(size); !errors.As(err, &te) || te.Kind != "not_found" {
		t.Errorf("after a failed start: %v", err)
	}
	if _, err := failed.Attach(TTYSize{0, 80}); !errors.As(err, &te) || te.Kind != "invalid_request" {
		t.Errorf("a zero size: %v", err)
	}
}

func TestTerminalAClientSendingAnythingButKeysOrASizeIsDetached(t *testing.T) {
	term, path := port(t)
	term.Expect("r1")
	runner := dialTerminal(t, path, "secret", "r1")
	first := eventually(t, term)
	next(t, runner)
	write(t, first, Frame{Kind: FrameExit, Code: 0})
	first.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := ReadFrame(first); err == nil {
		t.Error("the client stayed attached")
	}
	second := eventually(t, term)
	write(t, runner, Frame{Kind: FrameData, Data: []byte("still here")})
	if f := next(t, second); string(f.Data) != "still here" {
		t.Errorf("got %q", f.Data)
	}
}

func TestTerminalHellosPastTheLimitAreDropped(t *testing.T) {
	term, path := port(t)
	term.Expect("r1")
	for i := 0; i < pendingHellos; i++ {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	time.Sleep(100 * time.Millisecond)
	over, _ := net.Dial("unix", path)
	if !closedConn(over) {
		t.Errorf("connection %d awaiting its hello was kept", pendingHellos+1)
	}
}
