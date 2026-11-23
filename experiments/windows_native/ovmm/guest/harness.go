// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package guest

import (
	"bufio"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"runtime"
	"sync"
	"time"
)

// harnessPort is the vsock port the guest's axis-channel guest-proxy dials
// for the gateway (sandbox-protocol HARNESS_VSOCK_PORT).
const harnessPort = 10241

// MaxHarnessBytes caps each direction of one harness connection, so a hostile
// guest cannot grow the helper without bound (harness_forward.rs).
const MaxHarnessBytes = 64 << 20

// TTYSize mirrors sandbox-protocol TtySize.
type TTYSize struct {
	Rows uint16 `json:"rows"`
	Cols uint16 `json:"cols"`
}

// HarnessStart is the runner's StartHarness request, less its version and id.
type HarnessStart struct {
	Argv       []string          `json:"argv"`
	Cwd        string            `json:"cwd"`
	Env        map[string]string `json:"env"`
	Wait       bool              `json:"wait"`
	TimeoutMs  uint64            `json:"timeout_ms"`
	MCPJSON    *string           `json:"mcp_json,omitempty"`
	ClaudeJSON *string           `json:"claude_json,omitempty"`
	TTY        *TTYSize          `json:"tty,omitempty"`
}

// HarnessStarted is the runner's HarnessStarted response.
type HarnessStarted struct {
	Pid      int32  `json:"pid"`
	UID      uint32 `json:"uid"`
	Waited   bool   `json:"waited"`
	ExitCode *int32 `json:"exit_code,omitempty"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

// StartHarness asks the runner to start the harness as GUEST_HARNESS_UID
// under its harness profile. expect, when set, is told the request id before
// the request is sent, so a terminal can wait for the runner's hello under it.
func (g *Guest) StartHarness(spec HarnessStart, expect func(requestID string) error) (HarnessStarted, error) {
	if spec.Env == nil {
		spec.Env = map[string]string{}
	}
	req := map[string]any{"operation": "start_harness", "argv": spec.Argv, "cwd": spec.Cwd, "env": spec.Env,
		"wait": spec.Wait, "timeout_ms": spec.TimeoutMs}
	if spec.MCPJSON != nil {
		req["mcp_json"] = *spec.MCPJSON
	}
	if spec.ClaudeJSON != nil {
		req["claude_json"] = *spec.ClaudeJSON
	}
	if spec.TTY != nil {
		req["tty"] = spec.TTY
	}
	deadline := 15 * time.Second
	if spec.Wait {
		deadline = time.Duration(spec.TimeoutMs)*time.Millisecond + 30*time.Second
	}
	var out struct {
		HarnessStarted
		reply
	}
	err := g.exchange(req, nil, deadline, expect, func(r *bufio.Reader) error { return readJSON(r, &out) })
	if err != nil {
		return HarnessStarted{}, err
	}
	if err := out.check("harness_started"); err != nil {
		return HarnessStarted{}, err
	}
	return out.HarnessStarted, nil
}

// forwardHarness splices each guest connection on harnessPort to a fresh
// connection from dial: bytes only, no HTTP parse, the gateway owns the
// request syntax (harness_forward.rs).
func forwardHarness(ln net.Listener, dial func() (net.Conn, error)) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			gw, err := dial()
			if err != nil {
				log.Printf("harness forward: %v", err)
				return
			}
			defer gw.Close()
			Splice(c, gw, MaxHarnessBytes)
		}()
	}
}

// Splice copies both directions until EOF or max bytes on either side
// (harness_forward.rs splice_limited). A side that ends at EOF half-closes
// the other where it can (a byte-mode pipe cannot, and the other direction
// then runs until its own end); one that reaches max, or fails, closes both.
// So does the EOF of a side that cannot half-close: the gateway's byte-mode
// pipe ends only when the gateway closes it (an idle keep-alive connection
// after 5 s), and the guest has to see that close then, not as a reset on
// its next request.
// repostEvery bounds how late a Windows AF_UNIX read sees its peer's close.
const repostEvery = 250 * time.Millisecond

// endReader reads c so that the peer's close is seen. On Windows, a read that
// is already pending on an accepted AF_UNIX socket often never completes when
// the peer closes, while a read posted after the close returns EOF; so the
// read is ended every repostEvery and posted again. No bytes are lost: a read
// that times out has taken none.
func endReader(c net.Conn) io.Reader {
	if _, ok := c.(*net.UnixConn); !ok || runtime.GOOS != "windows" {
		return c
	}
	return reposter{c}
}

type reposter struct{ c net.Conn }

func (r reposter) Read(p []byte) (int, error) {
	for {
		r.c.SetReadDeadline(time.Now().Add(repostEvery))
		n, err := r.c.Read(p)
		if n > 0 || err == nil {
			return n, nil
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			return 0, err
		}
	}
}

func Splice(a, b net.Conn, max int64) (ab, ba int64) {
	var wg sync.WaitGroup
	var once sync.Once
	closeBoth := func() { once.Do(func() { a.Close(); b.Close() }) }
	copyDir := func(dst, src net.Conn, n *int64) {
		defer wg.Done()
		var err error
		*n, err = io.Copy(dst, io.LimitReader(endReader(src), max))
		if err != nil || *n >= max {
			closeBoth()
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		if _, ok := src.(interface{ CloseWrite() error }); !ok {
			closeBoth()
		}
	}
	wg.Add(2)
	go copyDir(b, a, &ab)
	go copyDir(a, b, &ba)
	wg.Wait()
	closeBoth()
	return ab, ba
}
