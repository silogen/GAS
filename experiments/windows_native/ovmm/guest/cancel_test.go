// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package guest

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func isCancelled(c <-chan struct{}, within time.Duration) bool {
	select {
	case <-c:
		return true
	case <-time.After(within):
		return false
	}
}

func TestWatchCancelTakesOnlyTheCancelFrame(t *testing.T) {
	for line, want := range map[string]bool{
		`{"cancel":true}` + "\n":          true,
		`{"cancel":false}` + "\n":         false,
		`{"cancel":true,"x":1}` + "\n":    false,
		`{"cancel":true} trailing` + "\n": false,
		"\n":                              false,
		`{"cancel":true}`:                 false, // cut short
		"":                                false, // the caller only went away
	} {
		within := 50 * time.Millisecond
		if want {
			within = 5 * time.Second
		}
		if got := isCancelled(WatchCancel(bufio.NewReader(strings.NewReader(line))), within); got != want {
			t.Errorf("%q: cancelled = %v", line, got)
		}
	}
}

func TestExecCancelledWhileItRunsIsKilledByTheRunnerAndAnswers(t *testing.T) {
	g, c := pipeGuest(t)
	cancelled := make(chan struct{})
	seen := make(chan map[string]any, 3)
	go func() {
		dec := json.NewDecoder(c)
		next := func() map[string]any {
			var op map[string]any
			if dec.Decode(&op) != nil {
				return nil
			}
			seen <- op
			return op
		}
		next()
		close(cancelled)
		next()
		killed := strings.NewReplacer(`"exit_code":0`, `"exit_code":-1`, `"timed_out":false`, `"timed_out":true`,
			`"stderr":""`, `"stderr":"request cancelled"`).Replace(execReply)
		c.Write([]byte(killed))
		next()
		c.Write([]byte(strings.Replace(execReply, `"r1"`, `"r3"`, 1)))
	}()
	out, err := g.ExecUntil(cancelled, "probe", []string{"sleep", "60"}, Workspace, nil, time.Minute, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.TimedOut == nil || !*out.TimedOut || out.ExitCode != -1 || out.Stderr != "request cancelled" {
		t.Errorf("a cancelled exec answered %+v", out)
	}
	exec, cancel := <-seen, <-seen
	if cancel["operation"] != "cancel" || cancel["cancels"] != exec["request_id"] || cancel["request_id"] == exec["request_id"] ||
		cancel["version"] != float64(runnerProtocol) || len(cancel) != 4 {
		t.Errorf("cancel frame %v for exec %v", cancel, exec["request_id"])
	}
	if out, err := g.Exec("probe", []string{"true"}, Workspace, nil, time.Second, "", nil); err != nil || out.Stdout != "ok" {
		t.Errorf("the next exec: %+v, %v", out, err)
	}
}

func TestExecCancelledBeforeItIsSentNeverReachesTheRunner(t *testing.T) {
	g, c := pipeGuest(t)
	cancelled := make(chan struct{})
	close(cancelled)
	if _, err := g.ExecUntil(cancelled, "probe", []string{"true"}, Workspace, nil, time.Second, "", nil); !errors.Is(err, ErrCancelled) {
		t.Fatalf("err = %v", err)
	}
	if g.broken {
		t.Error("the channel is still in step, but marked broken")
	}
	c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	var ne net.Error
	if n, err := c.Read(make([]byte, 1)); n != 0 || !errors.As(err, &ne) || !ne.Timeout() {
		t.Errorf("the runner was sent %d bytes, %v", n, err)
	}
}

func TestLockUntilGivesUpTheWaitAndLeavesTheLockUsable(t *testing.T) {
	var mu sync.Mutex
	mu.Lock()
	cancelled, result := make(chan struct{}), make(chan error, 1)
	go func() { result <- LockUntil(&mu, cancelled) }()
	close(cancelled)
	select {
	case err := <-result:
		if !errors.Is(err, ErrCancelled) {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled wait still waits for the lock")
	}
	mu.Unlock()
	if err := LockUntil(&mu, nil); err != nil {
		t.Fatal(err)
	}
	mu.Unlock()
	if err := LockUntil(&mu, cancelled); !errors.Is(err, ErrCancelled) {
		t.Errorf("a free lock and a cancelled call: %v", err)
	}
	mu.Lock()
	mu.Unlock()
}
