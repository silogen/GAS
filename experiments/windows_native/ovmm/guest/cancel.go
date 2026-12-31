// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package guest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
)

// ErrCancelled is an exec cancelled while it waited: it never ran.
var ErrCancelled = errors.New("exec cancelled before it ran")

// WatchCancel reads the line a caller may write after its exec request and
// closes the channel it returns if that is {"cancel":true} (sandbox-protocol
// ExecCancel). Any other line, or the end of r, cancels nothing. The read ends
// when the connection under r closes.
func WatchCancel(r *bufio.Reader) <-chan struct{} {
	cancelled := make(chan struct{})
	go func() {
		line, err := r.ReadBytes('\n')
		if err != nil {
			return
		}
		var frame struct {
			Cancel bool `json:"cancel"`
		}
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if json.Valid(line) && dec.Decode(&frame) == nil && frame.Cancel {
			close(cancelled)
		}
	}()
	return cancelled
}

// LockUntil locks mu, or returns ErrCancelled, without the lock, once
// cancelled closes. A nil channel never does.
func LockUntil(mu *sync.Mutex, cancelled <-chan struct{}) error {
	locked := make(chan struct{})
	go func() { mu.Lock(); close(locked) }()
	select {
	case <-locked:
	case <-cancelled:
		go func() { <-locked; mu.Unlock() }()
		return ErrCancelled
	}
	if isClosed(cancelled) {
		mu.Unlock()
		return ErrCancelled
	}
	return nil
}

func isClosed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// cancelWhile runs read, the wait for the reply to request running, and asks
// the runner to cancel that request if cancelled closes meanwhile. The runner
// still answers it, once its processes are dead, and ignores a cancel that
// arrives after its reply. The caller holds g.mu.
func (g *Guest) cancelWhile(running string, cancelled <-chan struct{}, read func() error) error {
	done, sent := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(sent)
		select {
		case <-cancelled:
			g.seq++
			// A failed write also fails the read.
			writeJSON(g.conn, map[string]any{"operation": "cancel", "version": runnerProtocol,
				"request_id": fmt.Sprintf("r%d", g.seq), "cancels": running})
		case <-done:
		}
	}()
	err := read()
	close(done)
	// The next request must not be written into the middle of a cancel.
	<-sent
	return err
}
