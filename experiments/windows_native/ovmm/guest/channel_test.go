// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package guest

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"strings"
	"testing"
)

// runner answers each request on c with the next of replies: a reply line,
// then the bytes that follow it.
func runner(t *testing.T, c net.Conn, replies ...[]byte) {
	r := bufio.NewReader(c)
	go func() {
		for _, reply := range replies {
			if _, err := r.ReadBytes('\n'); err != nil {
				return
			}
			c.Write(reply)
		}
	}()
}

func pipeGuest(t *testing.T) (*Guest, net.Conn) {
	host, guest := net.Pipe()
	t.Cleanup(func() { host.Close(); guest.Close() })
	return &Guest{AxisMode: AxisMode, Enforcement: Enforcement{Probed: true, CanaryBlocked: true},
		conn: host, r: bufio.NewReaderSize(host, 1<<20), cleanup: func() {}}, guest
}

func exportReady(t *testing.T, archive []byte, sha string) []byte {
	b, err := json.Marshal(map[string]any{"status": "export_ready", "version": runnerProtocol, "request_id": "r1", "bytes": len(archive), "sha256": sha})
	if err != nil {
		t.Fatal(err)
	}
	return append(append(b, '\n'), archive...)
}

func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

var executed = strings.Replace(execReply, `"r1"`, `"r2"`, 1)

func TestExportCarriesBothDigests(t *testing.T) {
	g, c := pipeGuest(t)
	archive := []byte(strings.Repeat("a", 2048))
	runner(t, c, exportReady(t, archive, digest(archive)))
	got, err := g.Export("", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := got.Checked(); err != nil || string(b) != string(archive) {
		t.Fatalf("Checked: %v", err)
	}
}

func TestExportThatArrivesChangedIsCorrupt(t *testing.T) {
	g, c := pipeGuest(t)
	archive := []byte(strings.Repeat("a", 2048))
	wire := append([]byte(nil), archive...)
	wire[100] = 'B'
	runner(t, c, exportReady(t, wire, digest(archive)), []byte(executed))
	got, err := g.Export("", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := got.Checked(); err == nil || !strings.HasPrefix(err.Error(), "extract:") {
		t.Fatalf("Checked = %v, want an extract: error the caller re-exports on", err)
	}
	if got.ReceivedSHA256 != digest(wire) || got.RunnerSHA256 != digest(archive) {
		t.Fatalf("digests %s / %s", got.ReceivedSHA256, got.RunnerSHA256)
	}
	if _, err := g.Exec("probe", []string{"true"}, Workspace, nil, 1e9, "", nil); err != nil {
		t.Fatalf("the channel is out of step after a changed export: %v", err)
	}
}

// helper.rs RepeatedZeroTail: the archive matches its digest and a zero
// block is left before the next reply.
func TestRepeatedZeroTailDoesNotBreakTheNextReply(t *testing.T) {
	g, c := pipeGuest(t)
	archive := append([]byte(strings.Repeat("a", 1024)), make([]byte, 1024)...)
	runner(t, c, append(exportReady(t, archive, digest(archive)), make([]byte, 512)...), []byte(executed))
	got, err := g.Export("", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := got.Checked(); err != nil {
		t.Fatal(err)
	}
	out, err := g.Exec("probe", []string{"true"}, Workspace, nil, 1e9, "", nil)
	if err != nil || out.Stdout != "ok" {
		t.Fatalf("exec after a repeated zero tail: %v %+v", err, out)
	}
}

func TestDrainStaleDropsWhatACorruptExportLeft(t *testing.T) {
	g, c := pipeGuest(t)
	archive := []byte(strings.Repeat("a", 1024))
	runner(t, c, append(exportReady(t, archive, digest(archive)[:63]+"0"), []byte("surplus bytes of a repeated block")...), []byte(executed))
	if _, err := g.Export("", 1<<20); err != nil {
		t.Fatal(err)
	}
	if n := g.DrainStale(); n != len("surplus bytes of a repeated block") {
		t.Fatalf("drained %d bytes", n)
	}
	if out, err := g.Exec("probe", []string{"true"}, Workspace, nil, 1e9, "", nil); err != nil || out.Stdout != "ok" {
		t.Fatalf("exec after drain: %v %+v", err, out)
	}
}
