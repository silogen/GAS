// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package guest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// unixPair is a connected pair of AF_UNIX stream sockets, as the hybrid
// vsock hands the helper on Windows.
func unixPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	path := sockPath(t, "p.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

// splice runs Splice between a guest pair and a gateway pair and returns the
// guest's and the gateway's ends.
func splice(t *testing.T, max int64) (guest, gateway net.Conn, done chan struct{}) {
	t.Helper()
	guest, helperGuest := unixPair(t)
	gateway, helperGateway := unixPair(t)
	done = make(chan struct{})
	go func() { Splice(helperGuest, helperGateway, max); close(done) }()
	return guest, gateway, done
}

// readAll reads c to its end through endReader, as the helper does.
func readAll(t *testing.T, c net.Conn) []byte {
	t.Helper()
	type result struct {
		got []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		got, err := io.ReadAll(endReader(c))
		ch <- result{got, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatal(r.err)
		}
		return r.got
	case <-time.After(2 * time.Second):
		c.Close()
		t.Fatal("no end within 2 s")
		return nil
	}
}

func waitDone(t *testing.T, done chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("splice hung")
	}
}

func TestSpliceCopiesMalformedBytesUnparsed(t *testing.T) {
	guest, gateway, done := splice(t, 1024)
	want := []byte{0xff, 0x00, 0x7f, '{', 0x00}
	guest.Write(want)
	guest.(*net.UnixConn).CloseWrite()
	if got := readAll(t, gateway); !bytes.Equal(got, want) {
		t.Fatalf("gateway got %v, want %v", got, want)
	}
	gateway.Close()
	waitDone(t, done)
}

func TestSpliceEmptyConnect(t *testing.T) {
	guest, gateway, done := splice(t, 1024)
	guest.Close()
	if got := readAll(t, gateway); len(got) != 0 {
		t.Fatalf("gateway got %d bytes", len(got))
	}
	gateway.Close()
	waitDone(t, done)
}

func TestSpliceStopsAtMax(t *testing.T) {
	guest, gateway, done := splice(t, 64)
	go guest.Write(bytes.Repeat([]byte("A"), 200))
	if got := readAll(t, gateway); len(got) > 64 {
		t.Fatalf("gateway got %d bytes past the 64-byte cap", len(got))
	}
	waitDone(t, done)
}

// The response still reaches a guest that half-closed after its request.
func TestSpliceAnswersAfterGuestHalfClose(t *testing.T) {
	guest, gateway, done := splice(t, 1<<20)
	guest.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	guest.(*net.UnixConn).CloseWrite()
	readAll(t, gateway)
	gateway.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
	gateway.Close()
	if got := string(readAll(t, guest)); got != "HTTP/1.1 200 OK\r\n\r\n" {
		t.Fatalf("guest got %q", got)
	}
	waitDone(t, done)
}

// bytePipe hides CloseWrite, as a byte-mode named pipe has none. It reads
// through endReader itself, since Splice no longer sees the socket under it.
type bytePipe struct{ net.Conn }

func (p bytePipe) Read(b []byte) (int, error) { return endReader(p.Conn).Read(b) }

// The guest's keep-alive connection closes as soon as the gateway closes
// its pipe, before the guest writes again.
func TestSpliceClosesTheGuestWhenTheGatewayPipeCloses(t *testing.T) {
	guest, helperGuest := unixPair(t)
	gateway, helperGateway := unixPair(t)
	done := make(chan struct{})
	go func() { Splice(helperGuest, bytePipe{helperGateway}, 1<<20); close(done) }()
	guest.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	request := make([]byte, 18)
	if _, err := io.ReadFull(gateway, request); err != nil {
		t.Fatal(err)
	}
	gateway.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
	gateway.Close()
	if got := string(readAll(t, guest)); got != "HTTP/1.1 200 OK\r\n\r\n" {
		t.Fatalf("guest got %q", got)
	}
	waitDone(t, done)
}

func TestSpliceRandomPayloadsBothWays(t *testing.T) {
	rng := rand.New(rand.NewSource(0xC0FFEE42))
	for i := 0; i < 32; i++ {
		payload := make([]byte, 1+rng.Intn(2048))
		rng.Read(payload)
		max := int64(1 + rng.Intn(1024))
		guest, gateway, done := splice(t, max)
		go func() { guest.Write(payload); guest.(*net.UnixConn).CloseWrite() }()
		want := payload
		if int64(len(want)) > max {
			want = want[:max]
		}
		if got := readAll(t, gateway); !bytes.Equal(got, want) {
			t.Fatalf("iter %d: %d bytes reached the gateway, want %d", i, len(got), len(want))
		}
		gateway.Close()
		waitDone(t, done)
	}
	for i := 0; i < 16; i++ {
		payload := make([]byte, 1+rng.Intn(512))
		rng.Read(payload)
		guest, gateway, done := splice(t, 4096)
		gateway.Write(payload)
		gateway.Close()
		if got := readAll(t, guest); !bytes.Equal(got, payload) {
			t.Fatalf("reverse iter %d: guest got %d bytes, want %d", i, len(got), len(payload))
		}
		guest.Close()
		waitDone(t, done)
	}
}

func npmTarball(t *testing.T, files map[string][]byte) string {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, body := range files {
		tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(body))})
		tw.Write(body)
	}
	tw.Close()
	zw.Close()
	path := filepath.Join(t.TempDir(), "pkg.tgz")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadClaudePackage(t *testing.T) {
	elf := append([]byte("\x7fELF"), bytes.Repeat([]byte{1}, 100)...)
	meta := []byte(`{"name":"@anthropic-ai/claude-code-linux-x64","version":"2.1.317"}`)
	pkg, err := ReadClaudePackage(npmTarball(t, map[string][]byte{"package/claude": elf, "package/package.json": meta}))
	if err != nil {
		t.Fatal(err)
	}
	if pkg.Version != "2.1.317" || !bytes.Equal(pkg.ELF, elf) {
		t.Fatalf("got version %q and %d bytes", pkg.Version, len(pkg.ELF))
	}
	for name, files := range map[string]map[string][]byte{
		"another package": {"package/claude": elf, "package/package.json": []byte(`{"name":"@anthropic-ai/claude-code-win32-x64","version":"2.1.317"}`)},
		"not an ELF":      {"package/claude": []byte("MZ\x90\x00"), "package/package.json": meta},
		"no executable":   {"package/package.json": meta},
	} {
		if _, err := ReadClaudePackage(npmTarball(t, files)); err == nil {
			t.Errorf("%s: read without an error", name)
		}
	}
}
