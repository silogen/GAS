// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package guest

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

// An interactive harness's terminal, on the host (sandbox-helper's
// terminal.rs). The runner dials terminalPort when it starts a harness with a
// tty. Any process in the guest can dial that port, so a connection is the
// terminal only if its hello carries this VM's runner token and the request
// id of the start waiting for it. The pty's output passes TermFilter on its
// way to one attached client at a time; keys and sizes go the other way.
// With no client attached the output is still read and filtered, then
// discarded, so the harness never blocks on a full pty and the filter never
// loses its place.

// terminalPort is sandbox-protocol TERMINAL_VSOCK_PORT.
const terminalPort = 10242

// MaxTerminalFrame is sandbox-protocol MAX_TERMINAL_FRAME.
const MaxTerminalFrame = 64 << 10

// MaxTTYSide is sandbox-protocol MAX_TTY_SIDE.
const MaxTTYSide = 1000

const (
	terminalHelloTimeout = 5 * time.Second
	maxTerminalHello     = 4096
	pendingHellos        = 4
	terminalQueue        = 64
)

// Frame kinds (sandbox-protocol terminal.rs).
const (
	FrameData    byte = 1
	FrameResize  byte = 2
	FrameExit    byte = 3
	FrameReport  byte = 4
	FrameRefused byte = 5
)

// Valid is TtySize::is_valid.
func (s TTYSize) Valid() bool {
	return s.Rows >= 1 && s.Rows <= MaxTTYSide && s.Cols >= 1 && s.Cols <= MaxTTYSide
}

// TerminalReport mirrors sandbox-protocol TerminalReport.
type TerminalReport struct {
	BytesOut uint64            `json:"bytes_out"`
	BytesIn  uint64            `json:"bytes_in"`
	Dropped  map[string]uint64 `json:"dropped"`
	Refused  uint64            `json:"refused"`
}

// Frame is one sandbox-protocol TerminalFrame; Kind says which field holds it.
type Frame struct {
	Kind   byte
	Data   []byte
	Size   TTYSize
	Code   int32
	Count  uint32
	Report *TerminalReport
}

// ReadFrame reads a kind byte, a big-endian u32 length and the payload.
// io.EOF at an end of stream that falls between frames.
func ReadFrame(r io.Reader) (Frame, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:1]); err != nil {
		return Frame{}, err
	}
	if _, err := io.ReadFull(r, header[1:]); err != nil {
		return Frame{}, io.ErrUnexpectedEOF
	}
	n := binary.BigEndian.Uint32(header[1:])
	if n > MaxTerminalFrame {
		return Frame{}, fmt.Errorf("terminal frame of %d bytes, more than %d", n, MaxTerminalFrame)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return Frame{}, io.ErrUnexpectedEOF
	}
	f := Frame{Kind: header[0]}
	four := func() (uint32, error) {
		if len(payload) != 4 {
			return 0, fmt.Errorf("terminal frame %d needs 4 bytes", f.Kind)
		}
		return binary.BigEndian.Uint32(payload), nil
	}
	switch f.Kind {
	case FrameData:
		f.Data = payload
	case FrameResize:
		v, err := four()
		if err != nil {
			return Frame{}, err
		}
		f.Size = TTYSize{Rows: uint16(v >> 16), Cols: uint16(v)}
		if !f.Size.Valid() {
			return Frame{}, fmt.Errorf("terminal size %dx%d is outside 1..=%d", f.Size.Rows, f.Size.Cols, MaxTTYSide)
		}
	case FrameExit:
		v, err := four()
		if err != nil {
			return Frame{}, err
		}
		f.Code = int32(v)
	case FrameRefused:
		v, err := four()
		if err != nil {
			return Frame{}, err
		}
		f.Count = v
	case FrameReport:
		f.Report = &TerminalReport{}
		dec := json.NewDecoder(bytes.NewReader(payload))
		dec.DisallowUnknownFields()
		if err := dec.Decode(f.Report); err != nil {
			return Frame{}, fmt.Errorf("terminal report: %v", err)
		}
	default:
		return Frame{}, fmt.Errorf("unknown terminal frame kind %d", f.Kind)
	}
	return f, nil
}

// WriteFrame writes one frame in a single write.
func WriteFrame(w io.Writer, f Frame) error {
	var payload []byte
	switch f.Kind {
	case FrameData:
		payload = f.Data
	case FrameResize:
		payload = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, f.Size.Rows), f.Size.Cols)
	case FrameExit:
		payload = binary.BigEndian.AppendUint32(nil, uint32(f.Code))
	case FrameRefused:
		payload = binary.BigEndian.AppendUint32(nil, f.Count)
	case FrameReport:
		var err error
		if payload, err = json.Marshal(f.Report); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown terminal frame kind %d", f.Kind)
	}
	if len(payload) > MaxTerminalFrame {
		return fmt.Errorf("terminal frame of %d bytes, more than %d", len(payload), MaxTerminalFrame)
	}
	buf := make([]byte, 0, 5+len(payload))
	buf = append(buf, f.Kind)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(payload)))
	_, err := w.Write(append(buf, payload...))
	return err
}

// TerminalError carries a sandbox-protocol ControlErrorKind.
type TerminalError struct{ Kind, Msg string }

func (e *TerminalError) Error() string { return e.Kind + ": " + e.Msg }

// queue is one direction's frames and the end of whoever reads them.
type queue struct {
	ch   chan Frame
	done chan struct{}
}

func newQueue() *queue { return &queue{ch: make(chan Frame, terminalQueue), done: make(chan struct{})} }

// send waits for room, and gives up once the reader has gone.
func (q *queue) send(f Frame) bool {
	select {
	case q.ch <- f:
		return true
	case <-q.done:
		return false
	}
}

func (q *queue) closed() bool {
	select {
	case <-q.done:
		return true
	default:
		return false
	}
}

// Terminal is one VM's terminal port.
type Terminal struct {
	token string
	ln    net.Listener

	mu       sync.Mutex
	awaiting string
	toGuest  *queue
	toClient *queue
	pid      int32
	ended    *int32
	filter   TermFilter
	bytesOut uint64
	bytesIn  uint64
	refused  uint64
	runner   net.Conn
}

// ListenTerminal accepts the runner's end on ln until Close.
func ListenTerminal(token string, ln net.Listener) *Terminal {
	t := &Terminal{token: token, ln: ln}
	go t.acceptLoop()
	return t
}

// Close stops accepting and drops the runner's connection.
func (t *Terminal) Close() {
	t.ln.Close()
	t.mu.Lock()
	runner := t.runner
	t.mu.Unlock()
	if runner != nil {
		runner.Close()
	}
}

func (t *Terminal) report() TerminalReport {
	return TerminalReport{BytesOut: t.bytesOut, BytesIn: t.bytesIn, Dropped: t.filter.Dropped(), Refused: t.refused}
}

// Expect, before a start_harness with a tty: the runner answering requestID
// may connect. A harness that ended leaves room for another.
func (t *Terminal) Expect(requestID string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.awaiting != "" || t.toGuest != nil {
		return &TerminalError{"rejected", "this sandbox already has a harness on a terminal"}
	}
	t.awaiting, t.toClient, t.pid, t.ended = requestID, nil, 0, nil
	t.filter, t.bytesOut, t.bytesIn, t.refused = TermFilter{}, 0, 0, 0
	return nil
}

// Started records the harness's pid.
func (t *Terminal) Started(pid int32) {
	t.mu.Lock()
	t.pid = pid
	t.mu.Unlock()
}

// Cancel: the start failed, and its runner may no longer connect.
func (t *Terminal) Cancel(requestID string) {
	t.mu.Lock()
	if t.awaiting == requestID {
		t.awaiting = ""
	}
	t.mu.Unlock()
}

// InUse says a harness was started on this terminal, running or not.
func (t *Terminal) InUse() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.awaiting != "" || t.toGuest != nil || t.ended != nil
}

type terminalHello struct {
	Version   int    `json:"version"`
	Token     string `json:"token"`
	RequestID string `json:"request_id"`
}

func (t *Terminal) admit(h terminalHello, conn net.Conn) *queue {
	t.mu.Lock()
	defer t.mu.Unlock()
	presented := strings.TrimRight(strings.SplitN(h.Token, "\n", 2)[0], "\x00")
	if h.Version != runnerProtocol || subtle.ConstantTimeCompare([]byte(presented), []byte(t.token)) != 1 ||
		t.awaiting == "" || t.awaiting != h.RequestID {
		return nil
	}
	q := newQueue()
	t.awaiting, t.toGuest, t.runner = "", q, conn
	return q
}

func (t *Terminal) acceptLoop() {
	pending := make(chan struct{}, pendingHellos)
	for {
		conn, err := t.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case pending <- struct{}{}:
		default:
			log.Printf("terminal port: too many connections awaiting their hello; dropped one")
			conn.Close()
			continue
		}
		go func() {
			r := bufio.NewReaderSize(conn, maxTerminalHello)
			conn.SetReadDeadline(time.Now().Add(terminalHelloTimeout))
			line, err := r.ReadSlice('\n')
			conn.SetReadDeadline(time.Time{})
			<-pending
			var h terminalHello
			ok := err == nil
			if ok {
				dec := json.NewDecoder(bytes.NewReader(line))
				dec.DisallowUnknownFields()
				ok = dec.Decode(&h) == nil
			}
			var keys *queue
			if ok {
				keys = t.admit(h, conn)
			}
			if keys == nil {
				log.Printf("a connection on the terminal port was not this VM's runner answering a start; dropped")
				conn.Close()
				return
			}
			t.serveGuest(conn, r, keys)
		}()
	}
}

// serveGuest relays the runner's end: output through the filter to the
// client, keys and sizes to the runner, until the harness exits or the
// connection ends.
func (t *Terminal) serveGuest(conn net.Conn, r io.Reader, keys *queue) {
	go func() {
		for {
			select {
			case f := <-keys.ch:
				if WriteFrame(conn, f) != nil {
					return
				}
			case <-keys.done:
				return
			}
		}
	}()
	exit := int32(-1)
	for {
		f, err := ReadFrame(r)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				log.Printf("terminal from the runner failed: %v", err)
			}
			break
		}
		switch f.Kind {
		case FrameData:
			t.mu.Lock()
			t.bytesOut += uint64(len(f.Data))
			var shown []byte
			t.filter.Feed(f.Data, &shown)
			client := t.toClient
			t.mu.Unlock()
			if len(shown) > 0 && client != nil {
				client.send(Frame{Kind: FrameData, Data: shown})
			}
			continue
		case FrameRefused:
			t.mu.Lock()
			t.refused += uint64(f.Count)
			client := t.toClient
			t.mu.Unlock()
			if client != nil {
				client.send(f)
			}
			continue
		case FrameExit:
			exit = f.Code
		default:
			log.Printf("the runner sent frame %d, which only a client sends; terminal closed", f.Kind)
		}
		break
	}
	close(keys.done)
	conn.Close()
	t.mu.Lock()
	t.ended, t.toGuest, t.runner = &exit, nil, nil
	client, report := t.toClient, t.report()
	t.toClient = nil
	t.mu.Unlock()
	log.Printf("harness terminal ended: exit %d, %d bytes out, %d in, dropped %v, refused %d",
		exit, report.BytesOut, report.BytesIn, report.Dropped, report.Refused)
	if client != nil {
		client.send(Frame{Kind: FrameExit, Code: exit})
		client.send(Frame{Kind: FrameReport, Report: &report})
		close(client.ch)
	}
}

// Attach is a client's place on the terminal until ServeClient returns.
type Attach struct {
	Pid int32
	t   *Terminal
	q   *queue
}

// Attach attaches a client of size, waiting up to the hello timeout for a
// harness that is still starting. One client at a time.
func (t *Terminal) Attach(size TTYSize) (*Attach, error) {
	if !size.Valid() {
		return nil, &TerminalError{"invalid_request", fmt.Sprintf("a terminal has 1..=%d rows and columns", MaxTTYSide)}
	}
	deadline := time.Now().Add(terminalHelloTimeout)
	for {
		a, guest, err := t.tryAttach()
		if err != nil {
			return nil, err
		}
		if a != nil {
			// A size, even an unchanged one, makes the harness draw its
			// screen again for the new client.
			guest.send(Frame{Kind: FrameResize, Size: size})
			return a, nil
		}
		if time.Now().After(deadline) {
			return nil, &TerminalError{"unavailable", "the harness's terminal did not connect"}
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (t *Terminal) tryAttach() (*Attach, *queue, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ended != nil {
		return nil, nil, &TerminalError{"rejected", fmt.Sprintf("the harness on this terminal has ended (exit %d)", *t.ended)}
	}
	if t.toGuest == nil {
		if t.awaiting != "" {
			return nil, nil, nil
		}
		return nil, nil, &TerminalError{"not_found", "no harness was started on a terminal in this sandbox"}
	}
	if t.toClient != nil && !t.toClient.closed() {
		return nil, nil, &TerminalError{"rejected", "another client is attached to this terminal"}
	}
	q := newQueue()
	// The modes the harness set before this client came, ahead of anything
	// it draws after: the queue is new, so this does not block.
	if replay := t.filter.Replay(); len(replay) > 0 {
		q.ch <- Frame{Kind: FrameData, Data: replay}
	}
	t.toClient = q
	return &Attach{Pid: t.pid, t: t, q: q}, t.toGuest, nil
}

// ServeClient serves an attached client until it leaves or the harness
// ends. Only keys and sizes are read from it.
func ServeClient(a *Attach, rw io.ReadWriter) {
	stop := make(chan struct{}, 2)
	go func() {
		defer func() { stop <- struct{}{} }()
		for {
			select {
			case f, ok := <-a.q.ch:
				if !ok || WriteFrame(rw, f) != nil || f.Kind == FrameReport {
					return
				}
			case <-a.q.done:
				return
			}
		}
	}()
	go func() {
		defer func() { stop <- struct{}{} }()
		for {
			f, err := ReadFrame(rw)
			if err != nil {
				if !errors.Is(err, io.EOF) {
					log.Printf("terminal client: %v; detached", err)
				}
				return
			}
			if f.Kind != FrameData && f.Kind != FrameResize {
				log.Printf("a terminal client sent something other than keys or a size; detached")
				return
			}
			a.t.mu.Lock()
			a.t.bytesIn += uint64(len(f.Data))
			guest := a.t.toGuest
			a.t.mu.Unlock()
			if guest == nil || !guest.send(f) {
				return
			}
		}
	}()
	<-stop
	close(a.q.done)
	a.t.mu.Lock()
	if a.t.toClient == a.q {
		a.t.toClient = nil
	}
	a.t.mu.Unlock()
}
