// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Package guest boots the unmodified GAS guest (kernel, rootfs,
// sandbox-runner, AXIS) under OpenVMM and speaks the runner protocol of
// sandbox-protocol/src/runner.rs to it over OpenVMM's hybrid vsock.
package guest

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"ovmm/broker"
)

// Workspace is where the runner mounts the session workspace disk.
const Workspace = "/work/session"

// runnerPort is the vsock port sandbox-runner dials (sandbox-protocol RUNNER_PORT).
const runnerPort = 10240

// runnerProtocol is sandbox-protocol's RUNNER_PROTOCOL_VERSION; the runner
// refuses a request of any other version.
const runnerProtocol = 4

// AxisMode is the only pin supported by the OpenVMM backend.
const AxisMode = "per_call"

// CheckMode runs before opening the control pipe and before standalone boots.
func CheckMode() error {
	mode, set := os.LookupEnv("GAS_EXPERIMENTAL_AXIS_MODE")
	profile := strings.TrimSpace(os.Getenv("GAS_PROFILE"))
	if set && (mode != AxisMode || os.Getenv("GAS_LAYOUT") != "user" || (profile != "" && profile != "dev")) {
		return errors.New("GAS_EXPERIMENTAL_AXIS_MODE: OpenVMM supports only per_call, explicit only in a dev checkout")
	}
	return nil
}

// staleDrainIdle is how long the channel stays quiet before DrainStale
// takes it as empty (helper.rs STALE_DRAIN_IDLE).
const staleDrainIdle = 500 * time.Millisecond

// Image is the shared, read-only part of every VM.
type Image struct {
	OpenVMM   string // openvmm.exe
	Kernel    string // vmlinux
	Rootfs    string // rootfs.ext4, attached read-only
	Workspace string // empty ext4 template, copied per VM
	Mem       string // e.g. "1G"
	VCPUs     int
	// DenseDisk copies the workspace template byte for byte (for comparison).
	DenseDisk bool
	// Harness is the read-only harness drive every VM shares, the guest's
	// /dev/vdd mounted at /harness; "" attaches none.
	Harness string
	// HarnessDial, when set, connects each guest connection on harnessPort
	// to the gateway; nil leaves the port closed.
	HarnessDial func() (net.Conn, error)
	// WorkspaceDisk, when set, is attached as the workspace in place of a
	// copy of Workspace, and outlives the VM.
	WorkspaceDisk string
}

// ImageIn returns the image laid out as the experiment ships it in dir.
func ImageIn(dir string) Image {
	return Image{
		OpenVMM:   filepath.Join(dir, "openvmm.exe"),
		Kernel:    filepath.Join(dir, "vmlinux-6.18"),
		Rootfs:    filepath.Join(dir, "rootfs.ext4"),
		Workspace: filepath.Join(dir, "workspace.ext4"),
		Mem:       "1G",
		VCPUs:     2,
	}
}

// Enforcement mirrors sandbox-protocol EnforcementReport.
type Enforcement struct {
	Probed        bool     `json:"probed"`
	CanaryBlocked bool     `json:"canary_blocked"`
	Degraded      []string `json:"degraded"`
	AxisSHA256    string   `json:"axis_sha256"`
	PolicySHA256  string   `json:"policy_sha256"`
	Detail        string   `json:"detail,omitempty"`
}

// Enforcing matches EnforcementReport::enforcing.
func (e Enforcement) Enforcing() bool {
	return e.Probed && e.CanaryBlocked && len(e.Degraded) == 0
}

// Execution is the runner's per-call evidence. A missing boolean must
// never decode to a valid false in a degraded or timed-out result.
type Execution struct {
	LeaseID      string `json:"lease_id"`
	AxisMode     string `json:"axis_mode"`
	PolicyDigest string `json:"policy_digest"`
	AxisInvoked  bool   `json:"axis_invoked"`
	AxisEnforced *bool  `json:"axis_enforced"`
	AxisStarts   uint32 `json:"axis_starts"`
}

var digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

// Exec is the runner's Executed response.
type Exec struct {
	Execution  Execution `json:"execution"`
	TimedOut   *bool     `json:"timed_out"`
	ExitCode   int       `json:"exit_code"`
	Stdout     string    `json:"stdout"`
	Stderr     string    `json:"stderr"`
	Degraded   []string  `json:"degraded"`
	DurationMs uint64    `json:"duration_ms"`
}

// Limits mirrors sandbox-protocol CallLimits: the runner puts the call in a
// cgroup with them and refuses a call it cannot limit.
type Limits struct {
	Tasks     uint32 `json:"tasks"`
	MemoryMB  uint64 `json:"memory_mb"`
	CPUMillis uint32 `json:"cpu_millis"`
}

// RunnerError is an Error response from the runner; Kind is a
// sandbox-protocol RunnerErrorKind ("timed_out", "invalid_request", ...).
type RunnerError struct {
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

func (e *RunnerError) Error() string { return "runner " + e.Kind + ": " + e.Message }

// reply is the envelope common to every runner response.
type reply struct {
	Version   int          `json:"version"`
	RequestID string       `json:"request_id"`
	Status    string       `json:"status"`
	Error     *RunnerError `json:"error"`
}

func (r reply) check(want string) error {
	if r.Status == want {
		return nil
	}
	if r.Status == "error" && r.Error != nil {
		return r.Error
	}
	return fmt.Errorf("runner answered %q, want %q", r.Status, want)
}

// Guest is one booted VM whose runner has connected and proved enforcement.
// Its methods serialize requests: the runner channel carries one at a time.
type Guest struct {
	AxisMode    string
	Enforcement Enforcement
	DiskMs      float64
	BootMs      float64
	// Terminal is the harness's terminal port; nil without a harness drive.
	Terminal *Terminal

	mu      sync.Mutex
	conn    net.Conn
	r       *bufio.Reader
	seq     int
	broken  bool
	cleanup func()
}

// Boot starts a VM in vmDir (created, and removed again by Close). AF_UNIX
// paths are capped at 108 bytes on Windows too and OpenVMM appends a 45-byte
// port suffix to the vsock base, so vmDir must be short.
func Boot(img Image, vmDir string) (g *Guest, err error) {
	if err := CheckMode(); err != nil {
		return nil, err
	}
	if n := len(filepath.Join(vmDir, "vsock")) + 45; n > 107 {
		return nil, fmt.Errorf("vsock path would be %d bytes; AF_UNIX allows 107", n)
	}
	os.RemoveAll(vmDir)
	if err := os.MkdirAll(vmDir, 0o755); err != nil {
		return nil, err
	}
	var cleanups []func()
	cleanup := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}
	cleanups = append(cleanups, func() { removeDir(vmDir) })
	defer func() {
		if err != nil {
			cleanup()
		}
	}()

	tDisk := time.Now()
	workspace := img.WorkspaceDisk
	if workspace == "" {
		workspace = filepath.Join(vmDir, "workspace.ext4")
		copyDisk := copySparse
		if img.DenseDisk {
			copyDisk = copyDense
		}
		if err := copyDisk(img.Workspace, workspace); err != nil {
			return nil, fmt.Errorf("workspace disk: %w", err)
		}
	}
	tok := make([]byte, 32)
	if _, err := rand.Read(tok); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(tok)
	tokenImg := make([]byte, 4096)
	copy(tokenImg, fmt.Sprintf("%s\n%d\n", token, time.Now().Unix()))
	if err := os.WriteFile(filepath.Join(vmDir, "token.img"), tokenImg, 0o644); err != nil {
		return nil, err
	}
	diskMs := ms(time.Since(tDisk))

	base := filepath.Join(vmDir, "vsock")
	ln, err := net.Listen("unix", vsockPath(base, runnerPort))
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	cleanups = append(cleanups, func() { ln.Close() })
	if img.HarnessDial != nil {
		hl, err := net.Listen("unix", vsockPath(base, harnessPort))
		if err != nil {
			return nil, fmt.Errorf("listen harness: %w", err)
		}
		cleanups = append(cleanups, func() { hl.Close() })
		go forwardHarness(hl, img.HarnessDial)
	}
	var term *Terminal
	if img.Harness != "" {
		tl, err := net.Listen("unix", vsockPath(base, terminalPort))
		if err != nil {
			return nil, fmt.Errorf("listen terminal: %w", err)
		}
		term = ListenTerminal(token, tl)
		cleanups = append(cleanups, term.Close)
	}
	args := []string{"-k", img.Kernel,
		"-c", "console=ttyS0 reboot=k panic=-1 quiet ro root=/dev/vda init=/sbin/sandbox-init i8042.noaux i8042.nomux i8042.dumbkbd sandbox.axis_mode=" + AxisMode,
		"-m", img.Mem, "-p", fmt.Sprint(img.VCPUs), "--no-vmbus", "--com1", "file=" + filepath.Join(vmDir, "com1.log"),
		"--pcie-root-complex", "rc0",
		"--pcie-root-port", "rc0:rp0", "--pcie-root-port", "rc0:rp1", "--pcie-root-port", "rc0:rp2", "--pcie-root-port", "rc0:rp3",
		"--virtio-blk", "file:" + img.Rootfs + ",ro,pcie_port=rp0",
		"--virtio-blk", "file:" + workspace + ",pcie_port=rp1",
		"--virtio-blk", "file:" + filepath.Join(vmDir, "token.img") + ",ro,pcie_port=rp2",
		"--virtio-vsock-bus", "pcie:rp3", "--virtio-vsock-path", base}
	// sandbox-init names the drives in this order: the harness drive must be
	// the fourth virtio-blk device, vdd.
	if img.Harness != "" {
		args = append(args, "--pcie-root-port", "rc0:rp4", "--virtio-blk", "file:"+img.Harness+",ro,pcie_port=rp4")
	}
	tBoot := time.Now()
	vm := exec.Command(img.OpenVMM, args...)
	logf, err := os.Create(filepath.Join(vmDir, "ovmm.out"))
	if err != nil {
		return nil, err
	}
	vm.Stdout, vm.Stderr = logf, logf
	stopVM, err := startContained(vm)
	if err != nil {
		logf.Close()
		return nil, fmt.Errorf("openvmm: %w", err)
	}
	cleanups = append(cleanups, func() { stopVM(); logf.Close() })

	type accepted struct {
		c   net.Conn
		err error
	}
	ch := make(chan accepted, 1)
	go func() { c, err := ln.Accept(); ch <- accepted{c, err} }()
	var conn net.Conn
	select {
	case a := <-ch:
		if a.err != nil {
			return nil, fmt.Errorf("accept: %w", a.err)
		}
		conn = a.c
	case <-time.After(60 * time.Second):
		return nil, errors.New("runner did not connect in 60 s")
	}
	cleanups = append(cleanups, func() { conn.Close() })
	r := bufio.NewReaderSize(conn, 1<<20)
	var hello struct {
		Version     int         `json:"version"`
		AxisMode    string      `json:"axis_mode"`
		Token       string      `json:"token"`
		Enforcement Enforcement `json:"enforcement"`
	}
	conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	if err := readJSON(r, &hello); err != nil {
		return nil, fmt.Errorf("hello: %w", err)
	}
	conn.SetReadDeadline(time.Time{})
	// As helper.rs check_hello: a guest built from another tree fails here,
	// before the sandbox serves anything, not mid-session.
	if hello.Version != runnerProtocol {
		return nil, fmt.Errorf("runner protocol %d, helper protocol %d: install the guest image and the helper of one release", hello.Version, runnerProtocol)
	}
	if hello.AxisMode != AxisMode {
		return nil, fmt.Errorf("runner AXIS mode %q, want %s", hello.AxisMode, AxisMode)
	}
	presented := strings.TrimRight(strings.SplitN(hello.Token, "\n", 2)[0], "\x00")
	if subtle.ConstantTimeCompare([]byte(presented), []byte(token)) != 1 {
		return nil, errors.New("runner hello carries the wrong token")
	}
	if !hello.Enforcement.Enforcing() || hello.Enforcement.Degraded == nil {
		return nil, fmt.Errorf("runner not enforcing: %+v", hello.Enforcement)
	}
	return &Guest{AxisMode: hello.AxisMode, Enforcement: hello.Enforcement, DiskMs: diskMs, BootMs: ms(time.Since(tBoot)), Terminal: term,
		conn: conn, r: r, cleanup: cleanup}, nil
}

// Exec runs argv in the guest under AXIS with policy (empty: the runner's default).
func (g *Guest) Exec(leaseID string, argv []string, cwd string, env map[string]string, timeout time.Duration, policy string, limits *Limits) (Exec, error) {
	return g.ExecUntil(nil, leaseID, argv, cwd, env, timeout, policy, limits)
}

// ExecUntil is Exec that ends early once cancelled closes (helper.rs
// exec_until): ErrCancelled if the call was still waiting for the runner;
// otherwise the runner kills it and it answers as timed out.
func (g *Guest) ExecUntil(cancelled <-chan struct{}, leaseID string, argv []string, cwd string, env map[string]string, timeout time.Duration, policy string, limits *Limits) (Exec, error) {
	if leaseID == "" || g.AxisMode != AxisMode {
		return Exec{}, errors.New("exec needs a lease ID and a per_call runner")
	}
	if env == nil {
		env = map[string]string{}
	}
	req := map[string]any{"operation": "exec", "axis_mode": AxisMode, "lease_id": leaseID, "argv": argv, "cwd": cwd, "env": env, "timeout_ms": timeout.Milliseconds()}
	if policy != "" {
		req["policy"] = policy
	}
	if limits != nil {
		req["limits"] = limits
	}
	var out struct {
		Exec
		reply
	}
	var id string
	before := func(request string) error {
		id = request
		if isClosed(cancelled) {
			return ErrCancelled
		}
		return nil
	}
	err := g.exchange(req, nil, timeout+30*time.Second, before, func(r *bufio.Reader) error {
		if err := g.cancelWhile(id, cancelled, func() error { return readJSON(r, &out) }); err != nil {
			return err
		}
		if out.Version != runnerProtocol || out.RequestID != id {
			return errors.New("exec reply does not match the request")
		}
		if err := out.check("executed"); err != nil {
			return err
		}
		e := out.Execution
		if out.TimedOut == nil || out.Degraded == nil || e.LeaseID != leaseID || e.AxisMode != AxisMode ||
			!e.AxisInvoked || e.AxisStarts != 1 || e.AxisEnforced == nil || *e.AxisEnforced != (g.Enforcement.Enforcing() && len(out.Degraded) == 0) ||
			!digestPattern.MatchString(e.PolicyDigest) || (policy != "" && e.PolicyDigest != broker.PolicyDigest(policy)) {
			return errors.New("invalid runner execution evidence")
		}
		return nil
	})
	if err != nil {
		return Exec{}, err
	}
	return out.Exec, nil
}

// ReleaseLease confirms the runner has finished cleanup before export.
func (g *Guest) ReleaseLease(leaseID string) error {
	if leaseID == "" || g.AxisMode != AxisMode {
		return errors.New("release needs a lease ID and a per_call runner")
	}
	req := map[string]any{"operation": "release_lease", "axis_mode": AxisMode, "lease_id": leaseID}
	return g.roundTrip(req, nil, 30*time.Second, func(r *bufio.Reader) error {
		var out struct {
			reply
			LeaseID  string `json:"lease_id"`
			AxisMode string `json:"axis_mode"`
		}
		if err := readJSON(r, &out); err != nil {
			return err
		}
		if out.Version != runnerProtocol || out.RequestID != req["request_id"] || out.Status != "lease_released" ||
			out.LeaseID != leaseID || out.AxisMode != AxisMode {
			return errors.New("release failed or reply does not match the request")
		}
		return nil
	})
}

// Import extracts a tar into Workspace/dest.
func (g *Guest) Import(dest string, archive []byte) (files uint64, err error) {
	var out struct {
		reply
		Files uint64 `json:"files"`
	}
	req := map[string]any{"operation": "import", "dest": dest, "bytes": len(archive)}
	err = g.roundTrip(req, archive, 5*time.Minute, func(r *bufio.Reader) error { return readJSON(r, &out) })
	if err != nil {
		return 0, err
	}
	if err := out.check("imported"); err != nil {
		return 0, err
	}
	return out.Files, nil
}

// Exported is an export as it came off the runner channel, before its digest
// is checked.
type Exported struct {
	Archive        []byte
	RunnerSHA256   string // the digest the runner sent with the archive
	ReceivedSHA256 string // the digest of the bytes read
}

// Checked returns the archive if it arrived as the runner sent it. The error
// starts with "extract:", as one that does not extract does, so the caller
// asks for it again.
func (e Exported) Checked() ([]byte, error) {
	if !strings.EqualFold(e.ReceivedSHA256, e.RunnerSHA256) {
		return nil, fmt.Errorf("extract: archive arrived as sha256 %s, the runner sent %s", e.ReceivedSHA256, e.RunnerSHA256)
	}
	return e.Archive, nil
}

// Export returns a tar of Workspace/path (the whole workspace if path is empty).
func (g *Guest) Export(path string, maxBytes int64) (Exported, error) {
	req := map[string]any{"operation": "export", "max_bytes": maxBytes}
	if path != "" {
		req["path"] = path
	}
	var got Exported
	err := g.roundTrip(req, nil, 5*time.Minute, func(r *bufio.Reader) error {
		var out struct {
			reply
			Bytes  int64  `json:"bytes"`
			SHA256 string `json:"sha256"`
		}
		if err := readJSON(r, &out); err != nil {
			return err
		}
		if err := out.check("export_ready"); err != nil {
			return err
		}
		if out.Bytes < 0 || out.Bytes > maxBytes {
			return fmt.Errorf("runner announced %d bytes (limit %d)", out.Bytes, maxBytes)
		}
		body := make([]byte, out.Bytes)
		if _, err := io.ReadFull(r, body); err != nil {
			return err
		}
		sum := sha256.Sum256(body)
		got = Exported{Archive: body, RunnerSHA256: out.SHA256, ReceivedSHA256: hex.EncodeToString(sum[:])}
		return nil
	})
	return got, err
}

// DrainStale drops what a corrupt export left on the channel, reading until
// it is idle for staleDrainIdle, so the next reply starts in step (helper.rs
// drain_stale). Returns the bytes dropped.
func (g *Guest) DrainStale() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.broken {
		return 0
	}
	defer g.conn.SetReadDeadline(time.Time{})
	buf := make([]byte, 64<<10)
	dropped := 0
	for {
		g.conn.SetReadDeadline(time.Now().Add(staleDrainIdle))
		n, err := g.r.Read(buf)
		dropped += n
		if err != nil {
			var ne net.Error
			if !errors.As(err, &ne) || !ne.Timeout() {
				g.broken = true
			}
			return dropped
		}
	}
}

// Close asks the runner to shut down and tears the VM down.
func (g *Guest) Close() {
	g.mu.Lock()
	if !g.broken {
		g.seq++
		g.conn.SetWriteDeadline(time.Now().Add(time.Second))
		writeJSON(g.conn, map[string]any{"operation": "shutdown", "version": runnerProtocol, "request_id": fmt.Sprintf("r%d", g.seq)})
	}
	g.broken = true
	g.mu.Unlock()
	g.cleanup()
}

// roundTrip sends one request (plus an optional raw body) and reads its reply.
// A transport failure or timeout leaves the channel out of step, so it is
// marked broken and later requests fail fast.
func (g *Guest) roundTrip(req map[string]any, body []byte, deadline time.Duration, read func(*bufio.Reader) error) error {
	return g.exchange(req, body, deadline, nil, read)
}

// exchange is roundTrip that first tells before the request's id; an error
// from before sends nothing.
func (g *Guest) exchange(req map[string]any, body []byte, deadline time.Duration, before func(string) error, read func(*bufio.Reader) error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.broken {
		return errors.New("runner channel is broken")
	}
	g.seq++
	id := fmt.Sprintf("r%d", g.seq)
	if before != nil {
		if err := before(id); err != nil {
			return err
		}
	}
	req["version"], req["request_id"] = runnerProtocol, id
	g.conn.SetDeadline(time.Now().Add(deadline))
	defer g.conn.SetDeadline(time.Time{})
	err := writeJSON(g.conn, req)
	if err == nil && body != nil {
		_, err = g.conn.Write(body)
	}
	if err == nil {
		err = read(g.r)
	}
	// A RunnerError is a complete reply; anything else leaves the stream
	// at an unknown offset.
	var re *RunnerError
	if err != nil && !errors.As(err, &re) {
		g.broken = true
	}
	return err
}

// readJSON reads one reply line. NUL bytes before it are dropped: a transport
// that repeats a block can repeat one of an export's zero tail, which then
// arrives before the next reply, and a reply never starts with NUL
// (helper.rs reply_line).
func readJSON(r *bufio.Reader, v any) error {
	line, err := r.ReadBytes('\n')
	if err != nil {
		return err
	}
	line = bytes.TrimLeft(line, "\x00")
	if !json.Valid(line) {
		return errors.New("invalid runner reply")
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func writeJSON(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// removeDir retries for a moment: Windows releases a dead process's file
// handles asynchronously.
func removeDir(dir string) {
	for i := 0; i < 20; i++ {
		if os.RemoveAll(dir) == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// vsockPath is where OpenVMM's hybrid vsock connects a guest dialing port:
// base, then the port as the first field of an AF_VSOCK service GUID.
func vsockPath(base string, port uint32) string {
	return fmt.Sprintf("%s_%08x-facb-11e6-bd58-64006a7986d3", base, port)
}
