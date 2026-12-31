// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//go:build windows

// ovmm-helper is an experimental Windows stand-in for sandbox-helper: it
// serves the helper's control protocol (sandbox-protocol/src/control.rs) on a
// named pipe and runs each sandbox as an OpenVMM microVM booting the
// unmodified GAS guest. The gateway's isolation_sandbox client connects to it
// unchanged with SANDBOX_SOCKET=\\.\pipe\<name>.
//
// It is a feasibility probe for the Vmm / RunnerTransport / PeerAuth split in
// MULTIPLATFORM.md, not a supported helper: no snapshot template, no idle
// reaper, no lease epochs, no state recovery across restarts.
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"

	"ovmm/broker"
	"ovmm/guest"
	"ovmm/hostfs"
)

const (
	protocolVersion = 1
	maxRequestBytes = 8 << 20
	maxTimeoutMs    = 30 * 60 * 1000
	syncAttempts    = 3
)

var (
	pipeName    = flag.String("pipe", "", `pipe name (default \\.\pipe\gas-sandbox-<user>)`)
	gatewayName = flag.String("gateway-pipe", "", `also serve the API on \\.\pipe\<name> to this user's processes at low integrity, as gas.ps1 runs the gateway, without attach_terminal`)
	imageDir    = flag.String("dir", ".", "dir with openvmm.exe, vmlinux-6.18, rootfs.ext4, workspace.ext4")
	vmRoot      = flag.String("vms", "", "per-VM state dir; keep it short, AF_UNIX allows 107 bytes (default <dir>\\vms)")
	roots       = flag.String("roots", "", "workspace roots, ';'-separated: workspace_source must be below one")
	exportDir   = flag.String("exports", "", "where export writes copies (default <dir>\\exports)")
	maxSessions = flag.Int("max-sandboxes", 8, "concurrent sandboxes")
	maxBytes    = flag.Int64("max-export-bytes", 2<<30, "import/export size limit (sandbox-helper's max_export_bytes)")
	mem         = flag.String("mem", "1G", "guest memory")
	vcpus       = flag.Int("vcpus", 2, "guest vCPUs")
	syncMode    = flag.String("sync", "swap", "sync_back: swap (whole tree, two renames, as on Linux) or inplace (changed files only)")
	harness     = flag.String("harness", "", "read-only harness drive every VM mounts at /harness (sandbox-helper's harness_image); start_harness needs it")
	harnessPipe = flag.String("harness-pipe", "", `the gateway's pipe (\\.\pipe\<name>) the guest's harness reaches on its 127.0.0.1:13400 (sandbox-helper's harness_http_unix)`)
	makeHarness = flag.String("make-harness", "", "write -harness from this @anthropic-ai/claude-code-linux-x64 npm tarball, run its claude --version in a VM, and exit")
	brokerPipe  = flag.String("broker", "", `the broker's helper pipe (\\.\pipe\<name>): each exec and harness start then needs a receipt it redeems (sandbox-helper's broker)`)
	relays      relayList
)

func init() {
	flag.Var(&relays, "relay", `public=private: serve \\.\pipe\public to this user's processes at any integrity level and pass each connection to \\.\pipe\private, which must be served by this user at medium or above (repeatable)`)
}

type helper struct {
	img       guest.Image
	digests   map[string]string
	owner     *windows.SID
	roots     []string
	vms       string
	exports   string
	broker    string
	mu        sync.Mutex
	sandboxes map[string]*sandbox
}

type sandbox struct {
	handle map[string]any
	g      *guest.Guest
	source string // "" when created without a workspace_source
	tree   sync.Mutex
}

type apiError struct{ kind, msg string }

func (e *apiError) Error() string { return e.kind + ": " + e.msg }

func invalid(f string, a ...any) error     { return &apiError{"invalid_request", fmt.Sprintf(f, a...)} }
func notFound(f string, a ...any) error    { return &apiError{"not_found", fmt.Sprintf(f, a...)} }
func rejected(f string, a ...any) error    { return &apiError{"rejected", fmt.Sprintf(f, a...)} }
func unavailable(f string, a ...any) error { return &apiError{"unavailable", fmt.Sprintf(f, a...)} }

func main() {
	flag.Parse()
	log.SetFlags(log.Ltime | log.Lmicroseconds)
	fatal(guest.CheckMode())
	dir, err := filepath.Abs(*imageDir)
	fatal(err)
	sid, err := currentUser()
	fatal(err)
	h := &helper{img: guest.ImageIn(dir), owner: sid, sandboxes: map[string]*sandbox{},
		vms: orDefault(*vmRoot, filepath.Join(dir, "vms")), exports: orDefault(*exportDir, filepath.Join(dir, "exports"))}
	h.img.Mem, h.img.VCPUs = *mem, *vcpus
	if *makeHarness != "" {
		fatal(buildHarness(h))
		return
	}
	if *harness != "" {
		h.img.Harness, err = filepath.Abs(*harness)
		fatal(err)
		if _, err := os.Stat(h.img.Harness); err != nil {
			fatal(fmt.Errorf("-harness: %w", err))
		}
	}
	if *brokerPipe != "" {
		if !strings.HasPrefix(*brokerPipe, `\\.\pipe\`) {
			fatal(fmt.Errorf(`-broker %q: want \\.\pipe\<name>`, *brokerPipe))
		}
		h.broker = *brokerPipe
	}
	if *harnessPipe != "" {
		if !strings.HasPrefix(*harnessPipe, `\\.\pipe\`) {
			fatal(fmt.Errorf(`-harness-pipe %q: want \\.\pipe\<name>`, *harnessPipe))
		}
		pipe := *harnessPipe
		h.img.HarnessDial = func() (net.Conn, error) { return dialGateway(pipe, sid) }
	}
	for _, r := range strings.Split(*roots, ";") {
		if r = strings.TrimSpace(r); r != "" {
			real, err := filepath.EvalSymlinks(r)
			fatal(err)
			h.roots = append(h.roots, real)
		}
	}
	if len(h.roots) == 0 {
		fatal(errors.New("-roots is required"))
	}
	if *syncMode != "swap" && *syncMode != "inplace" {
		fatal(fmt.Errorf("-sync %q: want swap or inplace", *syncMode))
	}
	// The path guest.Boot checks, for an id as create makes it.
	if n := len(filepath.Join(h.vms, "sbx-"+strings.Repeat("0", 16), "vsock")) + 45; n > 107 {
		fatal(fmt.Errorf("-vms %s makes vsock paths of %d bytes; AF_UNIX allows 107", h.vms, n))
	}
	fatal(os.MkdirAll(h.vms, 0o755))
	// The VMs' sockets and token drives live here: a folder someone else made
	// first, or a link, could hand them to that someone.
	fatal(ownDir(h.vms, sid))
	// Sandboxes do not survive a helper restart (their VMs died with the
	// previous helper's job objects), so what is left in -vms is stale.
	if stale, err := filepath.Glob(filepath.Join(h.vms, "sbx-*")); err == nil {
		for _, dir := range stale {
			os.RemoveAll(dir)
		}
	}
	fatal(os.MkdirAll(h.exports, 0o755))
	h.digests = map[string]string{}
	for key, path := range map[string]string{"kernel_sha256": h.img.Kernel, "rootfs_sha256": h.img.Rootfs} {
		h.digests[key], err = sha256File(path)
		fatal(err)
	}

	name := *pipeName
	if name == "" {
		u, err := user.Current()
		fatal(err)
		name = `\\.\pipe\gas-sandbox-` + sanitize(filepath.Base(u.Username))
	}
	for _, r := range relays {
		fatal(serveRelay(r.public, r.private, sid))
		log.Printf("relaying %s to %s", r.public, r.private)
	}
	if *gatewayName != "" {
		if !strings.HasPrefix(*gatewayName, `\\.\pipe\`) || strings.EqualFold(*gatewayName, name) {
			fatal(fmt.Errorf(`-gateway-pipe %q: want \\.\pipe\<name> other than -pipe`, *gatewayName))
		}
		gl, err := winio.ListenPipe(*gatewayName, &winio.PipeConfig{SecurityDescriptor: lowPipeSDDL(sid), InputBufferSize: 1 << 16, OutputBufferSize: 1 << 16})
		fatal(err)
		log.Printf("serving the gateway on %s", *gatewayName)
		go h.accept(gl, true)
	}
	ln, err := winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: pipeSDDL(sid), InputBufferSize: 1 << 16, OutputBufferSize: 1 << 16})
	fatal(err)
	receipts := "none"
	if h.broker != "" {
		receipts = "redeemed with " + h.broker
	}
	log.Printf("listening on %s for %s; image kernel %.12s rootfs %.12s; receipts %s", name, sid, h.digests["kernel_sha256"], h.digests["rootfs_sha256"], receipts)
	h.accept(ln, false)
}

func (h *helper) accept(ln net.Listener, low bool) {
	for {
		conn, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			log.Printf("accept: %v", err)
			continue
		}
		go h.serve(conn, low)
	}
}

// serve answers one request. low is the -gateway-pipe, which any of the
// user's low-integrity processes can open; the -pipe takes medium or above.
func (h *helper) serve(conn net.Conn, low bool) {
	defer conn.Close()
	client, err := peer(conn)
	pid := client.pid
	if err != nil || !windows.EqualSid(client.sid, h.owner) {
		log.Printf("refused client pid %d: %v", pid, err)
		writeResponse(conn, nil, &apiError{"rejected", "caller is not the helper's user"})
		return
	}
	if !low && client.integrity < mediumIntegrity {
		log.Printf("refused client pid %d at integrity %#x", pid, client.integrity)
		writeResponse(conn, nil, &apiError{"rejected", "caller is below medium integrity"})
		return
	}
	br := bufio.NewReaderSize(io.LimitReader(conn, maxRequestBytes+1), 1<<16)
	line, err := br.ReadBytes('\n')
	if err != nil && !(errors.Is(err, io.EOF) && len(line) > 0) {
		writeResponse(conn, nil, invalid("request: %v", err))
		return
	}
	var req struct {
		Version int             `json:"version"`
		Op      json.RawMessage `json:"op"`
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if !json.Valid(line) || dec.Decode(&req) != nil {
		writeResponse(conn, nil, invalid("invalid control request"))
		return
	}
	if req.Version != protocolVersion {
		writeResponse(conn, nil, &apiError{"unsupported_version", fmt.Sprintf("version %d", req.Version)})
		return
	}
	var named struct {
		Operation string `json:"operation"`
	}
	if json.Unmarshal(req.Op, &named) == nil && named.Operation == "attach_terminal" {
		if low {
			// The person's terminal is never the gateway's to read or write.
			log.Printf("refused attach_terminal from pid %d on the gateway's pipe", pid)
			writeResponse(conn, nil, &apiError{"rejected", "attach_terminal is not served on the gateway's pipe"})
			return
		}
		// What the client sent after its request line is its first keys.
		early, _ := br.Peek(br.Buffered())
		h.attachTerminal(pid, req.Op, io.MultiReader(bytes.NewReader(append([]byte(nil), early...)), conn), conn)
		return
	}
	var cancelled <-chan struct{}
	if named.Operation == "exec" {
		cancelled = guest.WatchCancel(br)
	}
	start := time.Now()
	op, body, err := h.dispatch(req.Op, cancelled)
	log.Printf("pid %d %s %.1f ms err=%v", pid, op, float64(time.Since(start).Microseconds())/1000, err)
	writeResponse(conn, body, err)
}

// dispatch runs one operation; cancelled ends an exec early.
func (h *helper) dispatch(raw json.RawMessage, cancelled <-chan struct{}) (string, map[string]any, error) {
	var op struct {
		Operation string `json:"operation"`
	}
	if err := json.Unmarshal(raw, &op); err != nil {
		return "?", nil, invalid("op: %v", err)
	}
	strict := func(v any) error {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(v); err != nil {
			return invalid("%s: %v", op.Operation, err)
		}
		return nil
	}
	var body map[string]any
	var err error
	switch op.Operation {
	case "describe":
		if err = strict(&op); err == nil {
			body = map[string]any{"kind": "described", "helper": map[string]any{
				"axis_mode": guest.AxisMode, "backend": "openvmm", "assurance": "high", "image": h.digests}}
		}
	case "create":
		var r struct {
			Operation string     `json:"operation"`
			Spec      createSpec `json:"spec"`
		}
		if err = strict(&r); err == nil {
			body, err = h.create(r.Spec)
		}
	case "exec":
		var r struct {
			Operation string   `json:"operation"`
			Spec      execSpec `json:"spec"`
		}
		if err = strict(&r); err == nil {
			body, err = h.exec(r.Spec, cancelled)
		}
	case "release_lease":
		var r struct {
			Operation string `json:"operation"`
			SandboxID string `json:"sandbox_id"`
			LeaseID   string `json:"lease_id"`
			AxisMode  string `json:"axis_mode"`
		}
		if err = strict(&r); err == nil {
			body, err = h.releaseLease(r.SandboxID, r.LeaseID, r.AxisMode)
		}
	case "import":
		var r struct {
			Operation string `json:"operation"`
			SandboxID string `json:"sandbox_id"`
			Path      string `json:"path"`
		}
		if err = strict(&r); err == nil {
			body, err = h.importPath(r.SandboxID, r.Path)
		}
	case "sync_back":
		var r struct {
			Operation string   `json:"operation"`
			SandboxID string   `json:"sandbox_id"`
			Keep      []string `json:"keep"`
			Path      *string  `json:"path"`
		}
		if err = strict(&r); err == nil {
			body, err = h.syncBack(r.SandboxID, r.Keep, r.Path)
		}
	case "export", "destroy":
		var r struct {
			Operation string `json:"operation"`
			SandboxID string `json:"sandbox_id"`
		}
		if err = strict(&r); err == nil {
			if op.Operation == "export" {
				body, err = h.export(r.SandboxID)
			} else {
				body, err = h.destroy(r.SandboxID)
			}
		}
	case "list":
		if err = strict(&op); err != nil {
			break
		}
		h.mu.Lock()
		handles := []any{}
		for _, s := range h.sandboxes {
			if s == nil {
				continue // still booting
			}
			handles = append(handles, s.handle)
		}
		h.mu.Unlock()
		body = map[string]any{"kind": "listed", "handles": handles}
	case "start_harness":
		var r struct {
			Operation string      `json:"operation"`
			Spec      harnessSpec `json:"spec"`
		}
		if err = strict(&r); err == nil {
			body, err = h.startHarness(r.Spec)
		}
	default:
		err = invalid("unknown operation %q", op.Operation)
	}
	return op.Operation, body, err
}

type createSpec struct {
	SessionID string `json:"session_id"`
	AxisMode  string `json:"axis_mode"`
	Lease     *struct {
		LeaseID    string  `json:"lease_id"`
		CampaignID *string `json:"campaign_id,omitempty"`
		LeaseEpoch *uint64 `json:"lease_epoch,omitempty"`
	} `json:"lease,omitempty"`
	WorkspaceSource string `json:"workspace_source,omitempty"`
	EmptyWorkspace  bool   `json:"empty_workspace,omitempty"`
}

type execSpec struct {
	SandboxID string            `json:"sandbox_id"`
	LeaseID   string            `json:"lease_id"`
	AxisMode  string            `json:"axis_mode"`
	Argv      []string          `json:"argv"`
	Cwd       *string           `json:"cwd"`
	Env       map[string]string `json:"env"`
	TimeoutMs int64             `json:"timeout_ms"`
	Policy    string            `json:"policy"`
	Limits    *guest.Limits     `json:"limits,omitempty"`
	// Redeemed with -broker; without one it is accepted and ignored, as
	// sandbox-helper does without a broker.
	Receipt *string `json:"receipt,omitempty"`
}

// harnessSpec mirrors sandbox-protocol HarnessSpec.
type harnessSpec struct {
	SandboxID  string            `json:"sandbox_id"`
	Argv       []string          `json:"argv"`
	Cwd        *string           `json:"cwd,omitempty"`
	Env        map[string]string `json:"env"`
	Wait       bool              `json:"wait"`
	TimeoutMs  uint64            `json:"timeout_ms"`
	MCPJSON    *string           `json:"mcp_json,omitempty"`
	ClaudeJSON *string           `json:"claude_json,omitempty"`
	// As execSpec's.
	Receipt *string        `json:"receipt,omitempty"`
	TTY     *guest.TTYSize `json:"tty,omitempty"`
}

var idPattern = regexp.MustCompile(`^[A-Za-z0-9_:-][A-Za-z0-9._:-]{0,127}$`)

func (h *helper) create(spec createSpec) (map[string]any, error) {
	if spec.AxisMode != guest.AxisMode {
		return nil, invalid("OpenVMM requires axis_mode=per_call")
	}
	if !idPattern.MatchString(spec.SessionID) {
		return nil, invalid("session_id must be 1..=128 of [A-Za-z0-9._:-]")
	}
	if spec.Lease != nil && !idPattern.MatchString(spec.Lease.LeaseID) {
		return nil, invalid("lease_id must be 1..=128 of [A-Za-z0-9._:-]")
	}
	source := ""
	if spec.WorkspaceSource != "" {
		var err error
		if source, err = h.workspaceSource(spec.WorkspaceSource); err != nil {
			return nil, err
		}
		// The runner only imports into a named subdirectory of the workspace;
		// the gateway always boots empty and imports each lease itself.
		if !spec.EmptyWorkspace {
			return nil, invalid("workspace_source requires empty_workspace on this helper")
		}
	}
	h.mu.Lock()
	if len(h.sandboxes) >= *maxSessions {
		h.mu.Unlock()
		return nil, rejected("at most %d sandboxes", *maxSessions)
	}
	id := "sbx-" + randomHex(8)
	h.sandboxes[id] = nil // reserve the slot while booting
	h.mu.Unlock()

	started := time.Now()
	g, err := guest.Boot(h.img, filepath.Join(h.vms, id))
	if err != nil {
		h.mu.Lock()
		delete(h.sandboxes, id)
		h.mu.Unlock()
		return nil, unavailable("boot: %v", err)
	}
	handle := map[string]any{
		"sandbox_id": id, "session_id": spec.SessionID, "backend": "openvmm", "assurance": "high",
		"axis_mode": spec.AxisMode, "helper_axis_mode": guest.AxisMode, "runner_axis_mode": g.AxisMode,
		// Windows has no uid; ownership is the pipe ACL plus the peer SID check.
		"owner_uid": 0, "created_at_ms": time.Now().UnixMilli(), "boot_ms": time.Since(started).Milliseconds(),
		"image":       h.digests,
		"enforcement": g.Enforcement,
		"receipts":    h.broker != "",
	}
	if spec.Lease != nil {
		handle["lease"] = spec.Lease
	}
	if source != "" {
		handle["workspace_source"] = source
	}
	h.mu.Lock()
	h.sandboxes[id] = &sandbox{handle: handle, g: g, source: source}
	h.mu.Unlock()
	log.Printf("%s booted: disk %.0f ms, boot+probe %.0f ms", id, g.DiskMs, g.BootMs)
	return map[string]any{"kind": "created", "handle": handle}, nil
}

// workspaceSource resolves links before checking the root, so a junction
// cannot point the helper outside it, and requires the caller to own it.
func (h *helper) workspaceSource(p string) (string, error) {
	if !filepath.IsAbs(p) {
		return "", invalid("workspace_source must be absolute")
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", invalid("workspace_source: %v", err)
	}
	if meta, err := os.Stat(real); err != nil || !meta.IsDir() {
		return "", invalid("workspace_source is not a directory")
	}
	below := false
	for _, root := range h.roots {
		if rel, err := filepath.Rel(strings.ToLower(root), strings.ToLower(real)); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			below = true
		}
	}
	if !below {
		return "", rejected("workspace_source is not below a workspace root")
	}
	if ok, err := ownedBy(real, h.owner); err != nil || !ok {
		return "", rejected("workspace_source is not owned by the caller")
	}
	return real, nil
}

func (h *helper) get(id string) (*sandbox, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.sandboxes[id]
	if s == nil {
		return nil, notFound("no sandbox %q", id)
	}
	return s, nil
}

func (h *helper) exec(spec execSpec, cancelled <-chan struct{}) (map[string]any, error) {
	if spec.AxisMode != guest.AxisMode || !idPattern.MatchString(spec.LeaseID) {
		return nil, invalid("exec requires axis_mode=per_call and an explicit lease_id")
	}
	s, err := h.get(spec.SandboxID)
	if err != nil {
		return nil, err
	}
	if len(spec.Argv) == 0 {
		return nil, invalid("argv is empty")
	}
	if spec.TimeoutMs <= 0 || spec.TimeoutMs > maxTimeoutMs {
		return nil, invalid("timeout_ms must be 1..=%d", maxTimeoutMs)
	}
	cwd, err := guestCwd(spec.Cwd)
	if err != nil {
		return nil, err
	}
	if err := guest.LockUntil(&s.tree, cancelled); err != nil {
		return nil, rejected("%v", err)
	}
	defer s.tree.Unlock()
	if h.broker != "" {
		if spec.Receipt == nil {
			return nil, rejected("exec without a broker receipt")
		}
		if spec.Policy == "" {
			return nil, rejected("a receipted exec carries the policy it runs under")
		}
		if spec.Cwd == nil || *spec.Cwd != spec.LeaseID {
			return nil, rejected("a receipted exec runs in its lease directory")
		}
		if err := h.redeem("receipt.redeem", broker.Redeem{CommandID: *spec.Receipt, Session: s.session(),
			LeaseID: spec.LeaseID, PolicySHA256: broker.PolicyDigest(spec.Policy), ArgvSHA256: broker.ExecDigest(spec.Argv)}); err != nil {
			return nil, err
		}
	}
	started := time.Now()
	out, err := s.g.ExecUntil(cancelled, spec.LeaseID, spec.Argv, cwd, spec.Env, time.Duration(spec.TimeoutMs)*time.Millisecond, spec.Policy, spec.Limits)
	result := map[string]any{"exit_code": out.ExitCode, "stdout": out.Stdout, "stderr": out.Stderr, "timed_out": out.TimedOut, "execution": out.Execution,
		"degraded": nonNil(out.Degraded), "duration_ms": time.Since(started).Milliseconds(), "reported_by": "sandbox"}
	var re *guest.RunnerError
	switch {
	case err == nil:
	case errors.Is(err, guest.ErrCancelled):
		return nil, rejected("%v", err)
	case errors.As(err, &re) && re.Kind == "invalid_request":
		return nil, invalid("%s", re.Message)
	// The call's own doing: its output, its spawn, or limits the runner will
	// not run it under. Only the runner itself failing loses the sandbox
	// (helper.rs exec_refusal).
	case errors.As(err, &re) && (re.Kind == "output_too_large" || re.Kind == "spawn_failed" || re.Kind == "rejected"):
		return nil, rejected("%s", re.Message)
	default:
		return nil, unavailable("runner: %v", err)
	}
	return map[string]any{"kind": "executed", "result": result}, nil
}

func (h *helper) releaseLease(id, leaseID, mode string) (map[string]any, error) {
	if mode != guest.AxisMode || !idPattern.MatchString(leaseID) {
		return nil, invalid("release requires axis_mode=per_call and an explicit lease_id")
	}
	s, err := h.get(id)
	if err != nil {
		return nil, err
	}
	s.tree.Lock()
	defer s.tree.Unlock()
	if err := s.g.ReleaseLease(leaseID); err != nil {
		return nil, unavailable("runner: %v", err)
	}
	return map[string]any{"kind": "lease_released", "lease_id": leaseID, "axis_mode": mode}, nil
}

// startHarness checks a start as helper.rs start_harness does and passes it
// to the runner, which starts it as the harness user under its profile.
func (h *helper) startHarness(spec harnessSpec) (map[string]any, error) {
	s, err := h.get(spec.SandboxID)
	if err != nil {
		return nil, err
	}
	if spec.Wait {
		if spec.TimeoutMs == 0 || spec.TimeoutMs > maxTimeoutMs {
			return nil, invalid("timeout_ms must be 1..=%d when wait=true", maxTimeoutMs)
		}
	} else if spec.TimeoutMs != 0 {
		return nil, invalid("detached start_harness must not set timeout_ms")
	}
	if len(spec.Argv) == 0 {
		return nil, invalid("harness argv is empty")
	}
	if spec.TTY != nil {
		if spec.Wait {
			return nil, invalid("a harness on a terminal is detached: wait must be false")
		}
		if !spec.TTY.Valid() {
			return nil, invalid("tty must have 1..=%d rows and columns", guest.MaxTTYSide)
		}
	}
	cwd, err := harnessCwd(spec.Cwd)
	if err != nil {
		return nil, err
	}
	if h.img.Harness == "" || s.g.Terminal == nil {
		return nil, rejected("this helper has no harness drive (-harness)")
	}
	if h.broker != "" {
		if spec.Receipt == nil {
			return nil, rejected("start_harness without a broker receipt")
		}
		digest := broker.HarnessDigest(spec.Argv, spec.Env, spec.Cwd, spec.MCPJSON, spec.TTY != nil, spec.ClaudeJSON)
		if err := h.redeem("harness.redeem", broker.RedeemHarness{CommandID: *spec.Receipt, Session: s.session(), HarnessSHA256: digest}); err != nil {
			return nil, err
		}
	}
	// The runner's terminal says hello under the start's request id, so the
	// terminal is told it before the request goes out.
	var expect func(string) error
	requestID := ""
	if spec.TTY != nil {
		expect = func(id string) error {
			if err := s.g.Terminal.Expect(id); err != nil {
				return err
			}
			requestID = id
			return nil
		}
	}
	out, err := s.g.StartHarness(guest.HarnessStart{Argv: spec.Argv, Cwd: cwd, Env: spec.Env, Wait: spec.Wait,
		TimeoutMs: spec.TimeoutMs, MCPJSON: spec.MCPJSON, ClaudeJSON: spec.ClaudeJSON, TTY: spec.TTY}, expect)
	if requestID != "" {
		if err == nil {
			s.g.Terminal.Started(out.Pid)
		} else {
			s.g.Terminal.Cancel(requestID)
		}
	}
	var re *guest.RunnerError
	var te *guest.TerminalError
	switch {
	case err == nil:
	case errors.As(err, &te):
		return nil, &apiError{te.Kind, te.Msg}
	case errors.As(err, &re) && re.Kind == "invalid_request":
		return nil, invalid("%s", re.Message)
	case errors.As(err, &re) && (re.Kind == "spawn_failed" || re.Kind == "rejected"):
		return nil, rejected("%s", re.Message)
	default:
		return nil, unavailable("runner: %v", err)
	}
	result := map[string]any{"pid": out.Pid, "uid": out.UID, "waited": out.Waited, "stdout": out.Stdout, "stderr": out.Stderr}
	if out.ExitCode != nil {
		result["exit_code"] = *out.ExitCode
	}
	return map[string]any{"kind": "harness_started", "result": result}, nil
}

// attachTerminal serves attach_terminal: after its ok line the connection is
// the caller's terminal, until the caller leaves or the harness ends
// (server.rs attach_terminal).
func (h *helper) attachTerminal(pid uint32, raw json.RawMessage, r io.Reader, conn net.Conn) {
	var op struct {
		Operation string        `json:"operation"`
		SandboxID *string       `json:"sandbox_id,omitempty"`
		Size      guest.TTYSize `json:"size"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&op); err != nil {
		writeResponse(conn, nil, invalid("attach_terminal: %v", err))
		return
	}
	id, s, err := h.terminalSandbox(op.SandboxID)
	var a *guest.Attach
	if err == nil {
		a, err = s.g.Terminal.Attach(op.Size)
	}
	var te *guest.TerminalError
	if errors.As(err, &te) {
		err = &apiError{te.Kind, te.Msg}
	}
	if err != nil {
		log.Printf("pid %d attach_terminal err=%v", pid, err)
		writeResponse(conn, nil, err)
		return
	}
	writeResponse(conn, map[string]any{"kind": "terminal_attached", "sandbox_id": id, "pid": a.Pid}, nil)
	conn.SetWriteDeadline(time.Time{})
	log.Printf("pid %d attached to %s's terminal", pid, id)
	guest.ServeClient(a, struct {
		io.Reader
		io.Writer
	}{r, conn})
	log.Printf("pid %d detached from %s's terminal", pid, id)
}

// terminalSandbox is the named sandbox, or the only one with a harness on a
// terminal (helper.rs attach_terminal).
func (h *helper) terminalSandbox(id *string) (string, *sandbox, error) {
	if id != nil {
		s, err := h.get(*id)
		if err == nil && s.g.Terminal == nil {
			err = rejected("the openvmm sandbox %s has no harness drive, so no terminal", *id)
		}
		return *id, s, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	var found []string
	for sid, s := range h.sandboxes {
		if s != nil && s.g.Terminal != nil && s.g.Terminal.InUse() {
			found = append(found, sid)
		}
	}
	switch len(found) {
	case 1:
		return found[0], h.sandboxes[found[0]], nil
	case 0:
		return "", nil, notFound("no sandbox of yours has a harness on a terminal")
	}
	return "", nil, invalid("%d of your sandboxes have a harness on a terminal; name one", len(found))
}

// harnessCwd mirrors helper.rs guest_harness_cwd.
func harnessCwd(cwd *string) (string, error) {
	const home, root = "/home/harness", "/harness"
	p := home
	if cwd != nil {
		p = *cwd
	}
	if !(p == home || p == root || strings.HasPrefix(p, home+"/") || strings.HasPrefix(p, root+"/")) {
		return "", invalid("harness cwd must be under %s or %s", home, root)
	}
	if strings.Contains(p, "..") || strings.Contains(p, "//") {
		return "", invalid("invalid cwd %q", p)
	}
	return p, nil
}

// dialGateway connects to the gateway's pipe and checks that the process
// serving it runs as the helper's user.
func dialGateway(pipe string, owner *windows.SID) (net.Conn, error) {
	timeout := 5 * time.Second
	c, err := winio.DialPipe(pipe, &timeout)
	if err != nil {
		return nil, err
	}
	srv, err := server(c)
	if err != nil || !windows.EqualSid(srv.sid, owner) {
		c.Close()
		return nil, fmt.Errorf("%s is served by pid %d, not the helper's user (%v)", pipe, srv.pid, err)
	}
	return c, nil
}

// mediumIntegrity is SECURITY_MANDATORY_MEDIUM_RID: the desk user's own
// processes; the gateway runs below it.
const mediumIntegrity = 0x2000

// dialMedium connects to pipe and checks that the process serving it runs as
// owner at medium integrity or above, so not the gateway, nor anything it
// started, serving the name first.
func dialMedium(pipe string, owner *windows.SID, timeout time.Duration) (net.Conn, error) {
	c, err := winio.DialPipe(pipe, &timeout)
	if err != nil {
		return nil, err
	}
	srv, err := server(c)
	if err != nil {
		c.Close()
		return nil, err
	}
	if !windows.EqualSid(srv.sid, owner) || srv.integrity < mediumIntegrity {
		c.Close()
		return nil, fmt.Errorf("%s is served by pid %d (%s, integrity 0x%x), not this user at medium or above", pipe, srv.pid, srv.sid, srv.integrity)
	}
	return c, nil
}

// redeem asks the broker (broker.rs ask): one that cannot be reached, is
// served by the wrong process, or says no, refuses the call.
func (h *helper) redeem(op string, body any) error {
	const timeout = 5 * time.Second
	c, err := dialMedium(h.broker, h.owner, timeout)
	if err != nil {
		return rejected("broker unavailable: %v", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if err := broker.Ask(c, op, body); err != nil {
		return rejected("%v", err)
	}
	return nil
}

func (s *sandbox) session() string {
	id, _ := s.handle["session_id"].(string)
	return id
}

// buildHarness is -make-harness: it writes -harness and checks it.
func buildHarness(h *helper) error {
	if *harness == "" {
		return errors.New("-make-harness needs -harness, the drive to write")
	}
	out, err := filepath.Abs(*harness)
	if err != nil {
		return err
	}
	pkg, err := guest.ReadClaudePackage(*makeHarness)
	if err != nil {
		return fmt.Errorf("%s: %w", *makeHarness, err)
	}
	if err := os.MkdirAll(h.vms, 0o755); err != nil {
		return err
	}
	if err := ownDir(h.vms, h.owner); err != nil {
		return err
	}
	vmDir := filepath.Join(h.vms, "mkh-"+randomHex(4))
	t := time.Now()
	if err := guest.BuildHarness(h.img, vmDir, pkg, out); err != nil {
		return err
	}
	log.Printf("wrote %s with Claude Code %s (%d bytes) in %d ms", out, pkg.Version, len(pkg.ELF), time.Since(t).Milliseconds())
	check := h.img
	check.Harness = out
	said, err := guest.VerifyHarness(check, filepath.Join(h.vms, "mkh-"+randomHex(4)))
	if err != nil {
		os.Remove(out)
		return fmt.Errorf("the harness drive does not run: %w", err)
	}
	if !strings.HasPrefix(said, pkg.Version) {
		os.Remove(out)
		return fmt.Errorf("claude --version in the VM says %q, not %s", said, pkg.Version)
	}
	fmt.Println(said)
	return nil
}

// guestCwd mirrors helper.rs guest_cwd: relative paths are below the
// workspace, absolute ones must already be.
func guestCwd(cwd *string) (string, error) {
	if cwd == nil || *cwd == "" {
		return guest.Workspace, nil
	}
	p := *cwd
	if strings.HasPrefix(p, "/") {
		if p != guest.Workspace && !strings.HasPrefix(p, guest.Workspace+"/") {
			return "", invalid("cwd %q is outside the workspace", p)
		}
		p = strings.TrimPrefix(strings.TrimPrefix(p, guest.Workspace), "/")
	}
	parts, ok := hostfs.SplitRelative(p)
	if !ok {
		return "", invalid("invalid cwd %q", *cwd)
	}
	return strings.Join(append([]string{guest.Workspace}, parts...), "/"), nil
}

// hostDirBelow resolves source/rel without following links on the way; the
// final directory may be missing.
func hostDirBelow(source, rel string) (string, []string, error) {
	parts, ok := hostfs.SplitRelative(rel)
	if !ok || len(parts) == 0 || hostfs.Refused(parts) {
		return "", nil, invalid("invalid path %q", rel)
	}
	p := source
	for i, part := range parts {
		p = filepath.Join(p, part)
		meta, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) && i == len(parts)-1 {
			break
		}
		if err != nil {
			return "", nil, invalid("path %q: %v", rel, err)
		}
		if !meta.IsDir() {
			return "", nil, invalid("path %q crosses a link or file at %s", rel, part)
		}
	}
	return p, parts, nil
}

func (h *helper) importPath(id, rel string) (map[string]any, error) {
	s, err := h.get(id)
	if err != nil {
		return nil, err
	}
	if s.source == "" {
		return nil, invalid("sandbox has no workspace_source")
	}
	dir, parts, err := hostDirBelow(s.source, rel)
	if err != nil {
		return nil, err
	}
	s.tree.Lock()
	defer s.tree.Unlock()
	archive, res, err := hostfs.Pack(dir, uint64(*maxBytes))
	if errors.Is(err, hostfs.ErrTooLarge) {
		return nil, rejected("%v", err)
	}
	if err != nil {
		return nil, &apiError{"internal", "pack: " + err.Error()}
	}
	if _, err := s.g.Import(strings.Join(parts, "/"), archive); err != nil {
		return nil, unavailable("import: %v", err)
	}
	return map[string]any{"kind": "imported", "import": map[string]any{"files": res.Files, "bytes": res.Bytes, "skipped": res.Skipped}}, nil
}

func (h *helper) syncBack(id string, keep []string, rel *string) (map[string]any, error) {
	s, err := h.get(id)
	if err != nil {
		return nil, err
	}
	if s.source == "" {
		return nil, invalid("sandbox has no workspace_source")
	}
	for _, k := range keep {
		if parts, ok := hostfs.SplitRelative(k); !ok || len(parts) != 1 || hostfs.Refused(parts) {
			return nil, invalid("keep entry %q must be one top-level name", k)
		}
	}
	target, guestPath := s.source, ""
	if rel != nil {
		var parts []string
		if target, parts, err = hostDirBelow(s.source, *rel); err != nil {
			return nil, err
		}
		if meta, err := os.Lstat(target); err != nil || !meta.IsDir() {
			return nil, invalid("sync_back path %q is not a directory on the host", *rel)
		}
		guestPath = strings.Join(parts, "/")
	}
	s.tree.Lock()
	defer s.tree.Unlock()
	res, err := reExporting(id, "sync_back", s.g, guestPath, func(archive []byte) (hostfs.Result, error) {
		t := time.Now()
		var res hostfs.Result
		var err error
		if *syncMode == "inplace" {
			res, err = hostfs.SyncInPlace(archive, target, keep)
		} else {
			var discard func()
			res, discard, err = hostfs.SwapIn(archive, target, keep)
			if discard != nil {
				go discard()
			}
		}
		log.Printf("%s sync_back (%s): %d bytes, host %d ms %v (%d files)", id, *syncMode, len(archive), time.Since(t).Milliseconds(), res.Phases, res.Files)
		return res, err
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"kind": "synced", "export": res}, nil
}

// exportRetry mirrors sandbox-protocol ExportRetry: an export that did not
// arrive as the runner sent it, or did not extract, and was asked for again.
type exportRetry struct {
	RunnerSHA256   string `json:"runner_sha256"`
	ReceivedSHA256 string `json:"received_sha256"`
	Error          string `json:"error"`
}

// exportResult is the export a sync_back or export reports, with the ones
// before it that were asked for again (ExportResult.retries).
type exportResult struct {
	hostfs.Result
	Retries []exportRetry `json:"retries,omitempty"`
}

// reExporting exports path and applies it; an export whose digest differs
// from the runner's, or that does not extract, is drained and asked for
// again, up to syncAttempts in all (helper.rs re_exporting). A corrupt
// transfer fails before apply touches the host tree.
func reExporting(id, op string, g *guest.Guest, path string, apply func([]byte) (hostfs.Result, error)) (exportResult, error) {
	var retries []exportRetry
	for {
		t := time.Now()
		got, err := g.Export(path, *maxBytes)
		if err != nil {
			return exportResult{}, unavailable("export: %v", err)
		}
		log.Printf("%s %s: guest export %d ms (%d bytes)", id, op, time.Since(t).Milliseconds(), len(got.Archive))
		archive, err := got.Checked()
		var res hostfs.Result
		if err == nil {
			res, err = apply(archive)
		}
		if err == nil {
			return exportResult{Result: res, Retries: retries}, nil
		}
		if !strings.HasPrefix(err.Error(), "extract:") {
			return exportResult{}, &apiError{"internal", err.Error()}
		}
		stale := g.DrainStale()
		if len(retries)+1 >= syncAttempts {
			log.Printf("%s %s attempt %d did not extract (%v, %d stale bytes); giving up", id, op, len(retries)+1, err, stale)
			return exportResult{}, &apiError{"internal", err.Error()}
		}
		log.Printf("%s %s attempt %d did not extract (%v, %d stale bytes); re-exporting", id, op, len(retries)+1, err, stale)
		retries = append(retries, exportRetry{RunnerSHA256: got.RunnerSHA256, ReceivedSHA256: got.ReceivedSHA256, Error: err.Error()})
	}
}

func (h *helper) export(id string) (map[string]any, error) {
	s, err := h.get(id)
	if err != nil {
		return nil, err
	}
	got, err := s.g.Export("", *maxBytes)
	if err != nil {
		return nil, unavailable("export: %v", err)
	}
	archive, err := got.Checked()
	if err != nil {
		s.g.DrainStale()
		return nil, &apiError{"internal", err.Error()}
	}
	dest := filepath.Join(h.exports, id+"-"+randomHex(4))
	res, err := hostfs.Extract(archive, dest)
	if err != nil {
		os.RemoveAll(dest)
		return nil, &apiError{"internal", "extract: " + err.Error()}
	}
	return map[string]any{"kind": "exported", "export": res}, nil
}

func (h *helper) destroy(id string) (map[string]any, error) {
	h.mu.Lock()
	s := h.sandboxes[id]
	if s != nil {
		delete(h.sandboxes, id)
	}
	h.mu.Unlock()
	if s == nil {
		return nil, notFound("no sandbox %q", id)
	}
	s.g.Close()
	return map[string]any{"kind": "destroyed"}, nil
}

func writeResponse(conn net.Conn, body map[string]any, err error) {
	var resp map[string]any
	if err != nil {
		var ae *apiError
		if !errors.As(err, &ae) {
			ae = &apiError{"internal", err.Error()}
		}
		resp = map[string]any{"status": "error", "version": protocolVersion, "error": map[string]any{"kind": ae.kind, "message": ae.msg}}
	} else {
		resp = map[string]any{"status": "ok", "version": protocolVersion, "body": body}
	}
	b, _ := json.Marshal(resp)
	conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	conn.Write(append(b, '\n'))
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func sanitize(s string) string {
	return strings.Map(func(c rune) rune {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			return c
		}
		return '-'
	}, s)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

func fatal(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "fatal:", err)
		os.Exit(2)
	}
}
