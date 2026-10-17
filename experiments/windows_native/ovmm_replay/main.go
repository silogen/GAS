// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// ovmm_replay replays experiments/session_replay/inputs/trace.jsonl against
// the unmodified GAS guest (kernel, rootfs, sandbox-runner, AXIS) booted by
// OpenVMM on Windows (WHP, no nested virtualization, no admin rights).
//
// It stands in for sandbox-helper's VMM and transport layer only, to measure
// the same quantities as replay.mjs: launch, first call (lease import), steady
// call and session end (lease export). It does not implement the helper's
// host-side export filter and never writes an export to disk, so it is a
// measurement tool, not a helper.
package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type call struct {
	Seq         int      `json:"seq"`
	Tool        string   `json:"tool"`
	ReadPath    string   `json:"read_path"`
	ToolCommand []string `json:"tool_command"`
}

type session struct {
	SessionID string `json:"session_id"`
	Turns     []struct {
		ToolCalls []call `json:"tool_calls"`
	} `json:"turns"`
}

type row struct {
	session       string
	first         bool
	rttMs         float64
	diskMs        float64
	bootMs        float64
	endMs         float64
	isSessionLine bool
}

var (
	dir      = flag.String("dir", ".", "dir with openvmm.exe, vmlinux-6.18, rootfs.ext4, workspace.ext4 (empty ext4 template)")
	tracePth = flag.String("trace", "trace.jsonl", "session-shape trace")
	policyP  = flag.String("policy", "axis-policy-execlocal.yaml", "AXIS policy sent with every call")
	conc     = flag.Int("concurrency", 4, "sessions at a time (one VM each)")
	runID    = flag.Int("run", 1, "run number (for the output name)")
	outPath  = flag.String("out", "", "write the summary JSON here")
	mem      = flag.String("mem", "1G", "guest memory")
	vcpus    = flag.Int("vcpus", 2, "guest vCPUs")
	limit    = flag.Int("sessions", 0, "replay only the first N sessions (0 = all)")
	swebench = flag.String("swebench", "", "run the gold-patch session instead: tar of the lease (flask/ + run_tests.sh)")
	patchP   = flag.String("patch", "gold.patch", "gold patch for -swebench")
	wantStr  = flag.String("want", "may not be empty", "string the patched file must contain in the export")
	reps     = flag.Int("reps", 1, "-swebench repetitions")
)

const guestWork = "/work/session"

var (
	idMu  sync.Mutex
	idSeq int
)

func nextID() int {
	idMu.Lock()
	defer idMu.Unlock()
	idSeq++
	return idSeq
}

func main() {
	flag.Parse()
	abs, err := filepath.Abs(*dir)
	must(err)
	policy, err := os.ReadFile(*policyP)
	must(err)
	if *swebench != "" {
		runSwebench(abs, *swebench, *patchP, string(policy), *wantStr, *reps)
		return
	}
	sessions := readTrace(*tracePth)
	if *limit > 0 && *limit < len(sessions) {
		sessions = sessions[:*limit]
	}

	var mu sync.Mutex
	var rows []row
	var errs []string
	queue := make(chan session, len(sessions))
	for _, s := range sessions {
		queue <- s
	}
	close(queue)
	t0 := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < *conc; w++ {
		wg.Add(1)
		go func(slot int) {
			defer wg.Done()
			for s := range queue {
				r, e := runSession(abs, slot, s, string(policy))
				mu.Lock()
				rows = append(rows, r...)
				errs = append(errs, e...)
				mu.Unlock()
			}
		}(w)
	}
	wg.Wait()
	wall := time.Since(t0).Seconds()

	var first, steady, disk, boot, launch, end []float64
	calls := 0
	for _, r := range rows {
		if r.isSessionLine {
			disk = append(disk, r.diskMs)
			boot = append(boot, r.bootMs)
			launch = append(launch, r.diskMs+r.bootMs)
			end = append(end, r.endMs)
			continue
		}
		calls++
		if r.first {
			first = append(first, r.rttMs)
		} else {
			steady = append(steady, r.rttMs)
		}
	}
	sum := map[string]any{
		"arm": "openvmm_whp", "run": *runID, "concurrency": *conc, "sessions": len(boot), "tool_calls": calls,
		"wall_s": round(wall), "throughput_calls_s": round(float64(calls) / wall),
		"disk_prep_p50_ms": pct(disk, 50), "boot_to_hello_p50_ms": pct(boot, 50), "boot_to_hello_p95_ms": pct(boot, 95),
		"startup_p50_ms": pct(launch, 50), "startup_p95_ms": pct(launch, 95),
		"first_tool_p50_ms": pct(first, 50), "first_tool_p95_ms": pct(first, 95),
		"steady_p50_ms": pct(steady, 50), "steady_p95_ms": pct(steady, 95), "steady_p99_ms": pct(steady, 99),
		"end_p50_ms": pct(end, 50), "end_p95_ms": pct(end, 95),
		"errors": len(errs), "error_samples": head(errs, 10),
	}
	b, _ := json.Marshal(sum)
	fmt.Println(string(b))
	if *outPath != "" {
		must(os.WriteFile(*outPath, append(b, '\n'), 0o644))
	}
}

// guest is one booted VM whose runner has connected and proved enforcement.
type guest struct {
	conn   net.Conn
	r      *bufio.Reader
	diskMs float64
	bootMs float64
	close  func()
}

func bootGuest(abs string, slot int) (g *guest, err error) {
	// AF_UNIX paths are capped at 108 bytes on Windows too, and OpenVMM appends
	// a 45-byte port suffix to the vsock base, so keep the VM directory short.
	vmDir := filepath.Join(abs, "vms", fmt.Sprintf("s%d-%d", slot, nextID()))
	os.RemoveAll(vmDir)
	must(os.MkdirAll(vmDir, 0o755))
	var cleanups []func()
	cleanup := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}
	cleanups = append(cleanups, func() { os.RemoveAll(vmDir) })
	defer func() {
		if err != nil {
			cleanup()
		}
	}()

	// Per-session disks, as the helper makes them: a fresh workspace and a token drive.
	tDisk := time.Now()
	if err := copyFile(filepath.Join(abs, "workspace.ext4"), filepath.Join(vmDir, "workspace.ext4")); err != nil {
		return nil, fmt.Errorf("workspace disk: %v", err)
	}
	tok := make([]byte, 32)
	rand.Read(tok)
	token := hex.EncodeToString(tok)
	img := make([]byte, 4096)
	copy(img, fmt.Sprintf("%s\n%d\n", token, time.Now().Unix()))
	must(os.WriteFile(filepath.Join(vmDir, "token.img"), img, 0o644))
	diskMs := ms(time.Since(tDisk))

	base := filepath.Join(vmDir, "vsock")
	sock := fmt.Sprintf("%s_%08x-facb-11e6-bd58-64006a7986d3", base, 10240)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		return nil, fmt.Errorf("listen: %v", err)
	}
	cleanups = append(cleanups, func() { ln.Close() })
	args := []string{"-k", filepath.Join(abs, "vmlinux-6.18"),
		"-c", "console=ttyS0 reboot=k panic=-1 quiet ro root=/dev/vda init=/sbin/sandbox-init i8042.noaux i8042.nomux i8042.dumbkbd",
		"-m", *mem, "-p", fmt.Sprint(*vcpus), "--no-vmbus", "--com1", "file=" + filepath.Join(vmDir, "com1.log"),
		"--pcie-root-complex", "rc0",
		"--pcie-root-port", "rc0:rp0", "--pcie-root-port", "rc0:rp1", "--pcie-root-port", "rc0:rp2", "--pcie-root-port", "rc0:rp3",
		"--virtio-blk", "file:" + filepath.Join(abs, "rootfs.ext4") + ",ro,pcie_port=rp0",
		"--virtio-blk", "file:" + filepath.Join(vmDir, "workspace.ext4") + ",pcie_port=rp1",
		"--virtio-blk", "file:" + filepath.Join(vmDir, "token.img") + ",ro,pcie_port=rp2",
		"--virtio-vsock-bus", "pcie:rp3", "--virtio-vsock-path", base}
	tBoot := time.Now()
	vm := exec.Command(filepath.Join(abs, "openvmm.exe"), args...)
	logf, _ := os.Create(filepath.Join(vmDir, "ovmm.out"))
	vm.Stdout, vm.Stderr = logf, logf
	if err := vm.Start(); err != nil {
		return nil, fmt.Errorf("openvmm: %v", err)
	}
	cleanups = append(cleanups, func() { vm.Process.Kill(); vm.Wait(); logf.Close() })

	type acc struct {
		c   net.Conn
		err error
	}
	ch := make(chan acc, 1)
	go func() { c, err := ln.Accept(); ch <- acc{c, err} }()
	var conn net.Conn
	select {
	case a := <-ch:
		if a.err != nil {
			return nil, fmt.Errorf("accept: %v", a.err)
		}
		conn = a.c
	case <-time.After(60 * time.Second):
		return nil, fmt.Errorf("runner did not connect in 60 s")
	}
	cleanups = append(cleanups, func() { conn.Close() })
	r := bufio.NewReaderSize(conn, 1<<20)
	var hello struct {
		Token       string `json:"token"`
		Enforcement struct {
			Probed        bool     `json:"probed"`
			CanaryBlocked bool     `json:"canary_blocked"`
			Degraded      []string `json:"degraded"`
		} `json:"enforcement"`
	}
	if err := readJSON(r, &hello); err != nil {
		return nil, fmt.Errorf("hello: %v", err)
	}
	bootMs := ms(time.Since(tBoot))
	if hello.Token != token || !hello.Enforcement.Probed || !hello.Enforcement.CanaryBlocked || len(hello.Enforcement.Degraded) > 0 {
		return nil, fmt.Errorf("runner not enforcing or wrong token: %+v", hello.Enforcement)
	}
	return &guest{conn: conn, r: r, diskMs: diskMs, bootMs: bootMs, close: cleanup}, nil
}

func runSession(abs string, slot int, s session, policy string) (rows []row, errs []string) {
	fail := func(f string, a ...any) { errs = append(errs, s.SessionID+": "+fmt.Sprintf(f, a...)) }
	g, err := bootGuest(abs, slot)
	if err != nil {
		fail("%v", err)
		return
	}
	defer g.close()
	conn, r := g.conn, g.r

	lease := "L-" + sanitize(s.SessionID)
	work := guestWork + "/" + lease
	n := 0
	id := func() string { n++; return fmt.Sprintf("r%d", n) }
	appends := 0
	index := 0
	for _, t := range s.Turns {
		for _, c := range t.ToolCalls {
			var command string
			if c.Tool == "read" {
				command = "cat " + strings.ReplaceAll(c.ReadPath, "{WORK}", work)
			} else {
				command = strings.ReplaceAll(c.ToolCommand[2], "{WORK}", work)
			}
			if c.Tool == "bash" && strings.Contains(command, ">>") {
				appends++
			}
			start := time.Now()
			if index == 0 {
				// The gateway imports the lease's host directory on its first call.
				if err := importLease(conn, r, id(), lease); err != nil {
					fail("import: %v", err)
					return
				}
			}
			var res struct {
				Status   string `json:"status"`
				ExitCode int    `json:"exit_code"`
				Stdout   string `json:"stdout"`
				Stderr   string `json:"stderr"`
			}
			must(writeJSON(conn, map[string]any{"operation": "exec", "version": 1, "request_id": id(),
				"argv": []string{"bash", "-c", command}, "cwd": work, "env": map[string]string{}, "timeout_ms": 120000, "policy": policy}))
			if err := readJSON(r, &res); err != nil {
				fail("exec: %v", err)
				return
			}
			rtt := ms(time.Since(start))
			if res.Status != "executed" || res.ExitCode != 0 {
				fail("seq=%d status=%s exit=%d %s", c.Seq, res.Status, res.ExitCode, trunc(res.Stderr, 200))
			} else if c.Tool == "read" && !strings.Contains(res.Stdout, "fixture") {
				fail("seq=%d read %q", c.Seq, trunc(res.Stdout, 100))
			}
			rows = append(rows, row{session: s.SessionID, first: index == 0, rttMs: rtt})
			index++
		}
	}

	// Session end: export the lease directory (sync-back) and check the appends.
	tEnd := time.Now()
	lines, err := exportLines(conn, r, id(), lease)
	if err != nil {
		fail("export: %v", err)
		return
	}
	endMs := ms(time.Since(tEnd))
	if lines != appends {
		fail("scratch.txt has %d lines, expected %d", lines, appends)
	}
	writeJSON(conn, map[string]any{"operation": "shutdown", "version": 1, "request_id": id()})
	rows = append(rows, row{session: s.SessionID, isSessionLine: true, diskMs: g.diskMs, bootMs: g.bootMs, endMs: endMs})
	return
}

func importLease(conn net.Conn, r *bufio.Reader, rid, lease string) error {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range []struct{ name, body string }{{"fixture.txt", "fixture\n"}, {"scratch.txt", ""}} {
		tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.body)), Typeflag: tar.TypeReg, ModTime: time.Now()})
		tw.Write([]byte(f.body))
	}
	tw.Close()
	return importTar(conn, r, rid, lease, buf.Bytes())
}

func importTar(conn net.Conn, r *bufio.Reader, rid, lease string, body []byte) error {
	if err := writeJSON(conn, map[string]any{"operation": "import", "version": 1, "request_id": rid, "dest": lease, "bytes": len(body)}); err != nil {
		return err
	}
	if _, err := conn.Write(body); err != nil {
		return err
	}
	var res struct {
		Status string          `json:"status"`
		Error  json.RawMessage `json:"error"`
	}
	if err := readJSON(r, &res); err != nil {
		return err
	}
	if res.Status != "imported" {
		return fmt.Errorf("status %s %s", res.Status, res.Error)
	}
	return nil
}

func exportTar(conn net.Conn, r *bufio.Reader, rid, lease string) ([]byte, error) {
	if err := writeJSON(conn, map[string]any{"operation": "export", "version": 1, "request_id": rid, "max_bytes": 64 << 20, "path": lease}); err != nil {
		return nil, err
	}
	var res struct {
		Status string          `json:"status"`
		Bytes  int64           `json:"bytes"`
		Error  json.RawMessage `json:"error"`
	}
	if err := readJSON(r, &res); err != nil {
		return nil, err
	}
	if res.Status != "export_ready" {
		return nil, fmt.Errorf("status %s %s", res.Status, res.Error)
	}
	body := make([]byte, res.Bytes)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body, nil
}

func exportLines(conn net.Conn, r *bufio.Reader, rid, lease string) (int, error) {
	body, err := exportTar(conn, r, rid, lease)
	if err != nil {
		return 0, err
	}
	tr := tar.NewReader(bytes.NewReader(body))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return 0, fmt.Errorf("scratch.txt not in export")
		}
		if err != nil {
			return 0, err
		}
		if filepath.Base(h.Name) == "scratch.txt" {
			b, _ := io.ReadAll(tr)
			return len(strings.FieldsFunc(string(b), func(c rune) bool { return c == '\n' })), nil
		}
	}
}

func readTrace(p string) []session {
	f, err := os.Open(p)
	must(err)
	defer f.Close()
	var out []session
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		var s session
		must(json.Unmarshal(sc.Bytes(), &s))
		out = append(out, s)
	}
	return out
}

func readJSON(r *bufio.Reader, v any) error {
	line, err := r.ReadBytes('\n')
	if err != nil {
		return err
	}
	return json.Unmarshal(line, v)
}

func writeJSON(c net.Conn, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = c.Write(append(b, '\n'))
	return err
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func sanitize(s string) string {
	return strings.Map(func(c rune) rune {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			return c
		}
		return '-'
	}, s)
}

func pct(v []float64, p float64) any {
	if len(v) == 0 {
		return nil
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	i := int(math.Ceil(p/100*float64(len(s)))) - 1
	if i < 0 {
		i = 0
	}
	if i >= len(s) {
		i = len(s) - 1
	}
	return round(s[i])
}

func round(x float64) float64    { return math.Round(x*1000) / 1000 }
func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
func head(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "fatal:", err)
		os.Exit(2)
	}
}
