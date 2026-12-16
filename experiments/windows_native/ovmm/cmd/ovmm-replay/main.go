// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// ovmm-replay replays experiments/session_replay/inputs/trace.jsonl against
// the unmodified GAS guest (kernel, rootfs, sandbox-runner, AXIS) booted by
// OpenVMM on Windows (WHP, no nested virtualization, no admin rights).
//
// It drives the guest package directly, without a helper in front, to measure
// the same quantities as replay.mjs: launch, first call (lease import), steady
// call and session end (lease export). Exports are only inspected in memory.
package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"ovmm/guest"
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
	dense    = flag.Bool("dense-disk", false, "copy the workspace template byte for byte instead of sparse")
)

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

func bootGuest(abs string, slot int) (*guest.Guest, error) {
	img := guest.ImageIn(abs)
	img.Mem, img.VCPUs, img.DenseDisk = *mem, *vcpus, *dense
	return guest.Boot(img, filepath.Join(abs, "vms", fmt.Sprintf("s%d-%d", slot, nextID())))
}

func runSession(abs string, slot int, s session, policy string) (rows []row, errs []string) {
	fail := func(f string, a ...any) { errs = append(errs, s.SessionID+": "+fmt.Sprintf(f, a...)) }
	g, err := bootGuest(abs, slot)
	if err != nil {
		fail("%v", err)
		return
	}
	defer g.Close()

	lease := "L-" + sanitize(s.SessionID)
	work := guest.Workspace + "/" + lease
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
				if _, err := g.Import(lease, leaseFixture()); err != nil {
					fail("import: %v", err)
					return
				}
			}
			res, err := g.Exec(lease, []string{"bash", "-c", command}, work, nil, 120*time.Second, policy, nil)
			if err != nil {
				fail("exec: %v", err)
				return
			}
			rtt := ms(time.Since(start))
			if res.ExitCode != 0 {
				fail("seq=%d exit=%d %s", c.Seq, res.ExitCode, trunc(res.Stderr, 200))
			} else if c.Tool == "read" && !strings.Contains(res.Stdout, "fixture") {
				fail("seq=%d read %q", c.Seq, trunc(res.Stdout, 100))
			}
			rows = append(rows, row{session: s.SessionID, first: index == 0, rttMs: rtt})
			index++
		}
	}

	// Session end: export the lease directory (sync-back) and check the appends.
	tEnd := time.Now()
	if err := g.ReleaseLease(lease); err != nil {
		fail("release: %v", err)
		return
	}
	got, err := g.Export(lease, 64<<20)
	var body []byte
	if err == nil {
		body, err = got.Checked()
	}
	if err != nil {
		fail("export: %v", err)
		return
	}
	lines, err := scratchLines(body)
	if err != nil {
		fail("export: %v", err)
		return
	}
	endMs := ms(time.Since(tEnd))
	if lines != appends {
		fail("scratch.txt has %d lines, expected %d", lines, appends)
	}
	rows = append(rows, row{session: s.SessionID, isSessionLine: true, diskMs: g.DiskMs, bootMs: g.BootMs, endMs: endMs})
	return
}

func leaseFixture() []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range []struct{ name, body string }{{"fixture.txt", "fixture\n"}, {"scratch.txt", ""}} {
		tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.body)), Typeflag: tar.TypeReg, ModTime: time.Now()})
		tw.Write([]byte(f.body))
	}
	tw.Close()
	return buf.Bytes()
}

func scratchLines(body []byte) (int, error) {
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
