// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package guest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// At the OpenVMM process boundary, read the real boot argv and answer the
// hello on the host socket. The test kernel name selects the reported pin.
func TestMain(m *testing.M) {
	if len(os.Args) < 5 || os.Args[1] != "-k" {
		os.Exit(m.Run())
	}
	base := os.Args[len(os.Args)-1]
	c, err := net.Dial("unix", vsockPath(base, runnerPort))
	if err != nil {
		panic(err)
	}
	defer c.Close()
	token, err := os.ReadFile(filepath.Join(filepath.Dir(base), "token.img"))
	if err != nil {
		panic(err)
	}
	mode := os.Args[2]
	if mode == "boot-args" {
		mode = "missing"
		for _, arg := range strings.Fields(os.Args[4]) {
			if strings.HasPrefix(arg, "sandbox.axis_mode=") {
				mode = strings.TrimPrefix(arg, "sandbox.axis_mode=")
			}
		}
	}
	hello := map[string]any{"version": runnerProtocol, "token": string(bytes.SplitN(token, []byte("\n"), 2)[0]),
		"enforcement": Enforcement{Probed: true, CanaryBlocked: true, Degraded: []string{}, AxisSHA256: "a", PolicySHA256: "p"}}
	if mode != "missing" {
		hello["axis_mode"] = mode
	}
	if mode == "extra" {
		hello["axis_mode"], hello["extra"] = "per_call", true
	}
	writeJSON(c, hello)
	bufio.NewReader(c).ReadBytes('\n')
}

func TestAxisModeOpenVMMBoot(t *testing.T) {
	for _, mode := range []string{"boot-args", "missing", "none", "per_lease", "extra"} {
		t.Run(mode, func(t *testing.T) {
			dir, err := os.MkdirTemp(".", "vm-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			g, err := Boot(Image{OpenVMM: os.Args[0], Kernel: mode, WorkspaceDisk: "unused"}, dir)
			if g != nil {
				g.Close()
			}
			if (err == nil) != (mode == "boot-args") {
				t.Fatalf("hello %s: %v", mode, err)
			}
		})
	}
}

func TestAxisModeRefusesExperimentBeforeBoot(t *testing.T) {
	t.Setenv("GAS_LAYOUT", "user")
	for _, mode := range []string{"none", "per_lease", "unknown", "", "per_call"} {
		t.Setenv("GAS_EXPERIMENTAL_AXIS_MODE", mode)
		if mode == "per_call" {
			t.Setenv("GAS_PROFILE", "production")
		}
		if _, err := Boot(Image{}, filepath.Join(t.TempDir(), "vm")); err == nil || !strings.Contains(err.Error(), "GAS_EXPERIMENTAL_AXIS_MODE") {
			t.Errorf("mode %q: %v", mode, err)
		}
	}
}

const execReply = `{"version":4,"request_id":"r1","status":"executed","exit_code":0,"stdout":"ok","stderr":"","duration_ms":1,"degraded":[],"timed_out":false,"execution":{"lease_id":"probe","axis_mode":"per_call","axis_invoked":true,"axis_starts":1,"axis_enforced":true,"policy_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}` + "\n"

func TestAxisModeExplicitExec(t *testing.T) {
	g, c := pipeGuest(t)
	request := make(chan map[string]any, 1)
	go func() {
		var op map[string]any
		json.NewDecoder(c).Decode(&op)
		request <- op
		c.Write([]byte(execReply))
	}()
	out, err := g.Exec("probe", []string{"true"}, Workspace, nil, time.Second, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	op := <-request
	if op["version"] != 4.0 || op["lease_id"] != "probe" || op["axis_mode"] != "per_call" {
		t.Errorf("unbound runner request: %v", op)
	}
	body, _ := json.Marshal(out)
	if !bytes.Contains(body, []byte(`"execution":`)) || !bytes.Contains(body, []byte(`"timed_out":false`)) {
		t.Errorf("lost execution evidence: %s", body)
	}
}

func TestAxisModeRejectsRunnerMismatch(t *testing.T) {
	for before, after := range map[string]string{
		`"per_call"`:            `"none"`,
		`"probe"`:               `"other"`,
		`"r1"`:                  `"stale"`,
		`"axis_starts":1`:       `"axis_starts":0`,
		`"timed_out":false,`:    "",
		`"axis_enforced":true,`: "",
		`"version":4`:           `"version":3`,
		`"axis_invoked":true`:   `"axis_invoked":true,"unknown":1`,
	} {
		g, c := pipeGuest(t)
		runner(t, c, []byte(strings.Replace(execReply, before, after, 1)))
		if _, err := g.Exec("probe", []string{"true"}, Workspace, nil, time.Second, "", nil); err == nil || !g.broken {
			t.Errorf("runner evidence accepted or channel reusable after changing %s", before)
		}
	}
}

func TestAxisModeReleaseAcknowledgement(t *testing.T) {
	for _, lease := range []string{"probe", "wrong"} {
		g, c := pipeGuest(t)
		runner(t, c, []byte(`{"version":4,"request_id":"r1","status":"lease_released","axis_mode":"per_call","lease_id":"`+lease+`"}`+"\n"))
		if err := g.ReleaseLease("probe"); (err == nil) != (lease == "probe") {
			t.Fatalf("lease %s: %v", lease, err)
		}
	}
}
