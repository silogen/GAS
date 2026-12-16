// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"ovmm/guest"
)

// runSwebench runs the gold-patch session of one SWE-bench instance in fresh
// VMs: import the repository as the lease, apply the patch, run the focused
// tests, export the lease and check the export carries the change. The steps
// match the Linux gold harness so the timings line up call for call.
func runSwebench(abs, wsTar, patchPath, policy, want string, reps int) {
	ws, err := os.ReadFile(wsTar)
	must(err)
	patch, err := os.ReadFile(patchPath)
	must(err)
	steps := []struct{ name, cmd string }{
		{"first_call", "uname -r; pwd"},
		{"apply_patch", "cd flask && git apply --whitespace=nowarn - <<'PATCH'\n" + string(patch) + "PATCH\ngit diff --stat"},
		{"run_tests", "set -o pipefail; ./run_tests.sh flask tests/test_blueprints.py 2>&1 | tail -2"},
		{"run_tests_again", "set -o pipefail; ./run_tests.sh flask tests/test_blueprints.py 2>&1 | tail -1"},
	}
	for i := 0; i < 5; i++ {
		steps = append(steps, struct{ name, cmd string }{fmt.Sprintf("small_%d", i), "cd flask && git status --short | head -3"})
	}

	for rep := 1; rep <= reps; rep++ {
		res := map[string]any{"arm": "openvmm_whp", "rep": rep}
		errs := []string{}
		func() {
			g, err := bootGuest(abs, 0)
			if err != nil {
				errs = append(errs, err.Error())
				return
			}
			defer g.Close()
			res["disk_prep_ms"], res["boot_to_hello_ms"] = g.DiskMs, g.BootMs
			lease := "L-swebench"
			work := guest.Workspace + "/" + lease
			var calls []map[string]any
			for i, s := range steps {
				t := time.Now()
				if i == 0 {
					ti := time.Now()
					if _, err := g.Import(lease, ws); err != nil {
						errs = append(errs, "import: "+err.Error())
						return
					}
					res["import_ms"] = ms(time.Since(ti))
				}
				out, err := g.Exec(lease, []string{"bash", "-c", s.cmd}, work, nil, 300*time.Second, policy, nil)
				if err != nil {
					errs = append(errs, s.name+": "+err.Error())
					return
				}
				calls = append(calls, map[string]any{"name": s.name, "ms": ms(time.Since(t))})
				if out.ExitCode != 0 {
					errs = append(errs, fmt.Sprintf("%s: exit=%d %s", s.name, out.ExitCode, trunc(out.Stderr+out.Stdout, 300)))
				}
				if strings.HasPrefix(s.name, "run_tests") {
					lines := strings.Split(strings.TrimSpace(out.Stdout), "\n")
					res[s.name+"_out"] = lines[len(lines)-1]
				}
			}
			res["calls"] = calls
			te := time.Now()
			if err := g.ReleaseLease(lease); err != nil {
				errs = append(errs, "release: "+err.Error())
				return
			}
			got, err := g.Export(lease, 64<<20)
			var body []byte
			if err == nil {
				body, err = got.Checked()
			}
			if err != nil {
				errs = append(errs, "export: "+err.Error())
				return
			}
			res["export_ms"], res["export_bytes"] = ms(time.Since(te)), len(body)
			ok, files := exportHas(body, "flask/src/flask/blueprints.py", want)
			res["export_files"], res["patch_in_export"] = files, ok
			if !ok {
				errs = append(errs, "export does not carry the patch")
			}
		}()
		res["errors"] = errs
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
	}
}

func exportHas(body []byte, name, want string) (found bool, files int) {
	tr := tar.NewReader(bytes.NewReader(body))
	for {
		h, err := tr.Next()
		if err != nil {
			return
		}
		if h.Typeflag == tar.TypeReg {
			files++
		}
		if strings.TrimPrefix(h.Name, "./") == name {
			b, _ := io.ReadAll(tr)
			found = strings.Contains(string(b), want)
		}
	}
}
