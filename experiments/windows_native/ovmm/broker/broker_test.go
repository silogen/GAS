// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package broker

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func ptr(s string) *string { return &s }

func TestAxisModeExecDigestMatchesClient(t *testing.T) {
	if got := ExecDigest([]string{"bash", "-c", "echo hello"}); got != "sha256:fcbd26d4d7110ab270ec47d164c2d5040bb3a97081283c02a00fd38f6efd9bde" {
		t.Fatalf("exec digest: %s", got)
	}
}

// The same vectors as broker.rs harness_digest_matches_the_client and the
// client's harnessDigest test.
func TestHarnessDigestMatchesTheClient(t *testing.T) {
	env := map[string]string{"HOME": "/home/harness", "ANTHROPIC_BASE_URL": "http://127.0.0.1:13400"}
	mcp := ptr(`{"mcpServers":{}}`)
	home := ptr("/home/harness")
	for _, c := range []struct {
		argv   []string
		env    map[string]string
		cwd    *string
		mcp    *string
		tty    bool
		claude *string
		want   string
	}{
		{[]string{"/harness/bin/claude", "-p", "hi"}, env, home, mcp, false, nil, "sha256:4b1deca250191a8b69f34b5464c7ef1f3ceda2a99dbb51b9b1293dd97263d0db"},
		{[]string{"/harness/bin/claude", "-p hi"}, env, home, mcp, false, nil, "sha256:0c8f5932e3829be314d237f78f1bdd05097745ce295b8c96ddb4dcfe5e501d90"},
		{[]string{"/usr/local/bin/axis-channel", "messages-probe"}, nil, nil, nil, false, nil, "sha256:abe5f272677392b3431904a66d91096a908666c9a2b45d4cfa7c9d57ada98c6a"},
		{[]string{"/harness/bin/claude"}, env, home, mcp, false, nil, "sha256:c462c47691b0c4667dc5d556958306f90f0aa3eb210db26e2610d068665c5bdb"},
		{[]string{"/harness/bin/claude"}, env, home, mcp, true, nil, "sha256:b88bd377f497a53567aed8140af062ce5199a5e38cdd2c73cda79c87343cb31c"},
		{[]string{"/harness/bin/claude"}, env, home, mcp, true, ptr(`{"hasCompletedOnboarding":true}`), "sha256:91bc5b2535128d70debd8be91c280d694b5eea4ae3e8a8c802f77428a474b3d9"},
	} {
		if got := HarnessDigest(c.argv, c.env, c.cwd, c.mcp, c.tty, c.claude); got != c.want {
			t.Errorf("%q tty=%v: %s, want %s", c.argv, c.tty, got, c.want)
		}
	}
}

func TestPolicyDigestMatchesTheCommittedPins(t *testing.T) {
	halo := filepath.Join("..", "..", "..", "..", "stack", "platforms", "halo")
	for _, stem := range []string{"axis-policy-readonly", "axis-policy-execlocal"} {
		policy, err := os.ReadFile(filepath.Join(halo, stem+".yaml"))
		if err != nil {
			t.Fatal(err)
		}
		pins, err := os.ReadFile(filepath.Join(halo, stem+".digest"))
		if err != nil {
			t.Fatal(err)
		}
		pin := ""
		for _, line := range strings.Split(string(pins), "\n") {
			if line = strings.TrimSpace(line); strings.HasPrefix(line, "sha256:") {
				pin = line
				break
			}
		}
		if got := PolicyDigest(string(policy)); got != pin {
			t.Errorf("%s: %s, want %s", stem, got, pin)
		}
	}
	if PolicyDigest("a\r\nb\rc\n") != PolicyDigest("a\nb\nc\n") {
		t.Error("line endings change the digest")
	}
}

// fakeBroker answers one request with reply and hands back what it was sent.
func fakeBroker(t *testing.T, reply string) (net.Conn, <-chan map[string]any) {
	t.Helper()
	client, server := net.Pipe()
	got := make(chan map[string]any, 1)
	go func() {
		defer server.Close()
		line, _ := bufio.NewReader(server).ReadBytes('\n')
		var request map[string]any
		json.Unmarshal(line, &request)
		got <- request
		server.Write([]byte(reply))
	}()
	t.Cleanup(func() { client.Close() })
	return client, got
}

func TestAYesLetsTheExecRun(t *testing.T) {
	conn, got := fakeBroker(t, `{"id":1,"ok":true,"ledger_ok":true,"lease_id":"L1","policy_digest":"sha256:00"}`+"\n")
	err := Ask(conn, "receipt.redeem", Redeem{CommandID: "run:s1:n:0", Session: "s1", LeaseID: "L1", PolicySHA256: "sha256:00"})
	if err != nil {
		t.Fatal(err)
	}
	request := <-got
	for k, want := range map[string]any{"op": "receipt.redeem", "id": 1.0, "command_id": "run:s1:n:0", "session": "s1", "lease_id": "L1", "policy_sha256": "sha256:00"} {
		if request[k] != want {
			t.Errorf("%s = %v, want %v", k, request[k], want)
		}
	}
}

func TestAxisModeReceiptBindsExplicitLeaseAndPolicy(t *testing.T) {
	for _, fields := range []string{
		`"ledger_ok":true`,
		`"ledger_ok":false,"lease_id":"L1","policy_digest":"sha256:00"`,
		`"ledger_ok":true,"lease_id":"L2","policy_digest":"sha256:00"`,
		`"ledger_ok":true,"lease_id":"L1","policy_digest":"sha256:01"`,
		`"ledger_ok":true,"lease_id":"L1","policy_digest":"sha256:00","unknown":1`,
	} {
		conn, _ := fakeBroker(t, `{"id":1,"ok":true,`+fields+"}\n")
		if err := Ask(conn, "receipt.redeem", Redeem{CommandID: "run:s1:n:0", Session: "s1", LeaseID: "L1", PolicySHA256: "sha256:00"}); err == nil {
			t.Errorf("accepted %s", fields)
		}
	}
}

func TestANoOrABadReplyRefusesTheCall(t *testing.T) {
	for reply, want := range map[string]string{
		"{\"id\":1,\"ok\":false,\"error\":\"receipt_spent\"}\n": "receipt_spent",
		"{\"id\":1,\"ok\":false}\n":                             "no reason given",
		"not json\n":                                            "broker reply",
		"":                                                      "broker reply",
	} {
		conn, _ := fakeBroker(t, reply)
		err := Ask(conn, "receipt.redeem", Redeem{})
		var refused *Refused
		if !errors.As(err, &refused) || !strings.Contains(err.Error(), want) {
			t.Errorf("reply %q: %v, want a refusal with %q", reply, err, want)
		}
	}
}

func TestAHarnessStartIsRedeemedWithItsDigest(t *testing.T) {
	conn, got := fakeBroker(t, "{\"id\":1,\"ok\":true}\n")
	if err := Ask(conn, "harness.redeem", RedeemHarness{CommandID: "harness:s1:x", Session: "s1", HarnessSHA256: "sha256:00"}); err != nil {
		t.Fatal(err)
	}
	request := <-got
	if request["op"] != "harness.redeem" || request["command_id"] != "harness:s1:x" || request["harness_sha256"] != "sha256:00" {
		t.Errorf("request %v", request)
	}
}
