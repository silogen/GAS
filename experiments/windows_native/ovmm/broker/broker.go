// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Package broker is sandbox-helper's receipt redemption (broker.rs) for
// ovmm-helper: before each exec the helper asks the broker whether the call's
// receipt may run now, in this session and lease directory, under this
// policy; before it starts the harness, whether this session may start
// exactly this harness. The broker decides; the helper refuses on anything
// but a yes.
package broker

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

const maxReply = 64 * 1024

// Redeem is what the broker is asked for one exec.
type Redeem struct {
	CommandID    string `json:"command_id"`
	Session      string `json:"session"`
	LeaseID      string `json:"lease_id"`
	PolicySHA256 string `json:"policy_sha256"`
}

// RedeemHarness is what the broker is asked for one harness start.
type RedeemHarness struct {
	CommandID     string `json:"command_id"`
	Session       string `json:"session"`
	HarnessSHA256 string `json:"harness_sha256"`
}

// PolicyDigest is sha256:<hex> of a policy as the gateway pins it: line
// endings become \n first (shared/policy_digest.js canonicalPolicyBytes).
func PolicyDigest(policy string) string {
	canonical := strings.ReplaceAll(strings.ReplaceAll(policy, "\r\n", "\n"), "\r", "\n")
	sum := sha256.Sum256([]byte(canonical))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// HarnessDigest is sha256:<hex> of what a start_harness runs: argv, env, cwd
// and MCP config as received, whether it runs on a terminal (not the
// terminal's size), and the first-run state it starts with, if any. Each
// field is length-prefixed, so no two specs share a digest. The gateway
// computes the same (client harnessDigest) when it asks for the receipt.
func HarnessDigest(argv []string, env map[string]string, cwd, mcpJSON *string, tty bool, claudeJSON *string) string {
	h := sha256.New()
	field := func(text string) {
		io.WriteString(h, strconv.Itoa(len(text))+":")
		io.WriteString(h, text)
	}
	field("harness-v1")
	field(strconv.Itoa(len(argv)))
	for _, arg := range argv {
		field(arg)
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	field(strconv.Itoa(len(keys)))
	for _, k := range keys {
		field(k)
		field(env[k])
	}
	for _, part := range []*string{cwd, mcpJSON} {
		if part != nil {
			field("1")
			field(*part)
		} else {
			field("0")
		}
	}
	if tty {
		field("tty")
	}
	if claudeJSON != nil {
		field("claude-json")
		field(*claudeJSON)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// Refused is the broker saying no, or not being asked: the call's refusal.
type Refused struct{ Reason string }

func (r *Refused) Error() string { return r.Reason }

// Ask sends op with body's fields on conn, one JSON line, and reads the
// broker's one-line answer. Anything but ok:true is a *Refused. The caller
// owns conn, its deadline and its peer check.
func Ask(conn io.ReadWriter, op string, body any) error {
	fields, err := json.Marshal(body)
	if err != nil {
		return err
	}
	request := map[string]any{}
	if err := json.Unmarshal(fields, &request); err != nil {
		return err
	}
	request["id"], request["op"] = 1, op
	line, err := json.Marshal(request)
	if err != nil {
		return err
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return &Refused{fmt.Sprintf("broker write: %v", err)}
	}
	reply, err := bufio.NewReader(io.LimitReader(conn, maxReply+1)).ReadBytes('\n')
	if len(reply) > maxReply {
		return &Refused{"broker reply: too long"}
	}
	if err != nil && !(errors.Is(err, io.EOF) && len(reply) > 0) {
		return &Refused{fmt.Sprintf("broker reply: %v", err)}
	}
	var answer struct {
		OK    bool    `json:"ok"`
		Error *string `json:"error"`
	}
	if err := json.Unmarshal(reply, &answer); err != nil {
		return &Refused{fmt.Sprintf("broker reply: %v", err)}
	}
	if !answer.OK {
		reason := "no reason given"
		if answer.Error != nil {
			reason = *answer.Error
		}
		return &Refused{"receipt refused: " + reason}
	}
	return nil
}
