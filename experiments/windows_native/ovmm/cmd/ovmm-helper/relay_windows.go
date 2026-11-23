// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"

	"ovmm/guest"
)

// A relay serves public with lowPipeSDDL, which a low-integrity process can
// write to, and passes each connection to private. Node cannot set a pipe's
// label, so the broker's and the approver's gateway pipes reach the gateway
// through this; their other pipes keep the medium label it cannot write to.
type relay struct{ public, private string }

type relayList []relay

func (l *relayList) String() string {
	parts := make([]string, len(*l))
	for i, r := range *l {
		parts[i] = r.public + "=" + r.private
	}
	return strings.Join(parts, ",")
}

func (l *relayList) Set(v string) error {
	public, private, ok := strings.Cut(v, "=")
	for _, p := range []string{public, private} {
		if !ok || !strings.HasPrefix(p, `\\.\pipe\`) || len(p) == len(`\\.\pipe\`) {
			return fmt.Errorf(`want \\.\pipe\<public>=\\.\pipe\<private>, got %q`, v)
		}
	}
	if strings.EqualFold(public, private) {
		return fmt.Errorf("%s relays to itself", public)
	}
	*l = append(*l, relay{public, private})
	return nil
}

func serveRelay(public, private string, owner *windows.SID) error {
	ln, err := winio.ListenPipe(public, &winio.PipeConfig{SecurityDescriptor: lowPipeSDDL(owner), InputBufferSize: 1 << 16, OutputBufferSize: 1 << 16})
	if err != nil {
		return fmt.Errorf("relay %s: %w", public, err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				log.Printf("relay %s accept: %v", public, err)
				continue
			}
			go func() {
				client, err := peer(conn)
				if err != nil || !windows.EqualSid(client.sid, owner) {
					log.Printf("relay %s refused client pid %d: %v", public, client.pid, err)
					conn.Close()
					return
				}
				up, err := dialMedium(private, owner, 5*time.Second)
				if err != nil {
					log.Printf("relay %s: %v", public, err)
					conn.Close()
					return
				}
				guest.Splice(conn, up, 1<<62)
			}()
		}
	}()
	return nil
}
