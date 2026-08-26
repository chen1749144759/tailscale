// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package main

import (
	"errors"
	"net/netip"
	"testing"

	"scaletail.com/net/netstat"
)

func TestCollectWindowsFlowsFiltersByStateAndRoute(t *testing.T) {
	interfaces := map[uint32]struct{}{42: {}}
	entries := []netstat.Entry{
		{Remote: netip.MustParseAddrPort("100.64.0.8:443"), Pid: 12, State: "ESTABLISHED"},
		{Remote: netip.MustParseAddrPort("192.0.2.20:80"), Pid: 13, State: "ESTABLISHED"},
		{Remote: netip.MustParseAddrPort("100.64.0.9:22"), Pid: 14, State: "LISTEN"},
		{Remote: netip.MustParseAddrPort("127.0.0.1:8080"), Pid: 15, State: "ESTABLISHED"},
		{Remote: netip.MustParseAddrPort("203.0.113.5:53"), Pid: 16, State: "ESTABLISHED"},
	}
	route := func(ip netip.Addr) (uint32, error) {
		switch ip.String() {
		case "100.64.0.8":
			return 42, nil
		case "203.0.113.5":
			return 0, errors.New("route unavailable")
		default:
			return 7, nil
		}
	}

	flows := collectWindowsFlows(entries, interfaces, route, func(pid int) string {
		if pid == 12 {
			return "browser"
		}
		return "other"
	})
	if len(flows) != 1 {
		t.Fatalf("got %d flows, want 1: %#v", len(flows), flows)
	}
	want := windowsFlowRecord{
		DstIP:       "100.64.0.8",
		DstPort:     443,
		Protocol:    "tcp",
		Direction:   "outbound",
		State:       "ESTABLISHED",
		ProcessID:   12,
		ProcessName: "browser",
	}
	if flows[0] != want {
		t.Fatalf("got %#v, want %#v", flows[0], want)
	}
}
