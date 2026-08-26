// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package main

import (
	"encoding/json"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"scaletail.com/net/netstat"
)

const maxWindowsFlowRecords = 4096

var getBestInterfaceEx = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetBestInterfaceEx")

type ipFlag []string

func (f *ipFlag) String() string { return strings.Join(*f, ",") }

func (f *ipFlag) Set(value string) error {
	*f = append(*f, value)
	return nil
}

type windowsFlowRecord struct {
	DstIP       string `json:"dst_ip"`
	DstPort     uint16 `json:"dst_port"`
	Protocol    string `json:"protocol"`
	Direction   string `json:"direction"`
	State       string `json:"state"`
	ProcessID   int    `json:"process_id,omitempty"`
	ProcessName string `json:"process_name,omitempty"`
}

func runWindowsFlows(args []string) {
	fs := flag.NewFlagSet("windows-flows", flag.ExitOnError)
	var rawIPs ipFlag
	fs.Var(&rawIPs, "ip", "ScaleTail interface IP; repeat for multiple addresses")
	fs.Parse(args)

	wantIPs := make(map[netip.Addr]struct{}, len(rawIPs))
	for _, raw := range rawIPs {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			fatalf("invalid ScaleTail IP %q: %v", raw, err)
		}
		wantIPs[ip.Unmap().WithZone("")] = struct{}{}
	}
	if len(wantIPs) == 0 {
		fatalf("at least one -ip is required")
	}

	interfaceIndexes, err := interfaceIndexesForIPs(wantIPs)
	if err != nil {
		fatalf("find ScaleTail interfaces: %v", err)
	}
	if len(interfaceIndexes) == 0 {
		writeWindowsFlows(nil)
		return
	}

	table, err := netstat.Get()
	if err != nil {
		fatalf("read Windows TCP table: %v", err)
	}
	writeWindowsFlows(collectWindowsFlows(table.Entries, interfaceIndexes, bestInterfaceIndex, windowsProcessName))
}

func writeWindowsFlows(flows []windowsFlowRecord) {
	if flows == nil {
		flows = []windowsFlowRecord{}
	}
	if err := json.NewEncoder(os.Stdout).Encode(flows); err != nil {
		fatalf("encode Windows flows: %v", err)
	}
}

func collectWindowsFlows(
	entries []netstat.Entry,
	interfaceIndexes map[uint32]struct{},
	interfaceFor func(netip.Addr) (uint32, error),
	processName func(int) string,
) []windowsFlowRecord {
	flows := make([]windowsFlowRecord, 0, min(len(entries), maxWindowsFlowRecords))
	processNames := make(map[int]string)
	type routeResult struct {
		index uint32
		err   error
	}
	routes := make(map[netip.Addr]routeResult)
	for _, entry := range entries {
		if entry.State != "ESTABLISHED" || !entry.Remote.IsValid() {
			continue
		}
		remoteIP := entry.Remote.Addr().Unmap().WithZone("")
		if remoteIP.IsUnspecified() || remoteIP.IsLoopback() {
			continue
		}
		route, ok := routes[remoteIP]
		if !ok {
			route.index, route.err = interfaceFor(remoteIP)
			routes[remoteIP] = route
		}
		if route.err != nil {
			continue
		}
		if _, ok := interfaceIndexes[route.index]; !ok {
			continue
		}

		name, ok := processNames[entry.Pid]
		if !ok {
			name = processName(entry.Pid)
			processNames[entry.Pid] = name
		}
		flows = append(flows, windowsFlowRecord{
			DstIP:       remoteIP.String(),
			DstPort:     entry.Remote.Port(),
			Protocol:    "tcp",
			Direction:   "outbound",
			State:       entry.State,
			ProcessID:   entry.Pid,
			ProcessName: name,
		})
		if len(flows) == maxWindowsFlowRecords {
			break
		}
	}
	return flows
}

func interfaceIndexesForIPs(wantIPs map[netip.Addr]struct{}) (map[uint32]struct{}, error) {
	interfaces, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagIncludeAllInterfaces)
	if err != nil {
		return nil, err
	}
	indexes := make(map[uint32]struct{})
	for _, iface := range interfaces {
		matched := false
		for address := iface.FirstUnicastAddress; address != nil; address = address.Next {
			ip, ok := netip.AddrFromSlice(address.Address.IP())
			if !ok {
				continue
			}
			if _, ok := wantIPs[ip.Unmap().WithZone("")]; ok {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if iface.IfIndex != 0 {
			indexes[iface.IfIndex] = struct{}{}
		}
		if iface.IPv6IfIndex != 0 {
			indexes[iface.IPv6IfIndex] = struct{}{}
		}
	}
	return indexes, nil
}

func bestInterfaceIndex(ip netip.Addr) (uint32, error) {
	var address winipcfg.RawSockaddrInet
	if err := address.SetAddr(ip.WithZone("")); err != nil {
		return 0, err
	}
	var index uint32
	result, _, _ := getBestInterfaceEx.Call(
		uintptr(unsafe.Pointer(&address)),
		uintptr(unsafe.Pointer(&index)),
	)
	if result != 0 {
		return 0, syscall.Errno(result)
	}
	return index, nil
}

func windowsProcessName(pid int) string {
	if pid <= 0 {
		return ""
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(process)

	buffer := make([]uint16, 32768)
	length := uint32(len(buffer))
	if err := windows.QueryFullProcessImageName(process, 0, &buffer[0], &length); err != nil {
		return ""
	}
	base := filepath.Base(windows.UTF16ToString(buffer[:length]))
	return strings.TrimSuffix(base, filepath.Ext(base))
}
