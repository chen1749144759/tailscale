// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows

package main

func runWindowsFlows([]string) {
	fatalf("windows-flows is only available on Windows")
}
