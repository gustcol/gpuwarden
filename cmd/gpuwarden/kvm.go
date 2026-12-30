// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// scanLibvirt scans the saved domain XML of a KVM host.
func scanLibvirt(s savedScan) int {
	return scanSaved(s, savedSource{flag: "--libvirt-dir", source: "libvirt-dir:", of: "a libvirt", platform: rules.PlatformKVM,
		catalogue: rules.DefaultKVM, read: collect.LibvirtFromDir})
}

// scanProxmox scans the saved VM configurations of a Proxmox VE host.
func scanProxmox(s savedScan) int {
	return scanSaved(s, savedSource{flag: "--proxmox-dir", source: "proxmox-dir:", of: "a Proxmox", platform: rules.PlatformKVM,
		catalogue: rules.DefaultKVM, read: collect.ProxmoxFromDir})
}
