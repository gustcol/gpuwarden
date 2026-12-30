// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"path/filepath"
	"testing"
)

func TestScanKVM(t *testing.T) {
	const f = "../../test/fixtures/"
	for name, c := range map[string]struct {
		args []string
		code int
	}{
		"libvirt good":       {[]string{"--libvirt-dir", f + "libvirt/good", "--fail-on", "low"}, 0},
		"libvirt bad":        {[]string{"--libvirt-dir", f + "libvirt/bad"}, 1},
		"libvirt incomplete": {[]string{"--libvirt-dir", f + "libvirt/incomplete"}, 3},
		"proxmox good":       {[]string{"--proxmox-dir", f + "proxmox/good"}, 0},
		"proxmox bad":        {[]string{"--proxmox-dir", f + "proxmox/bad"}, 1},
		"proxmox incomplete": {[]string{"--proxmox-dir", f + "proxmox/incomplete"}, 3},
		"empty folder":       {[]string{"--libvirt-dir", t.TempDir()}, 3},
		"both":               {[]string{"--libvirt-dir", f + "libvirt/good", "--proxmox-dir", f + "proxmox/good"}, 2},
		"other source":       {[]string{"--proxmox-dir", f + "proxmox/good", "--nfs-dir", f + "nfs/good"}, 2},
		"sarif":              {[]string{"--libvirt-dir", f + "libvirt/bad", "--sarif", filepath.Join(t.TempDir(), "x")}, 2},
		"tenant label":       {[]string{"--libvirt-dir", f + "libvirt/bad", "--tenant-label", "a/b"}, 2},
	} {
		if got := scan(c.args); got != c.code {
			t.Errorf("%s: exit %d, want %d", name, got, c.code)
		}
	}
}
