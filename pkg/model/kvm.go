// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

// Resource kinds of a scan of KVM hosts (gpuwarden scan --libvirt-dir or
// --proxmox-dir).
const (
	KindKVMGuest      = "KVMGuest"      // one per saved VM
	KindKVMIOMMUGroup = "KVMIOMMUGroup" // passthrough devices of one group
	KindKVMStorage    = "KVMStorage"    // one disk or folder and the VMs that use it
	KindKVMHost       = "KVMHost"       // what the scan of the host leaves open
)

// These name what was not read or could not be judged, in the skipped rules
// of a report.
const (
	KindKVMData        = "KVMData" // no VM could be read
	KindKVMInput       = "KVMInput"
	KindKVMTenants     = "KVMTenants"
	KindKVMIOMMU       = "KVMIOMMUInput"
	KindKVMArgs        = "KVMQEMUOptions"
	KindKVMConfinement = "KVMConfinement"
	KindKVMUser        = "KVMQEMUUser"
	KindKVMMachine     = "KVMMachine"
	KindKVMDisplay     = "KVMDisplay"
	KindKVMDisks       = "KVMDisks"
	KindKVMMonitor     = "KVMMonitor"
	KindKVMVideo       = "KVMVideo"
)

// KVMVM says which VM something is about. ID is the UUID of a libvirt domain
// or the Proxmox VM ID. The name is only for messages: it can be chosen by the
// tenant.
type KVMVM struct {
	ID     string
	Name   string // fit to print, may be empty
	Tenant string // as written in tenants.yaml, "" for infrastructure and unlisted
	Label  string // the tenant name, fit to print
	Infra  bool   // listed as infrastructure
}

// KVMGuest is what the saved settings of one VM say. Each list holds the
// reasons for one rule; they name options and never their values.
type KVMGuest struct {
	KVMVM
	Unconfined []string // no SELinux or AppArmor confinement
	Root       []string // QEMU runs as root
	Monitor    []string // QEMU monitor open to the network
	// MonitorLocal is a monitor on TCP that listens on a loopback address.
	MonitorLocal []string
	Graphics3D   []string // virtio GPU with 3D acceleration
	Machine      []string // outside QEMU's security policy
	Display      []string // VNC or SPICE open without a password or TLS
	Options      []string // QEMU options given past the manager
	// OptionsSeverity raises the severity of Options, "" for the rule's own.
	OptionsSeverity string
}

// KVMUse is one VM that uses a device or a disk.
type KVMUse struct {
	KVMVM
	Where    string // PCI address, or the disk target or option that names the disk
	Writable bool
}
