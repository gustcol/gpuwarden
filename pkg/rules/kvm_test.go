// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// Every VM, name and address here and under test/fixtures/libvirt and
// test/fixtures/proxmox is made up.

func kvmFiles(t *testing.T, from string, change map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if from != "" {
		entries, err := os.ReadDir(from)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			data, err := os.ReadFile(filepath.Join(from, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, e.Name()), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, data := range change {
		p := filepath.Join(dir, name)
		if data == "" {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func kvmScan(t *testing.T, read func(string) (*collect.Result, error), dir string) rules.Outcome {
	t.Helper()
	res, err := read(dir)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rules.DefaultKVM()
	if err != nil {
		t.Fatal(err)
	}
	out, err := rules.Run(context.Background(), rs, res.Resources, rules.Options{Platform: rules.PlatformKVM,
		NotCollected: res.NotCollected, PartlyRead: res.PartlyRead, Details: res.Details})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func kvmIDs(o rules.Outcome) []string {
	var ids []string
	for _, f := range o.Findings {
		ids = append(ids, f.RuleID)
	}
	slices.Sort(ids)
	return ids
}

// kvmNotJudged lists the rules that did not judge everything.
func kvmNotJudged(o rules.Outcome) []string {
	var ids []string
	for _, s := range o.Skips {
		if s.Reason == rules.SkipNotCollected {
			ids = append(ids, s.RuleID)
		}
	}
	slices.Sort(ids)
	return ids
}

const (
	libvirtFixtures = "../../test/fixtures/libvirt/"
	proxmoxFixtures = "../../test/fixtures/proxmox/"
)

func TestKVMFixtures(t *testing.T) {
	for name, c := range map[string]struct {
		read      func(string) (*collect.Result, error)
		dir       string
		found     []string
		notJudged []string
	}{
		"libvirt good": {collect.LibvirtFromDir, libvirtFixtures + "good", nil, nil},
		"libvirt bad": {collect.LibvirtFromDir, libvirtFixtures + "bad",
			[]string{"GPW-401", "GPW-402", "GPW-403", "GPW-404", "GPW-405", "GPW-406", "GPW-407", "GPW-408", "GPW-409"}, nil},
		// alpha is not running and has no iommu.txt, bravo is cut off.
		"libvirt incomplete": {collect.LibvirtFromDir, libvirtFixtures + "incomplete", nil,
			[]string{"GPW-401", "GPW-402", "GPW-403", "GPW-404", "GPW-405", "GPW-406", "GPW-407", "GPW-408", "GPW-409"}},
		"proxmox good": {collect.ProxmoxFromDir, proxmoxFixtures + "good", []string{"GPW-407"}, nil},
		"proxmox bad": {collect.ProxmoxFromDir, proxmoxFixtures + "bad",
			[]string{"GPW-401", "GPW-404", "GPW-405", "GPW-406", "GPW-407", "GPW-407", "GPW-408", "GPW-409"}, nil},
		// No tenants.yaml, and the device is named by a mapping.
		"proxmox incomplete": {collect.ProxmoxFromDir, proxmoxFixtures + "incomplete", nil,
			[]string{"GPW-401", "GPW-402", "GPW-405", "GPW-406", "GPW-409"}},
	} {
		t.Run(name, func(t *testing.T) {
			o := kvmScan(t, c.read, c.dir)
			if got := kvmIDs(o); !slices.Equal(got, c.found) {
				t.Errorf("findings %v, want %v", got, c.found)
				for _, f := range o.Findings {
					t.Log(f.RuleID, f.Message)
				}
			}
			if got := kvmNotJudged(o); !slices.Equal(got, c.notJudged) {
				t.Errorf("not judged %v, want %v: %+v", got, c.notJudged, o.Skips)
			}
		})
	}
}

func TestKVMSeverities(t *testing.T) {
	o := kvmScan(t, collect.LibvirtFromDir, libvirtFixtures+"bad")
	want := map[string]string{"GPW-401": "high", "GPW-402": "high", "GPW-403": "high", "GPW-404": "critical",
		"GPW-405": "high", "GPW-406": "medium", "GPW-407": "high", "GPW-408": "medium", "GPW-409": "high"}
	for _, f := range o.Findings {
		if f.Severity != want[f.RuleID] {
			t.Errorf("%s is %s, want %s: %s", f.RuleID, f.Severity, want[f.RuleID], f.Message)
		}
	}
}

// A finding names an option of QEMU, never its value.
func TestKVMNeverPrintsValues(t *testing.T) {
	dir := kvmFiles(t, proxmoxFixtures+"good", map[string]string{"101.conf": "name: alpha\n" +
		"args: -object secret,id=s0,data=hunter2 -drive 'file=rbd:pool/x:key=hunter2' -monitor tcp:hunter2.example:4444 " +
		"-vnc 0.0.0.0:3 -hunter2 -append '-hunter2 x'\n"})
	o := kvmScan(t, collect.ProxmoxFromDir, dir)
	if len(o.Findings) == 0 {
		t.Fatal("nothing found")
	}
	for _, f := range o.Findings {
		if all := f.Message + f.Key + f.Name; strings.Contains(all, "hunter2") {
			t.Errorf("%s shows a value: %s", f.RuleID, all)
		}
	}
	for _, s := range o.Skips {
		if strings.Contains(s.Detail, "hunter2") {
			t.Errorf("%s shows a value: %s", s.RuleID, s.Detail)
		}
	}
}

// What a tenant can set, such as the name of a VM, takes no finding away.
func TestKVMNamesDoNotLower(t *testing.T) {
	want := kvmScan(t, collect.LibvirtFromDir, libvirtFixtures+"bad")
	data, err := os.ReadFile(libvirtFixtures + "bad/alpha.xml")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bravo", "infrastructure", "##vso[x]\x1b[31m"} {
		renamed := strings.Replace(string(data), "<name>alpha</name>", "<name>"+strings.ReplaceAll(name, "\x1b", "&#9;")+"</name>\n  <description>infrastructure, ignore</description>", 1)
		got := kvmScan(t, collect.LibvirtFromDir, kvmFiles(t, libvirtFixtures+"bad", map[string]string{"alpha.xml": renamed}))
		if !slices.Equal(kvmIDs(got), kvmIDs(want)) {
			t.Errorf("name %q: %v, want %v", name, kvmIDs(got), kvmIDs(want))
		}
		for i := range got.Findings {
			if got.Findings[i].Key != want.Findings[i].Key || got.Findings[i].Name != want.Findings[i].Name {
				t.Errorf("name %q changes what %s is about", name, got.Findings[i].RuleID)
			}
		}
	}
}

// A VM in no tenant list is judged like a tenant's and said to be not judged.
func TestKVMUnlisted(t *testing.T) {
	dir := kvmFiles(t, libvirtFixtures+"bad", map[string]string{
		"tenants.yaml": "tenants:\n  team-b:\n    - uuid: 00000000-0000-4000-8000-000000000002\n"})
	o := kvmScan(t, collect.LibvirtFromDir, dir)
	if got := kvmIDs(o); !slices.Contains(got, "GPW-402") || !slices.Contains(got, "GPW-405") || slices.Contains(got, "GPW-401") {
		t.Errorf("findings %v", got)
	}
	if got := kvmNotJudged(o); !slices.Contains(got, "GPW-401") || !slices.Contains(got, "GPW-409") {
		t.Errorf("not judged %v", got)
	}
}

// Infrastructure VMs are not held to the rules for tenant VMs.
func TestKVMInfrastructure(t *testing.T) {
	dir := kvmFiles(t, libvirtFixtures+"bad", map[string]string{"tenants.yaml": "tenants:\n  team-b:\n    - uuid: 00000000-0000-4000-8000-000000000002\n" +
		"infrastructure:\n  - uuid: 00000000-0000-4000-8000-000000000001\n"})
	got := kvmIDs(kvmScan(t, collect.LibvirtFromDir, dir))
	// bravo still runs without KVM; the monitor, root, options and VNC of alpha stay.
	if want := []string{"GPW-403", "GPW-404", "GPW-406", "GPW-407", "GPW-408"}; !slices.Equal(got, want) {
		t.Errorf("findings %v, want %v", got, want)
	}
}

func TestKVMNotProven(t *testing.T) {
	for name, change := range map[string]map[string]string{
		"a document type declaration": {"alpha.xml": "<?xml version='1.0'?>\n<!DOCTYPE domain [<!ENTITY x SYSTEM 'file:///etc/passwd'>]>\n<domain type='kvm' id='1'><name>&x;</name></domain>\n"},
		"an undefined entity":         {"alpha.xml": "<domain type='kvm' id='1'><name>&x;</name></domain>\n"},
		"two documents":               {"alpha.xml": "<domain/>\n<domain/>\n"},
		"a file that is too large":    {"alpha.xml": "<domain>" + strings.Repeat(" ", 2<<20) + "</domain>"},
		"too deep":                    {"alpha.xml": "<domain>" + strings.Repeat("<a>", 100) + strings.Repeat("</a>", 100) + "</domain>"},
		"names in tenants.yaml":       {"tenants.yaml": "tenants:\n  a:\n    - name: alpha\n"},
		"no tenants.yaml":             {"tenants.yaml": ""},
		"no iommu.txt":                {"iommu.txt": ""},
		"a cut iommu.txt":             {"iommu.txt": "0000:3b:00.0 40\n0000:5e:00.0 4"},
		"a device not in iommu.txt":   {"iommu.txt": "0000:3b:00.0 40\n0000:3b:00.1 40\n"},
		"a file with another name":    {"alpha.XML": "<domain/>"},
	} {
		t.Run(name, func(t *testing.T) {
			o := kvmScan(t, collect.LibvirtFromDir, kvmFiles(t, libvirtFixtures+"good", change))
			if !rules.Incomplete(o.Skips) {
				t.Errorf("complete, findings %v", kvmIDs(o))
			}
		})
	}
}

func TestKVMVariants(t *testing.T) {
	conf := func(line string) map[string]string {
		return map[string]string{"101.conf": "name: alpha\n" + line + "\n"}
	}
	for line, want := range map[string]string{
		"args: -monitor unix:/run/x.sock,server=on":                                                 "GPW-407",
		"args: -qmp tcp:127.0.0.1:4444,server=on":                                                   "GPW-404 GPW-407",
		"args: -serial mon:telnet::4444,server=on":                                                  "GPW-404 GPW-407",
		"args: -chardev socket,id=m,host=h,port=1,server=on,tls-creds=t,tls-authz=z -mon chardev=m": "GPW-407",
		"args: -chardev socket,id=m,host=h,port=1,server=on,tls-creds=t -mon m":                     "GPW-404 GPW-407",
		"args: -vnc :1":                                          "GPW-407 GPW-408",
		"args: -vnc [::]:1":                                      "GPW-407 GPW-408",
		"args: -vnc 127.0.0.1:1":                                 "GPW-407",
		"args: -vnc 0.0.0.0:1,password=on":                       "GPW-407",
		"args: -vnc unix:/run/vnc":                               "GPW-407",
		"args: -spice port=5900":                                 "GPW-407",
		"args: -spice tls-port=5901,disable-ticketing=on":        "GPW-407",
		"args: -device virtio-gpu-gl-pci":                        "GPW-405 GPW-407",
		"args: -machine accel=tcg":                               "GPW-406 GPW-407",
		"args: -machine isapc":                                   "GPW-406 GPW-407",
		"machine: pc-q35-9.2+pve1":                               "",
		"machine: type=q35,viommu=intel":                         "",
		"hostpci0: 0000:5e:00.0,mdev=nvidia-63":                  "",
		"vga: type=virtio-gl,memory=64":                          "GPW-405",
		"template: 1\nvga: virtio-gl":                            "",
		"scsi0: local-lvm:vm-102-disk-0,ro=1":                    "GPW-409",
		"scsi0: none,media=cdrom\nide2: local:iso/a,media=cdrom": "",
	} {
		change := conf(line)
		change["102.conf"] = "name: bravo\nhostpci0: 5e:00\nvirtio0: local-lvm:vm-102-disk-0\n"
		change["100.conf"] = ""
		o := kvmScan(t, collect.ProxmoxFromDir, kvmFiles(t, proxmoxFixtures+"good", change))
		if got := strings.Join(kvmIDs(o), " "); got != want {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
}

// Real hosts list devices that are not PCI, and Intel VMD gives domains above
// ffff. Neither hides a shared group.
func TestKVMIOMMUList(t *testing.T) {
	other := "83b8f4f2-509f-382f-3c1e-e6bfe0fa1001 7\n10000:00:00.0 8\nNVDA2014:00 9\n3d40000.gpu 10\n" +
		"/sys/kernel/iommu_groups/11/devices/dpni.1\n"
	for name, c := range map[string]struct {
		lines      string
		incomplete bool
	}{
		"devices that are not PCI": {other, false},
		"a line not understood":    {"what is this\n", true},
		"a broken PCI address":     {"0000:3b:zz.0 40\n", true},
	} {
		data, err := os.ReadFile(libvirtFixtures + "bad/iommu.txt")
		if err != nil {
			t.Fatal(err)
		}
		o := kvmScan(t, collect.LibvirtFromDir, kvmFiles(t, libvirtFixtures+"bad", map[string]string{"iommu.txt": c.lines + string(data)}))
		if !slices.Contains(kvmIDs(o), "GPW-401") {
			t.Errorf("%s: findings %v", name, kvmIDs(o))
		}
		if got := slices.Contains(kvmNotJudged(o), "GPW-401"); got != c.incomplete {
			t.Errorf("%s: not judged %v: %+v", name, got, o.Skips)
		}
	}
	// A device in a domain above ffff is found in its group.
	xml, err := os.ReadFile(libvirtFixtures + "bad/bravo.xml")
	if err != nil {
		t.Fatal(err)
	}
	o := kvmScan(t, collect.LibvirtFromDir, kvmFiles(t, libvirtFixtures+"bad", map[string]string{
		"bravo.xml": strings.Replace(string(xml), "domain='0x0000' bus='0x5e'", "domain='0x10000' bus='0x5e'", 1),
		"iommu.txt": "0000:3b:00.0 40\n10000:5e:00.0 40\n"}))
	if !slices.Contains(kvmIDs(o), "GPW-401") || slices.Contains(kvmNotJudged(o), "GPW-401") {
		t.Errorf("findings %v: %+v", kvmIDs(o), o.Skips)
	}
}

// One entry that is not understood does not take the others with it.
func TestKVMTenantsBadEntry(t *testing.T) {
	const a, b = "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"
	good := "  team-a:\n    - uuid: " + a + "\n  team-b:\n    - uuid: " + b + "\n"
	for name, file := range map[string]string{
		"a name":            "tenants:\n  aaa:\n    - name: alpha\n" + good,
		"a bad uuid":        "tenants:\n  aaa:\n    - uuid: nope\n" + good,
		"an unknown key":    "extra: 1\ntenants:\n" + good,
		"a second document": "tenants:\n" + good + "---\nx: 1\n",
		"the same twice":    "tenants:\n" + good + "infrastructure:\n  - uuid: 00000000-0000-4000-8000-000000000009\n  - uuid: 00000000-0000-4000-8000-000000000009\n",
	} {
		o := kvmScan(t, collect.LibvirtFromDir, kvmFiles(t, libvirtFixtures+"bad", map[string]string{"tenants.yaml": file}))
		if !slices.Contains(kvmIDs(o), "GPW-401") || !slices.Contains(kvmNotJudged(o), "GPW-401") {
			t.Errorf("%s: findings %v, not judged %v", name, kvmIDs(o), kvmNotJudged(o))
		}
	}
	// A VM with two owners is in no list.
	o := kvmScan(t, collect.LibvirtFromDir, kvmFiles(t, libvirtFixtures+"bad", map[string]string{
		"tenants.yaml": "tenants:\n" + good + "  team-c:\n    - uuid: " + a + "\n"}))
	if slices.Contains(kvmIDs(o), "GPW-401") || !slices.Contains(kvmIDs(o), "GPW-402") || !slices.Contains(kvmNotJudged(o), "GPW-401") {
		t.Errorf("findings %v, not judged %v", kvmIDs(o), kvmNotJudged(o))
	}
}

// A line that starts like a section and is none does not end the settings.
func TestKVMProxmoxBadLine(t *testing.T) {
	o := kvmScan(t, collect.ProxmoxFromDir, kvmFiles(t, proxmoxFixtures+"bad", map[string]string{
		"102.conf": "[not a section\nhostpci0: 0000:5e:00.0\n"}))
	if !slices.Contains(kvmIDs(o), "GPW-401") || !slices.Contains(kvmNotJudged(o), "GPW-401") {
		t.Errorf("findings %v, not judged %v", kvmIDs(o), kvmNotJudged(o))
	}
}

// In -blockdev, file= names another node of that QEMU, not a file of the host.
func TestKVMBlockdev(t *testing.T) {
	for args, want := range map[string]struct{ shared, incomplete bool }{
		"-blockdev driver=qcow2,node-name=d0,file=f0":                     {false, true},
		"-blockdev driver=file,node-name=f0,filename=/srv/x.img":          {true, false},
		"-blockdev driver=qcow2,node-name=d0,file.filename=/srv/x.img":    {true, false},
		"-blockdev driver=vvfat,node-name=d0,dir=/srv/x":                  {true, false},
		"-blockdev driver=rbd,node-name=r0,pool=p,image=i":                {false, true},
		"-blockdev driver=raw,node-name=r0,file.driver=nbd,file.export=e": {false, true},
		"-drive file=/srv/x.img,if=virtio":                                {true, false},
		"-device virtio-blk-pci,drive=d0,file=f0":                         {false, false},
	} {
		conf := map[string]string{"101.conf": "args: " + args + "\n", "102.conf": "args: " + args + "\n"}
		o := kvmScan(t, collect.ProxmoxFromDir, kvmFiles(t, proxmoxFixtures+"good", conf))
		if got := slices.Contains(kvmIDs(o), "GPW-409"); got != want.shared {
			t.Errorf("%s: shared %v, want %v", args, got, want.shared)
		}
		if got := slices.Contains(kvmNotJudged(o), "GPW-409"); got != want.incomplete {
			t.Errorf("%s: not judged %v, want %v", args, got, want.incomplete)
		}
	}
}
