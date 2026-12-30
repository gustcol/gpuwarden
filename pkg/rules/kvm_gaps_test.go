// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

const (
	kvmLabelled = `<seclabel type='dynamic' model='apparmor'><label>libvirt-x</label></seclabel>`
	kvmDAC      = `<seclabel type='dynamic' model='dac'><label>+64055:+994</label></seclabel>`
	kvmTwo      = "tenants:\n  team-a:\n    - uuid: 00000000-0000-4000-8000-000000000001\n" +
		"  team-b:\n    - uuid: 00000000-0000-4000-8000-000000000002\n"
	kvmGroups = "0000:3b:00.0 40\n0000:3b:00.1 40\n0000:5e:00.0 41\n"
)

// kvmDom is one saved domain. Anything left empty is that of a clean VM.
type kvmDom struct {
	devices, extra, labels, osExtra, after, arch, machine string
}

func (d kvmDom) xml(n int) string {
	if d.labels == "" {
		d.labels = kvmLabelled + kvmDAC
	}
	if d.arch == "" {
		d.arch, d.machine = "x86_64", "pc-q35-8.2"
	}
	return fmt.Sprintf("<domain type='kvm' id='%d' xmlns:qemu='http://libvirt.org/schemas/domain/qemu/1.0'>"+
		"<name>vm%d</name><uuid>00000000-0000-4000-8000-00000000000%d</uuid><os><type arch='%s' machine='%s'>hvm</type>%s</os>"+
		"<devices>%s</devices>%s%s</domain>%s\n", n, n, n, d.arch, d.machine, d.osExtra, d.devices, d.labels, d.extra, d.after)
}

func kvmArgs(args ...string) string {
	out := "<qemu:commandline>"
	for _, a := range args {
		out += "<qemu:arg value='" + a + "'/>"
	}
	return out + "</qemu:commandline>"
}

func kvmPassthrough(bus, function string) string {
	return "<hostdev mode='subsystem' type='pci'><source><address domain='0x0000' bus='0x" + bus +
		"' slot='0x00' function='0x" + function + "'/></source></hostdev>"
}

func kvmFileDisk(path, extra string) string {
	return "<disk type='file' device='disk'><source file='" + path + "'/><target dev='vda'/>" + extra + "</disk>"
}

func kvmPair(t *testing.T, a, b kvmDom) rules.Outcome {
	t.Helper()
	return kvmScan(t, collect.LibvirtFromDir, kvmFiles(t, "", map[string]string{
		"a.xml": a.xml(1), "b.xml": b.xml(2), "iommu.txt": kvmGroups, "tenants.yaml": kvmTwo}))
}

// kvmJudged fails when a rule of found has no finding, one of unjudged is not
// said to be not judged, or there is anything else.
func kvmJudged(t *testing.T, name string, o rules.Outcome, found, unjudged string) {
	t.Helper()
	ids := func(s string) []string {
		var out []string
		for _, n := range strings.Fields(s) {
			out = append(out, "GPW-40"+n)
		}
		return out
	}
	if got, want := slices.Compact(kvmIDs(o)), ids(found); !slices.Equal(got, want) {
		t.Errorf("%s: findings %v, want %v", name, got, want)
	}
	if got, want := slices.Compact(kvmNotJudged(o)), ids(unjudged); !slices.Equal(got, want) {
		t.Errorf("%s: not judged %v, want %v: %+v", name, got, want, o.Skips)
	}
}

// Missing or contrary data is never read as clean.
func TestKVMNeverClean(t *testing.T) {
	seclabel := func(s string) kvmDom { return kvmDom{labels: s + kvmDAC} }
	graphics := func(s string) kvmDom { return kvmDom{devices: s} }
	vnc := func(listen string) kvmDom {
		return graphics("<graphics type='vnc' listen='" + listen + "'><listen type='address' address='" + listen + "'/></graphics>")
	}
	args := func(a ...string) kvmDom { return kvmDom{extra: kvmArgs(a...)} }
	const blind = "1 4 5 6 7 8 9"
	for name, c := range map[string]struct {
		a               kvmDom
		found, unjudged string
	}{
		"clean": {kvmDom{}, "", ""},

		"a selinux label that is not there": {seclabel("<seclabel type='dynamic' model='selinux'/>"), "", "2"},
		"a static unconfined label":         {seclabel("<seclabel type='static' model='selinux'><label>system_u:system_r:unconfined_t:s0</label></seclabel>"), "2", ""},
		"an apparmor profile unconfined":    {seclabel("<seclabel type='static' model='apparmor'><label>unconfined</label></seclabel>"), "2", ""},
		"a selinux type that is not sVirt":  {seclabel("<seclabel type='static' model='selinux'><label>system_u:system_r:other_t:s0</label></seclabel>"), "", "2"},
		"an sVirt label":                    {seclabel("<seclabel type='dynamic' model='selinux'><label>system_u:system_r:svirt_t:s0:c1,c2</label></seclabel>"), "", ""},
		"a type none seclabel":              {seclabel("<seclabel type='none' model='selinux'/>"), "2", ""},
		"running without any label":         {kvmDom{labels: kvmDAC}, "2", ""},
		"no DAC label":                      {kvmDom{labels: kvmLabelled}, "", "3"},
		"a DAC label of root":               {kvmDom{labels: kvmLabelled + "<seclabel type='static' model='dac'><label>+0:+0</label></seclabel>"}, "3", ""},

		"vnc ::0":                    {vnc("::0"), "", "8"},
		"vnc all zeros":              {vnc("0:0:0:0:0:0:0:0"), "", "8"},
		"vnc star":                   {vnc("*"), "", "8"},
		"vnc by name":                {vnc("host.example"), "", "8"},
		"vnc on loopback":            {vnc("127.0.0.1"), "", ""},
		"vnc without an address":     {graphics("<graphics type='vnc' autoport='yes'/>"), "", "8"},
		"vnc on a network, stopped":  {graphics("<graphics type='vnc'><listen type='network' network='n'/></graphics>"), "", "8"},
		"vnc on a socket":            {graphics("<graphics type='vnc'><listen type='socket'/></graphics>"), "", ""},
		"a display not known":        {graphics("<graphics type='rdp'/>"), "", "8"},
		"spice secure on all":        {graphics("<graphics type='spice' listen='0.0.0.0' defaultMode='secure'/>"), "", ""},
		"vnc with a password on all": {graphics("<graphics type='vnc' listen='0.0.0.0' passwd=''/>"), "", ""},

		"accel3d":                   {graphics("<video><model type='virtio'><acceleration accel3d='yes'/></model></video>"), "5", ""},
		"an accel3d not known":      {graphics("<video><model type='virtio'><acceleration accel3d='maybe'/></model></video>"), "", "5"},
		"a video run elsewhere":     {graphics("<video><driver name='vhostuser'/><model type='virtio'/></video>"), "", "5"},
		"qemu override":             {kvmDom{extra: "<qemu:override><qemu:device alias='a'/></qemu:override>"}, "7", "4 5 6 7 8"},
		"qemu env":                  {kvmDom{extra: "<qemu:commandline><qemu:env name='A' value='b'/></qemu:commandline>"}, "7", ""},
		"a scsi device":             {graphics("<hostdev mode='subsystem' type='scsi'><source/></hostdev>"), "", "9"},
		"a host device not known":   {graphics("<hostdev mode='subsystem' type='new'><source/></hostdev>"), "", "1"},
		"a usb device":              {graphics("<hostdev mode='subsystem' type='usb'><source/></hostdev>"), "", ""},
		"text after the domain":     {kvmDom{after: "junk"}, "", "1 2 3 4 5 6 7 8 9"},
		"ppc64 on pseries":          {kvmDom{arch: "ppc64", machine: "pseries"}, "", ""},
		"a disk source not known":   {graphics("<disk type='vhostuser' device='disk'><source type='unix' path='/s'/><target dev='vdb'/></disk>"), "", "9"},
		"a folder source not known": {graphics("<filesystem><source name='x'/><target dir='d'/></filesystem>"), "", "9"},
		"an empty cdrom":            {graphics("<disk type='file' device='cdrom'><source startupPolicy='optional'/><target dev='sda'/></disk>"), "", ""},

		"readconfig":                 {args("-readconfig", "/x"), "7", blind},
		"set":                        {args("-set", "drive.d0.file=/x"), "7", blind},
		"an option not known":        {args("-plugin", "file=/x"), "7", blind},
		"a vfio device as JSON":      {args("-device", `{"driver":"vfio-pci","host":"0000:3b:00.1"}`), "7", "1 4 5 6 7 8 9"},
		"another vfio device":        {args("-device", "vfio-platform,sysfsdev=/x"), "7", "1"},
		"a vhost-user GPU":           {args("-device", "vhost-user-gpu-pci,chardev=c"), "7", "5"},
		"a GPU with 3D":              {args("-device", "virtio-gpu-gl"), "5 7", ""},
		"a display option not known": {args("-display", "new"), "7", "4 5 6 7 8"},
		"display vnc":                {args("-display", "vnc=0.0.0.0:1"), "7 8", ""},
		"vnc on a name":              {args("-vnc", "host.example:1"), "7", "8"},
		"vnc on a long zero":         {args("-vnc", "[::0]:1"), "7 8", ""},
		"spice on a name":            {args("-spice", "port=1,addr=host.example,disable-ticketing=on"), "7", "8"},
		"a monitor not known":        {args("-monitor", "new:1"), "7", "4"},
		"a monitor on stdio":         {args("-monitor", "stdio"), "7", ""},
		"a monitor behind mux":       {args("-chardev", "mux,id=m,chardev=c", "-mon", "chardev=m"), "7", "4"},
		"accel not known":            {args("-accel", "new"), "7", "6"},
		"accel tcg":                  {args("-accel", "tcg"), "6 7", ""},
		"the old network option":     {args("-net", "user"), "7", ""},
	} {
		kvmJudged(t, name, kvmPair(t, c.a, kvmDom{}), c.found, c.unjudged)
	}
}

// Every way to hand two tenants one disk is compared, or said not to be.
func TestKVMStorageForms(t *testing.T) {
	args := func(a ...string) kvmDom { return kvmDom{extra: kvmArgs(a...)} }
	dev := func(s string) kvmDom { return kvmDom{devices: s} }
	disk := dev(kvmFileDisk("/s", ""))
	var many strings.Builder
	many.WriteString("<filesystem type='mount'><source dir='/srv'/><target dir='d'/></filesystem>")
	for i := range 1100 {
		many.WriteString(kvmFileDisk(fmt.Sprintf("/srv/a%04d", i), ""))
	}
	rbd := func(hosts ...string) kvmDom {
		s := "<disk type='network' device='disk'><source protocol='rbd' name='p/i'>"
		for _, h := range hosts {
			s += "<host name='" + h + "' port='6789'/>"
		}
		return dev(s + "</source><target dev='vda'/></disk>")
	}
	for name, c := range map[string]struct {
		a, b            kvmDom
		found, unjudged string
	}{
		"pflash":           {args("-pflash", "/s"), disk, "7 9", ""},
		"sd":               {args("-sd", "/s"), disk, "7 9", ""},
		"mtdblock":         {args("-mtdblock", "/s"), disk, "7 9", ""},
		"fda":              {args("-fda", "/s"), disk, "7 9", ""},
		"a bare image":     {args("-no-reboot", "/s"), disk, "7 9", ""},
		"a file prefix":    {args("-hda", "file:/s"), disk, "7 9", ""},
		"a fat folder":     {args("-drive", "file=fat:rw:/srv"), dev(kvmFileDisk("/srv/x", "")), "7 9", ""},
		"an smb folder":    {args("-netdev", "user,id=n,smb=/srv"), dev(kvmFileDisk("/srv/x", "")), "7 9", ""},
		"nvram":            {kvmDom{osExtra: "<nvram>/s</nvram>"}, disk, "9", ""},
		"nvram source":     {kvmDom{osExtra: "<nvram type='file'><source file='/s'/></nvram>"}, disk, "9", ""},
		"nvdimm":           {dev("<memory model='nvdimm'><source><path>/s</path></source></memory>"), disk, "9", ""},
		"a transient disk": {dev(kvmFileDisk("/s", "<transient/>")), dev(kvmFileDisk("/s", "<readonly/>")), "", ""},
		"a cdrom": {dev("<disk type='file' device='cdrom'><source file='/s'/><target dev='sda'/></disk>"),
			dev("<disk type='file' device='cdrom'><source file='/s'/><target dev='sda'/></disk>"), "", ""},
		"readonly options": {args("-drive", "file=/s,readonly=on"), args("-drive", "file=/s,readonly=on"), "7", ""},
		"a folder device":  {dev("<filesystem><source dir='/srv'/><target dir='d'/></filesystem>"), dev(kvmFileDisk("/srv/x", "")), "9", ""},
		"many disks":       {dev(many.String()), dev(kvmFileDisk("/srv/z", "")), "9", ""},

		"a json file name": {args("-drive", `file=json:{"driver":"file"}`), disk, "7", "9"},
		"an rbd file name": {args("-drive", "file=rbd:p/i"), disk, "7", "9"},
		"an rbd driver":    {args("-drive", "driver=rbd,pool=p,image=i"), disk, "7", "9"},
		"a proxy folder":   {args("-virtfs", "proxy,sock_fd=3,mount_tag=t"), disk, "7", "9"},
		"rbd server lists": {rbd("m1"), rbd("m1", "m2"), "", "9"},
		"rbd one image":    {rbd("m1"), rbd("m1"), "9", ""},
	} {
		kvmJudged(t, name, kvmPair(t, c.a, c.b), c.found, c.unjudged)
	}
}

// A document type declaration is refused also when nothing uses it.
func TestKVMDoctype(t *testing.T) {
	o := kvmScan(t, collect.LibvirtFromDir, kvmFiles(t, "", map[string]string{
		"a.xml": "<!DOCTYPE domain>\n" + kvmDom{}.xml(1), "b.xml": kvmDom{}.xml(2), "tenants.yaml": kvmTwo}))
	kvmJudged(t, "a doctype", o, "", "1 2 3 4 5 6 7 8 9")
}

// Whether a file of -blockdev is written depends on the nodes above it.
func TestKVMBlockdevGraph(t *testing.T) {
	node := func(s ...string) kvmDom {
		var args []string
		for _, n := range s {
			args = append(args, "-blockdev", n)
		}
		return kvmDom{extra: kvmArgs(args...)}
	}
	base := "driver=file,node-name=f,filename=/base"
	overBase := func(n string) kvmDom {
		return node(base, "driver=qcow2,node-name=b,file=f,read-only=on",
			"driver=file,node-name=o,filename=/top"+n, "driver=qcow2,node-name=d,file=o,backing=b")
	}
	for name, c := range map[string]struct {
		a, b            kvmDom
		found, unjudged string
	}{
		"a shared base image": {overBase("1"), overBase("2"), "7", ""},
		"a base image below backing= only": {node(base, "driver=qcow2,node-name=d,file.driver=file,file.filename=/t1,backing=f"),
			node(base, "driver=qcow2,node-name=d,file.driver=file,file.filename=/t2,backing=f"), "7", ""},
		"a base image below a read-only node": {node(base, "driver=raw,node-name=r,file=f,read-only=on"),
			node(base, "driver=raw,node-name=r,file=f,read-only=on"), "7", ""},
		"an inline backing file": {node("driver=qcow2,node-name=d,backing.driver=file,backing.filename=/base"),
			node("driver=qcow2,node-name=d,backing.driver=file,backing.filename=/base"), "7", ""},
		"a writable node above, then a read-only one": {node(base, "driver=raw,node-name=w,file=f", "driver=raw,node-name=r,file=f,read-only=on"),
			node("driver=file,node-name=f,filename=/base,read-only=on"), "7 9", ""},
		"a node that is read only itself": {node("driver=file,node-name=f,filename=/base,read-only=on"),
			node("driver=file,node-name=f,filename=/base,read-only=on"), "7", ""},
		"a key with too many parts":         {node("driver=raw,node-name=r," + strings.Repeat("a.", 200000) + "filename=/x"), kvmDom{}, "7", "9"},
		"a base image one tenant writes":    {overBase("1"), node(base, "driver=raw,node-name=r,file=f"), "7 9", ""},
		"a base image a device writes":      {overBase("1"), kvmDom{extra: kvmArgs("-blockdev", base, "-blockdev", "driver=qcow2,node-name=d,backing=f", "-device", "virtio-blk-pci,drive=f")}, "7 9", ""},
		"a node that is not there":          {node("driver=qcow2,node-name=d,file=f0"), kvmDom{}, "7", "9"},
		"nodes in a loop":                   {node("driver=file,node-name=f,filename=/s,backing=d", "driver=raw,node-name=d,file=f"), node(base), "7", "9"},
		"two nodes of one name":             {node(base, base), node(base), "7", "9"},
		"a node used by a JSON node":        {node(base, `{"driver":"raw","file":"f"}`), node(base), "7", "9"},
		"two files of copy-before-write":    {node("driver=copy-before-write,node-name=c,file.driver=file,file.filename=/s,target.driver=file,target.filename=/t1"), node("driver=copy-before-write,node-name=c,file.driver=file,file.filename=/s,target.driver=file,target.filename=/t2"), "7 9", ""},
		"children of a quorum":              {node("driver=quorum,node-name=q,children.0.driver=file,children.0.filename=/s,children.1.driver=file,children.1.filename=/t1"), node("driver=quorum,node-name=q,children.0.driver=file,children.0.filename=/s,children.1.driver=file,children.1.filename=/t2"), "7 9", ""},
		"a vhost-vdpa device":               {node("driver=virtio-blk-vhost-vdpa,node-name=v,path=/dev/v0"), node("driver=virtio-blk-vhost-vdpa,node-name=v,path=/dev/v0"), "7 9", ""},
		"an nvme device by path":            {node("driver=nvme-io_uring,node-name=v,path=/dev/ng0n1"), node("driver=nvme-io_uring,node-name=v,path=/dev/ng0n1"), "7 9", ""},
		"a vhost-user socket":               {node("driver=virtio-blk-vhost-user,node-name=v,path=/s"), kvmDom{}, "7", "9"},
		"an nbd child without a file name":  {node("driver=raw,node-name=r,file.driver=nbd,file.server.path=/s"), kvmDom{}, "7", "9"},
		"a file driver without a file name": {node("driver=file,node-name=r"), kvmDom{}, "7", "9"},
		"two files of one -drive":           {kvmDom{extra: kvmArgs("-drive", "driver=quorum,children.0.file.filename=/s,children.1.file.filename=/t1")}, kvmDom{devices: kvmFileDisk("/s", "")}, "7 9", ""},
	} {
		kvmJudged(t, name, kvmPair(t, c.a, c.b), c.found, c.unjudged)
	}
}

// Of the disks of one VM below a shared folder, a writable one counts.
func TestKVMFolderWritable(t *testing.T) {
	share := kvmDom{devices: "<filesystem><source dir='/srv'/><target dir='d'/><readonly/></filesystem>"}
	disks := kvmDom{devices: kvmFileDisk("/srv/1", "<readonly/>") + kvmFileDisk("/srv/2", "")}
	kvmJudged(t, "read-only share", kvmPair(t, share, disks), "9", "")
}

func TestKVMPassthroughForms(t *testing.T) {
	address := "<address type='pci' domain='0x0000' bus='0x3b' slot='0x00' function='0x1'/>"
	b := kvmDom{devices: kvmPassthrough("3b", "0")}
	for name, a := range map[string]kvmDom{
		"a network interface": {devices: "<interface type='hostdev'><source>" + address + "</source></interface>"},
		"an nvme disk":        {devices: "<disk type='nvme' device='disk'><source type='pci'>" + address + "</source><target dev='vda'/></disk>"},
	} {
		kvmJudged(t, name, kvmPair(t, a, b), "1", "")
	}
	kvmJudged(t, "vfio in the options", kvmPair(t, kvmDom{extra: kvmArgs("-device", "vfio-pci,host=3b:00.1")}, b), "1 7", "")
}

func TestKVMMonitorSeverity(t *testing.T) {
	scan := func(args ...string) (severity, message, key string) {
		o := kvmPair(t, kvmDom{extra: kvmArgs(args...)}, kvmDom{})
		for _, f := range o.Findings {
			if f.RuleID == "GPW-404" {
				return f.Severity, f.Message, f.Key
			}
		}
		return "", "", ""
	}
	_, _, network := scan("-qmp", "tcp:0.0.0.0:44")
	for _, args := range [][]string{
		{"-qmp", "tcp:127.0.0.1:44"},
		{"-monitor", "telnet:localhost:44,server=on"},
		{"-serial", "mon:tcp:[::1]:44"},
		{"-chardev", "socket,id=m,host=127.0.0.1,port=5,server=on", "-mon", "chardev=m"},
	} {
		severity, message, key := scan(args...)
		if severity != "high" || strings.Contains(message, "open to the network") || !strings.Contains(message, "loopback") || key == network {
			t.Errorf("%v: %s %q %q", args, severity, key, message)
		}
	}
	for _, args := range [][]string{{"-qmp", "tcp::44"}, {"-qmp", "tcp:192.0.2.5:44"}, {"-qmp", "udp:127.0.0.1:44"},
		{"-qmp", "tcp:127.0.0.1:44", "-monitor", "tcp:0.0.0.0:45"}} {
		if severity, message, key := scan(args...); severity != "critical" || key != network {
			t.Errorf("%v: %s %q %q", args, severity, key, message)
		}
	}
}

// An accepted finding does not hide the same options with a higher severity.
func TestKVMOptionsSeverity(t *testing.T) {
	scan := func(args ...string) (severity, key string) {
		for _, f := range kvmPair(t, kvmDom{extra: kvmArgs(args...)}, kvmDom{}).Findings {
			if f.RuleID == "GPW-407" {
				return f.Severity, f.Key
			}
		}
		return "", ""
	}
	low, a := scan("-device", "virtio-rng-pci")
	medium, b := scan("-device", "usb-host,hostbus=1")
	if low != "low" || medium != "medium" || a == b {
		t.Errorf("%s %s, same fingerprint %v", low, medium, a == b)
	}
	for args, want := range map[string]string{"none": "low", "unix:/x": "medium", "tcp::1": "high"} {
		if got, _ := scan("-gdb", args); got != want {
			t.Errorf("-gdb %s is %s, want %s", args, got, want)
		}
	}
	if got, _ := scan("-s"); got != "high" {
		t.Errorf("-s is %s", got)
	}
}

func TestKVMProxmoxValues(t *testing.T) {
	for line, c := range map[string]struct{ found, unjudged string }{
		// Another VM writes what this one has in its drive.
		"cdrom: l:vm-102-disk-0":               {"9", ""},
		"kvm: off":                             {"6", ""},
		"kvm: No":                              {"6", ""},
		"kvm: false":                           {"6", ""},
		"kvm: yes":                             {"", ""},
		"kvm: maybe":                           {"", "6"},
		"arch: aarch64":                        {"", "6"},
		"arch: aarch64\nkvm: 1\nmachine: virt": {"", ""},
		"template: yes\nvga: virtio-gl":        {"", ""},
		"template: maybe\nvga: virtio-gl":      {"5", "1 2 3 4 5 6 7 8 9"},
		"vga: virtio-ramfb-gl":                 {"5", ""},
		"vga: new":                             {"", "5"},
		"scsi0: l:vm-102-disk-0,ro=maybe":      {"9", "9"},
		"scsi0: l:vm-102-disk-0":               {"9", ""},
		"hostpci0: nonsense":                   {"", "1"},
	} {
		o := kvmScan(t, collect.ProxmoxFromDir, kvmFiles(t, "", map[string]string{
			"101.conf": "name: a\n" + line + "\n", "102.conf": "name: b\nvirtio0: l:vm-102-disk-0\n",
			"tenants.yaml": "tenants:\n  a:\n    - id: \"101\"\n  b:\n    - id: \"102\"\n"}))
		kvmJudged(t, line, o, c.found, c.unjudged)
	}
}

// A disk that no VM can write is not reported.
func TestKVMProxmoxReadOnly(t *testing.T) {
	for _, line := range []string{"scsi0: l:d,ro=1", "scsi0: l:d,ro=On", "cdrom: l:d"} {
		o := kvmScan(t, collect.ProxmoxFromDir, kvmFiles(t, "", map[string]string{
			"101.conf": line + "\n", "102.conf": line + "\n",
			"tenants.yaml": "tenants:\n  a:\n    - id: \"101\"\n  b:\n    - id: \"102\"\n"}))
		kvmJudged(t, line, o, "", "")
	}
}

func kvmNoted(o rules.Outcome, part string) []string {
	var ids []string
	for _, s := range o.Skips {
		if s.Reason == rules.SkipNotCovered && strings.Contains(s.Detail, part) {
			ids = append(ids, s.RuleID)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

func TestKVMVMList(t *testing.T) {
	const all = "1 2 3 4 5 6 7 8 9"
	const one, two = "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"
	const gone = "00000000-0000-4000-8000-000000000009"
	for name, c := range map[string]struct {
		list, unjudged string
		noted          int
	}{
		"all saved":       {strings.ToUpper(one) + "\n\n# x\n", "", 0},
		"one not saved":   {one + "\n" + gone + "\n", all, 0},
		"a line not read": {"vm1\n", all, 0},
		"cut":             {one, all, 0},
		"no list":         {"", "", 9},
	} {
		files := map[string]string{"a.xml": kvmDom{}.xml(1), "tenants.yaml": kvmTwo}
		if c.list != "" {
			files["vms.txt"] = c.list
		}
		o := kvmScan(t, collect.LibvirtFromDir, kvmFiles(t, "", files))
		kvmJudged(t, name, o, "", c.unjudged)
		if got := kvmNoted(o, "match no VM"); len(got) != c.noted {
			t.Errorf("%s: noted for %v", name, got)
		}
	}
	// An empty list, as a failed command leaves it, and one that is short.
	for name, list := range map[string]string{"empty": "", "short": one + "\n"} {
		dir := kvmFiles(t, "", map[string]string{"a.xml": kvmDom{}.xml(1), "b.xml": kvmDom{}.xml(2),
			"iommu.txt": kvmGroups, "tenants.yaml": kvmTwo})
		if err := os.WriteFile(filepath.Join(dir, "vms.txt"), []byte(list), 0o600); err != nil {
			t.Fatal(err)
		}
		o := kvmScan(t, collect.LibvirtFromDir, dir)
		kvmJudged(t, name, o, "", all)
		if !strings.Contains(fmt.Sprint(o.Skips), "list --all") {
			t.Errorf("%s: no word of list --all: %+v", name, o.Skips)
		}
	}
	// A template has a file, though it is not judged.
	o := kvmScan(t, collect.ProxmoxFromDir, kvmFiles(t, "", map[string]string{
		"101.conf": "name: a\n", "102.conf": "template: 1\n", "vms.txt": "101\n102\n",
		"tenants.yaml": "tenants:\n  a:\n    - id: \"101\"\n"}))
	kvmJudged(t, "a template", o, "", "")
	o = kvmScan(t, collect.ProxmoxFromDir, kvmFiles(t, "", map[string]string{
		"101.conf": "name: a\n", "vms.txt": "101\n102\n", "tenants.yaml": "tenants:\n  a:\n    - id: \"101\"\n"}))
	kvmJudged(t, "a proxmox VM not saved", o, "", all)
	kvmJudged(t, "two files of one VM", kvmScan(t, collect.LibvirtFromDir, kvmFiles(t, "", map[string]string{
		"a.xml": kvmDom{}.xml(1), "b.xml": kvmDom{}.xml(1), "tenants.yaml": kvmTwo})), "", all)
}

func TestKVMNotes(t *testing.T) {
	mdev := kvmPair(t, kvmDom{devices: "<hostdev mode='subsystem' type='mdev'><source/></hostdev>"}, kvmDom{})
	if got := kvmNoted(mdev, "mediated devices"); !slices.Equal(got, []string{"GPW-401"}) {
		t.Errorf("mdev noted for %v", got)
	}
	o := kvmScan(t, collect.ProxmoxFromDir, kvmFiles(t, "", map[string]string{
		"101.conf":     "name: a\nhostpci0: 5e:00.0,mdev=x\nvirtiofs0: share\nivshmem: size=1,name=x\nscsi0: l:d\n",
		"102.conf":     "name: b\nvirtiofs0: share\nscsi0: l:d\n",
		"tenants.yaml": "tenants:\n  a:\n    - id: \"101\"\ninfrastructure:\n  - id: \"102\"\n"}))
	for part, rule := range map[string]string{
		"starts QEMU as root": "GPW-403", "mediated devices": "GPW-401", "mapping ID": "GPW-409",
		"shared memory": "GPW-409", "infrastructure VM": "GPW-409",
	} {
		if got := kvmNoted(o, part); !slices.Equal(got, []string{rule}) {
			t.Errorf("%s: noted for %v", part, got)
		}
	}
}
