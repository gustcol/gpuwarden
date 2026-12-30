// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// a6000-ecc-off.csv is what nvidia-smi 620.70.10 printed for the query in the
// guide, and no-driver.txt what it printed on a host without a loaded driver.
// The other files follow that format, with more columns and values made up for
// the case: they were not recorded on that hardware.
func recorded(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("testdata/gpumem/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// gpuNode has so many GPUs and a saved query with this content.
func gpuNode(t *testing.T, gpus int, content string) (*node, Options) {
	t.Helper()
	n := newNode(t)
	for i := range gpus {
		n.file("dev/nvidia"+strconv.Itoa(i), "", 0o666)
	}
	n.file("gpu-memory.csv", content, 0o644)
	opt := n.options()
	opt.GPUMemoryFile = n.path("gpu-memory.csv")
	return n, opt
}

const gpuMemoryHeader = "index, ecc.mode.current, ecc.mode.pending, ecc.errors.uncorrected.volatile.total, " +
	"ecc.errors.uncorrected.aggregate.total, remapped_rows.pending, remapped_rows.failure, retired_pages.pending\n"

func TestGPUMemoryRecordedOutputs(t *testing.T) {
	for _, c := range []struct {
		file  string
		gpus  int
		state State
		says  []string
	}{
		{"a100.csv", 1, OK, []string{"ECC on"}},
		{"a100-mig.csv", 1, OK, []string{"ECC on"}},
		{"a6000-ecc-off.csv", 1, Warning, []string{"ECC is off on GPU 0"}},
		{"no-ecc.csv", 1, NotApplicable, []string{"no ECC support on GPU 0", "not a clean result"}},
		{"a100-several.csv", 4, Warning, []string{
			"on now and set to be off after the next reboot on GPU 1",
			"row remapping failed on GPU 3",
			"row remapping waits for a GPU reset on GPU 2",
			"uncorrectable ECC errors since the driver was loaded on GPU 2",
		}},
		{"no-driver.txt", 1, Unknown, []string{"does not read as"}},
	} {
		t.Run(c.file, func(t *testing.T) {
			_, opt := gpuNode(t, c.gpus, recorded(t, c.file))
			says(t, Run(opt), "gpu-memory", c.state, c.says...)
		})
	}
}

func TestGPUMemoryRows(t *testing.T) {
	const good = "0, Enabled, Enabled, 0, 0, No, No, No\n"
	for name, c := range map[string]struct {
		content string
		gpus    int
		state   State
		says    string
	}{
		"clean":                {gpuMemoryHeader + good, 1, OK, "ECC on"},
		"crlf and BOM":         {"\ufeff" + strings.ReplaceAll(gpuMemoryHeader+good, "\n", "\r\n"), 1, OK, ""},
		"old errors only":      {gpuMemoryHeader + "0, Enabled, Enabled, 0, 7, No, No, No\n", 1, OK, "earlier in the life of GPU 0"},
		"turned on next boot":  {gpuMemoryHeader + "0, Disabled, Enabled, [N/A], [N/A], No, No, No\n", 1, Warning, "off now and set to be on"},
		"retirement pending":   {gpuMemoryHeader + "0, Enabled, Enabled, 0, 0, [N/A], [N/A], Yes\n", 1, Warning, "page retirement waits"},
		"not supported, old":   {gpuMemoryHeader + "0, [Not Supported], [Not Supported], [Not Supported], [Not Supported], [N/A], [N/A], [N/A]\n", 1, NotApplicable, "no ECC support"},
		"one without ECC":      {gpuMemoryHeader + good + "1, [N/A], [N/A], [N/A], [N/A], [N/A], [N/A], [N/A]\n", 2, NotApplicable, "no ECC support on GPU 1"},
		"off and no ECC":       {gpuMemoryHeader + "0, Disabled, Disabled, [N/A], [N/A], No, No, No\n1, [N/A], [N/A], [N/A], [N/A], [N/A], [N/A], [N/A]\n", 2, Warning, "no ECC support on GPU 1"},
		"mode unreadable":      {gpuMemoryHeader + "0, [Unknown Error], [Unknown Error], 0, 0, No, No, No\n", 1, Unknown, "not judged"},
		"pending unreadable":   {gpuMemoryHeader + "0, Enabled, [N/A], 0, 0, No, No, No\n", 1, Unknown, "not judged"},
		"no count with ECC on": {gpuMemoryHeader + "0, Enabled, Enabled, [N/A], 0, No, No, No\n", 1, Unknown, "not judged"},
		"count unreadable":     {gpuMemoryHeader + "0, Enabled, Enabled, 0, -1, No, No, No\n", 1, Unknown, "not judged"},
		"remap unreadable":     {gpuMemoryHeader + "0, Enabled, Enabled, 0, 0, No, ERR!, No\n", 1, Unknown, "not judged"},
		"bad wins over unread": {gpuMemoryHeader + "0, Enabled, Enabled, 0, 0, No, Yes, [Insufficient Permissions]\n", 1, Warning, "not judged"},
		"cut off in a value":   {gpuMemoryHeader + "0, Enabled, Enabled, 0, 0, No, No, N", 1, Unknown, "not judged"},
		"cut off in a row":     {gpuMemoryHeader + good + "1, Enabled, Ena", 2, Unknown, "not judged"},
		"fewer rows than GPUs": {gpuMemoryHeader + good, 2, Unknown, "1 of 2 GPUs"},
		"same GPU twice":       {gpuMemoryHeader + good + good, 2, Unknown, "1 of 2 GPUs"},
		"a bad copy wins":      {gpuMemoryHeader + good + "0, Disabled, Disabled, [N/A], [N/A], No, No, No\n", 1, Warning, "ECC is off"},
		"two runs in one file": {gpuMemoryHeader + good + gpuMemoryHeader + good, 1, OK, ""},
		"header only":          {gpuMemoryHeader, 1, Unknown, "does not read as"},
		"empty":                {"", 1, Unknown, "does not read as"},
		"a column is missing":  {"index, ecc.mode.current\n0, Enabled\n", 1, Unknown, "does not read as"},
		"no header":            {good, 1, Unknown, "does not read as"},
		"garbage":              {"\x00\x01\xff,,,\n|;\n", 1, Unknown, "does not read as"},
		"hostile index":        {gpuMemoryHeader + "0|x=1, Disabled, Disabled, 0, 0, No, No, No\n", 1, Unknown, ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, opt := gpuNode(t, c.gpus, c.content)
			rep := Run(opt)
			says(t, rep, "gpu-memory", c.state, c.says)
			if m := result(t, rep, "gpu-memory").Message; strings.ContainsAny(m, "|\x00") || strings.Contains(strings.ToLower(m), "rowhammer") {
				t.Errorf("message %q", m)
			}
		})
	}
}

func TestGPUMemoryIsOptIn(t *testing.T) {
	n, opt := gpuNode(t, 1, recorded(t, "a6000-ecc-off.csv"))
	n.pci("0000:41:00.0", "0x10de", "0x030200", "nvidia")
	n.file("proc/driver/nvidia/params", "RmProfilingAdminOnly: 1\nInitializeSystemMemoryAllocations: 1\n", 0o444)
	opt.GPUMemoryFile = ""
	rep := Run(opt)
	says(t, rep, "gpu-memory", NotApplicable, "--gpu-memory-file")
	says(t, rep, "gpu-iommu", NotApplicable)
	if rep.State != OK {
		t.Errorf("state = %s: %+v", rep.State, rep.Checks)
	}
}

func TestGPUMemoryNodeWithoutGPU(t *testing.T) {
	n := newNode(t)
	opt := n.options()
	opt.GPUMemoryFile = n.path("never-written.csv")
	rep := Run(opt)
	want(t, rep, "gpu-memory", NotApplicable)
	want(t, rep, "gpu-iommu", NotApplicable)

	n.pci("0000:41:00.0", "0x10de", "0x030200", "")
	says(t, Run(opt), "gpu-memory", Unknown, "could not be read")
}

func TestGPUMemoryFileIsNotTrustedBlindly(t *testing.T) {
	n, opt := gpuNode(t, 1, recorded(t, "a100.csv"))
	file := opt.GPUMemoryFile

	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(file, old, old); err != nil {
		t.Fatal(err)
	}
	says(t, Run(opt), "gpu-memory", Unknown, "older than 24 hours")

	n.file("gpu-memory.csv", recorded(t, "a6000-ecc-off.csv"), 0o644)
	if err := os.Chtimes(file, old, old); err != nil {
		t.Fatal(err)
	}
	says(t, Run(opt), "gpu-memory", Warning, "ECC is off", "older than 24 hours")

	n.file("gpu-memory.csv", recorded(t, "a100.csv"), 0o666)
	says(t, Run(opt), "gpu-memory", Unknown, "can change it")

	n.file("gpu-memory.csv", recorded(t, "a100.csv"), 0o644)
	n.owners[file] = 1001 + uint32(os.Geteuid())
	says(t, Run(opt), "gpu-memory", Unknown, "another user")
}

// A FIFO stands for a writer that never finishes, such as a hanging
// nvidia-smi. It must not hang the check.
func TestGPUMemoryFileThatHangs(t *testing.T) {
	n, opt := gpuNode(t, 1, "")
	if err := os.Remove(n.path("gpu-memory.csv")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(n.path("gpu-memory.csv"), 0o644); err != nil {
		t.Fatal(err)
	}
	says(t, Run(opt), "gpu-memory", Unknown, "could not be read")
}

func TestGPUIOMMU(t *testing.T) {
	type gpu struct{ driver, group, name string }
	for label, c := range map[string]struct {
		gpus  []gpu
		vm    bool
		state State
		says  string
	}{
		"translated":       {[]gpu{{"nvidia", "DMA-FQ", ""}}, false, OK, ""},
		"strict":           {[]gpu{{"nvidia", "DMA", ""}}, false, OK, ""},
		"pass-through":     {[]gpu{{"nvidia", "identity", ""}}, false, Warning, "pass-through"},
		"no group":         {[]gpu{{"nvidia", "", ""}}, false, Warning, "no IOMMU group"},
		"one of two":       {[]gpu{{"nvidia", "DMA", ""}, {"nvidia", "identity", ""}}, false, Warning, "1 of 2"},
		"type unreadable":  {[]gpu{{"nvidia", "-", ""}}, false, Unknown, "not judged"},
		"type unknown":     {[]gpu{{"nvidia", "unknown", ""}}, false, Unknown, "not judged"},
		"vfio":             {[]gpu{{"vfio-pci", "identity", ""}}, false, OK, ""},
		"vfio without":     {[]gpu{{"vfio-pci", "identity", "vfio-noiommu"}}, false, Warning, "no IOMMU group"},
		"virtual machine":  {[]gpu{{"nvidia", "", ""}}, true, NotApplicable, "virtual machine"},
		"no NVIDIA device": {nil, false, NotApplicable, ""},
	} {
		t.Run(label, func(t *testing.T) {
			n, opt := gpuNode(t, 0, gpuMemoryHeader)
			if c.vm {
				n.cpu("GenuineIntel", "hypervisor")
			}
			for i, g := range c.gpus {
				addr := "0000:4" + strconv.Itoa(i) + ":00.0"
				n.pci(addr, "0x10de", "0x030200", g.driver)
				if g.group == "" {
					continue
				}
				dir := "kernel/iommu_groups/" + strconv.Itoa(i)
				if g.group != "-" {
					n.file("sys/"+dir+"/type", g.group+"\n", 0o444)
				} else {
					n.mkdir("sys/" + dir)
				}
				if g.name != "" {
					n.file("sys/"+dir+"/name", g.name+"\n", 0o444)
				}
				n.link("sys/devices/pci0000:00/"+addr+"/iommu_group", "../../../"+dir)
			}
			says(t, Run(opt), "gpu-iommu", c.state, c.says)
		})
	}
}

// New checks go after these, so that no check moves in the report.
func TestGPUMemoryChecksKeepTheirPlace(t *testing.T) {
	if got := IDs()[20:23]; !slices.Equal(got, []string{"gpu-memory", "gpu-iommu", "vgpu-manager"}) {
		t.Errorf("IDs %v: earlier places must not move", got)
	}
}

// With ECC on, a repair that nothing reports on was not looked at.
func TestGPUMemoryRepairMustBeReadable(t *testing.T) {
	for name, c := range map[string]struct {
		columns string // failure was given second in the header
		state   State
	}{
		"nothing readable": {"[N/A], [N/A], [N/A]", Unknown},
		"pending only":     {"No, [N/A], [N/A]", Unknown},
		"failure only":     {"[N/A], No, No", Unknown},
		"both remap":       {"No, No, [N/A]", OK},
		"retirement only":  {"[N/A], [N/A], No", OK},
	} {
		t.Run(name, func(t *testing.T) {
			_, opt := gpuNode(t, 1, gpuMemoryHeader+"0, Enabled, Enabled, 0, 0, "+c.columns+"\n")
			says(t, Run(opt), "gpu-memory", c.state)
		})
	}
}

func gpuRows(indexes ...int) string {
	rows := gpuMemoryHeader
	for _, i := range indexes {
		rows += strconv.Itoa(i) + ", Enabled, Enabled, 0, 0, No, No, No\n"
	}
	return rows
}

func TestGPUMemoryCountAgainstTheNode(t *testing.T) {
	eight := []string{"nvidia", "nvidia", "nvidia", "nvidia", "nvidia", "nvidia", "nvidia", "nvidia"}
	for name, c := range map[string]struct {
		devices int
		pci     []string // drivers of the NVIDIA GPUs on the bus
		rows    []int
		state   State
		says    string
	}{
		"no device files":       {0, eight, []int{0}, Unknown, "1 of 8 GPUs"},
		"one device file":       {1, eight, []int{0}, Unknown, "1 of 8 GPUs"},
		"all listed":            {0, eight, []int{0, 1, 2, 3, 4, 5, 6, 7}, OK, ""},
		"more rows than GPUs":   {2, nil, []int{0, 1, 2, 3}, Unknown, "4 GPUs and the node shows 2"},
		"an index too high":     {2, nil, []int{0, 7}, Unknown, "GPU 7, which the node does not have"},
		"one on VFIO":           {1, []string{"vfio-pci", "nvidia"}, []int{0}, OK, ""},
		"one on VFIO, old file": {2, []string{"vfio-pci", "nvidia"}, []int{0}, OK, ""},
		"a VFIO variant driver": {1, []string{"nvgrace_gpu_vfio_pci", "nvidia"}, []int{0}, OK, ""},
		"all on VFIO":           {0, []string{"vfio-pci", "vfio-pci"}, []int{0}, NotApplicable, "bound to VFIO"},
		"no GPU to be seen":     {0, nil, []int{0}, NotApplicable, "no NVIDIA GPU"},
		"no driver on one":      {1, []string{"", "nvidia"}, []int{0}, Unknown, "1 of 2 GPUs"},
	} {
		t.Run(name, func(t *testing.T) {
			n, opt := gpuNode(t, c.devices, gpuRows(c.rows...))
			for i, driver := range c.pci {
				n.pci("0000:4"+strconv.Itoa(i)+":00.0", "0x10de", "0x030200", driver)
			}
			says(t, Run(opt), "gpu-memory", c.state, c.says)
		})
	}
}

// nvidia-smi does not list the virtual functions of a vGPU host.
func TestGPUMemoryLeavesVirtualFunctionsOut(t *testing.T) {
	n, opt := gpuNode(t, 1, gpuRows(0))
	n.pci("0000:41:00.0", "0x10de", "0x030200", "nvidia")
	n.pci("0000:41:00.4", "0x10de", "0x030200", "nvidia")
	n.link("sys/devices/pci0000:00/0000:41:00.4/physfn", "../0000:41:00.0")
	says(t, Run(opt), "gpu-memory", OK)
}

func TestGPUIOMMUSharedGroup(t *testing.T) {
	for name, c := range map[string]struct {
		groups []string
		shared bool
	}{
		"own groups": {[]string{"1", "2"}, false},
		"one group":  {[]string{"1", "1"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			n, opt := gpuNode(t, 0, gpuMemoryHeader)
			for i, group := range c.groups {
				addr := "0000:4" + strconv.Itoa(i) + ":00.0"
				n.pci(addr, "0x10de", "0x030200", "nvidia")
				n.file("sys/kernel/iommu_groups/"+group+"/type", "DMA\n", 0o444)
				n.link("sys/devices/pci0000:00/"+addr+"/iommu_group", "../../../kernel/iommu_groups/"+group)
			}
			rep := Run(opt)
			says(t, rep, "gpu-iommu", OK)
			m := result(t, rep, "gpu-iommu").Message
			if got := strings.Contains(m, "does not separate devices inside a group"); got != c.shared {
				t.Errorf("message %q", m)
			}
		})
	}
}
