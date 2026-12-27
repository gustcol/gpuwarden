// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// Inputs that once read as clean or lost a finding. Trays have 4 GPUs here and
// tenants own them by tray entry.
const trayTenants = "tenants:\n  a:\n    - location: \"1.1.1\"\n  b:\n    - location: \"1.2.1\"\n"

const trayInfra = trayTenants + "infrastructure:\n  - location: \"1.3.1\"\n"

func trayGPU(tray, gpu int) string {
	return fmt.Sprintf("1.%d.1.%d       %d", tray, gpu, 1_000_000_000_000_000_000+tray*10+gpu)
}

func tray(n int) []string {
	return []string{trayGPU(n, 1), trayGPU(n, 2), trayGPU(n, 3), trayGPU(n, 4)}
}

func traysGood() map[string]string {
	return map[string]string{
		"tenants.yaml":    trayTenants,
		"partitions.txt":  nvlinkList(nvlinkRowOf(1, "a", 4), nvlinkRowOf(2, "b", 4)),
		"partition-1.txt": nvlinkDetail("a", tray(1)...),
		"partition-2.txt": nvlinkDetail("b", tray(2)...),
	}
}

// wantGap expects an incomplete scan that says want.
func wantGap(t *testing.T, name string, files map[string]string, want string) []rules.Finding {
	t.Helper()
	findings, skips := nvlinkScan(t, files)
	if got := fmt.Sprint(skips); !rules.Incomplete(skips) || !strings.Contains(got, want) {
		t.Errorf("%s: want a gap with %q: %s", name, want, got)
	}
	return findings
}

func TestNVLinkLostSharedPartition(t *testing.T) {
	if findings, skips := nvlinkScan(t, traysGood()); len(findings) != 0 || len(skips) != 0 {
		t.Fatalf("%v %v", findings, skips)
	}
	// Partition 3 holds half of each tray. The list is cut before it and its
	// file was not saved.
	wantGap(t, "lost partition", map[string]string{
		"tenants.yaml":    trayTenants,
		"partitions.txt":  nvlinkList(nvlinkRowOf(1, "a", 2), nvlinkRowOf(2, "b", 2)),
		"partition-1.txt": nvlinkDetail("a", trayGPU(1, 1), trayGPU(1, 2)),
		"partition-2.txt": nvlinkDetail("b", trayGPU(2, 1), trayGPU(2, 2)),
	}, "1.1.1 has 2 of 4")
	// A GPU of b joins partition 1 after it was saved, and a spare takes its
	// place in partition 2.
	f := traysGood()
	f["tenants.yaml"] = trayInfra
	f["partition-2.txt"] = nvlinkDetail("b", trayGPU(2, 1), trayGPU(2, 2), trayGPU(2, 3), trayGPU(3, 1))
	wantGap(t, "changed between commands", f, "1.2.1 has 3 of 4")
}

func TestNVLinkTrayOverride(t *testing.T) {
	f := traysGood()
	f["tenants.yaml"] = strings.Replace(trayTenants, "\"1.1.1\"\n", "\"1.1.1\"\n      gpus: 8\n", 1)
	wantGap(t, "8 expected", f, "1.1.1 has 4 of 8")
	f["partitions.txt"] = nvlinkList(nvlinkRowOf(1, "a", 2), nvlinkRowOf(2, "b", 4))
	f["partition-1.txt"] = nvlinkDetail("a", trayGPU(1, 1), trayGPU(1, 2))
	f["tenants.yaml"] = strings.Replace(trayTenants, "\"1.1.1\"\n", "\"1.1.1\"\n      gpus: 2\n", 1)
	if _, skips := nvlinkScan(t, f); len(skips) != 0 {
		t.Errorf("2 expected: %v", skips)
	}
	f["tenants.yaml"] = "tenants:\n  a:\n    - location: \"1.1.1.1\"\n      gpus: 2\n"
	wantGap(t, "gpus on a GPU entry", f, "gpus is a number")
}

func TestNVLinkNamesDisagree(t *testing.T) {
	const def = "Default Partition"
	files := map[string]string{
		"tenants.yaml":        trayInfra,
		"partitions.txt":      nvlinkList(nvlinkRowOf(1, "b", 4), nvlinkRowOf(2, "spare", 4), nvlinkRowOf(32766, def, 4)),
		"partition-1.txt":     nvlinkDetail("b", tray(2)...),
		"partition-2.txt":     nvlinkDetail("spare", tray(3)...),
		"partition-32766.txt": nvlinkDetail(def, tray(1)...),
	}
	if findings, skips := nvlinkScan(t, files); nvlinkIDs(findings) != "GPW-089 32766" || len(skips) != 0 {
		t.Fatalf("%s %v", nvlinkIDs(findings), skips)
	}
	files["partition-2.txt"], files["partition-32766.txt"] = files["partition-32766.txt"], files["partition-2.txt"]
	wantGap(t, "swapped files", files, "different names")
	f := traysGood()
	f["partition-1.txt"] = nvlinkDetail("other", tray(1)...)
	wantGap(t, "other name", f, "different names")
}

// publishedLayout is the 72 GPU output of
// https://docs.nvidia.com/mission-control/docs/2.5.0/systems-administration-guide/nvlink-partition-management.md
// with made up UIDs: compute trays in slots 1 to 8 and 18 to 27, rows and the
// header indented with blanks and a tab, spaces at the end of lines.
func publishedLayout() (out string, trays []string) {
	out = "admin@nvos:~# nv show sdn partition 32766\n" +
		"                \toperational       \n" +
		"---------------  ------------------\n" +
		"name             Default Partition \n" +
		"num-gpus         72                \n" +
		"health           healthy           \n" +
		"resiliency-mode  adaptive_bandwidth\n" +
		"mcast-limit      1024              \n" +
		"partition-type   gpuuid_based      \n" +
		"\nlocations\n============\n" +
		"   \tGPU Location  UUID                \n" +
		"   \t------------  --------------------\n"
	for _, slot := range []int{1, 2, 3, 4, 5, 6, 7, 8, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27} {
		trays = append(trays, fmt.Sprintf("1.%d.1", slot))
		for gpu := 1; gpu <= 4; gpu++ {
			out += fmt.Sprintf("   \t1.%d.1.%d       %d \n", slot, gpu, 9_000_000_000_000_000_000+slot*10+gpu)
		}
	}
	return out, trays
}

func TestNVLinkPublishedOutput(t *testing.T) {
	detail, trays := publishedLayout()
	tenants := "tenants:\n  a:\n"
	for i, tray := range trays {
		if i == 9 {
			tenants += "  b:\n"
		}
		tenants += "    - location: \"" + tray + "\"\n"
	}
	findings, skips := nvlinkScan(t, map[string]string{
		"tenants.yaml":        tenants,
		"partitions.txt":      nvlinkList(nvlinkRowOf(32766, "Default Partition", 72)),
		"partition-32766.txt": detail,
	})
	if got := nvlinkIDs(findings); got != "GPW-088 32766, GPW-089 32766" || len(skips) != 0 {
		t.Fatalf("%s %v", got, skips)
	}
}

// A row that is only partly understood keeps its location and its finding.
func TestNVLinkOddRows(t *testing.T) {
	all := append(tray(1), tray(2)...)
	for name, change := range map[string]func(string) string{
		"extra column":  func(row string) string { return row + "  healthy" },
		"hex UUID":      func(row string) string { return strings.Fields(row)[0] + "  0xde0b6b3a764000b" },
		"location only": func(row string) string { return strings.Fields(row)[0] },
		"tabs":          func(row string) string { return strings.Fields(row)[0] + "\tn/a" },
	} {
		var rows []string
		for _, row := range all {
			rows = append(rows, change(row))
		}
		findings := wantGap(t, name, map[string]string{
			"tenants.yaml":    trayTenants,
			"partitions.txt":  nvlinkList(nvlinkRowOf(1, "a", 8)),
			"partition-1.txt": nvlinkDetail("a", rows...),
		}, "no UUID")
		if nvlinkIDs(findings) != "GPW-088 1" {
			t.Errorf("%s: finding lost: %s", name, nvlinkIDs(findings))
		}
	}
}

func TestNVLinkIgnoredInput(t *testing.T) {
	for _, name := range []string{"partition-3.TXT", "partition-0x3.txt", "Partition-3.txt", "partition_3.txt"} {
		f := traysGood()
		f[name] = nvlinkDetail("x", append(tray(1), tray(2)...)...)
		wantGap(t, name, f, "was not read")
	}
	f := maps.Clone(traysGood())
	f["tenants.yaml"] += "  c: []\n"
	wantGap(t, "tenant without entries", f, "gives tenant c no entry")
}

// The sample of the guide has to stay a valid tenants.yaml.
func TestNVLinkGuideSample(t *testing.T) {
	doc, err := os.ReadFile("../../docs/GUIDE.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, _ := strings.Cut(string(doc), "\n## NVLink partitions\n")
	section, _, _ = strings.Cut(section, "\n## ")
	blocks := strings.Split(section, "```yaml\n")[1:]
	if len(blocks) != 2 {
		t.Fatalf("%d yaml samples", len(blocks))
	}
	for _, b := range blocks {
		sample, _, _ := strings.Cut(b, "```")
		_, skips := nvlinkScan(t, map[string]string{"tenants.yaml": sample})
		if got := fmt.Sprint(skips); strings.Contains(got, "whose the GPUs are") {
			t.Errorf("%s: %s", sample, got)
		}
	}
}

// A tray with a GPU out is listed GPU by GPU, so that the missing one is
// noticed wherever it turns up.
func TestNVLinkGPUOut(t *testing.T) {
	f := traysGood()
	f["partitions.txt"] = nvlinkList(nvlinkRowOf(1, "a", 3), nvlinkRowOf(2, "b", 4))
	f["partition-1.txt"] = nvlinkDetail("a", tray(1)[:3]...)
	wantGap(t, "tray entry", f, "list the others one by one")
	f["tenants.yaml"] = "tenants:\n  a:\n    - location: \"1.1.1.1\"\n    - location: \"1.1.1.2\"\n    - location: \"1.1.1.3\"\n  b:\n    - location: \"1.2.1\"\n"
	if findings, skips := nvlinkScan(t, f); len(findings) != 0 || len(skips) != 0 {
		t.Fatalf("%v %v", findings, skips)
	}
	f["partitions.txt"] = nvlinkList(nvlinkRowOf(1, "a", 3), nvlinkRowOf(2, "b", 5))
	f["partition-2.txt"] = nvlinkDetail("b", append(tray(2), trayGPU(1, 4))...)
	wantGap(t, "turns up with b", f, "1 GPUs in partitions are not in tenants.yaml")
}

// A partition without GPUs has no type. One with GPUs has one.
func TestNVLinkBlankType(t *testing.T) {
	f := traysGood()
	f["partitions.txt"] += "3      a                  0            healthy  adaptive_bandwidth  0\n"
	f["partition-3.txt"] = "name             a\nnum-gpus         0\npartition-type   \n"
	if _, skips := nvlinkScan(t, f); len(skips) != 0 {
		t.Errorf("no GPUs: %v", skips)
	}
	f["partition-1.txt"] = strings.Replace(f["partition-1.txt"], "partition-type   gpuuid_based", "partition-type", 1)
	wantGap(t, "with GPUs", f, "partition-1.txt: line")
	// No other key may stand alone, with or without GPUs.
	for _, key := range []string{"name", "num-gpus", "health", "resiliency-mode", "mcast-limit"} {
		f = traysGood()
		f["partition-1.txt"] = strings.Replace(nvlinkDetail("a", tray(1)...), "\nhealth ", "\n"+key+"\nhealth ", 1)
		wantGap(t, "blank "+key, f, "partition-1.txt: line")
		f["partitions.txt"] += "3      a                  0            healthy  adaptive_bandwidth  0\n"
		f["partition-3.txt"] = "name             a\nnum-gpus         0\n" + key + "\n"
		wantGap(t, "blank "+key+" without GPUs", f, "partition-3.txt: line")
	}
}

func TestNVLinkRemediation(t *testing.T) {
	rs, err := rules.DefaultNVLink()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"GPW-088": {"reset the driver"},
		"GPW-089": {"Delete the default partition and set MNNVL_ENABLE_DEFAULT_PARTITION=0", "after a restart"},
	}
	for _, r := range rs {
		for _, s := range want[r.ID] {
			if !strings.Contains(r.Remediation, s) {
				t.Errorf("%s: remediation lacks %q", r.ID, s)
			}
		}
	}
}
