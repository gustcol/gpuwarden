// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// The outputs are simulated after the examples of NVIDIA's partition guide.
// None comes from a real switch.
func nvlinkList(rows ...string) string {
	return "$ nv show sdn partition\n" +
		"ID     Name               Num of GPUs  Health   Resiliency mode     Multicast groups limit  Partition type  Summary\n" +
		"-----  -----------------  -----------  -------  ------------------  ----------------------  --------------  -------\n" +
		strings.Join(rows, "")
}

func nvlinkRowOf(id int, name string, gpus int) string {
	return fmt.Sprintf("%-6d %-18s %-12d healthy  adaptive_bandwidth  0                       gpuuid_based\n", id, name, gpus)
}

func nvlinkDetail(name string, gpus ...string) string {
	out := "              operational\n--------------- ------------------\n" +
		"name             " + name + "\n" +
		fmt.Sprintf("num-gpus         %d\n", len(gpus)) +
		"health           healthy\nresiliency-mode adaptive_bandwidth\nmcast-limit      0\npartition-type   gpuuid_based\n"
	if len(gpus) == 0 {
		return out
	}
	out += "\n\nlocations\n============\n    GPU Location        UUID\n    ------------        --------------------\n"
	for _, g := range gpus {
		out += "    " + g + "\n"
	}
	return out
}

const (
	g1 = "1.1.1.1             12655913173760303306"
	g2 = "1.1.1.2             13251666084076697626"
	g3 = "1.2.1.1             1450422857593169538"
	g4 = "1.2.1.2             6627118739306428495"
)

// The small sets below have trays of two GPUs.
const nvlinkSmallTray = nvlinkTenants

const nvlinkTenants = `
tenants:
  team-a:
    - location: "1.1.1"
      gpus: 2
  team-b:
    - uuid: "1450422857593169538"
    - location: "1.2.1.2"
`

func nvlinkGood() map[string]string {
	return map[string]string{
		"tenants.yaml":    nvlinkTenants,
		"partitions.txt":  nvlinkList(nvlinkRowOf(1, "a", 2), nvlinkRowOf(2, "b", 2)),
		"partition-1.txt": nvlinkDetail("a", g1, g2),
		"partition-2.txt": nvlinkDetail("b", g3, g4),
	}
}

func nvlinkScan(t *testing.T, files map[string]string) ([]rules.Finding, []rules.Skip) {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := collect.NVLinkFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rules.DefaultNVLink()
	if err != nil {
		t.Fatal(err)
	}
	out, err := rules.Run(context.Background(), rs, res.Resources, rules.Options{Platform: rules.PlatformNVLink,
		NotCollected: res.NotCollected, PartlyRead: res.PartlyRead, Details: res.Details})
	if err != nil {
		t.Fatal(err)
	}
	return out.Findings, out.Skips
}

func nvlinkIDs(f []rules.Finding) string {
	var out []string
	for _, x := range f {
		out = append(out, x.RuleID+" "+x.Name)
	}
	return strings.Join(out, ", ")
}

func TestNVLinkSeparatePartitionsAreQuiet(t *testing.T) {
	findings, skips := nvlinkScan(t, nvlinkGood())
	if len(findings) != 0 || len(skips) != 0 {
		t.Fatalf("findings %v, skips %v", findings, skips)
	}
}

func TestNVLinkSharedAndDefault(t *testing.T) {
	files := nvlinkGood()
	files["partitions.txt"] = nvlinkList(nvlinkRowOf(1, "a", 3), nvlinkRowOf(2, "b", 1))
	files["partition-1.txt"] = nvlinkDetail("a", g1, g2, g3)
	files["partition-2.txt"] = nvlinkDetail("b", g4)
	findings, skips := nvlinkScan(t, files)
	if nvlinkIDs(findings) != "GPW-088 1" || len(skips) != 0 {
		t.Fatalf("%s %v", nvlinkIDs(findings), skips)
	}
	for _, want := range []string{"team-a (GPU 1.1.1.1, 1.1.1.2)", "team-b (GPU 1.2.1.1)"} {
		if !strings.Contains(findings[0].Message, want) {
			t.Errorf("message %q lacks %q", findings[0].Message, want)
		}
	}
	before := findings[0].Key

	// Another GPU of a tenant in an accepted shared partition is a new finding.
	files["partitions.txt"] = nvlinkList(nvlinkRowOf(1, "a", 4))
	delete(files, "partition-2.txt")
	files["partition-1.txt"] = nvlinkDetail("a", g4, g3, g2, g1)
	more, _ := nvlinkScan(t, files)
	if len(more) != 1 || more[0].Key == before {
		t.Fatalf("key did not change: %v", more)
	}

	files["partitions.txt"] = nvlinkList(nvlinkRowOf(32766, "Default Partition", 2), nvlinkRowOf(2, "b", 2))
	delete(files, "partition-1.txt")
	files["partition-32766.txt"] = nvlinkDetail("Default Partition", g1, g2)
	files["partition-2.txt"] = nvlinkDetail("b", g3, g4)
	findings, skips = nvlinkScan(t, files)
	if nvlinkIDs(findings) != "GPW-089 32766" || len(skips) != 0 {
		t.Fatalf("%s %v", nvlinkIDs(findings), skips)
	}
}

// Whatever is missing or odd leaves the scan incomplete and keeps the finding
// that what was read gives.
func TestNVLinkGaps(t *testing.T) {
	shared := func() map[string]string {
		f := nvlinkGood()
		f["partitions.txt"] = nvlinkList(nvlinkRowOf(1, "a", 3), nvlinkRowOf(2, "b", 1))
		f["partition-1.txt"] = nvlinkDetail("a", g1, g2, g3)
		f["partition-2.txt"] = nvlinkDetail("b", g4)
		return f
	}
	for name, c := range map[string]struct {
		change func(map[string]string)
		want   string
	}{
		"no list":    {func(f map[string]string) { delete(f, "partitions.txt") }, "partitions.txt is missing"},
		"no detail":  {func(f map[string]string) { delete(f, "partition-2.txt") }, "partition-2.txt was not saved"},
		"not listed": {func(f map[string]string) { f["partitions.txt"] = nvlinkList(nvlinkRowOf(1, "a", 3)) }, "does not list partition 2"},
		"count differs": {func(f map[string]string) {
			f["partitions.txt"] = nvlinkList(nvlinkRowOf(1, "a", 9), nvlinkRowOf(2, "b", 1))
		}, "9 GPUs"},
		"row lost": {func(f map[string]string) {
			f["partition-2.txt"] = strings.TrimSuffix(nvlinkDetail("b", g4), "    "+g4+"\n")
		}, "num-gpus is 1 and 0"},
		"listed twice":    {func(f map[string]string) { f["partitions.txt"] += nvlinkRowOf(2, "b", 1) }, "listed twice"},
		"row twice":       {func(f map[string]string) { f["partition-2.txt"] += "    " + g4 + "\n" }, "listed twice"},
		"one place twice": {func(f map[string]string) { f["partition-2.txt"] = nvlinkDetail("b", g4, "1.2.1.2             9") }, "in two rows"},
		"two partitions":  {func(f map[string]string) { f["partition-2.txt"] = nvlinkDetail("b", g1) }, "is in partition 1 and partition 2"},
		"unlisted GPU":    {func(f map[string]string) { f["partition-2.txt"] = nvlinkDetail("b", "1.9.1.1             7") }, "not in tenants.yaml"},
		"unknown line":    {func(f map[string]string) { f["partition-2.txt"] += "uuids\n====\n" }, "not understood"},
		"other layout":    {func(f map[string]string) { f["partition-2.txt"] = nvlinkDetail("b", g4+"   degraded") }, "no UUID"},
		"other partition": {func(f map[string]string) { f["partition-2.txt"] = "$ nv show sdn partition 7\n" + f["partition-2.txt"] }, "another command or partition"},
		"two outputs":     {func(f map[string]string) { f["partition-2.txt"] += f["partition-2.txt"] }, "more than one"},
		"two owners":      {func(f map[string]string) { f["tenants.yaml"] += "infrastructure:\n  - uuid: \"6627118739306428495\"\n" }, "more than one owner"},
		"bad tenants":     {func(f map[string]string) { f["tenants.yaml"] += "  team-c:\n    - node: x\n" }, "not in the expected format"},
	} {
		f := shared()
		c.change(f)
		findings, skips := nvlinkScan(t, f)
		if !rules.Incomplete(skips) {
			t.Errorf("%s: not incomplete: %v", name, skips)
		}
		if got := fmt.Sprint(skips); !strings.Contains(got, c.want) {
			t.Errorf("%s: %s lacks %q", name, got, c.want)
		}
		if name != "bad tenants" && !strings.Contains(nvlinkIDs(findings), "GPW-088 1") {
			t.Errorf("%s: finding lost: %s", name, nvlinkIDs(findings))
		}
	}
}

// Cut at any byte, a file never leaves the scan both complete and quiet.
func TestNVLinkCutOutput(t *testing.T) {
	files := nvlinkGood()
	files["partitions.txt"] = nvlinkList(nvlinkRowOf(1, "a", 3), nvlinkRowOf(2, "b", 1))
	files["partition-1.txt"] = nvlinkDetail("a", g1, g2, g3)
	files["partition-2.txt"] = nvlinkDetail("b", g4)
	for _, name := range []string{"partitions.txt", "partition-1.txt", "partition-2.txt"} {
		whole := files[name]
		for i := range len(whole) {
			files[name] = whole[:i]
			if _, skips := nvlinkScan(t, files); !rules.Incomplete(skips) {
				t.Fatalf("%s cut at %d reads as whole", name, i)
			}
		}
		files[name] = whole
	}
}

// Text from the switch or tenants.yaml cannot write into the terminal.
func TestNVLinkNamesAreEscaped(t *testing.T) {
	files := nvlinkGood()
	files["tenants.yaml"] = "tenants:\n  \"a\\e[2J\":\n    - location: \"1.1.1\"\n  b:\n    - location: \"1.2.1\"\n"
	files["partitions.txt"] = nvlinkList(nvlinkRowOf(1, "x", 4))
	delete(files, "partition-2.txt")
	files["partition-1.txt"] = nvlinkDetail("x\x1b]0;y\a", g1, g2, g3, g4)
	findings, _ := nvlinkScan(t, files)
	if len(findings) != 1 || strings.ContainsAny(findings[0].Message, "\x1b\a") {
		t.Fatalf("%v", findings)
	}
}
