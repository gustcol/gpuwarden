// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"regexp"
	"strings"
	"testing"
)

const (
	cfgFile  = "scontrol-show-config.txt"
	partFile = "scontrol-show-partition.txt"
	nodeFile = "scontrol-show-node.txt"
)

// rewrite edits one file with a regular expression, line by line.
func rewrite(file, pattern, repl string) func(string, string) string {
	re := regexp.MustCompile("(?m)" + pattern)
	return func(f, text string) string {
		if f != file {
			return text
		}
		out := re.ReplaceAllString(text, repl)
		if out == text {
			panic("fixture does not match " + pattern)
		}
		return out
	}
}

func drop(file string) func(string, string) string {
	return func(f, text string) string {
		if f == file {
			return ""
		}
		return text
	}
}

// multiLine lays a record out over indented lines, as scontrol does without -o.
func multiLine(file string) func(string, string) string {
	return rewrite(file, ` (AllowGroups|AllocNodes|DefaultTime|MaxNodes|Nodes|PriorityJobFactor|OverTimeLimit|State|JobDefaults|TRES|CPUAlloc|AvailableFeatures|ActiveFeatures|Gres|NodeAddr|OS|RealMemory|Partitions|BootTime|LastBusyTime|CfgTRES|AllocTRES)=`, "\n   $1=")
}

// Files saved without -o give the same verdict as files saved with it.
func TestSlurmRecordsOverSeveralLines(t *testing.T) {
	share := rewrite(partFile, "Exclusive=NODE", "Exclusive=NO")
	same := func(f, text string) string { return text }
	cases := []struct {
		name, fixture string
		base, layout  func(string, string) string
	}{
		{"partitions, bad cluster", "current-bad", same, multiLine(partFile)},
		{"nodes, bad cluster, no gres.conf", "current-bad", drop("gres.conf"), multiLine(nodeFile)},
		{"both, bad cluster", "current-bad", same, allOf(multiLine(nodeFile), multiLine(partFile))},
		{"both, only sharing is wrong", "current-good", share, allOf(multiLine(nodeFile), multiLine(partFile))},
		{"partitions, only sharing is wrong", "current-good", share, multiLine(partFile)},
		{"old form, bad cluster", "bad", same, allOf(multiLine(nodeFile), multiLine(partFile))},
		{"every line indented", "current-bad", same, allOf(rewrite(partFile, "^PartitionName", "  PartitionName"), rewrite(nodeFile, "^NodeName", "  NodeName"))},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, u, r := slurmVerdict(t, copyFixture(t, c.fixture, c.base))
			gf, gu, gr := slurmVerdict(t, copyFixture(t, c.fixture, allOf(c.base, c.layout)))
			if f == "" || gf != f || gu != u || gr != r {
				t.Errorf("want findings %q unjudged %q unchecked %q, got %q, %q, %q", f, u, r, gf, gu, gr)
			}
		})
	}
}

// Text a user wrote can hold line breaks. It must not change what another
// record says.
func TestSlurmFreeTextCannotRewriteRecords(t *testing.T) {
	share := rewrite(partFile, "Exclusive=NODE", "Exclusive=NO")
	wantF, _, _ := slurmVerdict(t, copyFixture(t, "current-good", share))
	for name, edit := range map[string]func(string, string) string{
		"indented text after a comment": rewrite(nodeFile, `^(NodeName=cpu02 .*)$`,
			"$1 Comment=x\n   Gres=(null) Exclusive=NODE ExclusiveUser=YES\n"),
		"text that looks like a partition record": rewrite(nodeFile, `^(NodeName=cpu02 .*)$`,
			"$1 Comment=x\nPartitionName=gpu Nodes=cpu[01-02] Exclusive=NODE"),
		"indented record header inside a reason": rewrite(nodeFile, `^(NodeName=cpu02 .*)$`,
			"$1 Reason=x\n       NodeName=gpu01 Gres=(null)"),
		"comment text in the partition file": rewrite(partFile, `^(PartitionName=cpu .*)$`,
			"$1 Comment=x ExclusiveUser=YES"),
	} {
		t.Run(name, func(t *testing.T) {
			f, _, _ := slurmVerdict(t, copyFixture(t, "current-good", allOf(share, edit)))
			if f != wantF || f == "" {
				t.Errorf("want findings %q, got %q", wantF, f)
			}
		})
	}
}

// Every header starts a record, however far it is indented: a record must not
// disappear into the one above it.
func TestSlurmIndentedHeaderKeepsThePartition(t *testing.T) {
	share := rewrite(partFile, "Exclusive=NODE", "Exclusive=NO")
	cpuFirst := func(f, text string) string {
		if f != partFile {
			return text
		}
		var gpu, rest []string
		for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
			if strings.HasPrefix(line, "PartitionName=gpu") {
				gpu = append(gpu, "    "+line)
			} else {
				rest = append(rest, line)
			}
		}
		return strings.Join(append(rest, gpu...), "\n") + "\n"
	}
	bom := func(f, text string) string { return "\ufeff" + text }
	headerFirst := rewrite(partFile, `\A.*Synthetic.*\n`, "")
	want, _, _ := slurmVerdict(t, copyFixture(t, "current-good", share))
	for name, edit := range map[string]func(string, string) string{
		"gpu partition indented after another": cpuFirst,
		"byte order mark":                      allOf(headerFirst, bom),
	} {
		t.Run(name, func(t *testing.T) {
			f, u, _ := slurmVerdict(t, copyFixture(t, "current-good", allOf(share, edit)))
			if f != want || f == "" || u != "" {
				t.Errorf("want findings %q, got %q, unjudged %q", want, f, u)
			}
		})
	}
}

// A line with Nodes= and no PartitionName header is a partition that cannot be
// judged, not text to ignore.
func TestSlurmHeaderlessNodesLineIsReported(t *testing.T) {
	const partitions = "GPW-103,GPW-104,GPW-105,GPW-112"
	for name, edit := range map[string]func(string, string) string{
		"header lost in the middle":       rewrite(partFile, `^PartitionName=cpu `, ""),
		"header lost on the first":        allOf(rewrite(partFile, `\A.*Synthetic.*\n`, ""), rewrite(partFile, `^PartitionName=gpu `, "")),
		"header lost, over several lines": allOf(multiLine(partFile), rewrite(partFile, `^PartitionName=cpu\n?`, "")),
	} {
		t.Run(name, func(t *testing.T) {
			_, u, _ := slurmVerdict(t, copyFixture(t, "current-good", edit))
			if u != partitions {
				t.Errorf("want unjudged %q, got %q", partitions, u)
			}
		})
	}
	_, u, _ := slurmVerdict(t, copyFixture(t, "current-good", rewrite(partFile, `^(PartitionName=cpu .*)$`, "$1\n   KV=x Nodes=y")))
	if u != "" {
		t.Errorf("Nodes= inside free text: unjudged %q", u)
	}
}

// Slurm prints Nodes and Gres even when they are empty, so a record without
// them is not read as having none.
func TestSlurmAbsentNodesOrGresIsUnknown(t *testing.T) {
	const all = "GPW-100,GPW-103,GPW-104,GPW-105,GPW-110,GPW-112,GPW-123"
	const partitions = "GPW-103,GPW-104,GPW-105,GPW-112"
	share := rewrite(partFile, "Exclusive=NODE", "Exclusive=NO")
	cases := []struct {
		name     string
		edit     func(string, string) string
		unjudged string
	}{
		{"partition cut before Nodes", allOf(share, rewrite(partFile, `^(PartitionName=gpu.*?) Nodes=.*$`, "$1")), partitions},
		{"nodes without Gres", allOf(share, rewrite(nodeFile, ` Gres=\S+`, ""), drop("gres.conf")), all},
		{"one node without Gres", rewrite(nodeFile, `^(NodeName=gpu04 .*?) Gres=\S+`, "$1"), all},
		{"nodes without Gres, gres.conf present", rewrite(nodeFile, ` Gres=\S+`, ""), all},
		{"empty Nodes is printed", rewrite(partFile, `Nodes=cpu\S+`, "Nodes=(null)"), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, u, _ := slurmVerdict(t, copyFixture(t, "current-good", c.edit))
			if u != c.unjudged {
				t.Errorf("want unjudged %q, got %q", c.unjudged, u)
			}
		})
	}
}

func TestSlurmExclusivityForms(t *testing.T) {
	gpu := func(v string) func(string, string) string { return rewrite(partFile, "Exclusive=NODE", v) }
	topo := func(plugin, release string) func(string, string) string {
		return allOf(gpu("ExclusiveUser=NO ExclusiveTopo=YES"), rewrite(cfgFile, "= 26\\.11\\.1", "= "+release),
			rewrite(cfgFile, "^MpiDefault ", "TopologyPlugin = "+plugin+"\nMpiDefault "))
	}
	cases := []struct {
		name           string
		edit           func(string, string) string
		want, unjudged string
	}{
		{"KV text is not a field", allOf(gpu("Exclusive=NO"), rewrite(partFile, `^(PartitionName=gpu.*)$`, `$1 KV={"note":"was ExclusiveUser=YES before"}`)), "GPW-103,GPW-112", ""},
		{"Extra text is not a field", allOf(gpu("Exclusive=NO"), rewrite(partFile, `^(PartitionName=gpu.*)$`, `$1 Extra=OverSubscribe=EXCLUSIVE ExclusiveUser=YES`)), "GPW-103,GPW-112", ""},
		{"NO against ExclusiveUser=YES", gpu("Exclusive=NO ExclusiveUser=YES"), "", "GPW-103,GPW-112"},
		{"NO against OverSubscribe=EXCLUSIVE", allOf(gpu("Exclusive=NO"), rewrite(partFile, `^(PartitionName=gpu.*?) OverSubscribe=NO`, "$1 OverSubscribe=EXCLUSIVE")), "", "GPW-103,GPW-112"},
		{"USER against ExclusiveUser=NO", gpu("Exclusive=USER ExclusiveUser=NO"), "", "GPW-103,GPW-112"},
		{"NODE with ExclusiveUser=NO", gpu("Exclusive=NODE ExclusiveUser=NO"), "", ""},
		// Up to 25.11 only the block topology acts on ExclusiveTopo.
		{"ExclusiveTopo with blocks on 24.05", topo("topology/block", "24.05.8"), "", ""},
		{"ExclusiveTopo with blocks on 24.11", topo("topology/block", "24.11.7"), "", ""},
		{"ExclusiveTopo with a tree", topo("topology/tree", "24.11.7"), "GPW-103,GPW-112", ""},
		{"ExclusiveTopo with flat", topo("topology/flat", "24.05.8"), "GPW-103,GPW-112", ""},
		{"ExclusiveTopo with an unknown plugin", topo("topology/ring", "24.11.7"), "", "GPW-103,GPW-112"},
		// From 25.05 a topology.yaml overrides the plugin that is printed.
		{"ExclusiveTopo with blocks on 25.05", topo("topology/block", "25.05.9"), "", "GPW-103,GPW-112"},
		{"ExclusiveTopo with blocks on 25.11", topo("topology/block", "25.11.9"), "", "GPW-103,GPW-112"},
		{"ExclusiveTopo with a tree on 25.11", topo("topology/tree", "25.11.9"), "", "GPW-103,GPW-112"},
		{"ExclusiveTopo on an unreadable release", topo("topology/block", "unknown"), "", "GPW-103,GPW-112"},
		{"TOPO with OverSubscribe=YES", allOf(gpu("Exclusive=TOPO"), rewrite(partFile, `^(PartitionName=gpu.*?) OverSubscribe=NO`, "$1 OverSubscribe=YES:4")), "", "GPW-103,GPW-112"},
		{"TOPO with OverSubscribe=FORCE", allOf(gpu("Exclusive=TOPO"), rewrite(partFile, `^(PartitionName=gpu.*?) OverSubscribe=NO`, "$1 OverSubscribe=FORCE:2")), "", "GPW-103,GPW-112"},
		{"TOPO with OverSubscribe=NO", gpu("Exclusive=TOPO"), "", ""},
		{"ExclusiveTopo without TopologyPlugin", allOf(gpu("ExclusiveUser=NO ExclusiveTopo=YES"), rewrite(cfgFile, "= 26\\.11\\.1", "= 25.11.9")), "", "GPW-103,GPW-112"},
		{"ExclusiveTopo with a named topology", allOf(topo("topology/block", "25.11.9"), rewrite(partFile, "ExclusiveTopo=YES", "ExclusiveTopo=YES Topology=rack")), "", "GPW-103,GPW-112"},
		{"ExclusiveTopo=NO", gpu("ExclusiveUser=NO ExclusiveTopo=NO"), "GPW-103,GPW-112", ""},
		// Namespace plugins the rules do not know.
		{"unknown namespace plugin", rewrite(cfgFile, "namespace/tmpfs", "namespace/foo"), "", "GPW-107"},
		{"unknown legacy plugin", rewrite(cfgFile, "namespace/tmpfs", "job_container/private"), "", "GPW-107"},
		// An unreadable release still gets the cgroup.conf default.
		{"unreadable release, cgroup.conf without devices", allOf(rewrite(cfgFile, "= 26\\.11\\.1", "= unknown"), rewrite("cgroup.conf", "^ConstrainDevices.*$", "")), "GPW-100", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, u, _ := slurmVerdict(t, copyFixture(t, "current-good", c.edit))
			if f != c.want || u != c.unjudged {
				t.Errorf("want findings %q unjudged %q, got %q and %q", c.want, c.unjudged, f, u)
			}
		})
	}
}
