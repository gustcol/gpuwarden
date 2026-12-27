// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

var slurmRuleIDs = []string{"GPW-100", "GPW-101", "GPW-102", "GPW-103", "GPW-104", "GPW-105", "GPW-106", "GPW-107", "GPW-108", "GPW-109", "GPW-110", "GPW-111", "GPW-112", "GPW-113", "GPW-114", "GPW-115", "GPW-116", "GPW-117", "GPW-118", "GPW-119", "GPW-120", "GPW-121", "GPW-122", "GPW-123", "GPW-124", "GPW-130"}

const slurmFixtures = "../../test/fixtures/slurm/"

// slurmScan evaluates a directory of saved Slurm output.
func slurmScan(t *testing.T, dir string) (ids []string, skips []rules.Skip) {
	t.Helper()
	rs, err := rules.DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.SlurmFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	opts := rules.Options{Platform: rules.PlatformSlurm, NotCollected: res.NotCollected}
	for _, f := range rules.EvaluateWith(rs, res.Resources, opts) {
		ids = append(ids, f.RuleID)
	}
	sort.Strings(ids)
	return ids, rules.Skips(rs, opts)
}

// copyFixture copies a fixture into a temp dir, letting edit change each file
// (return "" to drop it).
func copyFixture(t *testing.T, name string, edit func(file, text string) string) string {
	t.Helper()
	dst := t.TempDir()
	src := os.DirFS(slurmFixtures + name)
	err := fs.WalkDir(src, ".", func(file string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		b, err := fs.ReadFile(src, file)
		if err != nil {
			return err
		}
		text := edit(file, string(b))
		if text == "" {
			return nil
		}
		if err := os.MkdirAll(filepath.Join(dst, filepath.Dir(file)), 0o755); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, file), []byte(text), 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func replaceIn(file, old, repl string) func(string, string) string {
	return func(f, text string) string {
		if f == file {
			if !strings.Contains(text, old) {
				panic("fixture does not contain " + old)
			}
			return strings.Replace(text, old, repl, 1)
		}
		return text
	}
}

func TestSlurmCatalogue(t *testing.T) {
	rs, err := rules.DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != len(slurmRuleIDs) {
		t.Fatalf("want %d rules, got %d", len(slurmRuleIDs), len(rs))
	}
	for i, r := range rs {
		if r.ID != slurmRuleIDs[i] || r.PlatformLabel() != "slurm" || r.Remediation == "" {
			t.Errorf("rule %d: %+v", i, r)
		}
	}
	// A Kubernetes catalogue rule never applies to a Slurm scan, and the
	// other way round.
	k8s, _ := rules.Default()
	if k8s[0].AppliesTo(rules.PlatformSlurm) || rs[0].AppliesTo(rules.PlatformKubernetes) {
		t.Errorf("platforms leak into each other")
	}
}

func TestSlurmBadFixtureFiresEveryRuleOnce(t *testing.T) {
	ids, skips := slurmScan(t, slurmFixtures+"bad")
	// GPW-123 and 124 do not apply to 26.05; see TestSlurmIsolationFixture.
	want := slices.DeleteFunc(slices.Clone(slurmRuleIDs), func(id string) bool { return id == "GPW-123" || id == "GPW-124" })
	if strings.Join(ids, ",") != strings.Join(want, ",") {
		t.Errorf("want each rule once, got %v", ids)
	}
	if len(skips) != 0 {
		t.Errorf("skips: %v", skips)
	}
}

func TestSlurmGoodFixtureIsClean(t *testing.T) {
	ids, skips := slurmScan(t, slurmFixtures+"good")
	if len(ids) != 0 || len(skips) != 0 {
		t.Errorf("findings %v, skips %v", ids, skips)
	}
}

func TestSlurmRuleVariants(t *testing.T) {
	cases := []struct {
		name string
		edit func(file, text string) string
		want string // finding ids joined, "" for clean
	}{
		{"cgroup.conf with spaces and true", replaceIn("cgroup.conf", "ConstrainDevices=yes", "ConstrainDevices = true"), ""},
		{"cgroup.conf says no", replaceIn("cgroup.conf", "ConstrainDevices=yes", "ConstrainDevices=no"), "GPW-100"},
		{"cgroup.conf key removed", replaceIn("cgroup.conf", "ConstrainDevices=yes", ""), "GPW-100"},
		{"proctrack linuxproc", replaceIn("scontrol-show-config.txt", "proctrack/cgroup", "proctrack/linuxproc"), "GPW-101"},
		{"task plugin without cgroup", replaceIn("scontrol-show-config.txt", "task/cgroup,task/affinity", "task/affinity"), "GPW-102"},
		{"task plugin cgroup only", replaceIn("scontrol-show-config.txt", "task/cgroup,task/affinity", "task/cgroup"), ""},
		{"oversubscribe FORCE", replaceIn("scontrol-show-partition.txt", "OverSubscribe=EXCLUSIVE", "OverSubscribe=FORCE:4"), "GPW-103,GPW-112"},
		// With cons_tres, NO still lets different users share a node.
		{"oversubscribe NO is not exclusive", replaceIn("scontrol-show-partition.txt", "OverSubscribe=EXCLUSIVE", "OverSubscribe=NO"), "GPW-103,GPW-112"},
		{"exclusive user keeps users apart", allOf(
			replaceIn("scontrol-show-partition.txt", "OverSubscribe=EXCLUSIVE", "OverSubscribe=NO"),
			replaceIn("scontrol-show-partition.txt", "ExclusiveUser=NO GraceTime=0 Hidden=NO MaxNodes=UNLIMITED MaxTime=2-00:00:00 MinNodes=0 LLN=NO MaxCPUsPerNode=UNLIMITED Nodes=gpu", "ExclusiveUser=YES GraceTime=0 Hidden=NO MaxNodes=UNLIMITED MaxTime=2-00:00:00 MinNodes=0 LLN=NO MaxCPUsPerNode=UNLIMITED Nodes=gpu")), ""},
		{"allowed accounts silence GPW-112 only", allOf(
			replaceIn("scontrol-show-partition.txt", "OverSubscribe=EXCLUSIVE", "OverSubscribe=NO"),
			replaceIn("scontrol-show-partition.txt", "AllowAccounts=ALL", "AllowAccounts=teama,teamb")), "GPW-103"},
		{"allowed groups silence GPW-112 only", allOf(
			replaceIn("scontrol-show-partition.txt", "OverSubscribe=EXCLUSIVE", "OverSubscribe=NO"),
			replaceIn("scontrol-show-partition.txt", "AllowGroups=ALL", "AllowGroups=research")), "GPW-103"},
		{"cpu only partition may oversubscribe", replaceIn("scontrol-show-partition.txt", "OverSubscribe=NO", "OverSubscribe=YES:4"), ""},
		{"private data jobs only", replaceIn("scontrol-show-config.txt", "jobs,usage,users", "jobs"), "GPW-109"},
		{"private data unset", replaceIn("scontrol-show-config.txt", "PrivateData             = jobs,usage,users", "PrivateData             = (null)"), "GPW-109"},
		{"private data with extras", replaceIn("scontrol-show-config.txt", "jobs,usage,users", "accounts,jobs,partitions,usage,users"), ""},
		{"shard on a GPU node", replaceIn("scontrol-show-node.txt", "NodeName=gpu01 Arch=x86_64 CoresPerSocket=32 CPUAlloc=0 CPUEfctv=64 CPUTot=64 CPULoad=0.08 AvailableFeatures=(null) ActiveFeatures=(null) Gres=gpu:a100:4(S:0-1)", "NodeName=gpu01 Arch=x86_64 CoresPerSocket=32 CPUAlloc=0 CPUEfctv=64 CPUTot=64 CPULoad=0.08 AvailableFeatures=(null) ActiveFeatures=(null) Gres=gpu:a100:4(S:0-1),shard:32"), "GPW-110"},
		{"mps on a GPU node", replaceIn("scontrol-show-node.txt", "Gres=gpu:a100:4(S:0-1) NodeAddr=gpu02", "Gres=gpu:a100:4(S:0-1),mps:400 NodeAddr=gpu02"), "GPW-110"},
		{"shard in gres.conf", replaceIn("gres.conf", "NodeName=gpu[01-04]", "NodeName=gpu[01-04]\nName=shard Count=32 NodeName=gpu[01-02]"), "GPW-110,GPW-110"},
		{"constrain cores no", replaceIn("cgroup.conf", "ConstrainCores=yes", "ConstrainCores=no"), "GPW-111"},
		{"constrain ram no", replaceIn("cgroup.conf", "ConstrainRAMSpace=yes", "ConstrainRAMSpace=no"), "GPW-111"},
		{"job container newer plugin", replaceIn("scontrol-show-config.txt", "job_container/tmpfs", "job_container/private"), ""}, // not judged, see TestSlurmExclusivityForms
		{"job container cncu does not isolate", replaceIn("scontrol-show-config.txt", "job_container/tmpfs", "job_container/cncu"), "GPW-107"},
		{"memory not consumable", replaceIn("scontrol-show-config.txt", "CR_CORE_MEMORY", "CR_CORE"), "GPW-104"},
		{"socket memory is fine", replaceIn("scontrol-show-config.txt", "CR_CORE_MEMORY", "CR_Socket_Memory"), ""},
		{"no epilog", replaceIn("scontrol-show-config.txt", "/etc/slurm/epilog.sh", "(null)"), "GPW-105"},
		{"enforce associations only", replaceIn("scontrol-show-config.txt", "associations,limits,qos,safe", "associations"), "GPW-106"},
		{"enforce all", replaceIn("scontrol-show-config.txt", "associations,limits,qos,safe", "all"), ""},
		{"no job container", replaceIn("scontrol-show-config.txt", "job_container/tmpfs", "job_container/none"), "GPW-107"},
		{"no contain", replaceIn("scontrol-show-config.txt", "Alloc,Contain", "Alloc"), "GPW-108"},
		{"x11 implies contain", replaceIn("scontrol-show-config.txt", "Alloc,Contain", "X11"), ""},
	}
	for _, c := range cases {
		ids, _ := slurmScan(t, copyFixture(t, "good", c.edit))
		if got := strings.Join(ids, ","); got != c.want {
			t.Errorf("%s: want %q, got %q", c.name, c.want, got)
		}
	}
}

func TestSlurmNoGPUsNoGPURules(t *testing.T) {
	bare := func(file, text string) string {
		switch file {
		case "scontrol-show-node.txt":
			return strings.ReplaceAll(text, "Gres=gpu:a100:4(S:0-1)", "Gres=(null)")
		case "gres.conf":
			return ""
		}
		return text
	}
	// Strip every GPU from the bad fixture: only the rules that do not depend
	// on GPUs may remain.
	ids, _ := slurmScan(t, copyFixture(t, "bad", bare))
	if got := strings.Join(ids, ","); got != "GPW-101,GPW-102,GPW-106,GPW-107,GPW-108,GPW-109,GPW-111,GPW-113,GPW-114,GPW-115,GPW-116,GPW-117,GPW-118,GPW-119,GPW-120,GPW-121,GPW-122,GPW-130" {
		t.Errorf("got %s", got)
	}
}

func TestSlurmGresConfNamesGPUNodes(t *testing.T) {
	// The nodes show no GPU, but gres.conf declares them for gpu[01-04].
	hide := func(file, text string) string {
		if file == "scontrol-show-node.txt" {
			return strings.ReplaceAll(text, "Gres=gpu:a100:4(S:0-1)", "Gres=(null)")
		}
		return text
	}
	ids, _ := slurmScan(t, copyFixture(t, "bad", hide))
	if !strings.Contains(strings.Join(ids, ","), "GPW-103") {
		t.Errorf("gres.conf should mark gpu[01-04] as GPU nodes: %v", ids)
	}
}

func TestSlurmMissingSourceSkipsOnlyItsRules(t *testing.T) {
	drop := func(name string) func(string, string) string {
		return func(file, text string) string {
			if file == name {
				return ""
			}
			return text
		}
	}
	noSection := func(file, text string) string {
		switch file {
		case "cgroup.conf":
			return ""
		case "scontrol-show-config.txt":
			return text[:strings.Index(text, "Cgroup Support Configuration:")]
		}
		return text
	}
	cases := []struct {
		name string
		edit func(string, string) string
		want string // skipped rule ids
	}{
		{"config", drop("scontrol-show-config.txt"), "GPW-101,GPW-102,GPW-104,GPW-105,GPW-106,GPW-107,GPW-108,GPW-109,GPW-110,GPW-113,GPW-114,GPW-123,GPW-124,GPW-130"},
		{"partition", drop("scontrol-show-partition.txt"), "GPW-103,GPW-104,GPW-105,GPW-112"},
		{"node", drop("scontrol-show-node.txt"), "GPW-100,GPW-103,GPW-104,GPW-105,GPW-110,GPW-112,GPW-123"},
		{"cgroup.conf without a running config section", noSection, "GPW-100,GPW-111,GPW-123"},
		{"cgroup.conf but the config has the section", drop("cgroup.conf"), ""},
		{"gres.conf is optional", drop("gres.conf"), ""},
	}
	for _, c := range cases {
		dir := copyFixture(t, "bad", c.edit)
		rs, _ := rules.DefaultSlurm()
		res, err := collect.SlurmFromDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		opts := rules.Options{Platform: rules.PlatformSlurm, NotCollected: res.NotCollected}
		var got []string
		for _, s := range rules.Skips(rs, opts) {
			if s.Reason != rules.SkipNotCollected {
				t.Errorf("%s: unexpected reason %s", c.name, s.Reason)
			}
			got = append(got, s.RuleID)
		}
		if strings.Join(got, ",") != c.want {
			t.Errorf("%s: want skipped %q, got %q", c.name, c.want, strings.Join(got, ","))
		}
		if rules.Incomplete(rules.Skips(rs, opts)) != (c.want != "") {
			t.Errorf("%s: Incomplete disagrees", c.name)
		}
		// A skipped rule must not report anything.
		for _, f := range rules.EvaluateWith(rs, res.Resources, opts) {
			if strings.Contains(c.want, f.RuleID) {
				t.Errorf("%s: skipped rule %s produced a finding", c.name, f.RuleID)
			}
		}
	}
}

func TestSlurmConstrainDevicesFromRunningConfigSection(t *testing.T) {
	// No cgroup.conf: the section of `scontrol show config` is used, and it
	// says ConstrainDevices = no in the bad fixture.
	dir := copyFixture(t, "bad", func(file, text string) string {
		if file == "cgroup.conf" {
			return ""
		}
		return text
	})
	ids, _ := slurmScan(t, dir)
	if !strings.Contains(strings.Join(ids, ","), "GPW-100") {
		t.Errorf("GPW-100 should fire from the config section: %v", ids)
	}
}

func allOf(edits ...func(string, string) string) func(string, string) string {
	return func(f, text string) string {
		for _, e := range edits {
			text = e(f, text)
		}
		return text
	}
}

// A partition whose Nodes value we cannot trust to name GPU nodes must not
// slip past the partition rules (fail closed).
func TestSlurmPartitionNodesNeverFailOpen(t *testing.T) {
	yes := replaceIn("scontrol-show-partition.txt", "OverSubscribe=EXCLUSIVE", "OverSubscribe=YES:4")
	nodes := func(v string) func(string, string) string {
		return replaceIn("scontrol-show-partition.txt", "Nodes=gpu[01-04]", "Nodes="+v)
	}
	// Nodes whose names the partition list does not match, so only ALL or the
	// fail closed rule can make the partition a GPU partition.
	for _, v := range []string{
		"ALL", "all", "All", "cpu01,ALL",
		"gpu[01-02,05],cpu01", // mixed ranges, gpu01 is a GPU node
		"cpu[01-02],gpu[x-y]", // malformed range
		"gpu[05-01]",          // backwards range
		"gpu[01-04",           // unbalanced bracket
	} {
		ids, _ := slurmScan(t, copyFixture(t, "good", allOf(yes, nodes(v))))
		if got := strings.Join(ids, ","); got != "GPW-103,GPW-112" {
			t.Errorf("Nodes=%s: want GPW-103 and GPW-112, got %q", v, got)
		}
	}
	// No GPU anywhere: ALL and malformed lists are not GPU partitions.
	noGPU := func(file, text string) string {
		switch file {
		case "scontrol-show-node.txt":
			return strings.ReplaceAll(text, "Gres=gpu:a100:4(S:0-1)", "Gres=(null)")
		case "gres.conf":
			return ""
		}
		return text
	}
	for _, v := range []string{"ALL", "gpu[x-y]"} {
		ids, _ := slurmScan(t, copyFixture(t, "good", allOf(noGPU, yes, nodes(v))))
		if len(ids) != 0 {
			t.Errorf("no GPUs, Nodes=%s: want clean, got %v", v, ids)
		}
	}
}

func TestSlurmUndeterminedPartitionStillGetsClusterRules(t *testing.T) {
	// Epilog unset, and the only GPU partition has a Nodes value we cannot read.
	edit := allOf(
		replaceIn("scontrol-show-config.txt", "/etc/slurm/epilog.sh", "(null)"),
		replaceIn("scontrol-show-config.txt", "CR_CORE_MEMORY", "CR_CORE"),
		replaceIn("scontrol-show-partition.txt", "Nodes=gpu[01-04]", "Nodes=gpu[a-b]"),
	)
	ids, _ := slurmScan(t, copyFixture(t, "good", edit))
	if got := strings.Join(ids, ","); got != "GPW-104,GPW-105" {
		t.Errorf("got %q", got)
	}
}

func TestSlurmGresConfNodeNameCannotHideGPUs(t *testing.T) {
	hideNodes := func(file, text string) string {
		if file == "scontrol-show-node.txt" {
			return strings.ReplaceAll(text, "Gres=gpu:a100:4(S:0-1)", "Gres=(null)")
		}
		return text
	}
	yes := replaceIn("scontrol-show-partition.txt", "OverSubscribe=EXCLUSIVE", "OverSubscribe=YES:4")
	for _, nn := range []string{"NodeName=gpu[x-y]", "NodeName=ALL", ""} {
		gres := replaceIn("gres.conf", "NodeName=gpu[01-04]", nn)
		ids, _ := slurmScan(t, copyFixture(t, "good", allOf(hideNodes, gres, yes)))
		if got := strings.Join(ids, ","); got != "GPW-103,GPW-103,GPW-112,GPW-112" {
			// Both partitions count as GPU partitions: the gres.conf entry names no node.
			t.Errorf("gres.conf %q: want GPW-103 and GPW-112 for both partitions, got %q", nn, got)
		}
	}
}
