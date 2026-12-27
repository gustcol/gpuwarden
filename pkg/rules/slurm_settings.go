// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/advisory"
	"github.com/gustcol/gpuwarden/pkg/model"
)

// The Slurm releases whose source was read for the keys and values the rules
// use. See the Slurm part of docs/GUIDE.md.
var (
	slurmFirstChecked = [2]int{24, 5}
	slurmLastChecked  = [2]int{26, 11}
)

const slurmCheckedRange = "24.05 to 26.11"

// SkipRelease marks a rule that ran on a Slurm release it was not checked
// against. It is informational: a setting that could not be judged gets its
// own SkipSetting entry. The entries are Partial.
const SkipRelease = "release-unchecked"

// slurmSetting is one setting of `scontrol show config` or cgroup.conf.
type slurmSetting struct {
	name    string   // the name it was found under, or the first one asked for
	values  []string // the values that are set
	present bool     // a line was printed, even with (null)
}

func (s slurmSetting) value() string { return strings.Join(s.values, ",") }

// slurmLookup reads a setting printed as "Name" or, for lists, as "Name[0]",
// "Name[1]" and so on. When a release renamed a setting, give every name: the
// first one that was printed wins.
func slurmLookup(r model.Resource, names ...string) slurmSetting {
	spec := model.Map(r, "spec")
	for _, name := range names {
		low := strings.ToLower(name)
		index := map[string]int{}
		var keys []string
		for k := range spec {
			if k == low {
				index[k] = -1
			} else if n, ok := strings.CutPrefix(k, low+"["); ok {
				i, err := strconv.Atoi(strings.TrimSuffix(n, "]"))
				if err != nil || !strings.HasSuffix(n, "]") {
					continue
				}
				index[k] = i
			} else {
				continue
			}
			keys = append(keys, k)
		}
		if len(keys) == 0 {
			continue
		}
		sort.Slice(keys, func(i, j int) bool { return index[keys[i]] < index[keys[j]] })
		s := slurmSetting{name: name, present: true}
		for _, k := range keys {
			if v := r.Setting(k); v != "" {
				s.values = append(s.values, v)
			}
		}
		return s
	}
	return slurmSetting{name: names[0]}
}

// slurmRelease is the SLURM_VERSION of the collected configuration.
type slurmRelease struct {
	config bool // there is a configuration to read it from
	text   string
	parts  [2]int
	known  bool
}

func slurmReleaseOf(all []model.Resource) slurmRelease {
	var rel slurmRelease
	for _, r := range all {
		if r.Kind() != model.KindSlurmConfig {
			continue
		}
		rel.config, rel.text = true, r.Setting("slurm_version")
		if v, ok := advisory.ParseVersion(rel.text); ok && len(v.Parts) >= 2 {
			rel.parts, rel.known = [2]int{v.Parts[0], v.Parts[1]}, true
		}
	}
	return rel
}

func (r slurmRelease) older() bool {
	return r.known && slices.Compare(r.parts[:], slurmFirstChecked[:]) < 0
}

func (r slurmRelease) newer() bool {
	return r.known && slices.Compare(r.parts[:], slurmLastChecked[:]) > 0
}

func (r slurmRelease) checked() bool { return r.known && !r.older() && !r.newer() }

// doubt says why the release is not one the rules were checked against, or ""
// when it is, or when there is no configuration at all (the rules that need
// it are skipped then).
func (r slurmRelease) doubt() string {
	var why string
	switch {
	case !r.config || r.checked():
		return ""
	case r.older():
		why = fmt.Sprintf("Slurm %s is older than the releases the rules were checked against (%s)", r.text, slurmCheckedRange)
	case r.newer():
		why = fmt.Sprintf("Slurm %s is newer than the releases the rules were checked against (%s)", r.text, slurmCheckedRange)
	case r.text == "":
		why = fmt.Sprintf("scontrol show config has no SLURM_VERSION (the rules were checked against %s)", slurmCheckedRange)
	default:
		why = fmt.Sprintf("Slurm version %q cannot be read (the rules were checked against %s)", r.text, slurmCheckedRange)
	}
	return why + ", so no finding does not mean this rule is satisfied"
}

// A slurmGap says which value a check needs and cannot judge, "" when it can.
type slurmGap func(all []model.Resource) string

// slurmAlwaysPrinted is for settings every checked release prints, as (null)
// or none when unset. A missing line says nothing about the cluster.
func slurmAlwaysPrinted(names ...string) slurmGap {
	return func(all []model.Resource) string {
		for _, r := range all {
			if r.Kind() == model.KindSlurmConfig && !slurmLookup(r, names...).present {
				return "scontrol show config has no " + strings.Join(names, " or ")
			}
		}
		return ""
	}
}

// slurmOmittedWhenUnset is for settings that have no line when unset: the
// checked releases from since on. There a missing line means unset.
func slurmOmittedWhenUnset(name string, since [2]int) slurmGap {
	return func(all []model.Resource) string {
		rel := slurmReleaseOf(all)
		if rel.checked() && slices.Compare(rel.parts[:], since[:]) >= 0 {
			return ""
		}
		for _, r := range all {
			if r.Kind() == model.KindSlurmConfig && !slurmLookup(r, name).present {
				return fmt.Sprintf("scontrol show config has no %s, and what that means depends on the release", name)
			}
		}
		return ""
	}
}

// onGPUPartitions limits a gap to clusters with GPU partitions, where the rule
// applies.
func onGPUPartitions(gap slurmGap) slurmGap {
	return func(all []model.Resource) string {
		if ps, _ := gpuPartitions(all); len(ps) == 0 {
			return ""
		}
		return gap(all)
	}
}

// slurmCgroupUnknown reports whether a missing cgroup setting cannot be judged.
// cgroup.conf leaves defaults out (no, on the checked releases), and the
// cgroup section of `scontrol show config` always prints them.
func slurmCgroupUnknown(res model.Resource, all []model.Resource, name string) bool {
	return !slurmLookup(res, name).present &&
		(res.Setting("source") == "scontrol show config" || slurmReleaseOf(all).newer() || slurmIncludeHides(res, name))
}

// slurmIncludeHides reports whether an Include line of cgroup.conf can change
// the setting: it then neither reports nor passes.
func slurmIncludeHides(res model.Resource, name string) bool {
	included, _ := model.Map(res, "spec")[model.SlurmIncludeKey].(bool)
	return included && !slurmLookup(res, name).present
}

func slurmCgroupGap(names ...string) slurmGap {
	return func(all []model.Resource) string {
		for _, r := range all {
			if r.Kind() != model.KindSlurmCgroup {
				continue
			}
			var missing, hidden []string
			for _, n := range names {
				if slurmIncludeHides(r, n) {
					hidden = append(hidden, n)
				} else if slurmCgroupUnknown(r, all, n) {
					missing = append(missing, n)
				}
			}
			var why []string
			if len(hidden) > 0 {
				why = append(why, "an Include line of cgroup.conf can change "+strings.Join(hidden, " and ")+", and included files are not read")
			}
			if len(missing) > 0 {
				why = append(why, "the cgroup settings have no "+strings.Join(missing, " or "))
			}
			if len(why) > 0 {
				return strings.Join(why, "; ")
			}
		}
		return ""
	}
}

// slurmExclusivity reports whether a partition keeps jobs of different users
// off the same node, and whether the record says so either way. Up to 25.11 it
// prints ExclusiveUser, ExclusiveTopo and OverSubscribe=EXCLUSIVE, from 26.05 a
// single Exclusive=NO, NODE, USER or TOPO. When Exclusive is there it decides,
// unless an older key says the opposite: then neither is trusted.
func slurmExclusivity(p model.Resource, all []model.Resource) (exclusive, known bool) {
	mode, _, _ := strings.Cut(strings.ToUpper(p.Setting("oversubscribe")), ":")
	node := mode == "EXCLUSIVE"
	user := slurmBool(p.Setting("exclusiveuser"))
	topo := slurmBool(p.Setting("exclusivetopo"))
	if s := slurmLookup(p, "exclusive"); s.present {
		switch strings.ToUpper(s.value()) {
		case "NODE":
			return true, true
		case "TOPO":
			// A TOPO partition prints OverSubscribe=NO, never YES or FORCE.
			agrees := mode != "YES" && mode != "FORCE"
			return agrees, agrees
		case "USER":
			agrees := user || !slurmLookup(p, "exclusiveuser").present
			return agrees, agrees
		case "NO":
			return false, !node && !user && !topo
		}
		return false, false
	}
	if node || user {
		return true, true
	}
	if topo {
		acts, known := slurmTopoActs(p, all)
		if acts || !known {
			return acts, known
		}
	}
	return false, slurmLookup(p, "exclusiveuser").present
}

// slurmTopologyFile is the first release that reads topology.yaml.
var slurmTopologyFile = [2]int{25, 5}

// slurmTopoActs reports whether ExclusiveTopo=YES has an effect. Up to 25.11
// only the block topology plugin acts on it: it then keeps other jobs off the
// blocks, and so off the nodes, of a job in the partition. From 25.05 a
// topology.yaml replaces TopologyPlugin, which scontrol still prints, so the
// plugin in use is only known on older releases.
func slurmTopoActs(p model.Resource, all []model.Resource) (acts, known bool) {
	rel := slurmReleaseOf(all)
	if !rel.known || slices.Compare(rel.parts[:], slurmTopologyFile[:]) >= 0 || p.Setting("topology") != "" {
		return false, false
	}
	for _, r := range all {
		if r.Kind() != model.KindSlurmConfig {
			continue
		}
		switch strings.TrimPrefix(strings.ToLower(r.Setting("topologyplugin")), "topology/") {
		case "block":
			return true, true
		case "tree", "flat", "default", "3d_torus", "none":
			return false, true
		}
	}
	return false, false
}

func slurmPartitionGap(all []model.Resource) string {
	ps, _ := gpuPartitions(all)
	var names []string
	for _, p := range ps {
		if _, known := slurmExclusivity(p, all); !known {
			names = append(names, p.Name())
		}
	}
	if len(names) == 0 {
		return ""
	}
	return "scontrol show partition does not say in a known form whether these partitions are exclusive (unknown value, keys that disagree, or ExclusiveTopo where the topology in use is not known): " + slurmFew(names)
}

// slurmFew lists a few names, for details that could otherwise be very long.
func slurmFew(names []string) string {
	const most = 5
	if len(names) <= most {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:most], ", "), len(names)-most)
}

// withGPUFacts adds to a gap the records that lack Gres or, for rules about
// partitions, Nodes. Slurm prints both even when empty, as (null), so a record
// without one is damaged and does not say there is nothing there.
func withGPUFacts(partitions bool, gap slurmGap) slurmGap {
	return func(all []model.Resource) string {
		var nodes, parts []string
		headerless := false
		for _, r := range all {
			switch {
			case partitions && r.Kind() == model.KindSlurmPartition && r.Setting("partitionname") == "":
				headerless = true
			case r.Kind() == model.KindSlurmNode && !slurmLookup(r, "gres").present:
				nodes = append(nodes, r.Name())
			case partitions && r.Kind() == model.KindSlurmPartition && !slurmLookup(r, "nodes").present:
				parts = append(parts, r.Name())
			}
		}
		var why []string
		if len(nodes) > 0 {
			why = append(why, "scontrol show node has no Gres for "+slurmFew(nodes))
		}
		if len(parts) > 0 {
			why = append(why, "scontrol show partition has no Nodes for "+slurmFew(parts))
		}
		if headerless {
			why = append(why, "scontrol show partition output has a Nodes= line without a PartitionName= header")
		}
		if g := gap(all); g != "" {
			why = append(why, g)
		}
		return strings.Join(why, "; ")
	}
}

// slurmNamespaceGap: a plugin the rules do not know may or may not isolate.
func slurmNamespaceGap(all []model.Resource) string {
	names := []string{"NamespaceType", "JobContainerType"}
	if g := slurmAlwaysPrinted(names...)(all); g != "" {
		return g
	}
	for _, r := range all {
		if r.Kind() != model.KindSlurmConfig {
			continue
		}
		s := slurmLookup(r, names...)
		if _, known := jobContainerIsolates(s.value()); !known {
			return fmt.Sprintf("%s is %s, a plugin the rules do not know", s.name, s.value())
		}
	}
	return ""
}

// slurmGaps lists every check that reads settings. The version check is not
// here: it has its own notes.
var slurmGaps = map[string]slurmGap{
	"slurm-constrain-devices": withGPUFacts(false, func(all []model.Resource) string {
		if gpu, unnamed := slurmGPUNodes(all); len(gpu) == 0 && !unnamed {
			return ""
		}
		return slurmCgroupGap("ConstrainDevices")(all)
	}),
	"slurm-proctrack":        slurmAlwaysPrinted("ProctrackType"),
	"slurm-task-cgroup":      slurmAlwaysPrinted("TaskPlugin"),
	"slurm-oversubscribe":    withGPUFacts(true, slurmPartitionGap),
	"slurm-select-memory":    withGPUFacts(true, onGPUPartitions(slurmOmittedWhenUnset("SelectTypeParameters", [2]int{}))),
	"slurm-no-epilog":        withGPUFacts(true, onGPUPartitions(slurmOmittedWhenUnset("Epilog", [2]int{24, 5}))),
	"slurm-accounting":       slurmAlwaysPrinted("AccountingStorageEnforce"),
	"slurm-job-container":    slurmNamespaceGap,
	"slurm-prolog-contain":   slurmAlwaysPrinted("PrologFlags"),
	"slurm-private-data":     slurmAlwaysPrinted("PrivateData"),
	"slurm-shared-gpu":       withGPUFacts(false, func([]model.Resource) string { return "" }),
	"slurm-constrain-cores":  slurmCgroupGap("ConstrainCores", "ConstrainRAMSpace"),
	"slurm-partition-access": withGPUFacts(true, slurmPartitionGap),
	// GPW-114 reports its own gaps (VersionNotes).
	"slurm-open-metrics": func([]model.Resource) string { return "" },
	"slurm-tls":          slurmTLSGap,
	"slurm-shard-memory": withGPUFacts(false, func(all []model.Resource) string {
		_, doubt := slurmShardLimit(all)
		return doubt
	}),
	"slurm-namespace-dirs": func(all []model.Resource) string {
		for _, r := range all {
			if r.Kind() == model.KindSlurmConfig {
				_, doubt := slurmNamespaces(r, all)
				return doubt
			}
		}
		return ""
	},
}

// SettingNotes lists the Slurm rules that could not judge a setting
// (SkipSetting, the scan is incomplete) and, on a release that was not
// checked, every rule that reads one (SkipRelease). Neither is a clean result.
func SettingNotes(rs []Rule, resources []model.Resource, o Options) []Skip {
	rel := slurmReleaseOf(resources)
	doubt := rel.doubt()
	var out []Skip
	for _, r := range rs {
		gap, reads := slurmGaps[r.Check]
		if !reads {
			continue
		}
		if s, skipped := o.skip(r); skipped && !s.Partial {
			continue
		}
		if g := gap(resources); g != "" {
			out = append(out, Skip{RuleID: r.ID, Reason: SkipSetting, Partial: true, Detail: "not judged: " + g + evidenceSuffix(r.Evidence)})
		}
		// Releases this old have no metrics endpoint, so GPW-114 does not apply.
		// GPW-130 does not apply to releases without TLS, and says so itself.
		if r.Check == "slurm-tls" && slurmTLSTooOld(resources) != "" {
			continue
		}
		// Nor do GPW-123 and 124, whose settings are newer.
		isolation := r.Check == "slurm-shard-memory" || r.Check == "slurm-namespace-dirs"
		if doubt != "" && !((r.Check == "slurm-open-metrics" || isolation) && rel.older()) {
			out = append(out, Skip{RuleID: r.ID, Reason: SkipRelease, Partial: true, Detail: doubt})
		}
		if r.Check == "slurm-shard-memory" {
			if unseen := slurmShardUnseen(resources); len(unseen) > 0 {
				out = append(out, Skip{RuleID: r.ID, Reason: SkipNotCovered, Partial: true, Detail: "not covered: " + strings.Join(unseen, "; ")})
			}
		}
	}
	return out
}
