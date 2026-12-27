// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// ConstrainDeviceMemory is new in 26.11. It limits the GPU memory of shard
// jobs through the dmem cgroup controller, which also needs ConstrainDevices,
// task/cgroup, cgroup/v2, Linux 6.14 or newer and a driver that uses it:
// https://slurm.schedmd.com/cgroup.conf.html and
// https://slurm.schedmd.com/gres.html#shard_device_memory
var slurmDeviceMemory = [2]int{26, 11}

// namespace/linux and namespace.yaml are new in 25.11, dir_confs in 26.05.
var (
	slurmNamespaceYAML = [2]int{25, 11}
	slurmDirConfs      = [2]int{26, 5}
)

func (r slurmRelease) before(first [2]int) bool {
	return r.known && slices.Compare(r.parts[:], first[:]) < 0
}

// A MIG profile as the type of a GPU GRES, such as 1g.10gb or a100_1g.5gb.
var slurmMIGType = regexp.MustCompile(`(?i)(^|_)[0-9]+g\.[0-9]+gb`)

// slurmOnNode reports whether a gres.conf line is for the node. The node ""
// stands for every GPU node, and a list that cannot be read for all of them.
func slurmOnNode(entry map[string]any, node string) bool {
	list, _ := entry["nodename"].(string)
	names, ok := model.ExpandHostlistChecked(list)
	return node == "" || list == "" || !ok || hostlistHasAll(list) || slices.Contains(names, node)
}

func slurmGresEntries(all []model.Resource) []map[string]any {
	var out []map[string]any
	for _, r := range all {
		if r.Kind() != model.KindSlurmGres {
			continue
		}
		entries, _ := model.Map(r, "spec")["entries"].([]any)
		for _, e := range entries {
			if m, ok := e.(map[string]any); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

// slurmDmemOff reports whether gres.conf takes a device of the node out of the
// limit with DmemRegion=off: https://slurm.schedmd.com/gres.conf.html
func slurmDmemOff(entries []map[string]any, node string) bool {
	return slices.ContainsFunc(entries, func(e map[string]any) bool {
		v, _ := e["dmemregion"].(string)
		return strings.EqualFold(strings.Trim(v, `"`), "off") && slurmOnNode(e, node)
	})
}

// slurmMIGNode returns a node with shards whose GPUs are MIG instances. Slurm
// 26.11 limits the memory of the whole device only:
// https://slurm.schedmd.com/gres.html#shard_device_memory
func slurmMIGNode(all []model.Resource) (node string, found bool) {
	entries := slurmGresEntries(all)
	for _, node := range slurmShardNodes(all) {
		for _, r := range all {
			if r.Kind() != model.KindSlurmNode || node != "" && r.Name() != node {
				continue
			}
			for _, g := range strings.Split(r.Setting("gres"), ",") {
				parts := strings.Split(strings.TrimPrefix(strings.TrimSpace(g), "gres/"), ":")
				if len(parts) > 1 && strings.EqualFold(parts[0], "gpu") && slurmMIGType.MatchString(parts[1]) {
					return r.Name(), true
				}
			}
		}
		for _, e := range entries {
			name, _ := e["name"].(string)
			kind, _ := e["type"].(string)
			if strings.EqualFold(name, "gpu") && slurmMIGType.MatchString(kind) && slurmOnNode(e, node) {
				return node, true
			}
		}
	}
	return "", false
}

func slurmShardNodes(all []model.Resource) []string {
	var out []string
	for node, kinds := range slurmSharingNodes(all) {
		if kinds["shard"] {
			out = append(out, node)
		}
	}
	sort.Strings(out)
	return out
}

// slurmShardLimit says which settings leave the device memory of shards
// without a limit, and what could not be judged.
func slurmShardLimit(all []model.Resource) (off []string, doubt string) {
	rel := slurmReleaseOf(all)
	if rel.before(slurmDeviceMemory) || len(slurmShardNodes(all)) == 0 {
		return nil, ""
	}
	// On a release that cannot be read the setting may not exist: only a line
	// that names it shows that it does.
	for _, r := range all {
		if r.Kind() == model.KindSlurmCgroup && !rel.known && !slurmLookup(r, "ConstrainDeviceMemory").present {
			return nil, "the Slurm release cannot be read, so whether ConstrainDeviceMemory exists is not known"
		}
	}
	for _, r := range all {
		switch r.Kind() {
		case model.KindSlurmCgroup:
			// Only cgroup/v2 has the dmem controller. Slurm runs the job
			// without the limit on the others.
			switch v := strings.ToLower(strings.Trim(slurmLookup(r, "CgroupPlugin").value(), `"`)); v {
			case "cgroup/v1", "disabled":
				off = append(off, "CgroupPlugin is "+v)
			}
			for _, name := range []string{"ConstrainDeviceMemory", "ConstrainDevices"} {
				s := slurmLookup(r, name)
				switch {
				case slurmBool(r.Setting(strings.ToLower(name))):
				case slurmIncludeHides(r, name):
					doubt = "an Include line of cgroup.conf can change " + name + ", and included files are not read"
				case !s.present && slurmCgroupUnknown(r, all, name):
					doubt = "the cgroup settings have no " + name
				default:
					off = append(off, name+" is not yes")
				}
			}
		case model.KindSlurmConfig:
			switch s := slurmLookup(r, "TaskPlugin"); {
			case !s.present:
				doubt = "scontrol show config has no TaskPlugin"
			case !csvHas(s.value(), "task/cgroup") && !csvHas(s.value(), "cgroup"):
				off = append(off, "TaskPlugin has no task/cgroup")
			}
		}
	}
	if len(off) > 0 {
		// One setting that is off is enough: there is no limit.
		doubt = ""
	} else if node, mig := slurmMIGNode(all); mig && doubt == "" {
		who := "GPU node " + node
		if node == "" {
			who = "a GPU node of gres.conf"
		}
		doubt = who + " gives MIG instances, whose device memory Slurm does not limit"
	}
	return off, doubt
}

// checkSlurmShardMemory (GPW-123) reports one finding for each node, so that an
// accepted one stays accepted when another node gets shards.
func checkSlurmShardMemory(_ model.Resource, all []model.Resource) []string {
	rel := slurmReleaseOf(all)
	if rel.before(slurmDeviceMemory) {
		return nil
	}
	off, _ := slurmShardLimit(all)
	entries := slurmGresEntries(all)
	var out []string
	for _, node := range slurmShardNodes(all) {
		why := off
		// Where nothing else is off, one device can still be left out.
		if len(why) == 0 && slurmDmemOff(entries, node) {
			why = []string{"gres.conf has DmemRegion=off for a GPU"}
		}
		if len(why) == 0 {
			continue
		}
		who := "GPU node " + node + " has"
		if node == "" {
			who = "gres.conf gives all GPU nodes"
		}
		out = append(out, fmt.Sprintf("%s shard GRES and Slurm does not ask for a GPU memory limit (%s), so one job can fill the memory that the others on the GPU need",
			who, strings.Join(why, ", ")))
	}
	return out
}

// slurmShardUnseen says what keeps GPW-123 from passing although nothing in
// the files is off. The scan stays complete.
func slurmShardUnseen(all []model.Resource) (out []string) {
	rel := slurmReleaseOf(all)
	if !rel.known || rel.before(slurmDeviceMemory) || len(slurmShardNodes(all)) == 0 {
		return nil
	}
	off, _ := slurmShardLimit(all)
	if len(off) > 0 {
		return nil // there is a finding
	}
	gres := false
	for _, r := range all {
		switch r.Kind() {
		case model.KindSlurmCgroup:
			switch v := strings.ToLower(strings.Trim(slurmLookup(r, "CgroupPlugin").value(), `"`)); {
			case slurmIncludeHides(r, "CgroupPlugin"):
				out = append(out, "an Include line of cgroup.conf can change CgroupPlugin, and included files are not read")
			case v == "" || v == "autodetect":
				out = append(out, "CgroupPlugin is autodetect (the default), so the files don't show whether the nodes run cgroup/v2, which the limit needs")
			}
		case model.KindSlurmGres:
			gres = true
			if included, _ := model.Map(r, "spec")[model.SlurmIncludeKey].(bool); included {
				out = append(out, "gres.conf has an Include line, and DmemRegion=off in the included file would take a GPU out of the limit")
			}
		}
	}
	if !gres {
		out = append(out, "gres.conf was not read, and DmemRegion=off in it would take a GPU out of the limit")
	}
	return out
}

// slurmNamespaces judges namespace.yaml: the findings, and what could not be
// judged.
func slurmNamespaces(cfg model.Resource, all []model.Resource) (out []string, doubt string) {
	s := slurmLookup(cfg, "NamespaceType", "JobContainerType")
	rel := slurmReleaseOf(all)
	if strings.TrimPrefix(strings.ToLower(s.value()), "namespace/") != "linux" || rel.before(slurmNamespaceYAML) {
		return nil, ""
	}
	i := slices.IndexFunc(all, func(r model.Resource) bool { return r.Kind() == model.KindSlurmNamespaceConf })
	if i < 0 {
		return nil, "NamespaceType is namespace/linux and namespace.yaml was not read: copy namespace.yaml from the directory of slurm.conf into the --slurm-dir folder"
	}
	if why := model.Str(all[i], "spec", "problem"); why != "" {
		return nil, "namespace.yaml was not used: " + why
	}
	spec := model.Map(all[i], "spec")
	own, _ := spec["nodes"].(map[string]any)
	var nodes []string
	listed, others := false, false
	for _, r := range all {
		if r.Kind() != model.KindSlurmNode {
			continue
		}
		listed = true
		if _, ok := own[r.Name()]; ok {
			nodes = append(nodes, r.Name())
		} else {
			others = true
		}
	}
	if !listed {
		for name := range own {
			nodes = append(nodes, name)
		}
		others = true
	}
	sort.Strings(nodes)
	judge := func(who string, verdict any) {
		v, _ := verdict.(map[string]any)
		why, _ := v["why"].(string)
		script, _ := v["script"].(bool)
		dirconfs, _ := v["dirconfs"].(bool)
		off, _ := v["off"].(bool)
		switch {
		case dirconfs && (!rel.known || rel.before(slurmDirConfs)):
			doubt = "namespace.yaml has dir_confs, which this Slurm release may not read"
		case why == "":
		case script && !off: // with the plugin off no script runs
			doubt = "namespace.yaml runs a script that may mount the directories itself"
		default:
			out = append(out, who+": "+why+" (namespace.yaml)")
		}
	}
	if others {
		judge("nodes without an entry of their own", spec["default"])
	}
	for _, name := range nodes {
		judge("node "+name, own[name])
	}
	return out, doubt
}

// checkSlurmNamespaceDirs (GPW-124): GPW-107 only reads that a plugin is set.
func checkSlurmNamespaceDirs(cfg model.Resource, all []model.Resource) []string {
	out, _ := slurmNamespaces(cfg, all)
	return out
}
