// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	_ "embed"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// PlatformSlurm is the platform of a scan made with --slurm or --slurm-dir.
const PlatformSlurm = "slurm"

//go:embed slurm.yaml
var slurmCatalogue []byte

// DefaultSlurm returns the Slurm rules built into the binary. They live in
// their own catalogue so Kubernetes scans, reports and rule counts do not
// change.
func DefaultSlurm() ([]Rule, error) { return Load(slurmCatalogue) }

// slurmNeeds lists the sources each Slurm check cannot work without. A source
// the collector could not read turns into a skipped rule, never into "fine".
var slurmNeeds = map[string][]string{
	"slurm-constrain-devices": {model.KindSlurmCgroup, model.KindSlurmNode},
	"slurm-proctrack":         {model.KindSlurmConfig},
	"slurm-task-cgroup":       {model.KindSlurmConfig},
	"slurm-oversubscribe":     {model.KindSlurmPartition, model.KindSlurmNode},
	"slurm-select-memory":     {model.KindSlurmConfig, model.KindSlurmPartition, model.KindSlurmNode},
	"slurm-no-epilog":         {model.KindSlurmConfig, model.KindSlurmPartition, model.KindSlurmNode},
	"slurm-accounting":        {model.KindSlurmConfig},
	"slurm-job-container":     {model.KindSlurmConfig},
	"slurm-prolog-contain":    {model.KindSlurmConfig},
	"slurm-private-data":      {model.KindSlurmConfig},
	"slurm-shared-gpu":        {model.KindSlurmConfig, model.KindSlurmNode},
	"slurm-constrain-cores":   {model.KindSlurmCgroup},
	"slurm-partition-access":  {model.KindSlurmPartition, model.KindSlurmNode},
	"slurm-tls":               {model.KindSlurmConfig},
	"slurm-shard-memory":      {model.KindSlurmConfig, model.KindSlurmNode, model.KindSlurmCgroup},
	"slurm-namespace-dirs":    {model.KindSlurmConfig},
}

func init() {
	checks["slurm-constrain-devices"] = checkSlurmConstrainDevices
	checks["slurm-proctrack"] = slurmConfigCheck(checkSlurmProctrack)
	checks["slurm-task-cgroup"] = slurmConfigCheck(checkSlurmTaskCgroup)
	checks["slurm-oversubscribe"] = checkSlurmOversubscribe
	checks["slurm-select-memory"] = slurmScopedCheck(checkSlurmSelectMemory)
	checks["slurm-no-epilog"] = slurmScopedCheck(checkSlurmNoEpilog)
	checks["slurm-accounting"] = slurmConfigCheck(checkSlurmAccounting)
	checks["slurm-job-container"] = slurmConfigCheck(checkSlurmJobContainer)
	checks["slurm-prolog-contain"] = slurmConfigCheck(checkSlurmPrologContain)
	checks["slurm-private-data"] = slurmConfigCheck(checkSlurmPrivateData)
	checks["slurm-shared-gpu"] = slurmConfigCheck(checkSlurmSharedGPU)
	checks["slurm-constrain-cores"] = checkSlurmConstrainCoresRAM
	checks["slurm-partition-access"] = checkSlurmPartitionAccess
	checks["slurm-tls"] = slurmScopedCheck(checkSlurmTLS)
	checks["slurm-shard-memory"] = slurmConfigCheck(checkSlurmShardMemory)
	checks["slurm-namespace-dirs"] = slurmConfigCheck(checkSlurmNamespaceDirs)
	for k, v := range slurmNeeds {
		checkNeeds[k] = v
	}
}

// slurmConfigCheck runs fn on the SlurmConfig resource only.
func slurmConfigCheck(fn func(cfg model.Resource, all []model.Resource) []string) checkFunc {
	return slurmScopedCheck(func(cfg model.Resource, all []model.Resource, _ *scope) []string { return fn(cfg, all) })
}

// slurmScopedCheck is slurmConfigCheck for a rule that needs the scope.
func slurmScopedCheck(fn checkFunc) checkFunc {
	return func(res model.Resource, all []model.Resource, sc *scope) []string {
		if res.Kind() != model.KindSlurmConfig {
			return nil
		}
		return fn(res, all, sc)
	}
}

// csvHas reports whether a comma separated Slurm value holds item, ignoring case.
func csvHas(value, item string) bool {
	for _, v := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(v), item) {
			return true
		}
	}
	return false
}

// slurmBool reads yes/no, true/false and 1/0 as Slurm does.
func slurmBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "true", "1":
		return true
	}
	return false
}

// hasGPUGres reports whether a Gres value such as gpu:a100:4(S:0-1) or
// gpu:2,shard:8 lists a GPU.
func hasGPUGres(gres string) bool {
	for _, g := range strings.Split(gres, ",") {
		g = strings.TrimPrefix(strings.TrimSpace(g), "gres/")
		name, _, _ := strings.Cut(g, ":")
		if strings.EqualFold(name, "gpu") {
			return true
		}
	}
	return false
}

// slurmGPUNodes returns the names of the nodes that have a GPU, from the
// nodes' Gres and from gres.conf entries. anyNode is true when gres.conf
// declares a GPU without naming nodes (a per node file), so GPUs exist but
// cannot be pinned to names.
func slurmGPUNodes(all []model.Resource) (nodes map[string]bool, anyNode bool) {
	nodes = map[string]bool{}
	for _, r := range all {
		switch r.Kind() {
		case model.KindSlurmNode:
			if hasGPUGres(r.Setting("gres")) {
				nodes[r.Name()] = true
			}
		case model.KindSlurmGres:
			entries, _ := model.Map(r, "spec")["entries"].([]any)
			for _, e := range entries {
				m, _ := e.(map[string]any)
				if name, _ := m["name"].(string); !strings.EqualFold(name, "gpu") {
					continue
				}
				list, _ := m["nodename"].(string)
				names, ok := model.ExpandHostlistChecked(list)
				// No NodeName, ALL, or a list we cannot read: GPUs exist but
				// cannot be pinned to names. Never read that as "no GPU".
				if list == "" || !ok || hostlistHasAll(list) {
					anyNode = true
				}
				for _, n := range names {
					nodes[n] = true
				}
			}
		}
	}
	return nodes, anyNode
}

// hostlistHasAll reports whether a host list has the ALL keyword as a piece.
func hostlistHasAll(list string) bool {
	for _, p := range strings.Split(list, ",") {
		if strings.EqualFold(strings.TrimSpace(p), "all") {
			return true
		}
	}
	return false
}

// gpuPartitions returns the partitions that contain at least one GPU node,
// sorted by name. It fails closed. Nodes=ALL (any case) means every collected
// node. A Nodes value with a piece that cannot be expanded leaves the
// question open, and the partition then counts as a GPU partition when the
// cluster has any GPU node at all; its name is in undetermined so messages
// can say the answer is an assumption. A gres.conf GPU entry without a
// usable NodeName makes every partition with nodes undetermined.
func gpuPartitions(all []model.Resource) (ps []model.Resource, undetermined map[string]bool) {
	gpu, unnamed := slurmGPUNodes(all)
	anyGPU := len(gpu) > 0 || unnamed
	undetermined = map[string]bool{}
	for _, r := range all {
		// A line that lost its header is only noted, see withGPUFacts.
		if r.Kind() != model.KindSlurmPartition || r.Setting("partitionname") == "" {
			continue
		}
		list := r.Setting("nodes")
		names, ok := model.ExpandHostlistChecked(list)
		found := false
		for _, n := range names {
			if gpu[n] {
				found = true
			}
		}
		switch {
		case found:
		case hostlistHasAll(list) && anyGPU:
			found = true
		case !ok && anyGPU, unnamed && list != "":
			// A piece we cannot read, or a gres.conf GPU entry that names no
			// node: GPUs may be here, so assume they are.
			found = true
			undetermined[r.Name()] = true
		}
		if found {
			ps = append(ps, r)
		}
	}
	sort.SliceStable(ps, func(i, j int) bool { return ps[i].Name() < ps[j].Name() })
	return ps, undetermined
}

func partitionNames(ps []model.Resource) string {
	names := make([]string, len(ps))
	for i, p := range ps {
		names[i] = p.Name()
	}
	return strings.Join(names, ", ")
}

func shown(v string) string {
	if v == "" {
		return "unset"
	}
	return v
}

func checkSlurmConstrainDevices(res model.Resource, all []model.Resource, _ *scope) []string {
	if res.Kind() != model.KindSlurmCgroup || slurmBool(res.Setting("constraindevices")) || slurmIncludeHides(res, "ConstrainDevices") ||
		slurmCgroupUnknown(res, all, "ConstrainDevices") {
		return nil
	}
	gpu, unnamed := slurmGPUNodes(all)
	if len(gpu) == 0 && !unnamed {
		return nil
	}
	return []string{fmt.Sprintf(
		"ConstrainDevices is %s in cgroup.conf (the default is no) and the cluster has GPUs, so a job can open every GPU on its node, not only the ones it was given",
		shown(res.Setting("constraindevices")))}
}

func checkSlurmProctrack(cfg model.Resource, all []model.Resource) []string {
	if v := cfg.Setting("proctracktype"); v != "proctrack/cgroup" && slurmGaps["slurm-proctrack"](all) == "" {
		return []string{fmt.Sprintf("ProctrackType is %s, so processes of a finished job can survive and keep running next to the next tenant's job", shown(v))}
	}
	return nil
}

func checkSlurmTaskCgroup(cfg model.Resource, all []model.Resource) []string {
	if v := cfg.Setting("taskplugin"); !csvHas(v, "task/cgroup") && slurmGaps["slurm-task-cgroup"](all) == "" {
		return []string{fmt.Sprintf("TaskPlugin is %s without task/cgroup, so the cgroup limits for cores, memory and devices are not applied to jobs", shown(v))}
	}
	return nil
}

// gpuPartitionNote says why a partition counts as a GPU partition.
func gpuPartitionNote(p model.Resource, undetermined map[string]bool) string {
	if undetermined[p.Name()] {
		return fmt.Sprintf("partition Nodes=%s could not be fully read and the cluster has GPU nodes, so it is treated as a GPU partition", p.Setting("nodes"))
	}
	return "partition has GPU nodes"
}

// checkSlurmOversubscribe (GPW-103). This follows the Slurm documentation and
// should be confirmed on the Soperator lab. With select/cons_tres, jobs of
// different users share a node by default, even with OverSubscribe=NO: NO only
// stops two jobs from sharing the same cores. YES and FORCE are also about
// cores, and GRES such as gpu are never oversubscribed. Keeping users apart on
// a node takes OverSubscribe=EXCLUSIVE or ExclusiveUser=YES on the partition
// (Exclusive=NODE, USER or TOPO from 26.05).
//
// The finding is high, except when GPU devices are still fenced per job
// (ConstrainDevices=yes in cgroup.conf and task/cgroup in TaskPlugin): then
// users share the host but not each other's GPUs, and it is medium. If either
// file was not read, the answer is unknown and the severity stays high.
func checkSlurmOversubscribe(res model.Resource, all []model.Resource, sc *scope) []string {
	if res.Kind() != model.KindSlurmPartition {
		return nil
	}
	if exclusive, known := slurmExclusivity(res, all); exclusive || !known {
		return nil
	}
	ps, undetermined := gpuPartitions(all)
	for _, p := range ps {
		if p.Name() == res.Name() {
			key, value := "ExclusiveUser", res.Setting("exclusiveuser")
			if v := res.Setting("exclusive"); v != "" {
				key, value = "Exclusive", v
			}
			msg := fmt.Sprintf(
				"%s, OverSubscribe is %s and %s is %s, so jobs of different users can run on the same node at the same time and share the host: memory bandwidth, /dev/shm if not contained, PCIe and NVLink peers",
				gpuPartitionNote(p, undetermined), shown(res.Setting("oversubscribe")), key, shown(value))
			if slurmBool(res.Setting("exclusivetopo")) {
				msg += ". ExclusiveTopo=YES does not change that: only the block topology plugin acts on it"
			}
			if slurmDevicesFenced(all) {
				msg += ". ConstrainDevices=yes and task/cgroup are in place, so each job only sees its own GPUs; this is medium instead of high"
				msg = sc.severity(msg, "medium")
			} else {
				msg += ". GPU devices are not confirmed to be fenced per job (see GPW-100 and GPW-102), so jobs may also reach each other's GPUs"
			}
			return []string{msg}
		}
	}
	return nil
}

// slurmDevicesFenced reports whether GPU device access is limited per job:
// ConstrainDevices=yes in cgroup.conf and task/cgroup in TaskPlugin. Both must
// have been read and say so.
func slurmDevicesFenced(all []model.Resource) bool {
	var cgroup, task bool
	for _, r := range all {
		switch r.Kind() {
		case model.KindSlurmCgroup:
			cgroup = cgroup || slurmBool(r.Setting("constraindevices"))
		case model.KindSlurmConfig:
			task = task || csvHas(r.Setting("taskplugin"), "task/cgroup")
		}
	}
	return cgroup && task
}

// checkSlurmPartitionAccess (GPW-112) is about who may submit: a GPU partition
// any account or group can use, which is not exclusive per user either. It
// says nothing about how users share a node: that is GPW-103.
func checkSlurmPartitionAccess(res model.Resource, all []model.Resource, _ *scope) []string {
	if res.Kind() != model.KindSlurmPartition {
		return nil
	}
	if exclusive, known := slurmExclusivity(res, all); exclusive || !known {
		return nil
	}
	if restricts(res.Setting("allowaccounts")) || restricts(res.Setting("allowgroups")) {
		return nil
	}
	ps, undetermined := gpuPartitions(all)
	for _, p := range ps {
		if p.Name() == res.Name() {
			return []string{fmt.Sprintf(
				"%s with AllowAccounts=%s and AllowGroups=%s, so any account can submit to it. Because the partition is also shared between users (GPW-103), anyone who gets an account can place a job on a node that runs other tenants' jobs; restrict who can submit",
				gpuPartitionNote(p, undetermined), shown(res.Setting("allowaccounts")), shown(res.Setting("allowgroups")))}
		}
	}
	return nil
}

// restricts reports whether an AllowAccounts or AllowGroups value limits who
// can use a partition. Unset and ALL mean everyone.
func restricts(v string) bool {
	return v != "" && !strings.EqualFold(v, "all")
}

func checkSlurmSelectMemory(cfg model.Resource, all []model.Resource, sc *scope) []string {
	ps, _ := gpuPartitions(all)
	if len(ps) == 0 || slurmGaps["slurm-select-memory"](all) != "" {
		return nil
	}
	v := cfg.Setting("selecttypeparameters")
	for _, p := range strings.Split(v, ",") {
		p = strings.ToUpper(strings.TrimSpace(p))
		if strings.HasPrefix(p, "CR_") && strings.Contains(p, "MEMORY") {
			return nil
		}
	}
	return []string{sc.key(fmt.Sprintf(
		"SelectTypeParameters is %s without a CR_*_MEMORY option, so memory is not a consumable resource on the GPU partitions (%s) and one job can use the host memory of its neighbors",
		shown(v), partitionNames(ps)), "SelectTypeParameters is "+shown(v))}
}

func checkSlurmNoEpilog(cfg model.Resource, all []model.Resource, sc *scope) []string {
	ps, _ := gpuPartitions(all)
	// Since 24.05 it is a list, printed as Epilog[0], Epilog[1] and so on.
	if len(ps) == 0 || len(slurmLookup(cfg, "Epilog").values) > 0 || slurmGaps["slurm-no-epilog"](all) != "" {
		return nil
	}
	return []string{sc.key(fmt.Sprintf(
		"no Epilog is set and there are GPU partitions (%s), so nothing cleans up GPU state, temp files or stray processes between jobs of different users",
		partitionNames(ps)), "no Epilog")}
}

func checkSlurmAccounting(cfg model.Resource, all []model.Resource) []string {
	v := cfg.Setting("accountingstorageenforce")
	if csvHas(v, "limits") || csvHas(v, "all") || slurmGaps["slurm-accounting"](all) != "" {
		return nil
	}
	return []string{fmt.Sprintf(
		"AccountingStorageEnforce is %s without limits (or all), so associations, QOS and GPU (TRES) limits are not enforced between tenants",
		shown(v))}
}

// jobContainerNoIsolation lists plugins that do not isolate /tmp, and
// jobContainerIsolation those that give a job a private /tmp and /dev/shm.
// Confirm on the lab Slurm version.
var (
	jobContainerNoIsolation = []string{"", "(null)", "none", "cncu"}
	jobContainerIsolation   = []string{"tmpfs", "linux"}
)

// jobContainerIsolates reports whether a NamespaceType or JobContainerType
// value names a plugin that isolates, and whether the plugin is one the rules
// know. Slurm prints the value as written, so namespace/tmpfs,
// job_container/tmpfs and tmpfs are the same plugin, and 25.11 added
// namespace/linux.
func jobContainerIsolates(value string) (isolates, known bool) {
	known = true
	for _, v := range strings.Split(strings.ToLower(value), ",") {
		v = strings.TrimSpace(v)
		name, long := strings.CutPrefix(v, "namespace/")
		if !long {
			name = strings.TrimPrefix(v, "job_container/")
		}
		if slices.Contains(jobContainerIsolation, name) {
			return true, true
		}
		known = known && slices.Contains(jobContainerNoIsolation, name)
	}
	return false, known
}

func checkSlurmJobContainer(cfg model.Resource, _ []model.Resource) []string {
	// 25.11 renamed JobContainerType to NamespaceType.
	s := slurmLookup(cfg, "NamespaceType", "JobContainerType")
	if isolates, known := jobContainerIsolates(s.value()); s.present && known && !isolates {
		return []string{fmt.Sprintf("%s is %s, so jobs share the node's /tmp and /dev/shm and can read each other's files", s.name, shown(s.value()))}
	}
	return nil
}

// checkSlurmPrivateData (GPW-109): without jobs, usage and users in
// PrivateData, any user can list other users' jobs, usage and accounts.
func checkSlurmPrivateData(cfg model.Resource, all []model.Resource) []string {
	if slurmGaps["slurm-private-data"](all) != "" {
		return nil
	}
	v := cfg.Setting("privatedata")
	if strings.EqualFold(v, "none") {
		v = ""
	}
	if csvHas(v, "all") {
		return nil
	}
	var missing []string
	for _, k := range []string{"jobs", "usage", "users"} {
		if !csvHas(v, k) {
			missing = append(missing, k)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return []string{fmt.Sprintf(
		"PrivateData is %s without %s, so users can see other tenants' job names and commands, usage and user accounts with squeue, sacct and sshare",
		shown(v), strings.Join(missing, ", "))}
}

// gresNames returns the lowercase names in a Gres value such as
// gpu:a100:4(S:0-1),shard:32.
func gresNames(gres string) map[string]bool {
	out := map[string]bool{}
	for _, g := range strings.Split(gres, ",") {
		g = strings.TrimPrefix(strings.TrimSpace(g), "gres/")
		name, _, _ := strings.Cut(g, ":")
		out[strings.ToLower(name)] = true
	}
	return out
}

// slurmSharingNodes says which nodes have shard or mps GRES. The name ""
// stands for every GPU node.
func slurmSharingNodes(all []model.Resource) map[string]map[string]bool {
	shared := map[string]map[string]bool{} // by node, which kinds
	note := func(node, kind string) {
		if shared[node] == nil {
			shared[node] = map[string]bool{}
		}
		shared[node][kind] = true
	}
	const everyNode = "" // sorts first
	for _, r := range all {
		switch r.Kind() {
		case model.KindSlurmNode:
			g := gresNames(r.Setting("gres"))
			for _, k := range []string{"shard", "mps"} {
				if g[k] {
					note(r.Name(), k)
				}
			}
		case model.KindSlurmGres:
			entries, _ := model.Map(r, "spec")["entries"].([]any)
			for _, e := range entries {
				m, _ := e.(map[string]any)
				name, _ := m["name"].(string)
				name = strings.ToLower(name)
				if name != "shard" && name != "mps" {
					continue
				}
				list, _ := m["nodename"].(string)
				names, ok := model.ExpandHostlistChecked(list)
				if list == "" || !ok || hostlistHasAll(list) {
					note(everyNode, name)
				}
				for _, n := range names {
					note(n, name)
				}
			}
		}
	}
	return shared
}

// checkSlurmSharedGPU (GPW-110): shard and mps let several jobs, possibly of
// different tenants, use one physical GPU. There is one finding for each node,
// so one that was accepted stays accepted when another node starts sharing.
func checkSlurmSharedGPU(_ model.Resource, all []model.Resource) []string {
	gpu, unnamed := slurmGPUNodes(all)
	if len(gpu) == 0 && !unnamed {
		return nil
	}
	shared := slurmSharingNodes(all)
	const everyNode = ""
	nodes := make([]string, 0, len(shared))
	for n := range shared {
		nodes = append(nodes, n)
	}
	sort.Strings(nodes)
	var out []string
	for _, n := range nodes {
		who := sharedNode + n + sharedVerb
		if n == everyNode {
			who = "gres.conf gives all GPU nodes "
		}
		ks := make([]string, 0, 2)
		for _, k := range []string{"shard", "mps"} {
			if shared[n][k] {
				ks = append(ks, k)
			}
		}
		out = append(out, fmt.Sprintf(
			"%s%s GRES, so several jobs can run on one physical GPU with no memory or fault isolation between them",
			who, strings.Join(ks, " and ")))
	}
	return out
}

const (
	sharedNode = "GPU node "
	sharedVerb = " exposes "
)

// groupFrom is how many findings that differ in the node only make one line.
const groupFrom = 6

// GroupNodes joins the findings of GPW-110 that differ in the node only, when
// there are many. It is for output that people read: a cluster that shares every
// GPU has one for each node. message reads the rule id and the message of a
// finding, and with returns it with another message, which names at most
// maxNames nodes. Zero means all.
func GroupNodes[F any](findings []F, maxNames int, message func(F) (ruleID, msg string), with func(F, string) F) []F {
	split := func(f F) (node, rest string) {
		id, msg := message(f)
		if after, ok := strings.CutPrefix(msg, sharedNode); ok && id == "GPW-110" {
			node, rest, _ = strings.Cut(after, sharedVerb)
		}
		return node, rest
	}
	nodes := map[string][]string{} // by the rest of the message
	for _, f := range findings {
		if node, rest := split(f); rest != "" {
			nodes[rest] = append(nodes[rest], node)
		}
	}
	out := make([]F, 0, len(findings))
	done := map[string]bool{}
	for _, f := range findings {
		_, rest := split(f)
		names := nodes[rest]
		if len(names) < groupFrom {
			out = append(out, f)
			continue
		}
		if done[rest] {
			continue
		}
		done[rest] = true
		more := ""
		if n := len(names) - maxNames; maxNames > 0 && n > 0 {
			names, more = names[:maxNames], fmt.Sprintf(" and %d more", n)
		}
		out = append(out, with(f, fmt.Sprintf("%d GPU nodes expose %s: %s%s", len(nodes[rest]), rest, strings.Join(names, ", "), more)))
	}
	return out
}

// checkSlurmConstrainCoresRAM (GPW-111): without ConstrainRAMSpace and
// ConstrainCores a job can use cores and memory beyond its allocation.
func checkSlurmConstrainCoresRAM(res model.Resource, all []model.Resource, _ *scope) []string {
	if res.Kind() != model.KindSlurmCgroup {
		return nil
	}
	var bad []string
	for _, k := range []struct{ key, name string }{{"constrainramspace", "ConstrainRAMSpace"}, {"constraincores", "ConstrainCores"}} {
		if !slurmBool(res.Setting(k.key)) && !slurmCgroupUnknown(res, all, k.name) {
			bad = append(bad, fmt.Sprintf("%s is %s", k.name, shown(res.Setting(k.key))))
		}
	}
	if len(bad) == 0 {
		return nil
	}
	return []string{strings.Join(bad, " and ") + " in cgroup.conf (the default is no), so a job can use cores and memory it was not allocated, and starve or crash its neighbors on the node"}
}

func checkSlurmPrologContain(cfg model.Resource, all []model.Resource) []string {
	v := cfg.Setting("prologflags")
	if csvHas(v, "contain") || csvHas(v, "x11") || slurmGaps["slurm-prolog-contain"](all) != "" { // X11 implies Contain
		return nil
	}
	return []string{fmt.Sprintf(
		"PrologFlags is %s without Contain, so a user who logs in to an allocated node (pam_slurm_adopt) is not placed in the job's cgroup and container",
		shown(v))}
}
