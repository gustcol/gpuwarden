// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// The Slurm rules on a cluster that an operator runs in Kubernetes. They read
// its ConfigMaps (see collect.SlurmClusters), so they can judge what those say
// and nothing that only scontrol shows.

const clusterCheck = "cluster/"

// clusterNotShown are the Slurm checks that a ConfigMap cannot answer.
var clusterNotShown = map[string]string{
	"slurm-oversubscribe":      "partitions and their dynamic nodes are only shown by scontrol",
	"slurm-select-memory":      "partitions and their dynamic nodes are only shown by scontrol",
	"slurm-no-epilog":          "partitions and their dynamic nodes are only shown by scontrol",
	"slurm-partition-access":   "partitions and their dynamic nodes are only shown by scontrol",
	"slurm-vulnerable-version": "the Slurm release is only shown by scontrol",
	"slurm-namespace-dirs":     "namespace.yaml is not read from ConfigMaps",
	"slurm-shard-memory":       "the Slurm release, which decides whether the limit exists, is only shown by scontrol",
}

// clusterGPURules apply only where there are GPUs.
var clusterGPURules = []string{"slurm-constrain-devices", "slurm-oversubscribe", "slurm-select-memory",
	"slurm-no-epilog", "slurm-partition-access", "slurm-shared-gpu", "slurm-shard-memory"}

// The names come from slurmNeeds, not from the catalogue: the checks that
// other files register are not all there yet when this runs.
func init() {
	names := []string{"slurm-open-metrics", "slurm-vulnerable-version"}
	for name := range slurmNeeds {
		names = append(names, name)
	}
	for _, name := range names {
		check := clusterCheck + name
		checks[check] = slurmClusterCheck(name)
		checkNeeds[check] = []string{"ConfigMap"}
		checkPartial[check] = []string{"Controller", "SlurmCluster"}
		// The NodeSets only say where the GPUs are.
		if slices.Contains(clusterGPURules, name) {
			checkPartial[check] = append(checkPartial[check], "NodeSet")
		}
	}
}

// slurmClusterCheck runs a Slurm check on the configuration of the cluster
// that res is the custom resource of.
func slurmClusterCheck(name string) checkFunc {
	return func(res model.Resource, _ []model.Resource, sc *scope) []string {
		if clusterNotShown[name] != "" {
			return nil
		}
		var out []string
		for _, c := range sc.clusters {
			o := c.Object
			if c.Unjudged != "" || o.Kind() != res.Kind() || o.APIVersion() != res.APIVersion() ||
				o.Namespace() != res.Namespace() || o.Name() != res.Name() {
				continue
			}
			// Without a GPU in the configuration the rules that need one find
			// none, and ClusterSlurmNotes says so.
			for _, part := range c.Config {
				out = append(out, checks[name](part, c.Config, sc)...)
			}
			break
		}
		return out
	}
}

// holdsSlurm reports whether a Slurm cluster is in the namespace.
func (o Options) holdsSlurm(ns string) bool {
	return slices.ContainsFunc(o.SlurmClusters, func(c model.SlurmCluster) bool { return c.Object.Namespace() == ns })
}

// SlurmNamespacesWithoutCluster lists the declared Slurm namespaces that hold
// no Slurm cluster, so declaring them changes nothing.
func (o Options) SlurmNamespacesWithoutCluster() []string {
	var out []string
	for _, ns := range o.SlurmNamespaces {
		if !o.holdsSlurm(ns) {
			out = append(out, ns)
		}
	}
	return out
}

// quietedBySlurm returns the findings that only a declared Slurm namespace
// keeps out of findings.
func quietedBySlurm(ctx context.Context, rs []Rule, resources []model.Resource, o Options, findings []Finding) ([]Finding, error) {
	if len(o.SlurmNamespaces) == len(o.SlurmNamespacesWithoutCluster()) {
		return nil, nil
	}
	without := o
	without.SlurmNamespaces = nil
	all, err := evaluate(ctx, rs, resources, without)
	if err != nil {
		return nil, err
	}
	key := func(f Finding) string {
		// The message may change with the declaration while the finding stays.
		about := f.Message
		if f.Key != "" {
			about = f.Key
		}
		return strings.Join([]string{f.RuleID, f.Kind, f.Namespace, f.Name, about}, "\x00")
	}
	have := map[string]bool{}
	for _, f := range findings {
		have[key(f)] = true
	}
	var out []Finding
	for _, f := range all {
		if !have[key(f)] && (len(o.Namespaces) == 0 || inNamespaces(f, o.Namespaces)) {
			out = append(out, f)
		}
	}
	return out, nil
}

// WithSlurmClusters adds the Slurm rules to a Kubernetes catalogue when the
// input has a Slurm cluster, or when the clusters could not be listed. Without
// one the catalogue, and with it the rule count, stays as it was.
func WithSlurmClusters(rs []Rule, o Options) ([]Rule, error) {
	refused := slices.ContainsFunc([]string{"Controller", "SlurmCluster", "NodeSet", "Accounting", "RestApi"},
		func(kind string) bool { return o.NotCollected[kind] })
	if len(o.SlurmClusters) == 0 && !refused {
		return rs, nil
	}
	slurm, err := DefaultSlurm()
	if err != nil {
		return nil, err
	}
	keys, err := DefaultSlurmKeys()
	if err != nil {
		return nil, err
	}
	rs = append(slices.Clone(rs), keys...)
	for _, r := range slurm {
		// Files on the nodes, which nothing in a cluster shows.
		if _, ok := containerFiles[r.Check]; ok || sshChecks[r.Check] != nil {
			continue
		}
		r.Check, r.Platforms = clusterCheck+r.Check, []string{PlatformKubernetes, PlatformOpenShift}
		rs = append(rs, r)
	}
	return rs, nil
}

// ClusterSlurmNotes says which Slurm rules could not judge a cluster, and why.
// What a ConfigMap cannot show does not make the scan incomplete: nothing the
// scanner is allowed to read would. A kind that could not be read does, see
// checkPartial.
func ClusterSlurmNotes(rs []Rule, resources []model.Resource, o Options) []Skip {
	gpuNodes, nodes := false, false
	for _, r := range resources {
		if r.Kind() == "Node" {
			nodes = true
			gpuNodes = gpuNodes || isGPUNode(r, nil)
		}
	}
	// DRA devices do not show on a node, and any of them may be a GPU.
	mayHaveGPU := gpuNodes || !nodes || o.NotCollected["Node"] || o.NotCollected["ResourceSlice"] ||
		slices.ContainsFunc(resources, func(r model.Resource) bool { return r.Kind() == "ResourceSlice" })

	var out []Skip
	for _, r := range rs {
		name, ok := strings.CutPrefix(r.Check, clusterCheck)
		if !ok {
			continue
		}
		if s, skipped := o.skip(r); skipped && !s.Partial {
			continue
		}
		for _, c := range o.SlurmClusters {
			obj := c.Object
			note := func(reason, said string) {
				out = append(out, Skip{RuleID: r.ID, Reason: reason, Partial: true,
					Detail: "Slurm cluster " + obj.Namespace() + "/" + obj.Name() + said})
			}
			// Whatever else is said, so that the scan is not called complete.
			if c.Contradiction != "" {
				note(SkipSetting, " not judged in full: the input contradicts itself, "+c.Contradiction)
			}
			why, reason := "", SkipNotJudged
			gpuRule := slices.Contains(clusterGPURules, name)
			switch {
			case c.Unjudged != "":
				why = c.Unjudged
			case gpuRule && !c.GPU && !c.ClaimsDevices && c.NoGres == "" && c.NoConf == "" && !mayHaveGPU:
				continue // no GPU anywhere: the rule does not apply
			case name == "slurm-namespace-dirs" && !linuxNamespaces(c.Config):
				continue // the other plugins do not read namespace.yaml
			case clusterNotShown[name] != "":
				why = clusterNotShown[name]
			case c.NoConf != "" && name != "slurm-constrain-devices" && name != "slurm-constrain-cores":
				why = c.NoConf
			case c.NoConf != "" && gpuRule && !c.GPU:
				why = c.NoConf
			case c.NoGres != "" && (name == "slurm-shared-gpu" || gpuRule && !c.GPU):
				why = c.NoGres + " (gres.conf)"
			case gpuRule && !c.GPU:
				why = "neither slurm.conf, gres.conf nor a NodeSet names a GPU, and the workers may still see one"
			case c.NoCgroup != "" && (name == "slurm-constrain-devices" || name == "slurm-constrain-cores"):
				why = c.NoCgroup
			case name == "slurm-proctrack" && !hasSetting(c.Config, "proctracktype"):
				why = "slurm.conf does not set ProctrackType, and its default depends on how Slurm was built"
			default:
				if gap := slurmGaps[name]; gap != nil {
					why, reason = gap(c.Config), SkipSetting
				}
			}
			if why != "" {
				note(reason, " not judged: "+why)
			}
			if c.Unjudged == "" {
				for _, doubt := range c.Doubts {
					note(SkipNotJudged, " not judged in part: "+doubt)
				}
			}
		}
	}
	return out
}

func linuxNamespaces(config []model.Resource) bool {
	return slices.ContainsFunc(config, func(r model.Resource) bool {
		v := slurmLookup(r, "NamespaceType", "JobContainerType").value()
		return r.Kind() == model.KindSlurmConfig && strings.TrimPrefix(strings.ToLower(v), "namespace/") == "linux"
	})
}

func hasSetting(config []model.Resource, key string) bool {
	return slices.ContainsFunc(config, func(r model.Resource) bool {
		_, ok := model.Map(r, "spec")[key]
		return r.Kind() == model.KindSlurmConfig && ok
	})
}
