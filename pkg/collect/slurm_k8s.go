// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// Slurm on Kubernetes. The custom resources of two operators name a cluster,
// and its slurm.conf, cgroup.conf and gres.conf are in ConfigMaps. Secrets are
// never read, so a configuration that is kept in one is not judged.
//
//   - Slinky slurm-operator 1.3.1: a Controller, the ConfigMap
//     <name>-config that the operator writes, the ConfigMaps of
//     spec.configFileRefs, and the NodeSets of the Controller.
//     https://github.com/SlinkyProject/slurm-operator/tree/v1.3.1
//   - Soperator 5.0.0: a SlurmCluster and the ConfigMap <name>-slurm-configs.
//     https://github.com/nebius/soperator/tree/5.0.0
const (
	slinkyGroup    = "slinky.slurm.net"
	soperatorGroup = "slurm.nebius.ai"
	slurmEtcDir    = "/etc/slurm"
	slinkyEtc      = "slurm-etc" // the operator's volume for /etc/slurm
	// maxSlurmIncludes bounds the include lines followed for one cluster.
	maxSlurmIncludes = 32
)

func init() {
	namespacedKinds = append(namespacedKinds,
		kindSpec{arg: "controllers." + slinkyGroup, kind: "Controller", optionalAPI: true},
		kindSpec{arg: "nodesets." + slinkyGroup, kind: "NodeSet", optionalAPI: true},
		kindSpec{arg: "slurmclusters." + soperatorGroup, kind: "SlurmCluster", optionalAPI: true},
	)
}

// slurmFile reports whether a ConfigMap key is a Slurm file worth keeping.
// slurmdbd.conf holds the database password and is never needed.
func slurmFile(key string) bool {
	return key != "slurmdbd.conf" && (strings.HasSuffix(key, ".conf") || strings.HasSuffix(key, ".conf.noedit"))
}

// slurmConfigMap says whether a ConfigMap holds one of the files the Slurm
// rules read.
func slurmConfigMap(r model.Resource) bool {
	data := model.Map(r, "data")
	for _, k := range []string{"slurm.conf", "cgroup.conf", "gres.conf"} {
		if _, ok := data[k]; ok {
			return true
		}
	}
	return false
}

func slurmData(r model.Resource) map[string]any {
	out := map[string]any{}
	for k, v := range model.Map(r, "data") {
		if slurmFile(k) {
			out[k] = v
		}
	}
	return out
}

func ofGroup(r model.Resource, group, kind string) bool {
	return r.Kind() == kind && strings.HasPrefix(r.APIVersion(), group+"/")
}

// SlurmClusters reads the Slurm clusters that run in Kubernetes. Only the
// custom resources of an operator make one: no name or label does.
func SlurmClusters(resources []model.Resource) []model.SlurmCluster {
	maps := map[[2]string]model.Resource{}
	for _, r := range resources {
		if r.Kind() == "ConfigMap" && r.APIVersion() == "v1" {
			maps[[2]string{r.Namespace(), r.Name()}] = r
		}
	}
	var out []model.SlurmCluster
	for _, r := range resources {
		switch {
		case ofGroup(r, slinkyGroup, "Controller"):
			out = append(out, slinkyCluster(r, resources, maps))
		case ofGroup(r, soperatorGroup, "SlurmCluster"):
			c := model.SlurmCluster{Object: r}
			name := r.Name() + "-slurm-configs"
			if cm, ok := maps[[2]string{r.Namespace(), name}]; ok {
				readSlurmFiles(&c, textFiles(cm), nil)
			} else {
				c.Unjudged = noConfigMap(name)
			}
			out = append(out, c)
		}
	}
	return out
}

func noConfigMap(name string) string {
	return "there is no ConfigMap " + name + ": it may not be written yet, or the configuration is in a Secret, which is never read"
}

func textFiles(cm model.Resource) map[string]string {
	out := map[string]string{}
	for k, v := range model.Map(cm, "data") {
		if s, ok := v.(string); ok && slurmFile(k) {
			out[k] = s
		}
	}
	return out
}

func slinkyCluster(r model.Resource, resources []model.Resource, maps map[[2]string]model.Resource) model.SlurmCluster {
	c := model.SlurmCluster{Object: r}
	spec := model.Map(r, "spec")
	if model.Bool(spec, "external") {
		c.Unjudged = "the controller runs outside Kubernetes, so its slurm.conf is not in the cluster"
		return c
	}
	if why := slinkyOverride(spec); why != "" {
		c.Unjudged = why
		return c
	}
	var nodeSets []model.Resource
	for _, n := range resources {
		if ofGroup(n, slinkyGroup, "NodeSet") && n.Namespace() == r.Namespace() &&
			model.Str(n, "spec", "controllerRef", "name") == r.Name() {
			nodeSets = append(nodeSets, n)
		}
	}
	name := r.Name() + "-config"
	cm, ok := maps[[2]string{r.Namespace(), name}]
	if !ok {
		c.Unjudged = noConfigMap(name)
		return c
	}
	files := textFiles(cm)
	var lost []string
	for _, ref := range model.Slice(spec, "configFileRefs") {
		extra, ok := maps[[2]string{r.Namespace(), model.Str(ref, "name")}]
		if !ok {
			lost = append(lost, model.Str(ref, "name"))
			continue
		}
		for k, v := range textFiles(extra) {
			if k != "slurm.conf" { // the operator refuses it there
				files[k] = v
			}
		}
	}
	readSlurmFiles(&c, files, nodeSets)
	if len(lost) > 0 && c.NoCgroup != "" {
		c.NoCgroup = "a ConfigMap of configFileRefs that may hold cgroup.conf was not read: " + strings.Join(lost, ", ")
	}
	return c
}

// slinkyOverride says why the files the controller reads are not the ones the
// operator wrote: the pod template can replace them.
func slinkyOverride(spec map[string]any) string {
	const replaced = "the Controller's pod template replaces what is in " + slurmEtcDir
	for _, v := range model.Slice(spec, "template", "spec", "volumes") {
		if model.Str(v, "name") == slinkyEtc {
			return replaced
		}
	}
	pod := model.Map(spec, "template", "spec")
	containers := append(model.Containers(pod), model.Map(spec, "slurmctld"))
	for _, ct := range containers {
		for _, m := range model.Slice(ct, "volumeMounts") {
			p := path.Clean(model.Str(m, "mountPath"))
			if p == "/etc" || p == slurmEtcDir || strings.HasPrefix(p, slurmEtcDir+"/") {
				return replaced
			}
		}
		other := slices.ContainsFunc(model.Strings(ct, "args"), func(a string) bool { return strings.HasPrefix(a, "-f") })
		for _, e := range model.Slice(ct, "env") {
			other = other || model.Str(e, "name") == "SLURM_CONF"
		}
		if other {
			return "slurmctld is told to read another file than " + slurmEtcDir + "/slurm.conf"
		}
	}
	return ""
}

var includeLine = regexp.MustCompile(`(?i)^\s*include\s+(\S+)`)

// expandSlurm puts the included files in place. Only files of the same
// ConfigMaps, in the same directory, can be followed.
func expandSlurm(name string, files map[string]string, seen *int) (string, error) {
	var b strings.Builder
	for _, line := range strings.Split(files[name], "\n") {
		m := includeLine.FindStringSubmatch(line)
		if m == nil {
			b.WriteString(line + "\n")
			continue
		}
		inc := m[1]
		if path.IsAbs(inc) && path.Dir(inc) == slurmEtcDir {
			inc = path.Base(inc)
		}
		*seen++
		if _, ok := files[inc]; !ok || *seen > maxSlurmIncludes {
			return "", fmt.Errorf("an include line in %s cannot be followed in the ConfigMaps", name)
		}
		text, err := expandSlurm(inc, files, seen)
		if err != nil {
			return "", err
		}
		b.WriteString(text)
	}
	return b.String(), nil
}

// slurmRecordKeys start the lines of slurm.conf that describe a node or a
// partition, whose keys are not settings of the cluster.
var slurmRecordKeys = []string{"nodename=", "partitionname=", "nodeset=", "downnodes=", "frontendname="}

// slurmUnset is what `scontrol show config` prints for a setting that
// slurm.conf does not have, for the ones the rules read and whose default does
// not depend on the build. ProctrackType does, so it has none here.
// https://slurm.schedmd.com/slurm.conf.html
var slurmUnset = map[string]string{
	"accountingstorageenforce": "none",
	"metricstype":              "(null)",
	"metricsauthusers":         "(null)",
	"metricsparameters":        "(null)",
	"privatedata":              "none",
	"prologflags":              "(null)",
	"taskplugin":               "(null)",
	"tlstype":                  "tls/none",
}

// readSlurmFiles turns the files of one cluster into what the Slurm rules read.
func readSlurmFiles(c *model.SlurmCluster, files map[string]string, nodeSets []model.Resource) {
	seen := 0
	text, err := expandSlurm("slurm.conf", files, &seen)
	if err != nil {
		c.Unjudged = err.Error()
		return
	}
	var global []string
	var nodes []model.Resource
	gpu := func(name, gres string) {
		nodes = append(nodes, model.NewSlurm(model.KindSlurmNode, name, map[string]any{"gres": gres}))
		for _, g := range strings.Split(gres, ",") {
			n, _, _ := strings.Cut(g, ":")
			c.GPU = c.GPU || strings.EqualFold(strings.TrimSpace(n), "gpu")
		}
	}
	for _, line := range slurmLogicalLines(text) {
		low := strings.ToLower(strings.TrimSpace(line))
		if !slices.ContainsFunc(slurmRecordKeys, func(k string) bool { return strings.HasPrefix(low, k) }) {
			global = append(global, line)
		} else if rec := ParseSlurmPairs(line); rec["gres"] != "" {
			gpu(rec["nodename"], rec["gres"])
		}
	}
	conf := ParseSlurmConf(strings.Join(global, "\n"))
	if len(conf) == 0 {
		c.Unjudged = "the ConfigMap has no slurm.conf, or one with no settings"
		return
	}
	for k, v := range slurmUnset {
		if _, ok := conf[k]; !ok {
			conf[k] = v
		}
	}
	if conf["jobcontainertype"] == "" && conf["namespacetype"] == "" {
		conf["namespacetype"] = "(null)"
	}
	c.Config = []model.Resource{model.NewSlurm(model.KindSlurmConfig, "slurm", asAny(conf))}
	if data, ok := files["cgroup.conf"]; ok {
		spec := asAny(ParseSlurmConf(data))
		spec["source"] = SlurmFileCgroup
		c.Config = append(c.Config, model.NewSlurm(model.KindSlurmCgroup, SlurmFileCgroup, spec))
	} else {
		c.NoCgroup = "no cgroup.conf is in the ConfigMaps"
	}
	var entries []any
	for _, line := range slurmLogicalLines(files["gres.conf"]) {
		rec := ParseSlurmPairs(line)
		if len(rec) == 0 {
			continue
		}
		entries = append(entries, asAny(rec))
		c.GPU = c.GPU || strings.EqualFold(rec["name"], "gpu")
		if v := strings.ToLower(rec["autodetect"]); v != "" && v != "off" {
			gpu("(gres.conf AutoDetect)", "gpu")
		}
	}
	if entries != nil {
		c.Config = append(c.Config, model.NewSlurm(model.KindSlurmGres, SlurmFileGres, map[string]any{"entries": entries}))
	}
	for _, n := range nodeSets {
		if gres := ParseSlurmConf(model.Str(n, "spec", "extraConf"))["gres"]; gres != "" {
			gpu(n.Name(), gres)
		}
		containers := append(model.Containers(model.Map(n, "spec", "template", "spec")), model.Map(n, "spec", "slurmd"))
		for _, ct := range containers {
			if len(model.ContainerGPUResources(ct, nil)) > 0 {
				gpu(n.Name(), "gpu")
				break
			}
		}
	}
	c.Config = append(c.Config, nodes...)
}
