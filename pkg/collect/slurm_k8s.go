// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"errors"
	"fmt"
	"maps"
	"path"
	"reflect"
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

// The custom resources are read before the ConfigMaps, which are kept by the
// names these give (see slurmRefs).
func init() {
	at := slices.IndexFunc(namespacedKinds, func(k kindSpec) bool { return k.kind == "ConfigMap" })
	namespacedKinds = slices.Insert(namespacedKinds, at,
		kindSpec{arg: "controllers." + slinkyGroup, kind: "Controller", optionalAPI: true},
		kindSpec{arg: "nodesets." + slinkyGroup, kind: "NodeSet", optionalAPI: true},
		// GPW-078 and 080 read where slurmdbd and slurmrestd run.
		kindSpec{arg: "accountings." + slinkyGroup, kind: "Accounting", optionalAPI: true},
		kindSpec{arg: "restapis." + slinkyGroup, kind: "RestApi", optionalAPI: true},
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

// slurmData keeps the Slurm files of a ConfigMap. A file in binaryData is
// projected too, so its name is kept to say it was not read.
func slurmData(r model.Resource) (data, binary map[string]any) {
	data, binary = map[string]any{}, map[string]any{}
	for k, v := range model.Map(r, "data") {
		if slurmFile(k) {
			data[k] = v
		}
	}
	for k := range model.Map(r, "binaryData") {
		if slurmFile(k) {
			binary[k] = ""
		}
	}
	return data, binary
}

func ofGroup(r model.Resource, group, kind string) bool {
	return r.Kind() == kind && strings.HasPrefix(r.APIVersion(), group+"/")
}

// scriptRefs are the fields of a Controller whose ConfigMaps the operator
// projects into /etc/slurm next to those of configFileRefs.
var scriptRefs = []string{"prologScriptRefs", "epilogScriptRefs", "prologSlurmctldScriptRefs", "epilogSlurmctldScriptRefs"}

// projected lists the ConfigMaps of a Controller in the order they are
// projected: the operator sorts them by name, and the last file wins.
func projected(spec map[string]any) []string {
	var names []string
	for _, field := range append([]string{"configFileRefs"}, scriptRefs...) {
		for _, ref := range model.Slice(spec, field) {
			names = append(names, model.Str(ref, "name"))
		}
	}
	slices.Sort(names)
	return names
}

// slurmRefs are the ConfigMaps the custom resources name, as namespace/name.
// They are kept even without a Slurm file, so that one which holds none is not
// taken for one that was not read.
func slurmRefs(resources []model.Resource) map[string]bool {
	out := map[string]bool{}
	for _, r := range resources {
		switch {
		case ofGroup(r, slinkyGroup, "Controller"):
			for _, name := range append(projected(model.Map(r, "spec")), r.Name()+"-config") {
				out[r.Namespace()+"/"+name] = true
			}
		case ofGroup(r, soperatorGroup, "SlurmCluster"):
			out[r.Namespace()+"/"+r.Name()+"-slurm-configs"] = true
		}
	}
	return out
}

// definitions holds the objects of the input by identity. Two that differ under
// one identity leave it open which one the cluster has.
type definitions struct {
	versions map[string][]model.Resource
	ordering []string
}

func identity(kind, namespace, name string) string { return kind + " " + namespace + "/" + name }

// read is what is read of an object, so that only this can make two differ.
func read(r model.Resource) []any {
	if r.Kind() == "ConfigMap" {
		data, binary := slurmData(r)
		return []any{data, binary}
	}
	return []any{model.Map(r, "spec")}
}

func define(resources []model.Resource) definitions {
	d := definitions{versions: map[string][]model.Resource{}}
	for _, r := range resources {
		switch {
		case r.Kind() == "ConfigMap" && r.APIVersion() == "v1":
		case ofGroup(r, slinkyGroup, "Controller"), ofGroup(r, slinkyGroup, "NodeSet"), ofGroup(r, soperatorGroup, "SlurmCluster"):
		default:
			continue
		}
		id := identity(r.Kind(), r.Namespace(), r.Name())
		had := d.versions[id]
		if had == nil {
			d.ordering = append(d.ordering, id)
		}
		if !slices.ContainsFunc(had, func(old model.Resource) bool { return reflect.DeepEqual(read(old), read(r)) }) {
			d.versions[id] = append(had, r)
		}
	}
	return d
}

func twoOf(id string) string { return "there are two different definitions of " + id }

// SlurmClusters reads the Slurm clusters that run in Kubernetes. Only the
// custom resources of an operator make one: no name or label does.
func SlurmClusters(resources []model.Resource) []model.SlurmCluster {
	d := define(resources)
	var out []model.SlurmCluster
	for _, id := range d.ordering {
		r := d.versions[id][0]
		var c model.SlurmCluster
		switch {
		case ofGroup(r, slinkyGroup, "Controller"):
			c = slinkyCluster(r, d)
		case ofGroup(r, soperatorGroup, "SlurmCluster"):
			c = soperatorCluster(r, d)
		default:
			continue
		}
		if len(d.versions[id]) > 1 {
			c.Unjudged = twoOf(id)
			c.Contradiction = twoOf(id)
		}
		if c.Unjudged != "" {
			c.Config, c.Doubts = nil, nil
		}
		out = append(out, c)
	}
	return out
}

func noConfigMap(name string) string {
	return "there is no ConfigMap " + name + ": it may not be written yet, or the configuration is in a Secret, which is never read"
}

// slurmFiles are the files of a cluster as far as they are known, and why each
// of the others is not.
type slurmFiles struct {
	text  map[string]string
	doubt map[string]string
}

func (f slurmFiles) unknown(name, why string) {
	delete(f.text, name)
	f.doubt[name] = why
}

// apply lays the files of the ConfigMap namespace/name over those of the same
// name. A file is known only if every definition of the ConfigMap has it with
// the same text. It reports whether there is a definition at all.
func (f slurmFiles) apply(d definitions, namespace, name string) bool {
	id := identity("ConfigMap", namespace, name)
	versions := d.versions[id]
	names := map[string]bool{}
	for _, cm := range versions {
		data, binary := slurmData(cm)
		for k := range data {
			names[k] = true
		}
		for k := range binary {
			names[k] = true
		}
	}
	for file := range names {
		var texts []string
		binaryData := false
		for _, cm := range versions {
			data, binary := slurmData(cm)
			if s, ok := data[file].(string); ok {
				texts = append(texts, s)
			}
			_, b := binary[file]
			binaryData = binaryData || b
		}
		switch {
		case len(versions) > 1 && (len(texts) != len(versions) || len(slices.Compact(texts)) != 1):
			f.unknown(file, twoOf(id))
		case binaryData:
			f.unknown(file, file+" of "+id+" is in binaryData, which is not read")
		case len(texts) == 0:
			f.unknown(file, file+" of "+id+" is not text")
		default:
			f.text[file] = texts[0]
			delete(f.doubt, file)
		}
	}
	return len(versions) > 0
}

func (d definitions) contradiction(kind, namespace, name string) string {
	if id := identity(kind, namespace, name); len(d.versions[id]) > 1 {
		return twoOf(id)
	}
	return ""
}

func soperatorCluster(r model.Resource, d definitions) model.SlurmCluster {
	c := model.SlurmCluster{Object: r}
	name := r.Name() + "-slurm-configs"
	c.Contradiction = d.contradiction("ConfigMap", r.Namespace(), name)
	files := slurmFiles{map[string]string{}, map[string]string{}}
	if !files.apply(d, r.Namespace(), name) {
		c.Unjudged = noConfigMap(name)
		return c
	}
	readSlurmFiles(&c, files, nil)
	return c
}

func slinkyCluster(r model.Resource, d definitions) model.SlurmCluster {
	c := model.SlurmCluster{Object: r}
	spec := model.Map(r, "spec")
	// Looked for before anything that ends the reading of the cluster.
	for _, name := range append([]string{r.Name() + "-config"}, projected(spec)...) {
		if why := d.contradiction("ConfigMap", r.Namespace(), name); why != "" {
			c.Contradiction = why
		}
	}
	if model.Bool(spec, "external") {
		c.Unjudged = "the controller runs outside Kubernetes, so its slurm.conf is not in the cluster"
		return c
	}
	if why := override(spec, "slurmctld"); why != "" {
		c.Unjudged = "the Controller's pod template " + why
		return c
	}
	name := r.Name() + "-config"
	files := slurmFiles{map[string]string{}, map[string]string{}}
	if !files.apply(d, r.Namespace(), name) {
		c.Unjudged = noConfigMap(name)
		return c
	}
	for _, ref := range projected(spec) {
		extra := slurmFiles{map[string]string{}, map[string]string{}}
		if !extra.apply(d, r.Namespace(), ref) {
			// It may replace any file that is there so far, or add one. Not
			// slurm.conf, which the operator refuses in a ref.
			why := "the ConfigMap " + ref + " that the Controller projects into " + slurmEtcDir + " is not in the input, and it may replace this file"
			for _, file := range append(slices.Collect(maps.Keys(files.text)), "cgroup.conf", "gres.conf") {
				if file != "slurm.conf" {
					files.unknown(file, why)
				}
			}
			continue
		}
		for file, text := range extra.text {
			files.text[file] = text
			delete(files.doubt, file)
		}
		for file, why := range extra.doubt {
			files.unknown(file, why)
		}
		_, known := extra.text["slurm.conf"]
		if _, not := extra.doubt["slurm.conf"]; known || not {
			files.unknown("slurm.conf", "ConfigMap "+ref+" has a slurm.conf of its own, which the operator refuses, so which one is read is not known")
		}
	}
	// The NodeSets say where the GPUs are. slurmd reads the same files on its
	// node, so what a NodeSet changes is said, and takes nothing back.
	var nodeSets []model.Resource
	for _, id := range d.ordering {
		versions := d.versions[id]
		mine := false
		for _, n := range versions {
			if !ofGroup(n, slinkyGroup, "NodeSet") || n.Namespace() != r.Namespace() ||
				model.Str(n, "spec", "controllerRef", "name") != r.Name() {
				continue
			}
			mine = true
			nodeSets = append(nodeSets, n)
			if why := override(model.Map(n, "spec"), "slurmd"); why != "" {
				c.Doubts = append(c.Doubts, "NodeSet "+n.Name()+" "+why+", so what its workers read may differ")
			}
		}
		if mine && len(versions) > 1 {
			c.Contradiction = twoOf(id)
		}
	}
	readSlurmFiles(&c, files, nodeSets)
	return c
}

// override says how a pod template changes what the operator wrote for the
// container name, "" when it does not. The operator writes the command and the
// arguments itself; anything a template adds to them, or to the environment,
// can point the daemon at other files.
func override(spec map[string]any, name string) string {
	pod := model.Map(spec, "template", "spec")
	for _, v := range model.Slice(pod, "volumes") {
		if model.Str(v, "name") == slinkyEtc {
			return "replaces what is in " + slurmEtcDir
		}
	}
	own := []map[string]any{model.Map(spec, name)}
	for _, ct := range model.Containers(pod) {
		if model.Str(ct, "name") == name {
			own = append(own, ct)
		}
	}
	for _, ct := range own {
		for _, field := range []string{"command", "args", "env", "envFrom"} {
			if list, ok := ct[field].([]any); ct[field] != nil && (!ok || len(list) > 0) {
				return "gives " + name + " its own command, arguments or environment (" + field + ")"
			}
		}
		if len(model.Map(ct, "lifecycle", "postStart")) > 0 {
			return "runs a postStart hook in " + name
		}
		for _, m := range model.Slice(ct, "volumeMounts") {
			p := path.Clean("/" + model.Str(m, "mountPath"))
			switch {
			case p == "/" || p == "/etc" || p == slurmEtcDir || strings.HasPrefix(p, slurmEtcDir+"/"):
				return "replaces what is in " + slurmEtcDir
			// Where the images of the operator keep slurmctld and slurmd.
			case p == "/usr" || p == "/usr/sbin" || strings.HasPrefix(p, "/usr/sbin/"):
				return "mounts over the programs in /usr/sbin"
			}
		}
	}
	return ""
}

var includeLine = regexp.MustCompile(`(?i)^\s*include\s+(\S+)`)

// expandSlurm puts the included files in place. Only files of the same
// ConfigMaps, in the same directory, can be followed.
func expandSlurm(name string, files slurmFiles, seen *int) (string, error) {
	if why := files.doubt[name]; why != "" {
		return "", errors.New(why)
	}
	var b strings.Builder
	for _, line := range strings.Split(files.text[name], "\n") {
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
		if _, ok := files.text[inc]; files.doubt[inc] == "" && !ok || *seen > maxSlurmIncludes {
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
func readSlurmFiles(c *model.SlurmCluster, files slurmFiles, nodeSets []model.Resource) {
	// Slurm follows include lines in all three files.
	expand := func(name string) (string, error) {
		seen := 0
		return expandSlurm(name, files, &seen)
	}
	text, err := expand("slurm.conf")
	if err != nil {
		c.NoConf = err.Error()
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
	if len(conf) == 0 && c.NoConf == "" {
		c.NoConf = "the ConfigMap has no slurm.conf, or one with no settings"
	}
	for k, v := range slurmUnset {
		if _, ok := conf[k]; !ok {
			conf[k] = v
		}
	}
	if conf["jobcontainertype"] == "" && conf["namespacetype"] == "" {
		conf["namespacetype"] = "(null)"
	}
	if c.NoConf == "" {
		c.Config = []model.Resource{model.NewSlurm(model.KindSlurmConfig, "slurm", asAny(conf))}
	}
	has := func(name string) bool {
		_, known := files.text[name]
		return known || files.doubt[name] != ""
	}
	if !has("cgroup.conf") {
		c.NoCgroup = "no cgroup.conf is in the ConfigMaps"
	} else if data, err := expand("cgroup.conf"); err != nil {
		c.NoCgroup = err.Error()
	} else {
		spec := asAny(ParseSlurmConf(data))
		spec["source"] = SlurmFileCgroup
		c.Config = append(c.Config, model.NewSlurm(model.KindSlurmCgroup, SlurmFileCgroup, spec))
	}
	var gres string
	if has("gres.conf") {
		if gres, err = expand("gres.conf"); err != nil {
			c.NoGres = err.Error()
		}
	}
	var entries []any
	for _, line := range slurmLogicalLines(gres) {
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
		pod := model.Map(n, "spec", "template", "spec")
		containers := append(model.Containers(pod), model.Map(n, "spec", "slurmd"))
		c.ClaimsDevices = c.ClaimsDevices || len(model.Slice(pod, "resourceClaims")) > 0
		for _, ct := range containers {
			c.ClaimsDevices = c.ClaimsDevices || len(model.Slice(ct, "resources", "claims")) > 0
		}
		for _, ct := range containers {
			if len(model.ContainerGPUResources(ct, nil)) > 0 {
				gpu(n.Name(), "gpu")
				break
			}
		}
	}
	c.Config = append(c.Config, nodes...)
}
