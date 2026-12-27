// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"regexp"
	"strconv"
	"strings"
)

// Kinds the Slurm collector produces. They use the same Resource type as the
// Kubernetes objects, with the parsed settings under "spec" (keys lowercase,
// values as the text Slurm printed).
const (
	KindSlurmConfig    = "SlurmConfig"    // scontrol show config
	KindSlurmPartition = "SlurmPartition" // one per partition
	KindSlurmNode      = "SlurmNode"      // one per node
	KindSlurmCgroup    = "SlurmCgroupConf"
	KindSlurmGres      = "SlurmGresConf"
	// KindSlurmContainerConf is the config of a container tool of the nodes,
	// named after its file.
	KindSlurmContainerConf = "SlurmContainerConf"
	// KindSlurmNamespaceConf is what namespace.yaml gives the nodes.
	KindSlurmNamespaceConf = "SlurmNamespaceConf"
)

// SlurmIncludeKey is set in the spec of cgroup.conf and gres.conf when the file
// has Include lines. In cgroup.conf a setting that is not in the spec is then
// not known. No setting of
// Slurm has a "#" in its name.
const SlurmIncludeKey = "#include"

// NewSlurm builds a Slurm resource.
func NewSlurm(kind, name string, spec map[string]any) Resource {
	return Resource{
		"kind":       kind,
		"apiVersion": "slurm/v1",
		"metadata":   map[string]any{"name": name},
		"spec":       spec,
	}
}

// Setting returns one setting of a Slurm resource by lowercase key. Slurm
// prints "(null)" for an unset value; that comes back as "".
func (r Resource) Setting(key string) string {
	v := strings.TrimSpace(Str(r, "spec", key))
	if v == "(null)" {
		return ""
	}
	return v
}

// SlurmCluster is a Slurm cluster that an operator runs in Kubernetes, as far
// as its custom resources and ConfigMaps describe it.
type SlurmCluster struct {
	// Object is the custom resource. Findings are reported on it.
	Object Resource
	// Config holds what the ConfigMaps say, as the Slurm rules read it.
	Config []Resource
	// Unjudged says why no setting of the cluster can be judged, NoConf why
	// those of slurm.conf cannot, NoCgroup why those of cgroup.conf cannot,
	// and NoGres why gres.conf cannot be read. Empty when they can.
	Unjudged string
	NoConf   string
	NoCgroup string
	NoGres   string
	// Contradiction is set when the input has two different objects under one
	// name that the cluster is read from, so the scan is incomplete.
	Contradiction string
	// Doubts say what may differ from Config on part of the cluster. They add
	// to what is said and take no finding away.
	Doubts []string
	// GPU is set when the configuration or a NodeSet names a GPU. Without it
	// there may still be one: privileged workers see the devices of the node.
	GPU bool
	// ClaimsDevices is set when a NodeSet claims devices (DRA), which may be
	// GPUs.
	ClaimsDevices bool
}

var bracketGroup = regexp.MustCompile(`\[([^\[\]]*)\]`)

// ExpandHostlist expands a Slurm host list such as "gpu[01-04,07],cpu1" into
// node names. Ranges keep their zero padding. A piece it cannot read is
// returned as written.
func ExpandHostlist(list string) []string {
	var out []string
	for _, part := range splitTopLevel(list) {
		out = append(out, expandOne(part)...)
	}
	return out
}

// ExpandHostlistChecked is ExpandHostlist that also says whether every piece
// could be read. ok is false for an unbalanced bracket, a range that does not
// parse (gpu[x-y], gpu[05-01]) or an absurdly large one. The names of the
// pieces that did expand are still returned.
func ExpandHostlistChecked(list string) (names []string, ok bool) {
	ok = true
	for _, n := range ExpandHostlist(list) {
		if strings.ContainsAny(n, "[]") {
			ok = false
			continue
		}
		names = append(names, n)
	}
	return names, ok
}

// splitTopLevel splits on commas that are not inside brackets.
func splitTopLevel(s string) []string {
	var parts []string
	depth, start := 0, 0
	for i, c := range s {
		switch c {
		case '[':
			depth++
		case ']':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func expandOne(s string) []string {
	loc := bracketGroup.FindStringSubmatchIndex(s)
	if loc == nil {
		return []string{s}
	}
	prefix, suffix := s[:loc[0]], s[loc[1]:]
	var names []string
	for _, item := range strings.Split(s[loc[2]:loc[3]], ",") {
		lo, hi, width, ok := parseRange(item)
		if !ok || hi-lo > 100000 {
			return []string{s} // not a range we understand: keep it as written
		}
		for n := lo; n <= hi; n++ {
			names = append(names, zeroPad(n, width))
		}
	}
	var out []string
	for _, n := range names {
		out = append(out, expandOne(prefix+n+suffix)...)
	}
	return out
}

func parseRange(item string) (lo, hi, width int, ok bool) {
	a, b, isRange := strings.Cut(item, "-")
	if !isRange {
		b = a
	}
	lo, err1 := strconv.Atoi(a)
	hi, err2 := strconv.Atoi(b)
	if err1 != nil || err2 != nil || lo < 0 || hi < lo || strings.HasPrefix(a, "+") || strings.HasPrefix(b, "+") {
		return 0, 0, 0, false
	}
	return lo, hi, len(a), true
}

func zeroPad(n, width int) string {
	s := strconv.Itoa(n)
	for len(s) < width {
		s = "0" + s
	}
	return s
}
