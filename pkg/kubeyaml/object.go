// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package kubeyaml

import (
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

// NotAnObject reports whether a document in the file at path is no Kubernetes
// object, so that leaving it out hides nothing. kubectl refuses to apply it. That
// is a document with neither a kind nor an apiVersion, like a Helm values file
// or a CI config. Three files of Helm and Kustomize have only one of the two and
// are known by their name and shape: Chart.yaml, index.yaml and
// kustomization.yaml.
//
// A key that only looks like one of the two, say "Kind" or "kind" with a zero
// width space, makes the answer no: somebody may have meant an object, or wants
// it to look like one in review.
func NotAnObject(path string, doc map[string]any) bool {
	known := false
	switch filepath.Base(path) {
	case "Chart.yaml":
		known = isChart(doc)
	case "index.yaml":
		known = isHelmIndex(doc)
	case "kustomization.yaml", "kustomization.yml":
		known = isKustomization(doc)
	}
	if known {
		return true
	}
	for k := range doc {
		if namesObject(k) {
			return false
		}
	}
	return true
}

// isChart knows a chart by its shape. It has an apiVersion, v1 or v2, but no
// kind.
func isChart(doc map[string]any) bool {
	if v := doc["apiVersion"]; v != "v1" && v != "v2" {
		return false
	}
	for _, field := range []string{"name", "version"} {
		switch v := doc[field].(type) { // version: 1.0 is a number
		case nil, map[string]any, []any:
			return false
		case string:
			if v == "" {
				return false
			}
		}
	}
	return noOtherObjectKeys(doc, "apiVersion")
}

// isHelmIndex knows the index of a Helm repository.
func isHelmIndex(doc map[string]any) bool {
	_, entries := doc["entries"].(map[string]any)
	return entries && doc["apiVersion"] == "v1" && noOtherObjectKeys(doc, "apiVersion")
}

// isKustomization knows a kustomization with only one of kind and apiVersion.
// Kustomize fills in the other one. No API server has these kinds.
func isKustomization(doc map[string]any) bool {
	kind, hasKind := doc["kind"]
	version, hasVersion := doc["apiVersion"]
	switch {
	case hasKind && !hasVersion:
		return (kind == "Kustomization" || kind == "Component") && noOtherObjectKeys(doc, "kind", "metadata")
	case hasVersion && !hasKind:
		v, _ := version.(string)
		return strings.HasPrefix(v, "kustomize.config.k8s.io/") && noOtherObjectKeys(doc, "apiVersion", "metadata")
	}
	return false
}

// noOtherObjectKeys reports whether no key but the allowed ones looks like a
// main field of an object.
func noOtherObjectKeys(doc map[string]any, allowed ...string) bool {
	for k := range doc {
		if slices.Contains(allowed, k) {
			continue
		}
		switch plain(k) {
		case "kind", "apiversion", "metadata", "spec", "items":
			return false
		}
		if strings.HasPrefix(k, "---") {
			return false
		}
	}
	return true
}

func namesObject(key string) bool {
	// "---#x: |" at the top of a file is a key for kubectl and looks like a
	// separator to a reader and to other tools.
	if strings.HasPrefix(key, "---") {
		return true
	}
	key = plain(key)
	return key == "kind" || key == "apiversion"
}

// plain is a key as a reader sees it, in lower case and without spaces.
func plain(key string) string { return strings.ToLower(strings.Map(visible, key)) }

// visible drops white space and characters that show nothing.
func visible(r rune) rune {
	if !unicode.IsPrint(r) || unicode.IsSpace(r) || unicode.IsMark(r) || r == '\u2800' ||
		unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) {
		return -1
	}
	return r
}

// mayBeObject reports whether a parsed document can be an object, or a list of
// them, before any of it is decoded. It says no only to a map without a key
// that could be read as kind or apiVersion, and to a list without such a map.
func mayBeObject(n *yaml.Node) bool { return objectSearch{}.holds(n, 0) }

// objectSearch holds the nodes that were looked at, so that each is read once
// however many aliases point at it. False means the search is still inside the
// node.
type objectSearch map[*yaml.Node]bool

func (s objectSearch) holds(n *yaml.Node, depth int) bool {
	if n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	if depth > 8 {
		return true
	}
	// The search ends at the first node that may be an object, so a node that
	// was read to its end is none. A list inside itself is left to Decode, which
	// refuses it.
	if done, again := s[n]; again {
		return !done
	}
	s[n] = false
	defer func() { s[n] = true }()
	switch n.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, c := range n.Content {
			// Text in a list is no object. Text alone is left to Decode.
			if n.Kind == yaml.SequenceNode && c.Kind == yaml.ScalarNode {
				continue
			}
			if s.holds(c, depth+1) {
				return true
			}
		}
		return false
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			if s.names(n.Content[i]) {
				return true
			}
		}
		return false
	}
	return true
}

// names judges a key. A merge can bring in anything, and so can a key with an
// encoded value.
func (s objectSearch) names(key *yaml.Node) bool {
	alias := key.Kind == yaml.AliasNode
	if alias {
		key = key.Alias
	}
	if key.Kind != yaml.ScalarNode || s[key] {
		return false
	}
	if alias {
		s[key] = true
	}
	return key.Value == "<<" || key.ShortTag() == "!!binary" || namesObject(key.Value)
}
