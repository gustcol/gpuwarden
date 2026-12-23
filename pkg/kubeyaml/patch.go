// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package kubeyaml

import "gopkg.in/yaml.v3"

const patchRefusal = "a JSON patch, which changes objects when Kustomize applies it"

// isJSONPatch reports whether a document is a list with an entry that has an op
// and a path. kubectl refuses it, but Kustomize applies it to an object, so it
// is not a file that means nothing.
func isJSONPatch(doc *yaml.Node) bool {
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.SequenceNode {
		return false
	}
	seen := map[*yaml.Node]bool{}
	for _, entry := range doc.Content[0].Content {
		entry = target(entry)
		if entry.Kind != yaml.MappingNode || seen[entry] {
			continue
		}
		seen[entry] = true
		op, path := false, false
		for i := 0; i+1 < len(entry.Content); i += 2 {
			key := target(entry.Content[i])
			op = op || key.Value == "op"
			path = path || key.Value == "path"
		}
		if op && path {
			return true
		}
	}
	return false
}

func target(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}
