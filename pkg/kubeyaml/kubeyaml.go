// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package kubeyaml decodes YAML to the values kubectl would send to the API
// server. kubectl reads manifests with sigs.k8s.io/yaml, which follows YAML 1.1
// and turns every map key into a string. yaml.v3 does neither when it decodes
// into an any: "privileged: yes" becomes the string "yes", and one key such as
// 1 changes the type of the whole map. The rules would take both for "not set",
// so a manifest could hide a setting that the cluster then applies.
//
// The behavior was checked against sigs.k8s.io/yaml v1.6.0 (which uses
// go.yaml.in/yaml/v2 v2.4.2), see testdata/differential.json.
package kubeyaml

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Refusal is a document that is valid YAML but has no single reading: kubectl
// refuses it, or tools that read it disagree about what it says. The text
// quotes nothing from the document.
type Refusal struct {
	Line   int
	Reason string
}

func (r *Refusal) Error() string { return fmt.Sprintf("yaml: line %d: %s", r.Line, r.Reason) }

const (
	strTag   = "!!str"
	boolTag  = "!!bool"
	floatTag = "!!float"
	timeTag  = "!!timestamp"
	mergeTag = "!!merge"

	quoted = yaml.DoubleQuotedStyle | yaml.SingleQuotedStyle | yaml.LiteralStyle | yaml.FoldedStyle

	// maxMergeSteps bounds the work spent on merge keys in one document.
	maxMergeSteps = 5_000_000
)

// yaml11Bools are the plain words YAML 1.1 reads as booleans and yaml.v3 reads
// as strings. Other spellings, such as yEs, are strings for kubectl too.
var yaml11Bools = map[string]string{
	"y": "true", "Y": "true", "yes": "true", "Yes": "true", "YES": "true",
	"on": "true", "On": "true", "ON": "true",
	"n": "false", "N": "false", "no": "false", "No": "false", "NO": "false",
	"off": "false", "Off": "false", "OFF": "false",
}

// Decode returns the mapping in a parsed document, nil when the document is
// empty. It changes the node. Every map in the result is a map[string]any.
func Decode(node *yaml.Node) (map[string]any, error) {
	r := resolver{odd: map[*yaml.Node]string{}}
	if err := r.walk(node); err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := node.Decode(&doc); err != nil {
		return nil, err
	}
	return doc, nil
}

type resolver struct {
	steps int
	// odd holds the tag of every key that was not a string.
	odd map[*yaml.Node]string
}

// walk visits every node once. Aliases are not followed: what they point at is
// in the same document and is visited there.
func (r *resolver) walk(n *yaml.Node) error {
	if n.Style&yaml.TaggedStyle != 0 && !plainTags[n.ShortTag()] {
		return &Refusal{n.Line, tagRefusal}
	}
	switch n.Kind {
	case yaml.ScalarNode:
		return scalar(n)
	case yaml.MappingNode:
		return r.mapping(n)
	}
	for _, c := range n.Content {
		if err := r.walk(c); err != nil {
			return err
		}
	}
	return nil
}

func scalar(n *yaml.Node) error {
	retag(n)
	if n.ShortTag() == floatTag {
		switch strings.ToLower(strings.TrimLeft(n.Value, "+-")) {
		case ".inf", ".nan":
			return &Refusal{n.Line, "a number that JSON cannot hold"}
		}
	}
	return nil
}

// retag gives a scalar the type YAML 1.1 gives it.
func retag(n *yaml.Node) {
	tag := n.ShortTag()
	plain := n.Style&(quoted|yaml.TaggedStyle) == 0
	switch {
	case tag == boolTag, tag == strTag && plain:
		if b, ok := yaml11Bools[n.Value]; ok {
			n.Tag, n.Value = boolTag, b
		}
	case tag == timeTag:
		n.Tag = strTag // sigs.k8s.io/yaml keeps the text of a date
	}
}

func (r *resolver) mapping(n *yaml.Node) error {
	seen := map[string]bool{}
	merged := false
	for i := 0; i+1 < len(n.Content); i += 2 {
		key := n.Content[i]
		if err := r.walk(n.Content[i+1]); err != nil {
			return err
		}
		if isMerge(key) {
			if merged {
				return &Refusal{key.Line, "a repeated merge key"}
			}
			merged = true
			// For kubectl a merge replaces the fields written before it, for
			// others a field always wins over a merge.
			clash, err := r.supplies(n.Content[i+1], seen, map[*yaml.Node]bool{})
			if err != nil {
				return err
			}
			if clash {
				return &Refusal{key.Line, "a merge key after a field that it also sets, which tools read in different ways"}
			}
			continue
		}
		name, err := keyName(key)
		if err != nil {
			return err
		}
		if seen[name] {
			return &Refusal{key.Line, "a repeated key"}
		}
		seen[name] = true
		n.Content[i] = &yaml.Node{Kind: yaml.ScalarNode, Tag: strTag, Value: name, Line: key.Line, Column: key.Column}
		if key.Kind == yaml.AliasNode {
			key = key.Alias
		}
		if tag := key.ShortTag(); implicit[tag] {
			r.odd[n.Content[i]] = tag
		}
	}
	if merged && len(r.odd) > 0 {
		// 1 and "1" are two keys until kubectl turns them into strings, and
		// then either value can win.
		return r.sameKinds(n, map[string]string{}, map[*yaml.Node]bool{})
	}
	return nil
}

// implicit are the tags of keys that are converted to a string.
var implicit = map[string]bool{"!!int": true, floatTag: true, boolTag: true}

// sameKinds refuses a mapping that, with what it merges, has one name written
// as two types.
func (r *resolver) sameKinds(n *yaml.Node, kinds map[string]string, visited map[*yaml.Node]bool) error {
	if visited[n] {
		return nil
	}
	visited[n] = true
	if r.steps += 1 + len(n.Content); r.steps > maxMergeSteps {
		return &Refusal{n.Line, "too many merge keys"}
	}
	next := n.Content
	switch n.Kind {
	case yaml.AliasNode:
		next = []*yaml.Node{n.Alias}
	case yaml.MappingNode:
		next = nil
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := n.Content[i]
			if isMerge(key) {
				next = append(next, n.Content[i+1])
				continue
			}
			if kind, ok := kinds[key.Value]; ok && kind != r.odd[key] {
				return &Refusal{n.Line, "a merge of keys that differ only in type"}
			}
			kinds[key.Value] = r.odd[key]
		}
	}
	for _, c := range next {
		if err := r.sameKinds(c, kinds, visited); err != nil {
			return err
		}
	}
	return nil
}

func isMerge(n *yaml.Node) bool { return n.Kind == yaml.ScalarNode && n.ShortTag() == mergeTag }

// supplies reports whether merging n sets one of the names. The mappings it can
// reach were visited before, because an anchor comes before its alias.
func (r *resolver) supplies(n *yaml.Node, names map[string]bool, visited map[*yaml.Node]bool) (bool, error) {
	if len(names) == 0 || visited[n] {
		return false, nil
	}
	visited[n] = true
	if r.steps += 1 + len(n.Content); r.steps > maxMergeSteps {
		return false, &Refusal{n.Line, "too many merge keys"}
	}
	var next []*yaml.Node
	switch n.Kind {
	case yaml.AliasNode:
		next = []*yaml.Node{n.Alias}
	case yaml.SequenceNode:
		next = n.Content
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			if isMerge(n.Content[i]) {
				next = append(next, n.Content[i+1])
			} else if names[n.Content[i].Value] {
				return true, nil
			}
		}
	}
	for _, c := range next {
		if found, err := r.supplies(c, names, visited); found || err != nil {
			return found, err
		}
	}
	return false, nil
}

// keyName is the string sigs.k8s.io/yaml makes of a map key.
func keyName(n *yaml.Node) (string, error) {
	line := n.Line
	if n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	if n.Style&yaml.TaggedStyle != 0 && !plainTags[n.ShortTag()] {
		return "", &Refusal{line, tagRefusal}
	}
	if n.Kind != yaml.ScalarNode {
		return "", &Refusal{line, "a map key that is not a single value (is this a template that was not rendered?)"}
	}
	retag(n)
	if n.ShortTag() == strTag {
		return n.Value, nil
	}
	var v any
	if err := n.Decode(&v); err != nil {
		return "", &Refusal{line, "a map key that cannot be read"}
	}
	switch k := v.(type) {
	case string:
		return k, nil
	case bool:
		return strconv.FormatBool(k), nil
	case int:
		return strconv.Itoa(k), nil
	case int64:
		return strconv.FormatInt(k, 10), nil
	case float64:
		switch s := strconv.FormatFloat(k, 'g', -1, 32); s {
		case "+Inf":
			return ".inf", nil
		case "-Inf":
			return "-.inf", nil
		case "NaN":
			return ".nan", nil
		default:
			return s, nil
		}
	}
	return "", &Refusal{line, "a map key that kubectl does not accept"}
}

// Reason returns the text of a Refusal in err, or "".
func Reason(err error) string {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}
