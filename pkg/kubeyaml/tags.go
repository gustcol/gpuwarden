// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package kubeyaml

import (
	"bytes"
	"regexp"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// plainTags are the tags a manifest may use. Any other one is refused: parsers
// do not agree on what it does to the value, and nobody needs it in a manifest.
var plainTags = map[string]bool{
	strTag: true, "!!int": true, boolTag: true, floatTag: true, "!!null": true, "!!map": true, "!!seq": true, "!!binary": true,
}

const tagRefusal = "a YAML tag that manifests do not use"

// A line ends at any of these for yaml.v3.
var lineBreak = regexp.MustCompile("\r\n|[\r\n\u0085\u2028\u2029]")

// An anchor and what can stand between it and its value.
var anchor = regexp.MustCompile("^&[0-9A-Za-z_-]+(?:[ \t\r\n\u0085\u2028\u2029]|#[^\r\n\u0085\u2028\u2029]*)*")

// checkTags refuses a document with a tag that is not plain. yaml.v3 drops the
// tag "!", in any spelling, and then reads "! true" as a boolean and "! <<" as a
// merge, which kubectl does not. So the text is looked at too: where a value
// starts there must be the value and not a tag.
func checkTags(text []byte, doc *yaml.Node) error {
	text = bytes.TrimPrefix(text, []byte("\ufeff"))
	starts := []int{0} // of each line
	for _, at := range lineBreak.FindAllIndex(text, -1) {
		starts = append(starts, at[1])
	}
	var walk func(n *yaml.Node) error
	walk = func(n *yaml.Node) error {
		switch {
		case n.Kind == yaml.DocumentNode, n.Kind == yaml.AliasNode:
		case n.Style&yaml.TaggedStyle != 0:
			if !plainTags[n.ShortTag()] {
				return &Refusal{n.Line, tagRefusal}
			}
		case n.Line < 1 || n.Line > len(starts) || !startsWithValue(text[starts[n.Line-1]:], n):
			return &Refusal{n.Line, tagRefusal}
		}
		for _, c := range n.Content {
			if err := walk(c); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(doc)
}

// startsWithValue looks at the text from the line of n. When it is not sure it
// says no.
func startsWithValue(text []byte, n *yaml.Node) bool {
	for i := 1; i < n.Column && len(text) > 0; i++ {
		_, size := utf8.DecodeRune(text)
		text = text[size:]
	}
	if n.Anchor != "" {
		text = text[len(anchor.Find(text)):]
	}
	want := ""
	switch {
	case n.Kind != yaml.ScalarNode:
	case n.Style&yaml.DoubleQuotedStyle != 0:
		want = `"`
	case n.Style&yaml.SingleQuotedStyle != 0:
		want = "'"
	case n.Style&yaml.LiteralStyle != 0:
		want = "|"
	case n.Style&yaml.FoldedStyle != 0:
		want = ">"
	default:
		_, size := utf8.DecodeRuneInString(n.Value)
		want = n.Value[:size]
	}
	if want == "" { // a map, a list or nothing at all
		return !bytes.HasPrefix(text, []byte("!"))
	}
	return strings.HasPrefix(string(text[:min(len(text), utf8.UTFMax)]), want)
}
