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
	at := newPositions(text)
	var walk func(n *yaml.Node) error
	walk = func(n *yaml.Node) error {
		switch {
		case n.Kind == yaml.DocumentNode, n.Kind == yaml.AliasNode:
		case n.Style&yaml.TaggedStyle != 0:
			if !plainTags[n.ShortTag()] {
				return &Refusal{n.Line, tagRefusal}
			}
		case !startsWithValue(at.from(n.Line, n.Column), n):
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

// positions finds a line and column in a text without reading the line again
// for every value on it.
type positions struct {
	text  []byte
	lines []int // the number of the first character of each line
	marks []int // the offset of every markEvery-th character
}

const markEvery = 64

func newPositions(text []byte) positions {
	p := positions{text: text, lines: []int{0}}
	breaks := lineBreak.FindAllIndex(text, -1)
	count := 0
	for i := 0; i < len(text); count++ {
		if count%markEvery == 0 {
			p.marks = append(p.marks, i)
		}
		_, size := utf8.DecodeRune(text[i:])
		i += size
		if len(breaks) > 0 && breaks[0][1] == i {
			p.lines = append(p.lines, count+1)
			breaks = breaks[1:]
		}
	}
	return p
}

// from is the text from a line and column on, both counted from 1. It is nil
// for a line that is not there.
func (p positions) from(line, column int) []byte {
	if line < 1 || line > len(p.lines) || column < 1 {
		return nil
	}
	char := p.lines[line-1] + column - 1
	if char/markEvery >= len(p.marks) {
		return []byte{}
	}
	rest := p.text[p.marks[char/markEvery]:]
	for i := char % markEvery; i > 0 && len(rest) > 0; i-- {
		_, size := utf8.DecodeRune(rest)
		rest = rest[size:]
	}
	return rest
}

// startsWithValue looks at the text from the place of n on. When it is not sure
// it says no.
func startsWithValue(text []byte, n *yaml.Node) bool {
	if text == nil {
		return false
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
