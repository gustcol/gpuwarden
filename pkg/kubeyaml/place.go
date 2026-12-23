// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package kubeyaml

import (
	"bytes"
	"encoding/json"
	"slices"

	"gopkg.in/yaml.v3"
)

// Place says where in its file an object starts. Lines are the ones Git and
// editors count: they end at a line feed and nowhere else.
type Place struct {
	Line int
	// Items are the places of the entries of the items list, when there is one.
	Items []Place
}

// placeFinder finds places in one parsed chunk of a file.
type placeFinder struct {
	line func(int) int
	// lists holds the result for each mapping, so that one that aliases repeat
	// is read once.
	lists map[*yaml.Node][]Place
}

// place is where n starts. For an alias that is where it is used.
func (f *placeFinder) place(n *yaml.Node) Place {
	p := Place{Line: f.line(n.Line)}
	n = target(n)
	if n.Kind != yaml.MappingNode {
		return p
	}
	items, done := f.lists[n]
	if !done {
		if list := itemsOf(n, map[*yaml.Node]bool{}); list != nil {
			for _, item := range list.Content {
				items = append(items, f.place(item))
			}
		}
		f.lists[n] = items
	}
	p.Items = items
	return p
}

// itemsOf finds the items list of a mapping, also when a merge brings it in. A
// field wins over a merge, and an earlier merge over a later one.
func itemsOf(n *yaml.Node, visited map[*yaml.Node]bool) *yaml.Node {
	n = target(n)
	if visited[n] {
		return nil
	}
	visited[n] = true
	var merged []*yaml.Node
	switch n.Kind {
	case yaml.SequenceNode: // of merged mappings
		merged = n.Content
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, value := n.Content[i], target(n.Content[i+1])
			if isMerge(key) {
				merged = append(merged, value)
			} else if key.Value == "items" {
				if value.Kind != yaml.SequenceNode {
					return nil
				}
				return value
			}
		}
	}
	for _, m := range merged {
		if list := itemsOf(m, visited); list != nil {
			return list
		}
	}
	return nil
}

// fileLines returns a function from a line the YAML parser reports in text to
// the line of the file, where first is the one text starts on. The parser also
// ends a line at a lone carriage return, U+0085, U+2028 and U+2029.
func fileLines(text []byte, first int) func(int) int {
	odd := []int{} // the parser's lines that start without a line feed before them
	for i, at := range lineBreak.FindAllIndex(text, -1) {
		if text[at[1]-1] != '\n' {
			odd = append(odd, i+2)
		}
	}
	return func(line int) int {
		n, _ := slices.BinarySearch(odd, line+1)
		return first + line - 1 - n
	}
}

// jsonReader decodes one JSON value and notes the lines of the objects in it.
type jsonReader struct {
	dec  *json.Decoder
	text []byte
	line int // of the byte at
	at   int
}

func newJSONReader(text []byte, line int) *jsonReader {
	dec := json.NewDecoder(bytes.NewReader(text))
	dec.UseNumber()
	return &jsonReader{dec: dec, text: text, line: line}
}

// here is the line the last token ends on.
func (r *jsonReader) here() int {
	end := int(r.dec.InputOffset()) - 1
	r.line += bytes.Count(r.text[r.at:end], []byte("\n"))
	r.at = end
	return r.line
}
