// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package kubeyaml

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// jsonPeek is how far kubectl looks for the brace that makes a file JSON.
const jsonPeek = 4096

// Documents calls fn with every document of a manifest file, cut where kubectl
// cuts it. An empty document is left out. An error of fn is returned as it is.
//
// kubectl does not split a file the way a YAML parser does. It looks for lines
// that start with "---" before any YAML is read, and it reads only the first
// document of what lies between two of them. A file that starts with a brace
// is a series of JSON values instead. This follows NewYAMLOrJSONDecoder and
// YAMLReader of k8s.io/apimachinery v0.38.0. Where kubectl stops with an error
// or leaves text out without a word, Documents returns an error.
func Documents(data []byte, fn func(map[string]any) error) error {
	switch {
	case bytes.HasPrefix(data, []byte("\xff\xfe")), bytes.HasPrefix(data, []byte("\xfe\xff")):
		return &Refusal{1, "UTF-16 text, save it as UTF-8"}
	case !utf8.Valid(data):
		return &Refusal{1, "text that is not UTF-8"}
	}
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	line := 1
	start := bytes.TrimLeftFunc(data[:min(len(data), jsonPeek)], unicode.IsSpace)
	if bytes.HasPrefix(start, []byte("{")) {
		var err error
		if data, line, err = jsonValues(data, fn); err != nil {
			return err
		}
	}
	return yamlChunks(data, line, fn)
}

// jsonValues reads JSON values one after the other. When that fails at the
// first or second one, kubectl reads on as YAML: the text that is left is
// returned with the number of its first line.
func jsonValues(data []byte, fn func(map[string]any) error) ([]byte, int, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	line, done := 1, 0
	for count := 0; ; count++ {
		var raw json.RawMessage
		err := dec.Decode(&raw)
		if errors.Is(err, io.EOF) {
			return nil, line, nil
		}
		if err != nil {
			if count > 1 {
				return nil, 0, &Refusal{line, "text after a series of JSON objects that is not JSON"}
			}
			rest := data[done:]
			// Drop white space up to and including the first line end.
			if i := bytes.IndexFunc(rest, func(r rune) bool { return r == '\n' || !unicode.IsSpace(r) }); i >= 0 {
				if rest[i] == '\n' {
					i++
					line++
				}
				rest = rest[i:]
			}
			return rest, line, nil
		}
		end := int(dec.InputOffset())
		doc, err := jsonObject(raw)
		if err != nil {
			return nil, 0, &Refusal{line, err.Error()}
		}
		if doc != nil {
			if err := fn(doc); err != nil {
				return nil, 0, err
			}
		}
		line += bytes.Count(data[done:end], []byte("\n"))
		done = end
	}
}

// jsonObject decodes one JSON object, or returns nil for null. A repeated name
// is an error, which encoding/json does not report.
func jsonObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	v, err := jsonValue(dec)
	if err != nil || v == nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("a JSON value that is not an object")
	}
	return m, nil
}

var errJSON = errors.New("JSON that cannot be read")

func jsonValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, errJSON
	}
	switch t := tok.(type) {
	case json.Number:
		if i, err := strconv.Atoi(t.String()); err == nil {
			return i, nil
		}
		f, err := t.Float64()
		if err != nil {
			return nil, errors.New("a number that is too large")
		}
		return f, nil
	case json.Delim:
		if t == '[' {
			list := []any{}
			for dec.More() {
				v, err := jsonValue(dec)
				if err != nil {
					return nil, err
				}
				list = append(list, v)
			}
			_, err = dec.Token()
			return list, err
		}
		m := map[string]any{}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return nil, errJSON
			}
			name, _ := key.(string)
			if _, again := m[name]; again {
				return nil, errors.New("a repeated key")
			}
			if m[name], err = jsonValue(dec); err != nil {
				return nil, err
			}
		}
		_, err = dec.Token()
		return m, err
	}
	return tok, nil // string, bool or nil
}

// yamlChunks cuts the text at every line that starts with "---". line is the
// number of its first line.
func yamlChunks(data []byte, line int, fn func(map[string]any) error) error {
	var chunk bytes.Buffer
	first := line // of the chunk
	for ; len(data) > 0; line++ {
		text, rest, ended := bytes.Cut(data, []byte("\n"))
		data = rest
		if ended {
			text = bytes.TrimSuffix(text, []byte("\r"))
		}
		if after, ok := bytes.CutPrefix(text, []byte("---")); ok {
			if after = bytes.TrimSpace(after); len(after) > 0 && after[0] != '#' {
				return &Refusal{line, "text after a document separator, which kubectl does not accept"}
			}
			if chunk.Len() > 0 {
				if err := yamlChunk(chunk.Bytes(), first, fn); err != nil {
					return err
				}
				chunk.Reset()
				first = line + 1
				continue
			}
			// With nothing before it, kubectl keeps the line as part of the
			// next document. "---#x: |" then is a key.
		}
		chunk.Write(text)
		chunk.WriteByte('\n')
	}
	return yamlChunk(chunk.Bytes(), first, fn)
}

func yamlChunk(text []byte, line int, fn func(map[string]any) error) error {
	dec := yaml.NewDecoder(bytes.NewReader(text))
	var node yaml.Node
	if err := dec.Decode(&node); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return moveLine(err, line-1)
	}
	loneTags(text, &node)
	doc, err := Decode(&node)
	if err != nil {
		return moveLine(err, line-1)
	}
	// "..." or a lone carriage return can end a document too. kubectl does not
	// read what follows.
	var more yaml.Node
	if err := dec.Decode(&more); !errors.Is(err, io.EOF) {
		return &Refusal{line, "a document with text after its end, which kubectl leaves out"}
	}
	if doc == nil {
		return nil
	}
	return fn(doc)
}

// loneTag matches the source of a value with the tag "!", which makes it a
// string. yaml.v3 drops that tag, and "! true" would be read as a boolean.
var loneTag = regexp.MustCompile(`^(?:&[^\s,\[\]{}]+(?:\s|#[^\r\n]*)+)?!(?:\s|$)`)

var lineBreak = regexp.MustCompile("\r\n|[\r\n\u0085\u2028\u2029]")

// loneTags marks those values in a parsed text as strings.
func loneTags(text []byte, doc *yaml.Node) {
	if !bytes.ContainsRune(text, '!') {
		return
	}
	text = bytes.TrimPrefix(text, []byte("\ufeff"))
	starts := []int{0} // of each line
	for _, at := range lineBreak.FindAllIndex(text, -1) {
		starts = append(starts, at[1])
	}
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		if n.Kind == yaml.ScalarNode && n.Line >= 1 && n.Line <= len(starts) {
			from := text[starts[n.Line-1]:]
			for i := 1; i < n.Column && len(from) > 0; i++ {
				_, size := utf8.DecodeRune(from)
				from = from[size:]
			}
			if loneTag.Match(from) {
				n.Tag, n.Style = strTag, n.Style|yaml.TaggedStyle
			}
		}
		for _, c := range n.Content {
			walk(c)
		}
	}
	walk(doc)
}

var lineNumber = regexp.MustCompile(`line (\d+)`)

// moveLine adds n to the line number in an error of one chunk.
func moveLine(err error, n int) error {
	var r *Refusal
	if errors.As(err, &r) {
		return &Refusal{r.Line + n, r.Reason}
	}
	text := err.Error()
	at := lineNumber.FindStringSubmatchIndex(text)
	if at == nil {
		return err
	}
	was, convErr := strconv.Atoi(text[at[2]:at[3]])
	if convErr != nil {
		return err
	}
	return errors.New(strings.Join([]string{text[:at[2]], text[at[3]:]}, fmt.Sprint(was+n)))
}
