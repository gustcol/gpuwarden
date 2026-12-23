// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package kubeyaml

import (
	"bytes"
	"context"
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
	return Read(context.Background(), data, nil, func(doc map[string]any, _ Place) error { return fn(doc) })
}

// Read is Documents with limits. It stops when ctx ends. check, when it is set,
// sees every parsed YAML document that may be an object, before the step that
// copies what aliases point at, with the number of lines before the document.
// Its error is returned as it is. JSON has no aliases and is not checked. fn also
// gets the place of the document.
func Read(ctx context.Context, data []byte, check func(doc *yaml.Node, linesBefore int) error, fn func(map[string]any, Place) error) error {
	r := reader{ctx: ctx, check: check, fn: func(doc map[string]any, at Place) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return fn(doc, at)
	}}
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
		if data, line, err = jsonValues(data, r.fn); err != nil {
			return err
		}
	}
	return r.yamlChunks(data, line)
}

// jsonValues reads JSON values one after the other. When that fails at the
// first or second one, kubectl reads on as YAML: the text that is left is
// returned with the number of its first line.
func jsonValues(data []byte, fn func(map[string]any, Place) error) ([]byte, int, error) {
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
		start := end - len(raw)
		doc, place, err := jsonObject(raw, line+bytes.Count(data[done:start], []byte("\n")))
		if err != nil {
			return nil, 0, &Refusal{line, err.Error()}
		}
		if doc != nil {
			if err := fn(doc, place); err != nil {
				return nil, 0, err
			}
		}
		line += bytes.Count(data[done:end], []byte("\n"))
		done = end
	}
}

// jsonObject decodes one JSON object that starts on the given line, or returns
// nil for null. A repeated name is an error, which encoding/json does not
// report.
func jsonObject(raw []byte, line int) (map[string]any, Place, error) {
	v, place, err := newJSONReader(raw, line).value()
	if err != nil || v == nil {
		return nil, place, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, place, errors.New("a JSON value that is not an object")
	}
	return m, place, nil
}

var errJSON = errors.New("JSON that cannot be read")

// value reads one value. The place of a list has those of its entries.
func (r *jsonReader) value() (any, Place, error) {
	tok, err := r.dec.Token()
	if err != nil {
		return nil, Place{}, errJSON
	}
	place := Place{Line: r.here()}
	switch t := tok.(type) {
	case json.Number:
		if i, err := strconv.Atoi(t.String()); err == nil {
			return i, place, nil
		}
		f, err := t.Float64()
		if err != nil {
			return nil, place, errors.New("a number that is too large")
		}
		return f, place, nil
	case json.Delim:
		if t == '[' {
			list := []any{}
			for r.dec.More() {
				v, at, err := r.value()
				if err != nil {
					return nil, place, err
				}
				list, place.Items = append(list, v), append(place.Items, at)
			}
			_, err = r.dec.Token()
			return list, place, err
		}
		m := map[string]any{}
		for r.dec.More() {
			key, err := r.dec.Token()
			if err != nil {
				return nil, place, errJSON
			}
			name, _ := key.(string)
			if _, again := m[name]; again {
				return nil, place, errors.New("a repeated key")
			}
			v, at, err := r.value()
			if err != nil {
				return nil, place, err
			}
			m[name] = v
			if _, isList := v.([]any); isList && name == "items" {
				place.Items = at.Items
			}
		}
		_, err = r.dec.Token()
		return m, place, err
	}
	return tok, place, nil // string, bool or nil
}

type reader struct {
	ctx   context.Context
	check func(*yaml.Node, int) error
	fn    func(map[string]any, Place) error
}

// text fails when ctx ends, so parsing one large document can be stopped.
type text struct {
	ctx context.Context
	r   io.Reader
}

func (t text) Read(p []byte) (int, error) {
	if err := t.ctx.Err(); err != nil {
		return 0, err
	}
	return t.r.Read(p)
}

// yamlChunks cuts the text at every line that starts with "---". line is the
// number of its first line.
func (r *reader) yamlChunks(data []byte, line int) error {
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
				if err := r.yamlChunk(chunk.Bytes(), first); err != nil {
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
	return r.yamlChunk(chunk.Bytes(), first)
}

func (r *reader) yamlChunk(data []byte, line int) error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	dec := yaml.NewDecoder(text{r.ctx, bytes.NewReader(data)})
	var node yaml.Node
	if err := dec.Decode(&node); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return moveLine(err, line-1)
	}
	// kubectl refuses a document that is not an object. It stands for an empty
	// one here, whatever tags or keys it uses.
	doc := map[string]any{}
	if mayBeObject(&node) {
		if r.check != nil {
			if err := r.check(&node, line-1); err != nil {
				return err
			}
		}
		err := checkTags(data, &node)
		if err == nil {
			doc, err = Decode(&node)
		}
		if err != nil {
			return moveLine(err, line-1)
		}
	} else if isJSONPatch(&node) {
		return moveLine(&Refusal{node.Content[0].Line, patchRefusal}, line-1)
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
	finder := placeFinder{line: fileLines(data, line), lists: map[*yaml.Node][]Place{}}
	return r.fn(doc, finder.place(node.Content[0]))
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
