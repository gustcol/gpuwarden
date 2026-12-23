// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package kubeyaml

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func decode(text string) (map[string]any, error) {
	var node yaml.Node
	if err := yaml.Unmarshal([]byte(text), &node); err != nil {
		return nil, err
	}
	if node.IsZero() { // an empty text has no document
		return nil, nil
	}
	if err := checkTags([]byte(text), &node); err != nil {
		return nil, err
	}
	return Decode(&node)
}

// normal turns a value into what a JSON reader sees, with numbers as text.
func normal(t *testing.T, data []byte) any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// testdata/differential.json holds what sigs.k8s.io/yaml v1.6.0 YAMLToJSON
// returns for each text ("want"), or that it returns an error ("error").
// "stricter" marks a text we refuse on purpose although kubectl takes it.
func TestSameValuesAsKubectl(t *testing.T) {
	data, err := os.ReadFile("testdata/differential.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name, YAML, Stricter string
		Want                 json.RawMessage
		Error                bool
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 150 {
		t.Fatalf("only %d cases", len(cases))
	}
	for _, c := range cases {
		got, err := decode(c.YAML)
		if c.Error || c.Stricter != "" {
			if err == nil {
				t.Errorf("%s: %q was read as %v, want an error", c.Name, c.YAML, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %q: %v, want %s", c.Name, c.YAML, err, c.Want)
			continue
		}
		out, err := json.Marshal(got)
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		if !reflect.DeepEqual(normal(t, out), normal(t, c.Want)) {
			t.Errorf("%s: %q is %s, kubectl reads %s", c.Name, c.YAML, out, c.Want)
		}
	}
}

func TestRefusalQuotesNothing(t *testing.T) {
	for _, text := range []string{
		"a: 1\nm: {SECRET: 1, SECRET: 2}\n", "a: 1\nm: {[SECRET]: 1}\n", "a: 1\nm: {SECRET: 1, <<: {SECRET: 2}}\n",
		"a: 1\nm: {!!int SECRET: 1}\n",
	} {
		_, err := decode(text)
		if err == nil || strings.Contains(err.Error(), "SECRET") || !strings.HasPrefix(err.Error(), "yaml: line 2: ") || Reason(err) == "" {
			t.Errorf("%q: %v", text, err)
		}
	}
}

// Merge keys can point at each other many times over. The work has to stay
// bounded.
func TestManyMergesEnd(t *testing.T) {
	var b strings.Builder
	b.WriteString("m0: &m0 {k: 1}\n")
	for i := 1; i <= 5000; i++ {
		fmt.Fprintf(&b, "m%d: &m%d {a: 1, <<: [*m%d, *m%d]}\n", i, i, i-1, i-1)
	}
	if _, err := decode(b.String()); err == nil {
		t.Error("want an error")
	}
	if _, err := decode("a: &a {b: 1, <<: *a}\n"); err == nil {
		t.Error("a map that merges itself was read")
	}
}

// The place of a value is looked up in the text. That may not mean reading a
// long line again for each value on it.
func TestLongLineIsQuick(t *testing.T) {
	text := "é: [" + strings.Repeat("é, ", 300_000) + "&a # c\n ! x]\n"
	done := make(chan error, 1)
	go func() {
		_, err := decode(text)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || Reason(err) == "" {
			t.Errorf("the tag at the end of a long line was missed: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("still busy after 20 seconds")
	}
}

func TestPositions(t *testing.T) {
	text := []byte(strings.Repeat("é", 63) + "ab\r\n" + strings.Repeat("x😀", 100) + "\u2028\n" + strings.Repeat("y", 130) + "z")
	p := newPositions(text)
	for _, c := range []struct {
		line, column int
		want         string
	}{{1, 1, "é"}, {1, 63, "é"}, {1, 64, "a"}, {1, 65, "b"}, {2, 1, "x"}, {2, 2, "😀"}, {2, 200, "😀"}, {3, 1, "\n"}, {4, 1, "y"}, {4, 131, "z"}} {
		if got := string(p.from(c.line, c.column)); !strings.HasPrefix(got, c.want) {
			t.Errorf("line %d, column %d: %.8q, want %q", c.line, c.column, got, c.want)
		}
	}
	if p.from(0, 1) != nil || p.from(6, 1) != nil || len(p.from(4, 500)) != 0 {
		t.Error("a place outside the text")
	}
}
