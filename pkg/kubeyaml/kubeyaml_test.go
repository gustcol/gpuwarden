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
// "known" marks a difference that hides nothing: for a field that is not a
// string the API server refuses what kubectl sends.
func TestSameValuesAsKubectl(t *testing.T) {
	data, err := os.ReadFile("testdata/differential.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name, YAML, Stricter, Known string
		Want                        json.RawMessage
		Error                       bool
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
			if c.Known == "" {
				t.Errorf("%s: %q is %s, kubectl reads %s", c.Name, c.YAML, out, c.Want)
			}
		} else if c.Known != "" {
			t.Errorf("%s: no difference left, remove the mark", c.Name)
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
