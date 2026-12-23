// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// testdata/files.json holds whole files and the objects kubectl reads from
// each: the result of resource.Builder in k8s.io/cli-runtime v0.38.0, the code
// behind "kubectl apply -f". error means it also reported an error.
//
// Each file must give the same objects, or not be clean. "reads" says which of
// the two is expected here: "same" or "refused". "more" is a file where kubectl
// gives up on an object that we read.
func TestSameObjectsAsKubectl(t *testing.T) {
	data, err := os.ReadFile("testdata/files.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name, File, Reads string
		Objects           []json.RawMessage
		Error             bool
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 60 {
		t.Fatalf("only %d cases", len(cases))
	}
	for _, c := range cases {
		res, err := Decode([]byte(c.File))
		clean := err == nil
		var got []string
		for _, r := range res {
			if model.Malformed(r) != "" {
				clean = false
				continue
			}
			b, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, sameText(t, b))
		}
		if want := c.Reads != "refused"; clean != want {
			t.Errorf("%s: clean = %v, want %v (%v)\n%s", c.Name, clean, want, err, c.File)
		}
		if !clean {
			continue
		}
		var want []string
		for _, o := range c.Objects {
			want = append(want, sameText(t, o))
		}
		slices.Sort(got)
		slices.Sort(want)
		if c.Reads == "more" {
			if !c.Error || len(got) <= len(want) {
				t.Errorf("%s: kubectl does not read less", c.Name)
			}
			got = slices.DeleteFunc(got, func(o string) bool { return !slices.Contains(want, o) })
		} else if c.Error {
			t.Errorf("%s: kubectl reports an error and we do not", c.Name)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: read\n%s\nkubectl reads\n%s", c.Name, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

// sameText writes JSON in one form, with every digit of the numbers.
func sameText(t *testing.T, data []byte) string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLineNumbersCountFromTheTopOfTheFile(t *testing.T) {
	for file, want := range map[string]string{
		"a: 1\n---\nb: 1\nb: 2\n":         "line 4: a repeated key",
		"a: 1\n---\nb: 1\nc: [\n":         "line 4",
		"---\na: 1\n---\n\nb: 1\nb: 2\n":  "line 6: a repeated key",
		"{\"a\": 1}\n\n---\nb: 1\nb: 2\n": "line 5: a repeated key",
		"a: 1\n--- b\n":                   "line 2: text after a document separator, which kubectl does not accept",
	} {
		_, err := Decode([]byte(file))
		if err == nil {
			t.Errorf("%q: no error", file)
		} else if got := parseLocation(err); !strings.HasPrefix(got, want) {
			t.Errorf("%q: %q, want %q", file, got, want)
		}
	}
}
