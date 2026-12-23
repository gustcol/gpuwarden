// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// lines scans a directory holding one file and returns "name@line" for every
// object read.
func lines(t *testing.T, name, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := ScanDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Origins) != len(r.Resources) {
		t.Fatalf("%d origins for %d resources", len(r.Origins), len(r.Resources))
	}
	var out []string
	for i, res := range r.Resources {
		if filepath.Base(r.Origins[i].File) != name {
			t.Errorf("file = %s, want %s", r.Origins[i].File, name)
		}
		out = append(out, fmt.Sprintf("%s@%d", res.Name(), r.Origins[i].Line))
	}
	return strings.Join(out, " ")
}

func TestScanDirRecordsTheLineOfEveryResource(t *testing.T) {
	const v1 = "apiVersion: v1\n"
	pod := func(name string) string { return v1 + "kind: Pod\nmetadata: {name: " + name + "}\n" }
	cases := []struct{ name, file, content, want string }{
		{"several documents", "a.yaml", "# a comment\n" + pod("one") + "---\n\n# another\n" + pod("two") + "---\n---\n" + pod("three"),
			"one@2 two@8 three@13"},
		{"separators with text", "s.yaml", "--- # first\n" + pod("one") + "--- # second\n--- # third\n" + pod("two") + "---   \n" + pod("three"),
			"one@2 two@7 three@11"},
		{"an ignored document before", "v.yaml", "replicas: 1\nx: !Ref y\n---\n" + pod("one"), "one@4"},
		{"list objects, nested", "l.yaml", v1 + `kind: List
items:
  - apiVersion: v1
    kind: Pod
    metadata: {name: one}
  - apiVersion: v1
    kind: PodList
    items:
      - kind:
        metadata: {name: two}
      - 7
      -
        # a comment
        metadata: {name: three}
---
` + pod("four"), "one@4 two@10 three@15 four@17"},
		{"an object of another kind with items", "i.yaml", v1 + "kind: Secret\nmetadata: {name: one}\nitems:\n- {apiVersion: v1, kind: Pod, metadata: {name: two}}\n", "one@1 two@5"},
		{"alias item", "al.yaml", "x: &p\n  apiVersion: v1\n  kind: Pod\n  metadata: {name: one}\n" + v1 + "kind: List\nitems:\n  - *p\n", "one@8"},
		{"items through a merge", "m.yaml", "x: &x\n  items:\n  - {apiVersion: v1, kind: Pod, metadata: {name: one}}\n" + v1 + "kind: List\n<<: [{a: 1}, *x]\n", "one@3"},
		{"json", "p.json", "\n{\n \"apiVersion\": \"v1\", \"kind\": \"List\",\n \"items\": [\n  {\"apiVersion\": \"v1\", \"kind\": \"Pod\", \"metadata\": {\"name\": \"one\"}},\n\n  {\n\"apiVersion\": \"v1\", \"kind\": \"Pod\", \"metadata\": {\"name\": \"two\", \"items\": [1]}}\n ]\n}\n", "one@5 two@7"},
		{"json values one after the other", "q.json", "{\"apiVersion\": \"v1\", \"kind\": \"Pod\", \"metadata\": {\"name\": \"one\"}}\n\n  {\"apiVersion\": \"v1\",\n \"kind\": \"Pod\", \"metadata\": {\"name\": \"two\"}}{\"apiVersion\": \"v1\", \"kind\": \"Pod\", \"metadata\": {\"name\": \"three\"}}", "one@1 two@3 three@4"},
		{"json, then yaml", "j.yaml", "{\"apiVersion\": \"v1\",\n\"kind\": \"Pod\", \"metadata\": {\"name\": \"one\"}}\n---\n" + pod("two"), "one@1 two@4"},
		{"crlf", "c.yaml", strings.ReplaceAll(pod("one")+"---\n"+pod("two"), "\n", "\r\n"), "one@1 two@5"},
		{"byte order mark", "b.yaml", "\ufeff# a\n" + pod("one") + "---\n\ufeff" + pod("two"), "one@2 two@6"},
		// YAML also ends a line at U+2028 and a lone CR. Git and GitHub do not.
		{"odd line breaks", "u.yaml", "# a\u2028# b\u0085# c\n" + pod("one") + "---\n# d\r# e\n" + pod("two"), "one@2 two@7"},
	}
	for _, c := range cases {
		if got := lines(t, c.file, c.content); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// Origins stay aligned when ConfigMaps are filtered out, and a file reached
// through a link is reported by its real path.
func TestScanDirOriginsSurviveTheFilterAndFollowLinks(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	doc := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: dropped}\n---\napiVersion: v1\nkind: Pod\nmetadata: {name: kept}\n"
	if err := os.WriteFile(filepath.Join(real, "a.yaml"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("real", "a.yaml"), filepath.Join(dir, "0-link.yaml")); err != nil {
		t.Skip(err)
	}
	r, err := ScanDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Resources) != 2 || len(r.Origins) != 2 {
		t.Fatalf("resources=%d origins=%d", len(r.Resources), len(r.Origins))
	}
	want, _ := filepath.EvalSymlinks(filepath.Join(real, "a.yaml"))
	for _, o := range r.Origins {
		if o.File != want || o.Line != 5 {
			t.Errorf("origin = %+v, want %s line 5", o, want)
		}
	}
}

// The Cilium config is cut down to a copy, which still has its origin.
func TestOriginOfAConfigMapThatIsCutDown(t *testing.T) {
	got := lines(t, "c.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: other}\n---\n"+
		"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: cilium-config, namespace: kube-system}\ndata: {enable-wireguard: \"true\", x: y}\n"+
		"---\napiVersion: v1\nkind: Pod\nmetadata: {name: p}\n")
	if want := "cilium-config@5 p@10"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
