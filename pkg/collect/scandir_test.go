// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func podDoc(name string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: " + name + ", namespace: t}\nspec: {containers: [{name: c, image: x}]}\n"
}

func writeTree(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mklink(t *testing.T, target, name string) {
	t.Helper()
	if err := os.Symlink(target, name); err != nil {
		t.Skip("symlinks not available:", err)
	}
}

func resNames(r DirResult) []string {
	var out []string
	for _, x := range r.Resources {
		out = append(out, x.Name())
	}
	return out
}

func TestScanDirFollowsADirectorySymlinkInsideRoot(t *testing.T) {
	root := t.TempDir()
	writeTree(t, filepath.Join(root, "real", "a.yaml"), podDoc("a"))
	mklink(t, filepath.Join(root, "real"), filepath.Join(root, "alias"))
	writeTree(t, filepath.Join(root, "top.yaml"), podDoc("top"))
	// A relative link works as well.
	writeTree(t, filepath.Join(root, "other", "b.yaml"), podDoc("b"))
	mklink(t, "other", filepath.Join(root, "rel"))
	got, err := ScanDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Skipped) != 0 {
		t.Fatalf("skipped: %+v", got.Skipped)
	}
	// real/a.yaml is reached once even though alias points at the same tree,
	// and other/b.yaml once as well.
	if n := strings.Join(resNames(got), ","); n != "a,b,top" {
		t.Fatalf("resources = %s, want a,b,top", n)
	}
}

func TestScanDirReadsATreeOnlyReachedThroughALink(t *testing.T) {
	root := t.TempDir()
	// "aaa" sorts first and is a link, so the tree is first met through it.
	writeTree(t, filepath.Join(root, "zzz-real", "deep", "a.yaml"), podDoc("a"))
	mklink(t, filepath.Join(root, "zzz-real"), filepath.Join(root, "aaa-link"))
	got, err := ScanDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Skipped) != 0 || len(got.Resources) != 1 {
		t.Fatalf("resources %v, skipped %+v", resNames(got), got.Skipped)
	}
}

func TestScanDirLinkLoopTerminates(t *testing.T) {
	root := t.TempDir()
	writeTree(t, filepath.Join(root, "sub", "a.yaml"), podDoc("a"))
	mklink(t, root, filepath.Join(root, "sub", "up"))
	got, err := ScanDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Join(resNames(got), ","); n != "a" {
		t.Fatalf("resources = %s, want a once", n)
	}
}

func TestScanDirDirectorySymlinkOutsideRootIsSkipped(t *testing.T) {
	outside := t.TempDir()
	writeTree(t, filepath.Join(outside, "secret.yaml"), "SECRET-TOKEN-VALUE: x\n")
	root := t.TempDir()
	writeTree(t, filepath.Join(root, "ok.yaml"), podDoc("ok"))
	mklink(t, outside, filepath.Join(root, "ext"))
	got, err := ScanDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Skipped) != 1 || got.Skipped[0].Path != "ext" || !strings.Contains(got.Skipped[0].Reason, "outside the scanned directory") {
		t.Fatalf("skipped = %+v", got.Skipped)
	}
	if strings.Contains(got.Skipped[0].Reason, "SECRET") || len(got.Resources) != 1 {
		t.Fatalf("unexpected: %+v %v", got.Skipped, resNames(got))
	}
}

func TestScanDirArgumentThatIsASymlink(t *testing.T) {
	real := t.TempDir()
	writeTree(t, filepath.Join(real, "sub", "a.yaml"), podDoc("a"))
	writeTree(t, filepath.Join(real, "b.yaml"), podDoc("b"))
	base := t.TempDir()
	lnk := filepath.Join(base, "scan")
	mklink(t, real, lnk)
	got, err := ScanDir(lnk)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Skipped) != 0 || strings.Join(resNames(got), ",") != "b,a" {
		t.Fatalf("resources %v, skipped %+v", resNames(got), got.Skipped)
	}
}

// The file is opened first and the open handle is compared with the file at
// the resolved path, so a swap between the check and the read is caught.
func TestReadVerifiedRejectsASwappedFile(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, filepath.Join(dir, "a.yaml"), podDoc("a"))
	writeTree(t, filepath.Join(dir, "b.yaml"), podDoc("b"))
	want, err := os.Stat(filepath.Join(dir, "a.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if data, err := readVerified(filepath.Join(dir, "a.yaml"), want, &Budget{}); err != nil || len(data) == 0 {
		t.Fatalf("same file: %v", err)
	}
	if _, err := readVerified(filepath.Join(dir, "b.yaml"), want, &Budget{}); err == nil {
		t.Fatal("a different file than the one checked must be refused")
	}
}

func TestScanDirMalformedObjectsAreSkipped(t *testing.T) {
	root := t.TempDir()
	writeTree(t, filepath.Join(root, "ok.yaml"), podDoc("ok"))
	writeTree(t, filepath.Join(root, "bad.yaml"), "kind: [SECRET]\n---\nkind: Pod\nmetadata: SECRET\n---\n"+podDoc("fine"))
	got, err := ScanDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Skipped) != 2 {
		t.Fatalf("skipped = %+v, want two objects", got.Skipped)
	}
	for _, s := range got.Skipped {
		if s.Path != "bad.yaml" || strings.Contains(s.Reason, "SECRET") {
			t.Errorf("bad skip entry %+v", s)
		}
	}
	if n := strings.Join(resNames(got), ","); n != "fine,ok" {
		t.Fatalf("resources = %s", n)
	}
}

func TestNamesForTextOutput(t *testing.T) {
	for _, c := range []struct{ name, quoted, escaped string }{
		{"pod.yaml", "pod.yaml", "pod.yaml"},
		{"é #1 # a::b [x]", "é #1 # a::b [x]", "é #1 # a::b [x]"},
		{"a ## b", `"a \x23\x23 b"`, `a \x23\x23 b`},
		{"##teamcity[x 'y']", `"\x23\x23teamcity[x 'y']"`, `\x23\x23teamcity[x 'y']`},
		{"a\n::error::x", `"a\n::error::x"`, `a\n::error::x`},
		{"\x1b[31m\u202e", `"\x1b[31m\u202e"`, `\x1b[31m\u202e`},
		{"a ##vso[task.x]b", `"a \x23\x23vso[task.x]b"`, `a \x23\x23vso[task.x]b`},
		{"##VsO[x]", `"\x23\x23VsO[x]"`, `\x23\x23VsO[x]`},
		{"##[error]x", `"\x23\x23[error]x"`, `\x23\x23[error]x`},
		{"###[error]##[x", `"\x23\x23\x23[error]\x23\x23[x"`, `\x23\x23\x23[error]\x23\x23[x`},
		{"#\u200b#[x]", `"#\u200b#[x]"`, `#\u200b#[x]`},
	} {
		if got := Quoted(c.name); got != c.quoted {
			t.Errorf("Quoted(%q) = %s, want %s", c.name, got, c.quoted)
		}
		if got := Escaped(c.name); got != c.escaped {
			t.Errorf("Escaped(%q) = %s, want %s", c.name, got, c.escaped)
		}
	}
}
