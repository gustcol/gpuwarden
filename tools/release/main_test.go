// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestArchiveIsReproducible(t *testing.T) {
	entries := []entry{{"LICENSE", 0o644, []byte("text")}, {"gpuwarden", 0o755, []byte("binary")}}
	var a, b bytes.Buffer
	for _, w := range []*bytes.Buffer{&a, &b} {
		if err := writeArchive(w, entries); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("the same entries gave different bytes")
	}
	gz, err := gzip.NewReader(&a)
	if err != nil {
		t.Fatal(err)
	}
	if !gz.ModTime.IsZero() || gz.Name != "" {
		t.Errorf("gzip header carries time %v and name %q", gz.ModTime, gz.Name)
	}
	tr := tar.NewReader(gz)
	for _, want := range entries {
		h, err := tr.Next()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		if h.Name != want.name || h.Mode != want.mode || !h.ModTime.Equal(modTime) ||
			h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" || !bytes.Equal(data, want.data) {
			t.Errorf("unexpected entry %+v", h)
		}
	}
	if _, err := tr.Next(); err != io.EOF {
		t.Errorf("more entries than expected: %v", err)
	}
}

func TestKrewManifest(t *testing.T) {
	var archives []archive
	for i, p := range platforms {
		archives = append(archives, archive{p, archiveName("v1.2.3", p), strings.Repeat(string(rune('a'+i)), 64)})
	}
	out, err := krewManifest("v1.2.3", archives)
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Kind     string
		Metadata struct{ Name string }
		Spec     struct {
			Version          string
			ShortDescription string `yaml:"shortDescription"`
			Platforms        []struct {
				Selector struct {
					MatchLabels map[string]string `yaml:"matchLabels"`
				}
				URI, SHA256, Bin string
			}
		}
	}
	if err := yaml.Unmarshal(out, &m); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if m.Kind != "Plugin" || m.Metadata.Name != "gpuwarden" || m.Spec.Version != "v1.2.3" {
		t.Errorf("header: %+v", m)
	}
	// krew-index rejects longer short descriptions.
	if len(m.Spec.ShortDescription) > 50 {
		t.Errorf("shortDescription has %d characters", len(m.Spec.ShortDescription))
	}
	if len(m.Spec.Platforms) != len(platforms) {
		t.Fatalf("%d platforms", len(m.Spec.Platforms))
	}
	for i, p := range m.Spec.Platforms {
		a := archives[i]
		want := repoURL + "/releases/download/v1.2.3/gpuwarden-v1.2.3-" + a.OS + "-" + a.Arch + ".tar.gz"
		if p.Selector.MatchLabels["os"] != a.OS || p.Selector.MatchLabels["arch"] != a.Arch ||
			p.URI != want || p.SHA256 != a.SHA256 || p.Bin != "gpuwarden" {
			t.Errorf("platform %d: %+v", i, p)
		}
	}
}

func TestVersions(t *testing.T) {
	for _, v := range []string{"v0.1.0", "v1.0.0-rc.1"} {
		if !safeVersion.MatchString(v) || !tagVersion.MatchString(v) {
			t.Errorf("%q is a release tag", v)
		}
	}
	for _, v := range []string{"0.0.2-dev+0a067e0.dirty", "v1", "v01.0.0"} {
		if !safeVersion.MatchString(v) || tagVersion.MatchString(v) {
			t.Errorf("%q is a version but not a release tag", v)
		}
	}
	for _, v := range []string{"", "-x", "v1.0.0 -X a=b", "../v1", `v1"`, "v1$(id)"} {
		if safeVersion.MatchString(v) {
			t.Errorf("%q must be refused", v)
		}
	}
}

// The toolchain is named in three places. They must agree, or a dry run does
// not build what the release builds.
func TestOneGoRelease(t *testing.T) {
	number := strings.TrimPrefix(goToolchain, "go")
	for file, want := range map[string]string{
		"../../.github/workflows/release.yml": `go-version: "` + number + `"`,
		"../../Dockerfile":                    "FROM golang:" + number + "-",
	} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), want) {
			t.Errorf("%s does not contain %q", file, want)
		}
	}
}

// The workflow and `make release-dry` build through this command and nothing
// else.
func TestOneWayToBuild(t *testing.T) {
	for file, want := range map[string]string{
		"../../.github/workflows/release.yml": `go run ./tools/release -version "$TAG" -out dist`,
		"../../Makefile":                      `go run ./tools/release -version "$(VERSION)" -out dist`,
	} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), want) || strings.Contains(string(data), "GOARCH=") {
			t.Errorf("%s does not build through tools/release alone", file)
		}
	}
}
