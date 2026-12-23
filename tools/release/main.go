// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Command release builds the release files: one archive per platform with the
// binary, LICENSE and THIRD_PARTY_NOTICES, SHA256SUMS over the archives, and
// the krew manifest. With -notices it rewrites THIRD_PARTY_NOTICES instead.
// The release workflow and `make release-dry` both run it, from the
// repository root. It signs and publishes nothing.
//
// The same source, version and Go release give the same bytes: the build uses
// -trimpath without VCS stamping, and archive entries have a fixed order,
// owner, mode and time.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"
	"time"
)

// goToolchain is the Go release that builds the binaries. A test keeps the
// release workflow and the Dockerfile on the same one.
const goToolchain = "go1.27.5"

const repoURL = "https://github.com/gustcol/gpuwarden"

// platforms are listed in the order of the files in SHA256SUMS.
var platforms = []platform{
	{"darwin", "amd64"}, {"darwin", "arm64"},
	{"linux", "amd64"}, {"linux", "arm64"},
}

// modTime is the time of every archive entry.
var modTime = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)

var (
	// safeVersion limits what reaches file names and the linker flags.
	safeVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]*$`)
	// tagVersion is what a release tag looks like. Only such a version gets a
	// krew manifest, because krew wants a semantic version with a leading v.
	tagVersion = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$`)
)

//go:embed krew.yaml.tmpl
var krewTemplate string

type platform struct{ OS, Arch string }

type archive struct {
	platform
	Name   string
	SHA256 string
}

type entry struct {
	name string
	mode int64
	data []byte
}

func main() {
	version := flag.String("version", "", "version to stamp, for a release the tag (v0.1.0)")
	out := flag.String("out", "dist", "output directory, must be empty or absent")
	update := flag.Bool("notices", false, "rewrite "+noticesFile+" from go.mod and stop")
	flag.Parse()
	var err error
	if *update {
		err = writeNotices()
	} else {
		err = run(*version, *out)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

// writeNotices takes the Go license texts from the release toolchain.
func writeNotices() error {
	if err := os.Setenv("GOTOOLCHAIN", goToolchain); err != nil {
		return err
	}
	text, err := notices(".")
	if err != nil {
		return err
	}
	return os.WriteFile(noticesFile, text, 0o644)
}

func run(version, out string) error {
	if !safeVersion.MatchString(version) {
		return fmt.Errorf("-version %q: give a version such as v0.1.0", version)
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	old, err := os.ReadDir(out)
	if err != nil {
		return err
	}
	if len(old) > 0 {
		return fmt.Errorf("%s is not empty", out)
	}
	license, err := os.ReadFile("LICENSE")
	if err != nil {
		return fmt.Errorf("run from the repository root: %w", err)
	}
	thirdParty, err := os.ReadFile(noticesFile)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "gpuwarden-release-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	var archives []archive
	for _, p := range platforms {
		name := archiveName(version, p)
		fmt.Println("building", filepath.Join(out, name))
		bin, err := build(version, p, filepath.Join(tmp, p.OS+"-"+p.Arch))
		if err != nil {
			return err
		}
		var buf bytes.Buffer
		if err := writeArchive(&buf, []entry{
			{"LICENSE", 0o644, license},
			{noticesFile, 0o644, thirdParty},
			{"gpuwarden", 0o755, bin},
		}); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(out, name), buf.Bytes(), 0o644); err != nil {
			return err
		}
		archives = append(archives, archive{p, name, fmt.Sprintf("%x", sha256.Sum256(buf.Bytes()))})
	}

	sums := checksums(archives)
	if err := os.WriteFile(filepath.Join(out, "SHA256SUMS"), []byte(sums), 0o644); err != nil {
		return err
	}
	fmt.Print(sums)

	if !tagVersion.MatchString(version) {
		fmt.Printf("no krew manifest: %s is not a release tag\n", version)
		return nil
	}
	manifest, err := krewManifest(version, archives)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "gpuwarden.yaml"), manifest, 0o644)
}

func archiveName(version string, p platform) string {
	return fmt.Sprintf("gpuwarden-%s-%s-%s.tar.gz", version, p.OS, p.Arch)
}

// build compiles one static binary into path and returns it.
func build(version string, p platform, path string) ([]byte, error) {
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false",
		"-ldflags", "-s -w -X main.version="+version, "-o", path, "./cmd/gpuwarden")
	// The later value wins, so these replace whatever the caller has set.
	cmd.Env = append(os.Environ(),
		"GOTOOLCHAIN="+goToolchain, "CGO_ENABLED=0", "GOFLAGS=-mod=readonly",
		"GOOS="+p.OS, "GOARCH="+p.Arch, "GOAMD64=v1", "GOARM64=v8.0", "GOEXPERIMENT=")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go build for %s/%s: %w", p.OS, p.Arch, err)
	}
	return os.ReadFile(path)
}

// writeArchive writes a .tar.gz that depends only on the entries.
func writeArchive(w io.Writer, entries []entry) error {
	gz, err := gzip.NewWriterLevel(w, gzip.BestCompression)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{Typeflag: tar.TypeReg, Name: e.name, Mode: e.mode,
			Size: int64(len(e.data)), ModTime: modTime, Format: tar.FormatUSTAR}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(e.data); err != nil {
			return err
		}
	}
	return errors.Join(tw.Close(), gz.Close())
}

// checksums is the content of SHA256SUMS, in the format of sha256sum.
func checksums(archives []archive) string {
	var b strings.Builder
	for _, a := range archives {
		fmt.Fprintf(&b, "%s  %s\n", a.SHA256, a.Name)
	}
	return b.String()
}

func krewManifest(version string, archives []archive) ([]byte, error) {
	t, err := template.New("krew").Option("missingkey=error").Parse(krewTemplate)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	err = t.Execute(&buf, struct {
		Version, RepoURL string
		Archives         []archive
	}{version, repoURL, archives})
	return buf.Bytes(), err
}
