// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// A new module, a new version or an edited notice makes this fail.
func TestNoticesAreCurrent(t *testing.T) {
	want, err := notices("../..")
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("../../" + noticesFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s is out of date: run \"make notices\" and commit the result", noticesFile)
	}
}

// Every module that is linked into the binary, on any release platform, has
// its section. This does not rely on how notices() reads go.mod.
func TestEveryLinkedModuleHasNotices(t *testing.T) {
	text, err := os.ReadFile("../../" + noticesFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range platforms {
		cmd := exec.Command("go", "list", "-deps", "-f",
			"{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}", "../../cmd/gpuwarden")
		cmd.Env = append(os.Environ(), "GOOS="+p.OS, "GOARCH="+p.Arch, "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		for _, module := range strings.Split(string(out), "\n") {
			if module != "" && !strings.Contains(string(text), "\n"+module+"\n") {
				t.Errorf("%s/%s links %s, which %s does not cover", p.OS, p.Arch, module, noticesFile)
			}
		}
	}
}

func TestModuleWithoutLicenseIsAnError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/NOTICE", []byte("n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := moduleSection(&bytes.Buffer{}, "example.com/m v1.0.0", dir); err == nil {
		t.Error("a module with only a NOTICE passed")
	}
}
