// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestScanPlatformSubjects(t *testing.T) {
	dir, cfg := t.TempDir(), t.TempDir()
	writeFile(t, dir, "m.yaml", twoNamespaces)
	writeFile(t, cfg, "scan.yaml", "platformSubjects: ['User:kube-apiserver']\n")
	writeFile(t, cfg, "bad.yaml", "platformSubjects: ['Group:system:authenticated']\n")

	want := []string{"User:k3s-cloud-controller-manager", "User:kube-apiserver"}
	r, _ := scanReport(t, "--dir", dir, "--config", filepath.Join(cfg, "scan.yaml"), "--platform-subjects", "User:k3s-cloud-controller-manager")
	if r.Scope == nil || !slices.Equal(r.Scope.PlatformSubjects, want) {
		t.Errorf("scope = %+v", r.Scope)
	}
	for name, args := range map[string][]string{
		"broad group": {"--dir", dir, "--platform-subjects", "Group:system:authenticated"},
		"wildcard":    {"--dir", dir, "--platform-subjects", "User:*"},
		"no kind":     {"--dir", dir, "--platform-subjects", "kube-apiserver"},
		"config":      {"--dir", dir, "--config", filepath.Join(cfg, "bad.yaml")},
		"slurm":       {"--slurm-dir", dir, "--platform-subjects", "User:a"},
	} {
		code, _, errOut := capture(t, func() int { return run(append([]string{"scan"}, args...)) })
		if code != 2 || errOut == "" {
			t.Errorf("%s: exit %d, %s", name, code, strings.TrimSpace(errOut))
		}
	}
}

// A config file shared with the Kubernetes scans does not stop another scan,
// and the controls reading says who was trusted.
func TestPlatformSubjectsElsewhere(t *testing.T) {
	dir, cfg := t.TempDir(), t.TempDir()
	writeFile(t, dir, "m.yaml", twoNamespaces)
	writeFile(t, cfg, "scan.yaml", "platformSubjects: ['User:kube-apiserver']\n")
	config := filepath.Join(cfg, "scan.yaml")
	_, _, errOut := capture(t, func() int {
		return run([]string{"scan", "--slurm-dir", "../../test/fixtures/slurm/bad", "--config", config})
	})
	if strings.Contains(errOut, "--platform-subjects") {
		t.Errorf("slurm: %s", errOut)
	}
	out := filepath.Join(cfg, "r.json")
	capture(t, func() int { return run([]string{"scan", "--dir", dir, "--config", config, "--json", out}) })
	_, text, _ := capture(t, func() int { return run([]string{"controls", "--results", out}) })
	if !strings.Contains(text, "1 users or groups were declared") {
		t.Errorf("controls:\n%s", text)
	}
}
