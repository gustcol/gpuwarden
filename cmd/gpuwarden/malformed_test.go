// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An object that cannot be read as a Kubernetes resource is not dropped
// silently: it is a skipped input, so the scan is incomplete (exit 3).
func TestScanMalformedObjectsAreSkippedInputs(t *testing.T) {
	cases := map[string]string{
		"kind not a string":      "kind: [SECRET-TOKEN-VALUE]\nmetadata: {name: x}\n",
		"apiVersion not string":  "apiVersion: {a: SECRET-TOKEN-VALUE}\nkind: Pod\nmetadata: {name: x}\n",
		"metadata a string":      "apiVersion: v1\nkind: Pod\nmetadata: SECRET-TOKEN-VALUE\n",
		"containers a string":    "apiVersion: v1\nkind: Pod\nmetadata: {name: x, namespace: team-a}\nspec: {containers: SECRET-TOKEN-VALUE}\n",
		"initContainers a map":   "apiVersion: v1\nkind: Pod\nmetadata: {name: x, namespace: team-a}\nspec: {containers: [], initContainers: {a: SECRET-TOKEN-VALUE}}\n",
		"template spec a string": "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: x, namespace: team-a}\nspec: {template: {spec: SECRET-TOKEN-VALUE}}\n",
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "pod.yaml", okPod)
			writeFile(t, dir, "bad.yaml", doc)
			jsonPath := filepath.Join(t.TempDir(), "r.json")
			code, errOut := scanDirCode(t, "--dir", dir, "--fail-on", "critical", "--json", jsonPath)
			if code != 3 {
				t.Fatalf("exit %d, want 3; stderr:\n%s", code, errOut)
			}
			if !strings.Contains(errOut, "bad.yaml") || strings.Contains(errOut, "SECRET-TOKEN-VALUE") {
				t.Errorf("stderr should name the file and not quote it:\n%s", errOut)
			}
			data, err := os.ReadFile(jsonPath)
			if err != nil {
				t.Fatal(err)
			}
			var rep struct {
				SkippedInputs []struct{ Path, Reason string } `json:"skippedInputs"`
			}
			if err := json.Unmarshal(data, &rep); err != nil {
				t.Fatal(err)
			}
			if len(rep.SkippedInputs) != 1 || rep.SkippedInputs[0].Path != "bad.yaml" {
				t.Errorf("skippedInputs = %+v, want one entry for bad.yaml", rep.SkippedInputs)
			}
			if strings.Contains(string(data), "SECRET-TOKEN-VALUE") {
				t.Error("report quotes file content")
			}
			if code, _ = scanDirCode(t, "--dir", dir, "--fail-on", "critical", "--allow-skipped"); code != 0 {
				t.Errorf("allow-skipped: exit %d, want 0", code)
			}
		})
	}
}
