// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	library "github.com/gustcol/gpuwarden/pkg/scan"
)

const differingPod = `apiVersion: apps/v1
kind: DaemonSet
metadata: {name: ds, namespace: tenant-a, uid: d}
spec:
  template:
    spec:
      hostPID: true
      containers: [{name: c, image: x}]
---
apiVersion: v1
kind: Pod
metadata:
  name: ds-abcde
  namespace: tenant-a
  uid: p
  ownerReferences: [{apiVersion: apps/v1, kind: DaemonSet, name: ds, uid: d, controller: true}]
spec:
  hostPID: true
  nodeSelector: {pool: secret-value}
  containers: [{name: c, image: x}]
`

// Every output says which pods differ from the template of a finding's object,
// and where, and never says with what.
func TestOutputsNameThePodsThatDiffer(t *testing.T) {
	repo(t, map[string]string{"k8s/x.yaml": differingPod})
	out := t.TempDir()
	jsonPath, htmlPath, sarifPath := filepath.Join(out, "r.json"), filepath.Join(out, "r.html"), filepath.Join(out, "r.sarif")
	_, text, errs := capture(t, func() int {
		return run([]string{"scan", "--dir", "k8s", "--json", jsonPath, "--html", htmlPath, "--sarif", sarifPath})
	})
	const sentence = "1 pod differs from the template: ds-abcde (spec.nodeSelector)"
	if !strings.Contains(text, sentence) {
		t.Errorf("text lacks the note: %s%s", text, errs)
	}
	for path, want := range map[string][]string{
		jsonPath:  {`"differingPods"`, `"name": "ds-abcde"`, `"fields"`, `"spec.nodeSelector"`, `"count": 1`},
		sarifPath: {`"differingPods"`, `"name": "ds-abcde"`, `"spec.nodeSelector"`},
		htmlPath:  {sentence},
	} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range want {
			if !strings.Contains(string(data), w) {
				t.Errorf("%s lacks %s", filepath.Base(path), w)
			}
		}
		if strings.Contains(string(data), "secret-value") {
			t.Errorf("%s holds a value of the pod", filepath.Base(path))
		}
	}
	if strings.Contains(text, "secret-value") {
		t.Errorf("text holds a value of the pod: %s", text)
	}
	result, err := library.Run(t.Context(), library.Input{Dir: "k8s"}, library.Options{})
	if err != nil {
		t.Fatal(err)
	}
	named := false
	for _, f := range result.Findings {
		if d := f.DifferingPods; d != nil {
			named = d.Count == 1 && d.Pods[0].Name == "ds-abcde" && slices.Equal(d.Pods[0].Fields, []string{"spec.nodeSelector"})
		}
	}
	if !named {
		t.Errorf("the library result names no pod: %+v", result.Findings)
	}
}
