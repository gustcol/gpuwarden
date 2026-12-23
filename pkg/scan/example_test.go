// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package scan_test

import (
	"context"
	"errors"
	"fmt"
	"log"

	"github.com/gustcol/gpuwarden/pkg/scan"
)

const manifest = `
apiVersion: v1
kind: Pod
metadata: {name: trainer, namespace: team-a}
spec:
  hostIPC: true
  automountServiceAccountToken: false
  containers:
  - name: main
    image: busybox
`

func Example() {
	result, err := scan.Run(context.Background(), scan.Input{
		Manifests: []scan.Manifest{{Name: "trainer.yaml", Data: []byte(manifest)}},
	}, scan.Options{Platform: "kubernetes"})
	if err != nil {
		log.Fatal(err) // also when the scan is incomplete
	}
	for _, f := range result.Findings {
		if f.Severity.AtLeast(scan.SeverityHigh) {
			fmt.Println(f.RuleID, f.Severity, f.Object.Namespace+"/"+f.Object.Name, f.Message)
		}
	}
	// Output:
	// GPW-001 critical team-a/trainer pod shares the host IPC namespace
}

// Objects that are already in memory, with a kind the caller could not read.
func ExampleRun_objects() {
	pod := map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "trainer", "namespace": "team-a"},
		"spec": map[string]any{
			"hostIPC":    true,
			"containers": []any{map[string]any{"name": "main"}},
		},
	}
	result, err := scan.Run(context.Background(), scan.Input{
		Objects:      []map[string]any{pod},
		NotCollected: []string{"NetworkPolicy"},
	}, scan.Options{Platform: "kubernetes", Rules: []string{"GPW-001", "GPW-010"}})
	if errors.Is(err, scan.ErrIncomplete) {
		// Other problems may exist, and a finding with Unconfirmed set may be wrong.
		for _, g := range result.Gaps {
			fmt.Println("gap:", g)
		}
	} else if err != nil {
		log.Fatal(err)
	}
	fmt.Println("complete:", result.Complete, "findings:", len(result.Findings))
	// Output:
	// gap: NetworkPolicy: the caller could not read this kind
	// gap: GPW-010: could not read NetworkPolicy
	// complete: false findings: 1
}
