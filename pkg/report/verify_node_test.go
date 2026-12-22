// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/report"
)

// gpuwarden report --verify accepts a probe result with no node, so the schema
// must not require one.
func TestVerifyParserAndSchemaAgreeThatNodeIsOptional(t *testing.T) {
	doc := `{"schemaVersion":"1","tool":{"name":"gpuwarden","version":"t"},"cli":"kubectl","platform":"kubernetes",
"runId":"r","node":"","kept":false,"startedAt":"2026-01-02T03:04:05Z","finishedAt":"2026-01-02T03:04:06Z",
"probes":[{"id":"B2","name":"shm","verdict":"PASS","reason":"ok",
"broken":{"outcome":"FOUND","detail":"d","namespaces":["a"]},
"isolated":{"outcome":"NOT_FOUND","detail":"d","namespaces":["a"]}}],
"summary":{"pass":1,"leak":0,"inconclusive":0},"exitCode":0}`
	v, err := report.ParseVerify([]byte(doc))
	if err != nil {
		t.Fatalf("parser rejects a file without node: %v", err)
	}
	if len(v.Probes) != 1 {
		t.Fatalf("probes = %d", len(v.Probes))
	}
	raw, err := os.ReadFile("../../docs/verify.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Defs struct {
			Mode struct {
				Required []string `json:"required"`
			} `json:"mode"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	for _, r := range schema.Defs.Mode.Required {
		if r == "node" {
			t.Error("verify.schema.json still requires node on broken and isolated")
		}
	}
}
