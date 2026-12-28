// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"strings"
	"testing"
)

const contactLine = `{"schemaVersion":"1","type":"contact","time":"2026-03-01T10:00:00Z","node":"n1","namespace":"tenant-a","pod":"job-0","peer":"198.51.100.9","peerPort":443,"peerScope":"external","protocol":"tcp"}`

func TestContactRecords(t *testing.T) {
	flows, err := ReadFlows(strings.NewReader(contactLine), 0)
	if err != nil || len(flows) != 1 || !flows[0].NoOut || !flows[0].NoIn {
		t.Fatal(flows, err)
	}
	for name, line := range map[string]string{
		"with bytesIn":  strings.Replace(contactLine, `"contact"`, `"contact","bytesIn":0`, 1),
		"with bytesOut": strings.Replace(contactLine, `"contact"`, `"contact","bytesOut":1`, 1),
	} {
		if _, err := ReadFlows(strings.NewReader(line), 0); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestContactsAreNotZeroBytes(t *testing.T) {
	flows, err := ReadFlows(strings.NewReader(contactLine), 0)
	if err != nil {
		t.Fatal(err)
	}
	d := NewDataset()
	d.AddFlows("contacts", flows)
	res := Analyze(d, DefaultConfig())
	for _, r := range res.Rules {
		if r.ID == IDOutflow && (r.Status != StatusNotEvaluated || !strings.Contains(r.Reason, "byte counts")) {
			t.Errorf("%+v", r)
		}
		if r.ID == IDHiddenMiner && (r.Status != StatusDegraded || !strings.Contains(r.Reason, "no byte count")) {
			t.Errorf("%+v", r)
		}
	}
	// With one counted record the rule runs, and says what it lacks.
	counted := flows[0]
	counted.Type, counted.NoOut, counted.NoIn, counted.BytesOut = TypeFlow, false, false, 10
	d.AddFlows("counted", []Flow{counted})
	for _, r := range Analyze(d, DefaultConfig()).Rules {
		if r.ID == IDOutflow && (r.Status != StatusDegraded || !strings.Contains(r.Reason, "no count of bytes")) {
			t.Errorf("%+v", r)
		}
	}
}

// XLR-003 sums what leaves: a contact inside the cluster takes nothing from it.
func TestContactInClusterLeavesOutflow(t *testing.T) {
	counted := strings.Replace(contactLine, `"contact"`, `"flow","bytesOut":10,"bytesIn":1`, 1)
	inside := strings.Replace(contactLine, `"external"`, `"cluster"`, 1)
	flows, err := ReadFlows(strings.NewReader(counted+"\n"+inside), 0)
	if err != nil {
		t.Fatal(err)
	}
	d := NewDataset()
	d.AddFlows("f", flows)
	for _, r := range Analyze(d, DefaultConfig()).Rules {
		if r.ID == IDOutflow && strings.Contains(r.Reason, "count of bytes") {
			t.Errorf("%+v", r)
		}
	}
}
