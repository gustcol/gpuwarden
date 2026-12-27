// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package scenario

import (
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/events"
)

// rdmaRun analyzes a recording and returns the findings of the RDMA rules
// and their states.
func rdmaRun(t *testing.T, name string, edit func(*Output)) ([]correlate.Finding, map[string]correlate.RuleStatus) {
	t.Helper()
	o, err := Generate(Options{Name: name, Seed: 1})
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(&o)
	}
	ds, err := o.Dataset()
	if err != nil {
		t.Fatal(err)
	}
	cfg := correlate.DefaultConfig()
	cfg.PlatformTenants, cfg.SlurmNodes, cfg.HostAllow = o.Labels.PlatformTenants, o.Labels.SlurmNodes, o.Labels.HostAllow
	rep := correlate.Analyze(ds, cfg)
	var fs []correlate.Finding
	for _, f := range rep.Findings {
		if f.Scenario == "S6" || f.Scenario == "fault" {
			fs = append(fs, f)
		}
	}
	states := map[string]correlate.RuleStatus{}
	for _, r := range rep.Rules {
		states[r.ID] = r
	}
	return fs, states
}

func TestRDMAScenarios(t *testing.T) {
	for _, name := range []string{"rdma-benign", "rdma-fault-reboot"} {
		fs, states := rdmaRun(t, name, nil)
		if len(fs) != 0 {
			t.Errorf("%s: %+v", name, fs)
		}
		for _, id := range []string{correlate.IDRDMAOrphan, correlate.IDRDMAErrors, correlate.IDRDMALink} {
			// The reboot took the old link errors with it.
			want := correlate.StatusEvaluated
			if name == "rdma-fault-reboot" && id == correlate.IDRDMALink {
				want = correlate.StatusDegraded
			}
			if states[id].Status != want {
				t.Errorf("%s: %s is %s: %s", name, id, states[id].Status, states[id].Reason)
			}
		}
	}

	// A cable fault rates low and raises nothing that looks like misuse.
	fs, _ := rdmaRun(t, "rdma-fault-cable", nil)
	if len(fs) == 0 {
		t.Fatal("the cable fault was not reported")
	}
	for _, f := range fs {
		if f.ID != correlate.IDRDMALink || f.Severity != anomaly.Low {
			t.Errorf("cable fault: %s %s %s", f.ID, f.Severity, f.Entities.Counter)
		}
	}

	for name, want := range map[string]struct {
		id      string
		sev     anomaly.Severity
		counter string
	}{
		"rdma-orphan":       {correlate.IDRDMAOrphan, anomaly.Medium, ""},
		"rdma-orphan-brief": {correlate.IDRDMAOrphan, anomaly.Low, ""},
		"rdma-orphan-job":   {correlate.IDRDMAOrphan, anomaly.Medium, ""},
		"rdma-orphan-pod":   {correlate.IDRDMAOrphan, anomaly.Medium, ""},
		"rdma-pkey":         {correlate.IDRDMAErrors, anomaly.Low, "port_rcv_constraint_errors"},
		"rdma-access":       {correlate.IDRDMAErrors, anomaly.Low, "resp_remote_access_errors"},
	} {
		fs, _ := rdmaRun(t, name, nil)
		found := false
		for _, f := range fs {
			switch {
			case f.ID == want.id && f.Severity == want.sev && f.Entities.Counter == want.counter:
				found = true
			case f.ID != correlate.IDRDMALink || name != "rdma-access":
				t.Errorf("%s: unexpected %s %s %+v", name, f.ID, f.Severity, f.Entities)
			}
		}
		if !found {
			t.Errorf("%s: not found in %+v", name, fs)
		}
	}
}

func TestRDMAUnknownIsNotClean(t *testing.T) {
	resources := func(o *Output, edit func(*events.Event)) {
		for i := range o.RDMA {
			if r := o.RDMA[i].RDMAResource; r != nil && !r.Kernel {
				edit(&o.RDMA[i])
			}
		}
	}
	cases := map[string]struct {
		rule, reason string
		edit         func(*Output)
	}{
		"hidden owner": {correlate.IDRDMAOrphan, "owner is not known", func(o *Output) {
			resources(o, func(e *events.Event) { e.RDMAResource.PID, e.RDMAResource.Cgroup = nil, "" })
		}},
		"one sample": {correlate.IDRDMALink, "one sample only", func(o *Output) {
			first := o.RDMA[0].Time
			kept := o.RDMA[:0]
			for _, e := range o.RDMA {
				if e.RDMACounter == nil || e.Time.Sub(first).Abs() < 60e9 {
					kept = append(kept, e)
				}
			}
			o.RDMA = kept
		}},
		"saturated": {correlate.IDRDMAErrors, "largest value", func(o *Output) {
			for _, e := range o.RDMA {
				if c := e.RDMACounter; c != nil && c.Name == "port_rcv_constraint_errors" {
					c.Value = 255
				}
			}
		}},
		"missing counter": {correlate.IDRDMAErrors, "have no counter resp_remote_access_errors", func(o *Output) {
			kept := o.RDMA[:0]
			for _, e := range o.RDMA {
				if e.RDMACounter == nil || e.RDMACounter.Name != "resp_remote_access_errors" {
					kept = append(kept, e)
				}
			}
			o.RDMA = kept
		}},
	}
	for name, c := range cases {
		_, states := rdmaRun(t, "rdma-benign", c.edit)
		if s := states[c.rule]; s.Status != correlate.StatusDegraded || !strings.Contains(s.Reason, c.reason) {
			t.Errorf("%s: %s %q", name, s.Status, s.Reason)
		}
	}
	// Without RDMA input the rules are not listed at all.
	_, states := rdmaRun(t, "rdma-benign", func(o *Output) { o.RDMA = nil })
	if _, ok := states[correlate.IDRDMAOrphan]; ok {
		t.Error("RDMA rules listed without RDMA input")
	}
}

// Who a resource belongs to, by where its process runs.
func TestRDMAOwners(t *testing.T) {
	count := func(edit func(e *events.Event)) []correlate.Finding {
		fs, _ := rdmaRun(t, "rdma-benign", func(o *Output) {
			for i := range o.RDMA {
				if r := o.RDMA[i].RDMAResource; r != nil && r.Comm == "python3" && r.Cgroup == "kubepods" {
					edit(&o.RDMA[i])
				}
			}
		})
		return fs
	}
	// A pod UID the inventory never lists.
	fs := count(func(e *events.Event) { e.PodUID = "gone" })
	if len(fs) == 0 || fs[0].ID != correlate.IDRDMAOrphan || fs[0].Severity != anomaly.Medium {
		t.Errorf("unlisted pod: %+v", fs)
	}
	// A job cgroup on a node that runs no job: the Kubernetes nodes have none.
	fs = count(func(e *events.Event) { e.RDMAResource.Cgroup, e.PodUID, e.JobID = "slurm", "", "slurm:1" })
	if len(fs) == 0 || fs[0].Entities.Job != "slurm:1" {
		t.Errorf("job that holds no node: %+v", fs)
	}
	// The kernel's own resources are never a finding.
	if fs := count(func(e *events.Event) { e.RDMAResource.Kernel, e.RDMAResource.PID, e.PodUID = true, nil, "gone" }); len(fs) != 0 {
		t.Errorf("kernel resources: %+v", fs)
	}
	// The host daemon is a finding once the operator does not name it.
	fs, _ = rdmaRun(t, "rdma-benign", func(o *Output) { o.Labels.HostAllow = nil })
	if len(fs) == 0 {
		t.Error("the unnamed host daemon was not reported")
	}
}

// A dataset without a layer has none of its RDMA records either: the counters
// are of the network layer, the resources and the collector runs of the host.
func TestRDMAWithoutLayer(t *testing.T) {
	o, err := Generate(Options{Name: "rdma-benign", Seed: 1})
	if err != nil {
		t.Fatal(err)
	}
	ds, err := o.Dataset()
	if err != nil {
		t.Fatal(err)
	}
	for layer, gone := range map[correlate.Layer][]string{
		correlate.Network: {correlate.IDRDMAErrors, correlate.IDRDMALink},
		correlate.Host:    {correlate.IDRDMAOrphan},
	} {
		found := 0
		for _, r := range correlate.Analyze(ds.Without(layer), correlate.DefaultConfig()).Rules {
			if slices.Contains(gone, r.ID) {
				found++
				if r.Status != correlate.StatusNotEvaluated {
					t.Errorf("without %s: %s is %s: %s", layer, r.ID, r.Status, r.Reason)
				}
			}
		}
		if found != len(gone) {
			t.Errorf("without %s: %d of %v listed", layer, found, gone)
		}
	}
}
