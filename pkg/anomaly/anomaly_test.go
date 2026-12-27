// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package anomaly

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

func find(fs []Finding, id, ns string) *Finding {
	for i := range fs {
		if fs[i].ID == id && fs[i].Namespace == ns {
			return &fs[i]
		}
	}
	return nil
}

func TestCleanDayHasNoFindings(t *testing.T) {
	for seed := int64(1); seed <= 5; seed++ {
		recs := telemetry.Synthetic(telemetry.SynthOptions{Seed: seed})
		for _, f := range Analyze(recs, DefaultConfig()) {
			if f.Severity == High {
				t.Errorf("seed %d: high severity finding on clean data: %+v", seed, f)
			}
			t.Errorf("seed %d: unexpected finding on clean data: %s %s %s", seed, f.ID, f.Severity, f.Reason)
		}
	}
}

func TestEachInjectedAnomalyIsDetected(t *testing.T) {
	cases := []struct {
		name string
		inj  telemetry.Injection
		id   string
		high bool
		pod  string
	}{
		{"usage without request", telemetry.Injection{Kind: telemetry.InjectUsageNoRequest, Tenant: 0, Tick: 700}, IDUsageNoRequest, true, "web-0"},
		{"process without request", telemetry.Injection{Kind: telemetry.InjectProcessNoRequest, Tenant: 1, Tick: 700}, IDProcessNoRequest, true, "web-1"},
		{"spike", telemetry.Injection{Kind: telemetry.InjectSpike, Tenant: 2, Tick: 700}, IDSpike, false, ""},
		{"usage on another node", telemetry.Injection{Kind: telemetry.InjectOtherNode, Tenant: 0, Tick: 700}, IDOtherNode, true, "stowaway"},
	}
	start := telemetry.Synthetic(telemetry.SynthOptions{Ticks: 1})[0].Time
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			recs := telemetry.Synthetic(telemetry.SynthOptions{Seed: 7, Inject: []telemetry.Injection{c.inj}})
			fs := Analyze(recs, DefaultConfig())
			ns := fmt.Sprintf("tenant-%d", c.inj.Tenant)
			f := find(fs, c.id, ns)
			if f == nil {
				t.Fatalf("%s not found for %s in %+v", c.id, ns, fs)
			}
			if c.high && f.Severity != High {
				t.Errorf("severity = %s, want high", f.Severity)
			}
			if f.Pod != c.pod {
				t.Errorf("pod = %q, want %q", f.Pod, c.pod)
			}
			if f.Reason == "" || f.Score <= 0 || f.Score > 100 || f.Count < 1 {
				t.Errorf("incomplete finding: %+v", f)
			}
			if f.FirstSeen.Before(start.Add(700 * time.Minute)) {
				t.Errorf("first seen %s is before the injection", f.FirstSeen)
			}
			for _, o := range fs {
				if o.Severity == High && o.Namespace != ns {
					t.Errorf("unrelated high finding: %+v", o)
				}
			}
		})
	}
}

func TestSpikeNeverRatesHigh(t *testing.T) {
	recs := telemetry.Synthetic(telemetry.SynthOptions{Seed: 3, Inject: []telemetry.Injection{{Kind: telemetry.InjectSpike, Tenant: 0, Tick: 500}}})
	for _, f := range Analyze(recs, DefaultConfig()) {
		if f.ID == IDSpike && f.Severity == High {
			t.Errorf("spike rated high: %+v", f)
		}
	}
}

func TestIgnoredNamespaceAndMissingInventory(t *testing.T) {
	recs := telemetry.Synthetic(telemetry.SynthOptions{Seed: 1, Ticks: 30, Inject: []telemetry.Injection{{Kind: telemetry.InjectUsageNoRequest, Tenant: 0, Tick: 5}}})
	if find(Analyze(recs, DefaultConfig()), IDUsageNoRequest, "tenant-0") == nil {
		t.Fatal("control: the rule should fire")
	}
	cfg := DefaultConfig()
	cfg.IgnoreNamespaces = append(cfg.IgnoreNamespaces, "tenant-0")
	if f := find(Analyze(recs, cfg), IDUsageNoRequest, "tenant-0"); f != nil {
		t.Errorf("ignored namespace still flagged: %+v", f)
	}
	// without pod records the model cannot tell what was requested, so the rules stay quiet
	var usageOnly []telemetry.Record
	for _, r := range recs {
		if r.Type == telemetry.TypeGPUUsage {
			usageOnly = append(usageOnly, r)
		}
	}
	for _, f := range Analyze(usageOnly, DefaultConfig()) {
		if f.ID != IDSpike && f.ID != IDRise {
			t.Errorf("rule fired without inventory: %+v", f)
		}
	}
}

func TestSlowRiseIsFlaggedLow(t *testing.T) {
	// 60 steady samples, then a steady step of about 6 robust sigmas (below K)
	recs := telemetry.Synthetic(telemetry.SynthOptions{Seed: 2, Ticks: 120, Nodes: 1, Tenants: 1})
	cut := recs[0].Time.Add(60 * time.Minute)
	for i := range recs {
		if recs[i].Type == telemetry.TypeGPUUsage && recs[i].Time.After(cut) {
			*recs[i].FBUsedMiB += 1800 // about 6 sigma for noise of 300 MiB
		}
	}
	fs := Analyze(recs, DefaultConfig())
	f := find(fs, IDRise, "tenant-0")
	if f == nil || f.Severity != Low {
		t.Fatalf("slow rise not flagged low: %+v", fs)
	}
	for _, o := range fs {
		if o.Severity == High {
			t.Errorf("high finding: %+v", o)
		}
	}
}

func TestMedianMAD(t *testing.T) {
	m, d := medianMAD([]float64{1, 2, 3, 4, 100})
	if m != 3 || d != 1 {
		t.Errorf("median %v mad %v", m, d)
	}
}

func TestQuoteListEscapesControlCharacters(t *testing.T) {
	got := quoteList([]string{"/dev/nvidia0", "/tmp/x\n[HIGH] ANM-001 forged"})
	if strings.Contains(got, "\n") {
		t.Fatalf("newline leaked into reason: %q", got)
	}
}

// A finding that is only medium because something was not read says so.
func TestUnreadNote(t *testing.T) {
	for _, tc := range []struct {
		r    telemetry.Record
		want string
	}{
		{telemetry.Record{UnresolvedClaims: 1}, ""},
		{telemetry.Record{PodNotRead: "too large"}, "because it is too large"},
		{telemetry.Record{LargeClaims: []string{"t/a"}}, "t/a (too large to read)"},
		{telemetry.Record{UnreadClaims: []string{"t/a", "t/b", "t/c", "t/d", "t/e"}}, "t/d and 1 more (not reached in this round)"},
	} {
		got := unreadNote(tc.r)
		if tc.want == "" && got != "" || tc.want != "" && (!strings.Contains(got, tc.want) || !strings.Contains(got, "severity can be lower")) {
			t.Errorf("%+v: %q", tc.r, got)
		}
	}
}
