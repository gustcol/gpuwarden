// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/lists"
)

func opLists(t *testing.T, body string) *lists.Lists {
	t.Helper()
	p := filepath.Join(t.TempDir(), "lists.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := lists.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

const miningLists = "pools: [\"203.0.113.9:443\", pool.example.com]\nprocesses: [listedminer, otherminer]\n"

func withLists(t *testing.T, d *Dataset, body string) Report {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Lists = opLists(t, body)
	return Analyze(d, cfg)
}

func ruleNotes(rep Report, id string) string {
	for _, r := range rep.Rules {
		if r.ID == id {
			return strings.Join(r.Notes, "; ")
		}
	}
	return ""
}

func reasons(f Finding) string {
	var s []string
	for _, e := range f.Evidence {
		s = append(s, string(e.Layer)+": "+e.Reason)
	}
	return strings.Join(s, "\n")
}

func minerFinding(t *testing.T, rep Report) Finding {
	t.Helper()
	fs := findings(rep, IDHiddenMiner)
	if len(fs) != 1 {
		t.Fatalf("%d XLR-002 findings: %+v", len(fs), fs)
	}
	return fs[0]
}

func TestListedPoolAloneIsLow(t *testing.T) {
	w := &world{}
	w.pod(0, 60, "n1", "a", "p", 1)
	w.usage(0, 60, "n1", "a", "p", bumpy)
	w.flow(10, "n1", "a", "p", 100, nil)
	if fs := findings(run(t, w.ds(t)), IDHiddenMiner); len(fs) != 0 {
		t.Fatalf("without lists: %+v", fs)
	}
	f := minerFinding(t, withLists(t, w.ds(t), miningLists))
	if f.Severity != anomaly.Low || f.Entities.Peer != "203.0.113.9:443" || f.Entities.Pod != "p" {
		t.Errorf("%+v", f)
	}
	want := "network: 1 flow record(s) to 203.0.113.9:443, which is on the operator's pool list (entry 203.0.113.9:443, lists.yaml:1)"
	if reasons(f) != want || f.Evidence[0].Records != 1 || f.Evidence[0].Refs[0] != "flows.jsonl:1" {
		t.Errorf("%s %+v", reasons(f), f.Evidence)
	}
}

func TestListedPoolNameNeedsARecordedName(t *testing.T) {
	w := &world{}
	w.pod(0, 20, "n1", "a", "p", 1)
	w.flow(5, "n1", "a", "p", 100, func(f *Flow) { f.Peer = "203.0.113.200" })
	rep := withLists(t, w.ds(t), miningLists)
	if len(findings(rep, IDHiddenMiner)) != 0 || !strings.Contains(ruleNotes(rep, IDHiddenMiner), "no flow record carries a name") {
		t.Errorf("%s", ruleNotes(rep, IDHiddenMiner))
	}
	w.flow(6, "n1", "a", "p", 100, func(f *Flow) { f.Peer, f.PeerPort = "Pool.Example.com", 9 })
	rep = withLists(t, w.ds(t), miningLists)
	if f := minerFinding(t, rep); f.Entities.Peer != "Pool.Example.com:9" || strings.Contains(ruleNotes(rep, IDHiddenMiner), "carries a name") {
		t.Errorf("%+v %s", f, ruleNotes(rep, IDHiddenMiner))
	}
}

func TestListedProcessAloneIsNeverAboveLow(t *testing.T) {
	w := &world{}
	w.pod(0, 60, "n1", "a", "p", 1)
	w.proc(0, 60, "n1", "a", "p", "listedminer")
	f := minerFinding(t, withLists(t, w.ds(t), miningLists))
	if f.Severity != anomaly.Low || f.Entities.Process != "listedminer" || !strings.Contains(reasons(f), "operator's process list (entry listedminer, lists.yaml:2)") {
		t.Errorf("%+v %s", f, reasons(f))
	}
	if f.DetectableAt != at(2) {
		t.Errorf("detectable at %s", f.DetectableAt)
	}
}

func TestListedProcessSeenTooShortIsNoted(t *testing.T) {
	w := &world{}
	w.pod(0, 60, "n1", "a", "p", 1)
	w.proc(0, 1, "n1", "a", "p", "listedminer")
	rep := withLists(t, w.ds(t), miningLists)
	if len(findings(rep, IDHiddenMiner)) != 0 || !strings.Contains(ruleNotes(rep, IDHiddenMiner), "fewer than 3 rounds") {
		t.Errorf("%s", ruleNotes(rep, IDHiddenMiner))
	}
}

// Changing between listed names, or running in short bursts, does not stay
// under the round limit: the rounds of all of them count together.
func TestListedProcessRoundsCountTogether(t *testing.T) {
	w := &world{}
	w.pod(0, 200, "n1", "a", "p", 1)
	w.proc(0, 0, "n1", "a", "p", "listedminer")
	w.proc(1, 1, "n1", "a", "p", "otherminer")
	w.proc(120, 120, "n1", "a", "p", "listedminer")
	rep := withLists(t, w.ds(t), miningLists)
	fs := findings(rep, IDHiddenMiner)
	if len(fs) != 2 {
		t.Fatalf("%+v", fs)
	}
	if fs[0].DetectableAt != at(120) || !strings.Contains(reasons(fs[0]), "under 2 names (listedminer, otherminer)") {
		t.Errorf("%s", reasons(fs[0]))
	}
}

func TestTwoListHitsThatOverlapAreMedium(t *testing.T) {
	w := &world{}
	w.pod(0, 60, "n1", "a", "p", 1)
	w.proc(0, 60, "n1", "a", "p", "listedminer")
	w.flow(10, "n1", "a", "p", 100, nil)
	f := minerFinding(t, withLists(t, w.ds(t), miningLists))
	if f.Severity != anomaly.Medium || len(f.Evidence) != 2 {
		t.Errorf("%+v", f)
	}
}

func TestListHitRaisesAnExistingFinding(t *testing.T) {
	w := &world{}
	w.pod(0, 60, "n1", "a", "p", 1)
	w.usage(0, 60, "n1", "a", "p", flat(97))
	w.flow(40, "n1", "a", "p", 100, nil)
	before := minerFinding(t, run(t, w.ds(t)))
	after := minerFinding(t, withLists(t, w.ds(t), miningLists))
	if before.Severity != anomaly.Low || after.Severity != anomaly.Medium {
		t.Errorf("%s then %s", before.Severity, after.Severity)
	}
	if !reflect.DeepEqual(after.Evidence[0], before.Evidence[0]) || after.Entities.GPU != "0" {
		t.Errorf("%+v", after)
	}
}

func TestListedProcessOnASlurmNode(t *testing.T) {
	w := &world{}
	w.proc(0, 30, "s1", "", "", "listedminer")
	inJob(w, "7", "", "")
	w.job("7", "acct-a", "s1", 0, 40)
	f := minerFinding(t, withLists(t, w.ds(t), miningLists))
	if f.Entities.Node != "s1" || f.Entities.Pod != "" || f.Entities.Job != "7" || f.Entities.Tenant != "acct-a" || f.Severity != anomaly.Low {
		t.Errorf("%+v", f)
	}
}

// The command and the executable are the tenant's own, so a finding shows the
// short name, as other findings do, and not the path.
func TestListFindingDoesNotPrintThePath(t *testing.T) {
	w := &world{}
	w.pod(0, 20, "n1", "a", "p", 1)
	w.proc(0, 20, "n1", "a", "p", "python3")
	for i := range w.recs {
		w.recs[i].Exe = "/home/someone/listedminer"
		if w.recs[i].Type != "gpu_process" {
			w.recs[i].Exe = ""
		}
	}
	f := minerFinding(t, withLists(t, w.ds(t), miningLists))
	if s := fmt.Sprintf("%+v %s", f.Entities, reasons(f)); strings.Contains(s, "someone") {
		t.Errorf("%s", s)
	}
}

func TestPoolListWithoutNetworkLayerSaysSo(t *testing.T) {
	w := &world{}
	w.pod(0, 20, "n1", "a", "p", 1)
	w.proc(0, 20, "n1", "a", "p", "python3")
	rep := withLists(t, w.ds(t), miningLists)
	if !strings.Contains(ruleNotes(rep, IDHiddenMiner), "pool list was not used") {
		t.Errorf("%s", ruleNotes(rep, IDHiddenMiner))
	}
}
