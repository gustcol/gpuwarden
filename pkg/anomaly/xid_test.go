// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package anomaly

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

func xidRec(minute int, gpu, ns, pod string, code int) telemetry.Record {
	return telemetry.Record{Type: telemetry.TypeGPUXid, Time: idleStart.Add(time.Duration(minute) * time.Minute), Node: "n", GPU: gpu, GPUUUID: "GPU-" + gpu, Namespace: ns, Pod: pod, Xid: &code}
}

func xids(fs []Finding) []Finding {
	return slices.DeleteFunc(slices.Clone(fs), func(f Finding) bool { return f.ID != IDXid })
}

func pods(fs []Finding) string {
	var out []string
	for _, f := range xids(fs) {
		out = append(out, f.Namespace+"/"+f.Pod)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// The pod that faulted is often gone by the round that shows the fault.
func TestXidNamesThePodOfTheRoundBefore(t *testing.T) {
	fs := xids(Analyze([]telemetry.Record{
		xidRec(0, "0", "a", "p", 0),
		xidRec(1, "0", "", "", 31),
		xidRec(2, "0", "c", "later", 31),
		xidRec(3, "0", "c", "later", 31),
	}, DefaultConfig()))
	if len(fs) != 1 || fs[0].Pod != "p" || fs[0].Namespace != "a" || fs[0].Severity != Medium || fs[0].Count != 1 {
		t.Fatalf("findings = %+v", fs)
	}
	if !strings.Contains(fs[0].Reason, "Xid 31") || !strings.Contains(fs[0].Reason, "a/p") {
		t.Errorf("reason = %s", fs[0].Reason)
	}
}

func TestXidOnASharedGPUNamesAllAndBlamesNone(t *testing.T) {
	recs := []telemetry.Record{
		utilRec(idleStart, "a", "p", "0", 5), utilRec(idleStart, "b", "q", "0", 5), utilRec(idleStart, "z", "other", "1", 5),
		xidRec(0, "0", "a", "p", 0),
		xidRec(1, "0", "a", "p", 43), xidRec(1, "0", "b", "q", 43),
	}
	fs := Analyze(recs, DefaultConfig())
	if got := pods(fs); got != "a/p b/q" {
		t.Fatalf("pods = %q", got)
	}
	for _, f := range xids(fs) {
		if !strings.Contains(f.Reason, "a/p") || !strings.Contains(f.Reason, "b/q") || !strings.Contains(f.Reason, "does not say which") {
			t.Errorf("reason = %s", f.Reason)
		}
	}
}

func TestXidSameValueIsNotANewFault(t *testing.T) {
	fs := xids(Analyze([]telemetry.Record{
		xidRec(0, "0", "a", "p", 0), xidRec(1, "0", "a", "p", 13), xidRec(2, "0", "a", "p", 13), xidRec(3, "0", "a", "p", 13),
		// Another code, then nothing, then the first code again.
		xidRec(4, "0", "a", "p", 31), xidRec(5, "0", "a", "p", 0), xidRec(6, "0", "a", "p", 13),
	}, DefaultConfig()))
	got := map[string]int{}
	for _, f := range fs {
		got[f.Subject] = f.Count
	}
	if len(got) != 2 || got["gpu:GPU-0:xid:13"] != 2 || got["gpu:GPU-0:xid:31"] != 1 {
		t.Errorf("faults = %v", got)
	}
}

// What the GPU held before the recording started cannot be dated.
func TestXidAlreadyThereAtTheStart(t *testing.T) {
	fs := xids(Analyze([]telemetry.Record{xidRec(0, "0", "a", "p", 31), xidRec(1, "0", "a", "p", 31)}, DefaultConfig()))
	if len(fs) != 1 || fs[0].Severity != Low || !strings.Contains(fs[0].Reason, "may be older") {
		t.Errorf("findings = %+v", fs)
	}
}

func TestXidWithoutPodZeroAndEmpty(t *testing.T) {
	if fs := xids(Analyze([]telemetry.Record{xidRec(0, "0", "a", "p", 0), {Type: telemetry.TypeGPUXid, Node: "n", GPU: "1"}}, DefaultConfig())); len(fs) != 0 {
		t.Errorf("findings = %+v", fs)
	}
	fs := xids(Analyze([]telemetry.Record{xidRec(0, "0", "", "", 0), xidRec(1, "0", "", "", 79)}, DefaultConfig()))
	if len(fs) != 1 || fs[0].Pod != "" || fs[0].Node != "n" || !strings.Contains(fs[0].Reason, "no pod") {
		t.Errorf("findings = %+v", fs)
	}
	// A holder from long ago is not "at the time". It is named as before the
	// gap.
	fs = xids(Analyze([]telemetry.Record{xidRec(0, "0", "a", "old", 0), xidRec(60, "0", "", "", 79)}, DefaultConfig()))
	if len(fs) != 1 || fs[0].Severity != Low || !strings.Contains(fs[0].Reason, "before the gap: a/old") {
		t.Errorf("after an hour without records: %+v", fs)
	}
}

// A MIG instance has its own value and its own pods.
func TestXidPerMIGInstance(t *testing.T) {
	mig := func(minute int, inst, pod string, code int) telemetry.Record {
		r := xidRec(minute, "0", "a", pod, code)
		r.GPUInstance = inst
		return r
	}
	fs := Analyze([]telemetry.Record{
		mig(0, "1", "one", 0), mig(0, "2", "two", 13),
		mig(1, "1", "one", 31), mig(1, "2", "two", 13),
		mig(2, "1", "one", 31), mig(2, "2", "two", 13),
	}, DefaultConfig())
	var got []string
	for _, f := range xids(fs) {
		got = append(got, f.Pod+":"+f.Subject+":"+string(f.Severity))
	}
	slices.Sort(got)
	if want := "one:gpu:GPU-0/1:xid:31:medium two:gpu:GPU-0/2:xid:13:low"; strings.Join(got, " ") != want {
		t.Errorf("findings = %v", got)
	}
}

func TestAssessXid(t *testing.T) {
	cfg := DefaultConfig()
	usage := utilRec(idleStart, "a", "p", "0", 5)
	if c := Assess([]telemetry.Record{usage}, cfg); !slices.Contains(c.NotEvaluated, IDXid) {
		t.Errorf("no xid records: %+v", c)
	}
	if c := Assess([]telemetry.Record{usage, xidRec(0, "0", "a", "p", 0)}, cfg); !slices.Contains(c.Evaluated, IDXid) {
		t.Errorf("served: %+v", c)
	}
	other := usage
	other.Node = "m"
	if c := Assess([]telemetry.Record{usage, other, xidRec(0, "0", "a", "p", 0)}, cfg); !slices.Contains(c.Partial, IDXid) {
		t.Errorf("one node without: %+v", c)
	}
}

// DCGM serves no value for a GPU until its first fault, and drops it again in
// time. A value that appears for a GPU seen before without one is new.
func TestXidAppearingValueIsNew(t *testing.T) {
	fs := xids(Analyze([]telemetry.Record{
		utilRec(idleStart, "a", "p", "0", 5), dcgmOK(0),
		xidRec(1, "0", "a", "p", 31),
	}, DefaultConfig()))
	if len(fs) != 1 || fs[0].Severity != Medium || fs[0].Pod != "p" {
		t.Errorf("first fault: %+v", fs)
	}
	fs = xids(Analyze([]telemetry.Record{
		xidRec(0, "0", "a", "p", 0), xidRec(1, "0", "a", "p", 31),
		utilRec(idleStart.Add(2*time.Minute), "a", "p", "0", 5),
		xidRec(3, "0", "a", "p", 31),
	}, DefaultConfig()))
	if len(fs) != 1 || fs[0].Count != 2 {
		t.Errorf("gone and back: %+v", fs)
	}
}

// A round without DCGM data says nothing about the GPU. Its holder before is
// named as that.
func TestXidHolderBeforeARoundWithoutDCGM(t *testing.T) {
	fs := xids(Analyze([]telemetry.Record{
		xidRec(0, "0", "a", "gone", 0),
		invRec(idleStart.Add(time.Minute), "a", "web", 0),
		xidRec(2, "0", "", "", 79),
	}, DefaultConfig()))
	if len(fs) != 1 || fs[0].Pod != "gone" || fs[0].Severity != Low || !strings.Contains(fs[0].Reason, "before the gap: a/gone") {
		t.Errorf("findings = %+v", fs)
	}
}

// A GPU with no pod and no value leaves no record. The pod of an older round
// held it then, not in the round before.
func TestXidOnlyTheRoundBefore(t *testing.T) {
	fs := xids(Analyze([]telemetry.Record{
		xidRec(0, "0", "a", "gone", 0),
		dcgmOK(1), invRec(minuteAt(1), "a", "web", 0),
		xidRec(2, "0", "", "", 79),
	}, DefaultConfig()))
	if len(fs) != 1 || fs[0].Pod != "" || fs[0].Severity != Medium {
		t.Errorf("findings = %+v", fs)
	}
}

func onInstance(r telemetry.Record, inst, ci string) telemetry.Record {
	r.GPUInstance, r.GPUComputeInstance = inst, ci
	return r
}

// gpu_usage records name no MIG instance. A pod that is gone when an instance
// shows a fault may have held that instance.
func TestXidMIGEarlierHolderOfUnknownInstance(t *testing.T) {
	for name, c := range map[string]struct {
		now  telemetry.Record
		want string
	}{
		"another pod on the instance": {onInstance(xidRec(1, "0", "b", "victim", 31), "1", ""), "a/bad b/victim"},
		"no pod after it":             {onInstance(xidRec(1, "0", "", "", 31), "1", ""), "a/bad"},
	} {
		fs := Analyze([]telemetry.Record{utilRec(idleStart, "a", "bad", "0", 5), dcgmOK(0), c.now}, DefaultConfig())
		if got := pods(fs); got != c.want {
			t.Errorf("%s: pods = %q, want %q", name, got, c.want)
			continue
		}
		if f := xids(fs)[0]; !strings.Contains(f.Reason, "instance is unknown") {
			t.Errorf("%s: reason = %s", name, f.Reason)
		}
	}
	// A pod that is still there, on no faulting instance, is not named.
	fs := Analyze([]telemetry.Record{
		utilRec(idleStart, "a", "other", "0", 5), utilRec(idleStart, "b", "victim", "0", 5), dcgmOK(0),
		utilRec(idleStart.Add(time.Minute), "a", "other", "0", 5), onInstance(xidRec(1, "0", "b", "victim", 31), "1", ""),
	}, DefaultConfig())
	if got := pods(fs); got != "b/victim" {
		t.Errorf("pod that stayed: pods = %q", got)
	}
}

func TestXidPerComputeInstance(t *testing.T) {
	ci := func(minute int, id string, code int) telemetry.Record {
		return onInstance(xidRec(minute, "0", "a", "p", code), "1", id)
	}
	fs := xids(Analyze([]telemetry.Record{ci(0, "0", 13), ci(0, "1", 13), ci(1, "0", 31), ci(1, "1", 13)}, DefaultConfig()))
	found := false
	for _, f := range fs {
		found = found || f.Subject == "gpu:GPU-0/1/0:xid:31"
	}
	if !found {
		t.Errorf("Xid 31 of compute instance 0 is not reported: %+v", fs)
	}
}

// A value that was gone and is back with the same code may be the old fault.
// The pod that holds the GPU by then is not blamed without saying so.
func TestXidSameCodeAfterAGap(t *testing.T) {
	fs := xids(Analyze([]telemetry.Record{
		xidRec(0, "0", "a", "first", 0), xidRec(1, "0", "a", "first", 31),
		utilRec(idleStart.Add(2*time.Minute), "b", "next", "0", 5),
		xidRec(3, "0", "b", "next", 31),
	}, DefaultConfig()))
	for _, f := range fs {
		if f.Pod == "next" && (f.Severity != Low || !strings.Contains(f.Reason, "came back")) {
			t.Errorf("finding = %+v", f)
		}
	}
	if got := pods(fs); got != "a/first b/next" {
		t.Errorf("pods = %q", got)
	}
}

// DCGM was read in the round before and the GPU was not in it: it was free and
// had no code, so the fault is new.
func TestXidOnAGPUSeenFree(t *testing.T) {
	ok := telemetry.Record{Type: telemetry.TypeSourceState, Source: telemetry.SourceDCGM, Time: idleStart, Node: "n", State: telemetry.StateOK}
	for name, before := range map[string]telemetry.Record{
		"state":     ok,
		"other GPU": xidRec(0, "1", "z", "other", 0),
	} {
		fs := xids(Analyze([]telemetry.Record{before, xidRec(1, "0", "a", "p", 31)}, DefaultConfig()))
		if len(fs) != 1 || fs[0].Severity != Medium {
			t.Errorf("%s: %+v", name, fs)
		}
	}
	// An inventory alone does not say that DCGM was read.
	fs := xids(Analyze([]telemetry.Record{invRec(idleStart, "a", "web", 0), xidRec(1, "0", "a", "p", 31)}, DefaultConfig()))
	if len(fs) != 1 || fs[0].Severity != Low {
		t.Errorf("no DCGM before: %+v", fs)
	}
}

func TestAssessXidReason(t *testing.T) {
	c := Assess([]telemetry.Record{utilRec(idleStart, "a", "p", "0", 5)}, DefaultConfig())
	if !slices.Contains(c.NotEvaluated, IDXid) || !strings.Contains(c.XidReason, "not enabled") || !strings.Contains(c.XidReason, "no fault") {
		t.Errorf("other DCGM fields: %+v", c)
	}
	c = Assess([]telemetry.Record{invRec(idleStart, "a", "p", 1)}, DefaultConfig())
	if !strings.Contains(c.XidReason, "no DCGM records") {
		t.Errorf("no DCGM: %+v", c)
	}
	if c = Assess([]telemetry.Record{xidRec(0, "0", "a", "p", 0)}, DefaultConfig()); c.XidReason != "" {
		t.Errorf("served: %+v", c)
	}
}

func minuteAt(m int) time.Time { return idleStart.Add(time.Duration(m) * time.Minute) }

func dcgmOK(m int) telemetry.Record {
	return telemetry.Record{Type: telemetry.TypeSourceState, Source: telemetry.SourceDCGM, Time: minuteAt(m), Node: "n", State: telemetry.StateOK}
}

// A fault that shows after a gap in DCGM data may be from any time in it.
func TestXidAfterAGapInDCGMData(t *testing.T) {
	for name, c := range map[string]struct {
		later   int
		between []telemetry.Record
	}{
		"one failed scrape":   {2, []telemetry.Record{invRec(minuteAt(1), "a", "culprit", 1)}},
		"three silent hours":  {180, nil},
		"six minute interval": {6, nil},
	} {
		recs := []telemetry.Record{utilRec(minuteAt(0), "a", "culprit", "0", 90), dcgmOK(0)}
		recs = append(recs, c.between...)
		recs = append(recs, utilRec(minuteAt(c.later), "b", "next", "0", 5), xidRec(c.later, "0", "b", "next", 79), dcgmOK(c.later))
		fs := Analyze(recs, DefaultConfig())
		if got := pods(fs); got != "a/culprit b/next" {
			t.Errorf("%s: pods = %q", name, got)
			continue
		}
		gap := (time.Duration(c.later) * time.Minute).String()
		for _, f := range xids(fs) {
			if f.Severity != Low || !strings.Contains(f.Reason, "gap of "+gap) || !strings.Contains(f.Reason, "before the gap: a/culprit") {
				t.Errorf("%s: %s %s", name, f.Severity, f.Reason)
			}
		}
	}
}

// The same code on both sides of a gap may be a second fault. The finding says
// so.
func TestXidSameCodeAcrossAnOutage(t *testing.T) {
	recs := []telemetry.Record{xidRec(0, "0", "a", "first", 0), xidRec(1, "0", "a", "first", 31)}
	for i := 2; i < 120; i++ {
		recs = append(recs, invRec(minuteAt(i), "b", "next", 1))
	}
	recs = append(recs, xidRec(120, "0", "b", "next", 31), dcgmOK(120), xidRec(121, "0", "b", "next", 31))
	fs := xids(Analyze(recs, DefaultConfig()))
	if len(fs) != 1 || fs[0].Pod != "first" || strings.Count(fs[0].Reason, "second fault") != 1 || !strings.Contains(fs[0].Reason, "1h59m0s") {
		t.Errorf("findings = %+v", fs)
	}
}

// Rounds of an agent that did not know Xid prove nothing about the code.
func TestXidAfterAnAgentUpgrade(t *testing.T) {
	fs := xids(Analyze([]telemetry.Record{
		utilRec(minuteAt(0), "b", "next", "0", 5),
		utilRec(minuteAt(1), "b", "next", "0", 5), xidRec(1, "0", "b", "next", 31), dcgmOK(1),
	}, DefaultConfig()))
	if len(fs) != 1 || fs[0].Severity != Low {
		t.Errorf("findings = %+v", fs)
	}
}

func TestXidOnAnInstanceWithoutAHolder(t *testing.T) {
	fs := Analyze([]telemetry.Record{
		utilRec(minuteAt(0), "a", "p", "0", 5), dcgmOK(0),
		utilRec(minuteAt(1), "a", "p", "0", 5), onInstance(xidRec(1, "0", "", "", 31), "1", ""), dcgmOK(1),
	}, DefaultConfig())
	if got := pods(fs); got != "a/p" {
		t.Fatalf("pods = %q", got)
	}
	if f := xids(fs)[0]; !strings.Contains(f.Reason, "instance is unknown") {
		t.Errorf("reason = %s", f.Reason)
	}
}

// Rows of one GPU can differ. A row without a fault must not hide the other.
func TestXidEveryCodeOfARound(t *testing.T) {
	fs := xids(Analyze([]telemetry.Record{
		xidRec(0, "0", "a", "p", 0),
		xidRec(1, "0", "a", "p", 79), xidRec(1, "0", "b", "q", 0), xidRec(1, "0", "c", "r", 31),
		xidRec(2, "0", "a", "p", 79), xidRec(2, "0", "c", "r", 31),
	}, DefaultConfig()))
	got := map[string]bool{}
	for _, f := range fs {
		got[f.Subject] = true
		if f.Count != 1 {
			t.Errorf("counted again: %+v", f)
		}
	}
	if len(got) != 2 || !got["gpu:GPU-0:xid:79"] || !got["gpu:GPU-0:xid:31"] {
		t.Errorf("faults = %v", got)
	}
}

// Time grows with the number of nodes, not with its square.
func TestXidTimeGrowsWithNodes(t *testing.T) {
	cost := func(nodes int) time.Duration {
		var recs []telemetry.Record
		for i := 0; i < 10; i++ {
			for n := 0; n < nodes; n++ {
				for g := 0; g < 8; g++ {
					x := xidRec(i, fmt.Sprint(g), "a", "p", 0)
					x.Node, x.GPUUUID = fmt.Sprint("n", n), fmt.Sprint("G", n, "-", g)
					recs = append(recs, x)
				}
			}
		}
		best := time.Duration(math.MaxInt64)
		for range 3 {
			start := time.Now()
			Analyze(recs, DefaultConfig())
			best = min(best, time.Since(start))
		}
		return best
	}
	// Linear is 8 times, quadratic towards 64.
	if small, big := cost(100), cost(800); big > 28*small {
		t.Errorf("100 nodes %s, 800 nodes %s", small, big)
	}
}

// Rounds without DCGM data, on the whole or on one node, are not evaluated.
func TestAssessXidMissingDCGM(t *testing.T) {
	var outage, oneNode []telemetry.Record
	for i := 0; i < 30; i++ {
		outage = append(outage, invRec(minuteAt(i), "a", "p", 1))
		oneNode = append(oneNode, invRec(minuteAt(i), "a", "p", 1), xidRec(i, "0", "a", "p", 0))
		other := invRec(minuteAt(i), "a", "web", 1)
		other.Node = "m"
		oneNode = append(oneNode, other)
		if i < 5 {
			outage = append(outage, utilRec(minuteAt(i), "a", "p", "0", 5), xidRec(i, "0", "a", "p", 0))
		}
	}
	for name, recs := range map[string][]telemetry.Record{"outage": outage, "one node": oneNode} {
		c := Assess(recs, DefaultConfig())
		if !slices.Contains(c.Partial, IDXid) || !strings.Contains(c.XidReason, "DCGM data is missing") {
			t.Errorf("%s: %+v", name, c)
		}
	}
}
