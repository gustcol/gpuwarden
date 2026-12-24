// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package anomaly

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

var idleStart = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func invRec(at time.Time, ns, pod string, gpus int) telemetry.Record {
	return telemetry.Record{Type: telemetry.TypePod, Time: at, Node: "n", Namespace: ns, Pod: pod, PodUID: "uid-" + pod, GPURequest: &gpus}
}

func utilRec(at time.Time, ns, pod, gpu string, util float64) telemetry.Record {
	fb := 500.0
	return telemetry.Record{Type: telemetry.TypeGPUUsage, Time: at, Node: "n", Namespace: ns, Pod: pod, GPU: gpu, GPUUUID: "GPU-" + gpu, FBUsedMiB: &fb, GPUUtilPercent: &util}
}

// minutes builds one round a minute for the pod a/p with one GPU request.
// util < 0 means that the round has no usage record.
func minutes(n int, util func(i int) float64) []telemetry.Record {
	var out []telemetry.Record
	for i := 0; i < n; i++ {
		at := idleStart.Add(time.Duration(i) * time.Minute)
		out = append(out, invRec(at, "a", "p", 1))
		if u := util(i); u >= 0 {
			out = append(out, utilRec(at, "a", "p", "0", u))
		}
	}
	return out
}

func constant(u float64) func(int) float64 { return func(int) float64 { return u } }

func TestIdleAfterAnHour(t *testing.T) {
	if f := find(Analyze(minutes(60, constant(0)), DefaultConfig()), IDIdle, "a"); f != nil {
		t.Errorf("59 minutes is not an hour: %+v", f)
	}
	f := find(Analyze(minutes(90, constant(0)), DefaultConfig()), IDIdle, "a")
	if f == nil {
		t.Fatal("no finding after 90 idle minutes")
	}
	if f.Severity != Low || f.Pod != "p" || !f.FirstSeen.Equal(idleStart.Add(time.Hour)) || !strings.Contains(f.Reason, "waste") {
		t.Errorf("finding = %+v", f)
	}
	for _, word := range []string{"attack", "abuse", "malicious", "intrud", "compromise", "violation"} {
		if strings.Contains(strings.ToLower(f.Reason), word) {
			t.Errorf("reason says %q: %s", word, f.Reason)
		}
	}
}

func TestIdleThresholdsAreOptions(t *testing.T) {
	cfg := DefaultConfig()
	cfg.IdleAfter, cfg.IdleUtil = 5*time.Minute, 10
	if find(Analyze(minutes(7, constant(9)), cfg), IDIdle, "a") == nil {
		t.Error("9% is idle when the threshold is 10%")
	}
	if f := find(Analyze(minutes(70, constant(9)), DefaultConfig()), IDIdle, "a"); f != nil {
		t.Errorf("9%% is not idle by default: %+v", f)
	}
}

func TestIdleNeedsSamples(t *testing.T) {
	nilUtil := minutes(90, constant(0))
	for i := range nilUtil {
		nilUtil[i].GPUUtilPercent = nil
	}
	noInventory := slices.DeleteFunc(minutes(90, constant(0)), func(r telemetry.Record) bool { return r.Type == telemetry.TypePod })
	twoGPUs := minutes(90, constant(0))
	for i := range twoGPUs {
		if twoGPUs[i].GPURequest != nil {
			*twoGPUs[i].GPURequest = 2
		}
	}
	for name, recs := range map[string][]telemetry.Record{
		"no usage records":     minutes(90, constant(-1)),
		"no utilization":       nilUtil,
		"no inventory":         noInventory,
		"one of two GPUs seen": twoGPUs,
		"half an hour sampled": minutes(120, func(i int) float64 {
			if i < 45 || i > 100 {
				return -1
			}
			return 0
		})[:],
		"empty": nil,
	} {
		if f := find(Analyze(recs, DefaultConfig()), IDIdle, "a"); name != "half an hour sampled" && f != nil {
			t.Errorf("%s: %+v", name, f)
		} else if name == "half an hour sampled" && f != nil {
			t.Errorf("%s: missing minutes were counted as idle: %+v", name, f)
		}
	}
	// Missing rounds are left out of the hour, they do not start it again.
	gap := minutes(90, func(i int) float64 {
		if i >= 30 && i < 40 {
			return -1
		}
		return 0
	})
	f := find(Analyze(gap, DefaultConfig()), IDIdle, "a")
	if f == nil || !f.FirstSeen.Equal(idleStart.Add(71*time.Minute)) {
		t.Errorf("with a gap of 10 minutes: %+v", f)
	}
}

// A short burst now and then must not hide an idle GPU. Real use does.
func TestIdleShortBurstsDoNotHideIt(t *testing.T) {
	blip := minutes(90, func(i int) float64 {
		if i%30 == 29 {
			return 100
		}
		return 0
	})
	if find(Analyze(blip, DefaultConfig()), IDIdle, "a") == nil {
		t.Error("one busy minute in thirty hid the idle pod")
	}
	used := minutes(180, func(i int) float64 {
		if i%10 == 0 {
			return 80
		}
		return 0
	})
	if f := find(Analyze(used, DefaultConfig()), IDIdle, "a"); f != nil {
		t.Errorf("busy one minute in ten: %+v", f)
	}
}

// One busy GPU of several, or one busy row of several, is use.
func TestIdleAllGPUsMustBeIdle(t *testing.T) {
	var recs []telemetry.Record
	for i := 0; i < 90; i++ {
		at := idleStart.Add(time.Duration(i) * time.Minute)
		recs = append(recs, invRec(at, "a", "p", 2), utilRec(at, "a", "p", "0", 0), utilRec(at, "a", "p", "1", 70))
	}
	if f := find(Analyze(recs, DefaultConfig()), IDIdle, "a"); f != nil {
		t.Errorf("GPU 1 is busy: %+v", f)
	}
}

// A new pod under an old name starts from nothing.
func TestIdleIsPerPod(t *testing.T) {
	recs := minutes(90, constant(0))
	for i := range recs {
		if recs[i].Type == telemetry.TypePod && !recs[i].Time.Before(idleStart.Add(45*time.Minute)) {
			recs[i].PodUID = "uid-new"
		}
	}
	if f := find(Analyze(recs, DefaultConfig()), IDIdle, "a"); f != nil {
		t.Errorf("two pods of 45 minutes each: %+v", f)
	}
}

func TestAssessIdle(t *testing.T) {
	cfg := DefaultConfig()
	if c := Assess(minutes(90, constant(0)), cfg); !slices.Contains(c.Evaluated, IDIdle) || c.IdleNotJudged != nil {
		t.Errorf("judged: %+v", c)
	}
	if c := Assess(minutes(30, constant(0)), cfg); !slices.Contains(c.NotEvaluated, IDIdle) {
		t.Errorf("too short: %+v", c)
	}
	c := Assess(minutes(90, constant(-1)), cfg)
	if !slices.Contains(c.NotEvaluated, IDIdle) || !slices.Equal(c.IdleNotJudged, []string{"a/p"}) {
		t.Errorf("no samples: %+v", c)
	}
	two := append(minutes(90, constant(0)), func() (out []telemetry.Record) {
		for i := 0; i < 90; i++ {
			out = append(out, invRec(idleStart.Add(time.Duration(i)*time.Minute), "b", "q", 1))
		}
		return out
	}()...)
	c = Assess(two, cfg)
	if !slices.Contains(c.Partial, IDIdle) || !slices.Equal(c.IdleNotJudged, []string{"b/q"}) {
		t.Errorf("one pod without samples: %+v", c)
	}
}

// A pod that is created again under its name before an hour is up is never
// judged. That must be said.
func TestAssessIdleRecreatedPod(t *testing.T) {
	recs := minutes(180, constant(0))
	for i := range recs {
		if recs[i].Type == telemetry.TypePod {
			recs[i].PodUID = fmt.Sprintf("uid-%d", int(recs[i].Time.Sub(idleStart)/(50*time.Minute)))
		}
	}
	c := Assess(recs, DefaultConfig())
	if slices.Contains(c.Evaluated, IDIdle) || !slices.Equal(c.IdleRecreated, []string{"a/p"}) {
		t.Errorf("coverage = %+v", c)
	}
	// Next to a pod that was judged, the rule ran over part of the data.
	for i := 0; i < 180; i++ {
		at := idleStart.Add(time.Duration(i) * time.Minute)
		recs = append(recs, invRec(at, "b", "q", 1), utilRec(at, "b", "q", "1", 50))
	}
	if c = Assess(recs, DefaultConfig()); !slices.Contains(c.Partial, IDIdle) {
		t.Errorf("coverage = %+v", c)
	}
}

func TestAssessIdleRoundsTooFarApart(t *testing.T) {
	var recs []telemetry.Record
	for i := 0; i < 30; i++ {
		at := idleStart.Add(time.Duration(i) * 6 * time.Minute)
		recs = append(recs, invRec(at, "a", "p", 1), utilRec(at, "a", "p", "0", 0))
	}
	c := Assess(recs, DefaultConfig())
	if !slices.Equal(c.IdleSparse, []string{"a/p"}) || c.IdleNotJudged != nil || !slices.Contains(c.NotEvaluated, IDIdle) {
		t.Errorf("coverage = %+v", c)
	}
}

// The finding says how long the pod has been idle, not when the threshold was
// passed, and it stays one finding.
func TestIdleReportsTheWholeStretch(t *testing.T) {
	short := find(Analyze(minutes(70, constant(0)), DefaultConfig()), IDIdle, "a")
	long := find(Analyze(minutes(200, constant(0)), DefaultConfig()), IDIdle, "a")
	if short == nil || long == nil {
		t.Fatal("no finding")
	}
	if !strings.Contains(long.Reason, "for 3h19m0s of 3h19m0s") || !long.FirstSeen.Equal(short.FirstSeen) || long.Subject != short.Subject || long.Metric != short.Metric {
		t.Errorf("finding = %+v", long)
	}
	// Used for a while and idle again, for longer: one finding, the longer one.
	again := find(Analyze(minutes(300, func(i int) float64 {
		if i >= 90 && i < 120 {
			return 90
		}
		return 0
	}), DefaultConfig()), IDIdle, "a")
	if again == nil || !strings.Contains(again.Reason, "for 3h0m0s of 3h3m0s") {
		t.Errorf("finding = %+v", again)
	}
}

// The recording of lab/gpu/idle-xid.sh on one A100, cut to its two pods, with
// made-up node name and UUIDs.
func TestRecordedIdleAndXid(t *testing.T) {
	f, err := os.Open("testdata/idle-xid-a100.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	recs, err := telemetry.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.IdleAfter = 2 * time.Minute
	fs := Analyze(recs, cfg)
	ns := "gpw-idle-xid"
	idle := slices.DeleteFunc(slices.Clone(fs), func(f Finding) bool { return f.ID != IDIdle || f.Pod != "idle-holder" })
	if len(idle) != 1 || !strings.Contains(idle[0].Reason, "for 3m49s of 3m49s") {
		t.Errorf("idle = %+v", idle)
	}
	// The recording was made before the agent wrote a state for DCGM, so it
	// cannot say that there was no code before: the fault is not dated.
	x := xids(fs)
	if len(x) != 1 || x[0].Pod != "xid-thrower" || x[0].Namespace != ns || x[0].Severity != Low || !strings.Contains(x[0].Reason, "Xid 31") || !strings.Contains(x[0].Reason, "may be older") {
		t.Errorf("xid = %+v", x)
	}
	// With the states that the agent writes now, it is.
	for _, r := range slices.Clone(recs) {
		if r.Type == telemetry.TypeGPUUsage {
			recs = append(recs, telemetry.Record{Type: telemetry.TypeSourceState, Source: telemetry.SourceDCGM, State: telemetry.StateOK, Time: r.Time, Node: r.Node})
		}
	}
	if x = xids(Analyze(recs, cfg)); len(x) != 1 || x[0].Pod != "xid-thrower" || x[0].Severity != Medium {
		t.Errorf("xid with states = %+v", x)
	}
}

// named gives the rounds of one pod with the name a/p: its uid, whether it has
// an inventory record and its utilization (< 0 for none).
func named(from, n int, uid string, inventory func(i int) bool, util float64) (out []telemetry.Record) {
	for i := from; i < from+n; i++ {
		at := idleStart.Add(time.Duration(i) * time.Minute)
		if inventory == nil || inventory(i) {
			r := invRec(at, "a", "p", 1)
			r.PodUID = uid
			out = append(out, r)
		}
		if util >= 0 {
			out = append(out, utilRec(at, "a", "p", "0", util))
		} else {
			out = append(out, utilRec(at, "z", "other", "3", 50))
		}
	}
	return out
}

// Time after the first judged hour that was not judged is still reported.
func TestAssessIdleUnjudgedAfterTheFirstHour(t *testing.T) {
	busy := func() []telemetry.Record { return named(0, 62, "0", nil, 50) }
	sparse := busy()
	for i := 0; i < 100; i++ {
		sparse = append(sparse, named(68+6*i, 1, "0", nil, 0)...)
	}
	never := func(int) bool { return false }
	odd := func(i int) bool { return i%2 == 0 }
	recreated, noUtil := busy(), busy()
	for k := range 12 {
		uid := fmt.Sprint(k + 1)
		recreated = append(recreated, named(62+50*k, 50, uid, nil, 0)...)
		noUtil = append(noUtil, named(62+50*k, 50, uid, nil, -1)...)
	}
	for name, c := range map[string]struct {
		recs []telemetry.Record
		list func(Coverage) []string
	}{
		"6 minutes apart":             {sparse, func(c Coverage) []string { return c.IdleSparse }},
		"no inventory":                {append(busy(), named(62, 600, "0", never, 0)...), func(c Coverage) []string { return c.IdleNotJudged }},
		"inventory every other round": {append(busy(), named(62, 600, "0", odd, 0)...), func(c Coverage) []string { return c.IdleNotJudged }},
		"recreated and idle":          {recreated, func(c Coverage) []string { return c.IdleRecreated }},
		"recreated without samples":   {noUtil, func(c Coverage) []string { return c.IdleNotJudged }},
	} {
		cov := Assess(c.recs, DefaultConfig())
		if !slices.Contains(c.list(cov), "a/p") || slices.Contains(cov.Evaluated, IDIdle) {
			t.Errorf("%s: %+v", name, cov)
		}
	}
	// A few rounds without a sample are not worth a note.
	few := append(busy(), named(62, 2, "0", nil, -1)...)
	few = append(few, named(64, 200, "0", nil, 50)...)
	if c := Assess(few, DefaultConfig()); !slices.Contains(c.Evaluated, IDIdle) {
		t.Errorf("short gap: %+v", c)
	}
}

// The first round of a pod has nothing before it to be far from.
func TestAssessIdleFirstRoundIsNotFar(t *testing.T) {
	c := Assess(append(named(0, 62, "0", nil, 50), named(62, 90, "1", func(i int) bool { return i%2 == 0 }, 0)...), DefaultConfig())
	if c.IdleSparse != nil {
		t.Errorf("coverage = %+v", c)
	}
}

func TestIdleNegativeUtilizationIsNoSample(t *testing.T) {
	if f := find(Analyze(minutes(90, constant(0)), DefaultConfig()), IDIdle, "a"); f == nil {
		t.Fatal("no finding for zero")
	}
	recs := minutes(90, constant(0))
	for i := range recs {
		if recs[i].GPUUtilPercent != nil {
			v := -1.0
			recs[i].GPUUtilPercent = &v
		}
	}
	if f := find(Analyze(recs, DefaultConfig()), IDIdle, "a"); f != nil {
		t.Errorf("negative values: %+v", f)
	}
}
