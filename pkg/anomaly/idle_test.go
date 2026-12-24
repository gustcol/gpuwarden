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
	if x := xids(fs); len(x) != 1 || x[0].Pod != "xid-thrower" || x[0].Namespace != ns || x[0].Severity != Medium || !strings.Contains(x[0].Reason, "Xid 31") {
		t.Errorf("xid = %+v", x)
	}
}
