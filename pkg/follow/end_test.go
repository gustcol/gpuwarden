// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package follow_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/follow"
)

func rec(n int, rest string) string {
	return fmt.Sprintf(`{"schemaVersion":"1","time":"%s","node":"n1",%s}`+"\n", at(n).Format(time.RFC3339), rest)
}

// without leaves out the lines of a round that have this text.
func without(data, text string) string {
	lines := strings.SplitAfter(data, "\n")
	return strings.Join(slices.DeleteFunc(lines, func(l string) bool { return strings.Contains(l, text) }), "")
}

// endedAt runs a use of team-b/web for 10 minutes and then what after gives,
// and returns the round at which the finding ended, or -1.
func endedAt(t *testing.T, after func(n int) string) int {
	f := resumed(t, options())
	run(f, 0, 40, "n1", "web")
	for n := 40; n < 400; n++ {
		f.Feed(0, []byte(after(n)), at(n))
		for _, c := range f.Tick(at(n)).Changes {
			if c.Kind == "ended" {
				return n
			}
		}
	}
	return -1
}

// A finding ends when its node showed a quarter of an hour, with no hole, in
// which the pod did not use a GPU. 4 rounds are a minute.
func TestEndNeedsAWholeQuietTime(t *testing.T) {
	idle := func(n int) string { return round(n, "n1") }
	hole := func(from, to int, text string) func(int) string {
		return func(n int) string {
			if n >= from && n < to {
				return without(idle(n), text)
			}
			return idle(n)
		}
	}
	unmeasured := func(ns string) func(int) string {
		return func(n int) string {
			return idle(n) + rec(n, `"type":"gpu_usage","source":"dcgm","namespace":"`+ns+`","pod":"web","gpu":"0","zeroUnknown":true`)
		}
	}
	for name, c := range map[string]struct {
		after     func(int) string
		first, by int // by -1: never
	}{
		"use stops":               {idle, 40 + 60, 40 + 75},
		"no usage in the middle":  {hole(70, 94, `"gpu_usage"`), 94 + 56, 94 + 75},
		"no usage at the start":   {hole(40, 64, `"gpu_usage"`), 64 + 56, 64 + 75},
		"no processes in between": {hole(70, 94, `"source_state"`), 94 + 56, 94 + 75},
		"proc error":              {func(n int) string { return proc(n, idle(n), 80, 84) }, 84 + 56, -1},
		"a heartbeat says partial": {func(n int) string {
			if n < 80 || n >= 84 {
				return idle(n)
			}
			return idle(n) + rec(n, `"type":"heartbeat","source":"agent","heartbeat":{"seq":1,"agentVersion":"t","configHash":"0000000000000000","runId":"r","intervalSeconds":15,"sources":{"dcgm":"partial","proc":"ok"}}`)
		}, 84 + 56, -1},
		// The agent says that it did not read everything, and the heartbeat
		// does not say so.
		"the exporter not read in full": {stated(idle, `"source":"dcgm","state":"partial"`), 84 + 56, -1},
		"a process that was not read":   {stated(idle, `"source":"proc","state":"ok","unreadableProcesses":1`), 84 + 56, -1},
		"zeros that were not read":      {unmeasured("team-b"), -1, -1},
		"the same name elsewhere":       {unmeasured("team-y"), 40 + 60, 40 + 75},
	} {
		got := endedAt(t, c.after)
		switch {
		case c.by >= 0 && (got < c.first || got > c.by):
			t.Errorf("%s: ended at %d, want %d to %d", name, got, c.first, c.by)
		case c.by < 0 && got >= 0 && (c.first < 0 || got < c.first):
			t.Errorf("%s: ended at %d", name, got)
		}
	}
}

// stated is data with this state of a source from round 80 to 83.
func stated(data func(int) string, state string) func(int) string {
	return func(n int) string {
		if n >= 80 && n < 84 {
			return data(n) + rec(n, `"type":"source_state",`+state)
		}
		return data(n)
	}
}

func proc(n int, data string, from, to int) string {
	if n >= from && n < to {
		return data + rec(n, `"type":"source_state","source":"proc","state":"error"`)
	}
	return data
}

// Two pods with one name in two namespaces are two findings.
func TestSameNameTwoNamespaces(t *testing.T) {
	f := resumed(t, options())
	var res follow.Result
	for n := range 20 {
		data := round(n, "n1", "web") +
			rec(n, `"type":"pod","source":"kube","namespace":"team-y","pod":"web","podUid":"u7","gpuRequest":0`) +
			rec(n, `"type":"gpu_usage","source":"dcgm","namespace":"team-y","pod":"web","gpu":"1","gpuUtilPercent":90`)
		f.Feed(0, []byte(data), at(n))
		res = f.Tick(at(n))
	}
	if len(res.Open) != 2 {
		t.Errorf("open %d", len(res.Open))
	}
}

// A rise in severity is said, and a finding does not fall again, or move where
// it began, when records leave the window.
func TestSeverityAndStartStay(t *testing.T) {
	opt := options()
	opt.Window = 30 * time.Minute
	f := resumed(t, opt)
	var kinds []string
	var first, last correlate.Finding
	for n := range 300 {
		data := round(n, "n1", "web")
		if n < 40 || n >= 80 {
			data = without(data, `"gpu_process"`)
		}
		f.Feed(0, []byte(data), at(n))
		res := f.Tick(at(n))
		for _, c := range res.Changes {
			kinds = append(kinds, c.Kind+" "+fmt.Sprint(c.Finding.Severity))
		}
		if len(res.Open) == 1 {
			if last = res.Open[0].Finding; n == 79 {
				first = last
			}
		}
	}
	if !slices.Equal(kinds, []string{"raised medium", "updated high"}) {
		t.Fatalf("changes %q", kinds)
	}
	if last.Severity != first.Severity || !last.Window.Start.Equal(first.Window.Start) || !last.DetectableAt.Equal(first.DetectableAt) {
		t.Errorf("was %s from %s detectable %s, is %s from %s detectable %s", first.Severity, first.Window.Start, first.DetectableAt, last.Severity, last.Window.Start, last.DetectableAt)
	}
}

// A finding raised from history does not end before it was open for the quiet
// time, and what ended is not raised again after a restart.
func TestRaisedAndEnded(t *testing.T) {
	var history strings.Builder
	for n := range 200 {
		if n < 40 {
			history.WriteString(round(n, "n1", "web"))
		} else {
			history.WriteString(round(n, "n1"))
		}
	}
	opt := options()
	f := resumed(t, opt)
	f.Feed(0, []byte(history.String()), at(200))
	res := f.Tick(at(200))
	if len(res.Changes) != 1 || res.Changes[0].Kind != "raised" {
		t.Fatalf("changes %v", res.Changes)
	}
	ended := -1
	for n := 200; n < 300 && ended < 0; n++ {
		f.Feed(0, []byte(round(n, "n1")), at(n))
		if res = f.Tick(at(n)); len(res.Changes) > 0 {
			ended = n
		}
		history.WriteString(round(n, "n1"))
	}
	if ended < 260 {
		t.Fatalf("ended at %d", ended)
	}
	state, err := f.State()
	if err != nil {
		t.Fatal(err)
	}
	g := follow.New(opt, []string{"agent.jsonl"})
	if err := g.Restore(state, at(100000)); err != nil {
		t.Fatal(err)
	}
	g.Feed(0, []byte(history.String()), at(ended+1))
	if res := g.Tick(at(ended + 1)); len(res.Changes) != 0 || len(res.Open) != 0 {
		t.Errorf("after restart: %v, open %d", res.Changes, len(res.Open))
	}
}

// An idle cluster with something missing is not taken as evaluated.
func TestIdleWithAGap(t *testing.T) {
	f := resumed(t, options())
	var res follow.Result
	f.Feed(0, []byte("{\n"), at(0))
	for n := range 40 {
		f.Feed(0, []byte(idleRound(n, "ok", 0)), at(n))
		res = f.Tick(at(n))
	}
	if res.Report.Rules[0].Status == correlate.StatusEvaluated {
		t.Errorf("rules %+v, gaps %q", res.Report.Rules, res.Gaps)
	}
}
