// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package follow_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/follow"
)

// lines keeps the lines of data that hold one of the texts, or with keep false
// those that hold none.
func lines(data string, keep bool, texts ...string) string {
	var b strings.Builder
	for line := range strings.Lines(data) {
		if slices.ContainsFunc(texts, func(t string) bool { return strings.Contains(line, t) }) == keep {
			b.WriteString(line)
		}
	}
	return b.String()
}

// Heartbeats beside a file that stalled do not show that the use of the GPU,
// or the processes, were read: the finding does not end. The use stops at round
// 40 and one of the files stalls at 90, shortly before the quiet time has
// passed, so that the finding would end before the node counts as blind.
func TestHeartbeatsBesideAStalledFile(t *testing.T) {
	for name, stalls := range map[string][]string{
		"use":       {`"type":"gpu_usage"`},
		"processes": {`"type":"gpu_process"`, `"type":"source_state"`},
	} {
		f := follow.New(options(), []string{"a.jsonl", "b.jsonl"})
		// As after a restart: while the window fills nothing ends anyway.
		if err := f.Restore([]byte(`{"version":1}`), at(0)); err != nil {
			t.Fatal(err)
		}
		var res follow.Result
		for n := range 300 {
			data := round(n, "n1", "web")
			if n >= 40 {
				data = round(n, "n1")
			}
			f.Feed(0, []byte(lines(data, false, stalls...)+beat(n)), at(n))
			if n < 90 {
				f.Feed(1, []byte(lines(data, true, stalls...)), at(n))
			}
			res = f.Tick(at(n))
			for _, ch := range res.Changes {
				if ch.Kind == "ended" {
					t.Fatalf("%s: ended at %d", name, n)
				}
			}
		}
		if len(res.Open) != 1 {
			t.Errorf("%s: open %d, gaps %q", name, len(res.Open), res.Gaps)
		}
	}
}

// A file that is not given any more after a restart does not keep the
// heartbeats of the others from speaking for the node.
func TestFileNotGivenAnyMore(t *testing.T) {
	// resumed gives a follower of agent.jsonl.
	f := resumed(t, options())
	run(f, 0, 40, "n1", "web")
	state, err := f.State()
	if err != nil {
		t.Fatal(err)
	}
	f = follow.New(options(), []string{"new.jsonl"})
	if err := f.Restore(state, at(40)); err != nil {
		t.Fatal(err)
	}
	var res follow.Result
	var changes []string
	for n := range 200 {
		n += 40
		f.Feed(0, []byte(lines(round(n, "n1"), false, `"type":"gpu_usage"`)+beat(n)), at(n))
		res = f.Tick(at(n))
		for _, c := range res.Changes {
			changes = append(changes, c.Kind)
		}
	}
	if !slices.Contains(changes, "ended") || len(res.Gaps) != 0 {
		t.Errorf("changes %q, gaps %q", changes, res.Gaps)
	}
}

// The stretch that a node did not send after all is noted for as long as it
// lies in the window, and no longer, however late the node came back.
func TestSilentStretchLeavesWithTheWindow(t *testing.T) {
	opt := options()
	opt.Window = 30 * time.Minute
	f := resumed(t, opt)
	run(f, 0, 40, "n1", "train")
	for n := 40; n < 100; n++ {
		f.Tick(at(n))
	}
	var late strings.Builder
	for n := 60; n < 100; n++ {
		late.WriteString(round(n, "n1", "train"))
	}
	f.Feed(0, []byte(late.String()), at(100))
	res, _ := run(f, 100, 170, "n1", "train")
	if !strings.Contains(gaps(res), "from a node that was silent") {
		t.Errorf("in the window: gaps %q", res.Gaps)
	}
	if res, _ = run(f, 170, 195, "n1", "train"); len(res.Gaps) != 0 {
		t.Errorf("out of the window: gaps %q", res.Gaps)
	}
}

// Of a pod over its part the newest rounds stay, and the run says for a whole
// window that records were left out, also after the pod stopped.
func TestPartKeepsTheNewest(t *testing.T) {
	opt := options()
	opt.MaxRecords = 3000
	opt.Window = 30 * time.Minute
	f := resumed(t, opt)
	follow.SetParts(f, 2000, 100000)
	var res follow.Result
	least := -1
	for n := range 40 {
		f.Feed(0, []byte(round(n, "n1", "train")+procs(n, "many", 200, false)), at(n))
		res = f.Tick(at(n))
		if n < 20 {
			continue
		}
		held := 0
		for _, r := range res.Dataset.Telemetry {
			if r.Pod == "many" {
				held++
			}
		}
		if least < 0 || held < least {
			least = held
		}
	}
	// The part is 10 rounds, and the newest 4 wait to be judged.
	if least < 1000 {
		t.Errorf("%d records of the pod are held, gaps %q", least, res.Gaps)
	}
	res, _ = run(f, 40, 90, "n1", "train")
	if !strings.Contains(gaps(res), "pod team-c/many on node n1 held more than its part") {
		t.Errorf("after the pod stopped: gaps %q", res.Gaps)
	}
}
