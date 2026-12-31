// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package follow_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/follow"
)

// procs are the process records of a pod at round n. With same, all run one
// program on one of 8 GPUs, as the workers of a training job do.
func procs(n int, pod string, count int, same bool) string {
	var b strings.Builder
	for p := range count {
		exe := "/usr/bin/python3"
		if !same {
			exe = fmt.Sprintf("/opt/x%d", p)
		}
		fmt.Fprintf(&b, `{"schemaVersion":"1","type":"gpu_process","source":"proc","time":"%s","node":"n1","namespace":"team-c","pod":"%s","pid":%d,"comm":"python3","exe":"%s","devices":["/dev/nvidia%d"]}`+"\n",
			at(n).Format(time.RFC3339), pod, p+1, exe, p%8)
	}
	return b.String()
}

// A job with hundreds of workers is a small part of the window: two of those
// that nothing tells apart are kept for each GPU and round.
func TestManyWorkersFit(t *testing.T) {
	for _, workers := range []int{136, 500} {
		opt := options()
		opt.MaxRecords = 1_300_000
		f := resumed(t, opt)
		var res follow.Result
		for n := range 480 {
			f.Feed(0, []byte(round(n, "n1", "train")+procs(n, "train8", workers, true)), at(n))
			if n%20 == 19 {
				res = f.Tick(at(n))
			}
		}
		of := 0
		for _, r := range res.Dataset.Telemetry {
			if r.Pod == "train8" && r.Time.Equal(at(470)) {
				of++
			}
		}
		if len(res.Gaps) != 0 || of != 16 {
			t.Errorf("%d workers: %d records a round, gaps %q", workers, of, res.Gaps)
		}
	}
}

// Parts apply only when the window is at its limit.
func TestPartsOnlyAtTheLimit(t *testing.T) {
	opt := options()
	opt.MaxRecords = 100000
	f := resumed(t, opt)
	follow.SetParts(f, 5, 100000)
	var res follow.Result
	for n := range 100 {
		f.Feed(0, []byte(round(n, "n1", "train")+procs(n, "many", 40, false)), at(n))
		res = f.Tick(at(n))
	}
	if len(res.Gaps) != 0 {
		t.Errorf("gaps %q", res.Gaps)
	}
}

// A finding of a pod, or of a node, whose process records were left out does
// not end: nothing shows that the use is over.
func TestCutPodKeepsItsFinding(t *testing.T) {
	for name, c := range map[string]struct {
		pod, node int
		others    []string
		each      int
		want      string
	}{
		"pod":  {20, 100000, []string{"many"}, 300, "pod team-c/many on node n1 held more than its part of 20"},
		"node": {100000, 20, []string{"many", "a", "b"}, 100, "node n1 held more than its part of 20"},
	} {
		opt := options()
		opt.MaxRecords = 1000
		opt.Window = 30 * time.Minute
		f := resumed(t, opt)
		follow.SetParts(f, c.pod, c.node)
		var res follow.Result
		var changes []string
		for n := range 200 {
			data := round(n, "n1") + procs(n, "many", 3, false)
			if n >= 40 {
				data = round(n, "n1")
				for _, pod := range c.others {
					data += procs(n, pod, c.each, false)
				}
			}
			// A second node with its processes read in full, so that the run
			// does not lack the host layer: only the part keeps the finding.
			f.Feed(0, []byte(data+round(n, "n2", "train")), at(n))
			res = f.Tick(at(n))
			for _, ch := range res.Changes {
				if ch.Finding.Entities.Pod == "many" {
					changes = append(changes, ch.Kind)
				}
			}
		}
		if slices.Contains(changes, "ended") || !slices.Contains(changes, "raised") || !strings.Contains(gaps(res), c.want) || !res.Report.Incomplete() {
			t.Errorf("%s: changes %q, gaps %q", name, changes, res.Gaps)
		}
	}
}

// Heartbeats in one file do not speak for use records of another that stalls.
func TestStalledUseFile(t *testing.T) {
	f := follow.New(options(), []string{"beats.jsonl", "use.jsonl"})
	stalls := func(n int) string {
		return round(n, "n1")[:strings.Index(round(n, "n1"), `{"schemaVersion":"1","time":"`+at(n).Format(time.RFC3339)+`","node":"n1","type":"gpu_usage"`)] + beat(n)
	}
	var res follow.Result
	for n := range 300 {
		f.Feed(0, []byte(stalls(n)), at(n))
		if n < 60 {
			f.Feed(1, []byte(without(round(n, "n1", "web"), `"type":"pod"`)), at(n))
		}
		res = f.Tick(at(n))
		for _, ch := range res.Changes {
			if ch.Kind == "ended" {
				t.Fatalf("ended at %d", n)
			}
		}
	}
	if len(res.Open) != 1 || len(res.Gaps) == 0 {
		t.Errorf("open %d, gaps %q", len(res.Open), res.Gaps)
	}
}

// A node that was silent and comes back without what it missed keeps the run
// incomplete while the stretch lies in the window. A backlog that arrives in
// full leaves no note.
func TestSilentNodeComesBack(t *testing.T) {
	for _, backlog := range []bool{false, true} {
		opt := options()
		opt.Window = 30 * time.Minute
		f := resumed(t, opt)
		run(f, 0, 40, "n1", "train")
		for n := 40; n < 100; n++ {
			f.Tick(at(n))
		}
		if backlog {
			var late strings.Builder
			for n := 40; n < 100; n++ {
				late.WriteString(round(n, "n1", "train"))
			}
			f.Feed(0, []byte(late.String()), at(100))
		}
		res, _ := run(f, 100, 110, "n1", "train")
		noted := strings.Contains(gaps(res), "from a node that was silent (first: n1, from 2026-03-01T00:09:45Z, up to 2026-03-01T00:25:00Z")
		if noted == backlog || backlog != (len(res.Gaps) == 0) {
			t.Errorf("backlog %t: gaps %q", backlog, res.Gaps)
		}
		if res, _ := run(f, 110, 100+125, "n1", "train"); len(res.Gaps) != 0 {
			t.Errorf("backlog %t, out of the window: gaps %q", backlog, res.Gaps)
		}
	}
}

// One file a day, all given: a node that is idle since the new file began is
// judged on, and the finding of a use that stopped ends. A file that was
// written beside the one with the use does not speak for it: TestStalledUseFile.
func TestDayFiles(t *testing.T) {
	f := follow.New(options(), []string{"day1.jsonl", "day2.jsonl"})
	if err := f.Restore([]byte(`{"version":1}`), at(0)); err != nil {
		t.Fatal(err)
	}
	var res follow.Result
	var changes []string
	for n := range 480 {
		pods := []string{}
		if n < 100 {
			pods = append(pods, "web")
		}
		data := round(n, "n1", pods...)
		if n >= 100 {
			// No pod holds the GPU, so there is no record of its use, only
			// the heartbeat.
			data = without(data, `"type":"gpu_usage"`) + beat(n)
		}
		file := 0
		if n >= 120 {
			file = 1
		}
		f.Feed(file, []byte(data), at(n))
		res = f.Tick(at(n))
		for _, c := range res.Changes {
			changes = append(changes, c.Kind)
		}
	}
	if !slices.Equal(changes, []string{"raised", "ended"}) || len(res.Gaps) != 0 {
		t.Errorf("changes %q, gaps %q", changes, res.Gaps)
	}
}

func beat(n int) string {
	return fmt.Sprintf(`{"schemaVersion":"1","type":"heartbeat","source":"agent","time":"%s","node":"n1","heartbeat":{"seq":%d,"agentVersion":"t","configHash":"0000000000000000","runId":"r","intervalSeconds":15,"sources":{"dcgm":"ok","proc":"ok"}}}`+"\n", at(n).Format(time.RFC3339), n+1)
}
