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

// idleRound is a round of a node where nothing holds a GPU, as the agent
// writes it: the inventory, the state of the exporter and of the proc source,
// and a heartbeat. An idle GPU in no pod has no usage record.
func idleRound(n int, proc string, util int) string {
	ts := at(n).Format(time.RFC3339)
	s := round(n, "n1") + fmt.Sprintf(`{"schemaVersion":"1","type":"source_state","source":"dcgm","time":"%s","node":"n1","state":"ok"}`+"\n"+
		`{"schemaVersion":"1","type":"source_state","source":"proc","time":"%s","node":"n1","state":"%s"}`+"\n", ts, ts, proc)
	if util > 0 {
		s += fmt.Sprintf(`{"schemaVersion":"1","type":"gpu_usage","source":"dcgm","time":"%s","node":"n1","gpu":"0","gpuUtilPercent":%d}`+"\n", ts, util)
	}
	return s + fmt.Sprintf(`{"schemaVersion":"1","type":"heartbeat","source":"agent","time":"%s","node":"n1","heartbeat":{"seq":%d,"agentVersion":"t","configHash":"0000000000000000","runId":"r","intervalSeconds":15,"sources":{"dcgm":"ok","proc":"%s"}}}`+"\n",
		ts, n+1, proc)
}

// With nothing running on a GPU there is no host record, and XLR-001 would
// read as degraded for good. The heartbeats say that the agent looked, so the
// rule counts as evaluated. A finding ends on the records of its node, and not
// when a heartbeat says that a source was not read.
func TestIdleCluster(t *testing.T) {
	for name, c := range map[string]struct {
		proc            string
		util            int
		beats           bool
		ends, evaluated bool
	}{
		"proc ok":         {"ok", 0, true, true, true},
		"proc partial":    {"partial", 0, true, false, false},
		"proc off":        {"off", 0, true, false, false},
		"no heartbeat":    {"ok", 0, false, true, false},
		"GPU still works": {"ok", 90, true, true, false},
	} {
		opt := options()
		opt.Window = 20 * time.Minute
		f := resumed(t, opt)
		raised, ended := 0, 0
		var res follow.Result
		for n := range 400 {
			data := round(n, "n1", "web")
			if n >= 40 {
				data = idleRound(n, c.proc, c.util)
				if !c.beats {
					data = data[:strings.LastIndex(strings.TrimSuffix(data, "\n"), "\n")+1]
				}
			}
			f.Feed(0, []byte(data), at(n))
			res = f.Tick(at(n))
			for _, ch := range res.Changes {
				switch ch.Kind {
				case "raised":
					raised++
				case "ended":
					ended++
				}
			}
		}
		if raised != 1 || (ended == 1) != c.ends || (res.Report.Rules[0].Status == correlate.StatusEvaluated) != c.evaluated {
			t.Errorf("%s: raised %d, ended %d, rules %+v, gaps %q", name, raised, ended, res.Report.Rules, res.Gaps)
		}
	}
}

// No record of use is not proof that it stopped. When the use records of a
// node stop and its inventory goes on, nothing ends, the judged time stands
// still and the run says so.
func TestUseRecordsStop(t *testing.T) {
	f := resumed(t, options())
	run(f, 0, 40, "n1", "web")
	var res follow.Result
	for n := 40; n < 200; n++ {
		lines := strings.SplitAfter(round(n, "n1"), "\n")
		f.Feed(0, []byte(lines[0]+lines[1]), at(n)) // the inventory alone
		res = f.Tick(at(n))
		for _, c := range res.Changes {
			t.Fatalf("round %d: %s", n, c.Kind)
		}
	}
	if len(res.Open) != 1 || !strings.Contains(gaps(res), "no GPU use or process records") || res.JudgedUntil.After(at(40)) {
		t.Errorf("open %d, judged until %s, gaps %q", len(res.Open), res.JudgedUntil, res.Gaps)
	}
}

// The clock of the machine jumps ahead and back: nothing is lost, and it is
// said.
func TestClockJump(t *testing.T) {
	for _, jump := range []time.Duration{3 * time.Hour, 30 * time.Hour} {
		f := resumed(t, options())
		var res follow.Result
		raised := 0
		for n := range 120 {
			now := at(n)
			if n == 60 {
				now = now.Add(jump)
			}
			now = f.Clock(now)
			f.Feed(0, []byte(round(n, "n1", "web")), now)
			res = f.Tick(now)
			for _, c := range res.Changes {
				if c.Kind == "raised" {
					raised++
				}
			}
		}
		if raised != 1 || len(res.Forgotten) != 0 || !strings.Contains(gaps(res), "jump(s) of the clock") || strings.Contains(gaps(res), "dated after now") || len(res.Dataset.Telemetry) < 400 {
			t.Errorf("%s: raised %d, %d records, forgotten %q, gaps %q", jump, raised, len(res.Dataset.Telemetry), res.Forgotten, res.Gaps)
		}
	}
}

// A node that stays silent is forgotten after Forget: said once, counted, and
// taken back when it sends again.
func TestForgottenNode(t *testing.T) {
	opt := options()
	opt.Window, opt.Forget = 10*time.Minute, 20*time.Minute
	f := resumed(t, opt)
	f.Feed(0, []byte(round(0, "n2", "train")), at(0))
	var said []string
	var res follow.Result
	for n := range 200 {
		f.Feed(0, []byte(round(n, "n1", "train")), at(n))
		res = f.Tick(at(n))
		said = append(said, res.Forgot...)
		if n == 60 && !strings.Contains(gaps(res), "sent nothing") {
			t.Errorf("before Forget: gaps %q", res.Gaps)
		}
	}
	if !slices.Equal(said, []string{"n2"}) || !slices.Equal(res.Forgotten, []string{"n2"}) || len(res.Gaps) != 0 {
		t.Fatalf("said %q, forgotten %q, gaps %q", said, res.Forgotten, res.Gaps)
	}
	// After a restart the same files are read again: it is not said again.
	state, err := f.State()
	if err != nil {
		t.Fatal(err)
	}
	g := follow.New(opt, []string{"agent.jsonl"})
	if err := g.Restore(state, at(100000)); err != nil {
		t.Fatal(err)
	}
	g.Feed(0, []byte(round(0, "n2", "train")+round(199, "n1", "train")), at(200))
	if res := g.Tick(at(200)); len(res.Forgot) != 0 || !slices.Equal(res.Forgotten, []string{"n2"}) {
		t.Errorf("after restart: forgot %q, forgotten %q", res.Forgot, res.Forgotten)
	}
	g.Feed(0, []byte(round(201, "n2", "train")), at(201))
	if res := g.Tick(at(201)); len(res.Forgotten) != 0 {
		t.Errorf("back: forgotten %q", res.Forgotten)
	}
}

// Two files of one node with more than a window of history each are read at
// the start without a gap.
func TestTwoFilesOfOneNode(t *testing.T) {
	opt := options()
	opt.Window = 10 * time.Minute
	f := follow.New(opt, []string{"/a/inv.jsonl", "/a/proc.jsonl"})
	var one, two strings.Builder
	for n := range 200 {
		lines := strings.SplitAfter(round(n, "n1", "train"), "\n")
		one.WriteString(lines[0] + lines[1])
		two.WriteString(lines[2] + lines[3])
	}
	f.Feed(0, []byte(one.String()), at(200))
	f.Feed(1, []byte(two.String()), at(200))
	if res := f.Tick(at(200)); len(res.Gaps) != 0 {
		t.Errorf("gaps %q", res.Gaps)
	}
}

// What a restart or a new file leaves out is named with its times, and what
// was never judged when the follower comes back is too.
func TestHoles(t *testing.T) {
	opt := options()
	opt.Window = 30 * time.Minute
	all := func(a, b int) []byte {
		var s strings.Builder
		for n := a; n < b; n++ {
			s.WriteString(round(n, "n1", "train"))
		}
		return []byte(s.String())
	}
	for name, c := range map[string]struct {
		now   int
		again []byte
		want  string
	}{
		"nothing lost":      {100, all(0, 100), ""},
		"file starts later": {100, all(60, 100), "no longer in the files (first: n1, from 2026-03-01T00:00:00Z"},
		"rounds lost":       {100, append(all(0, 80), all(90, 100)...), "without a record"},
		"down too long":     {400, all(0, 400), "before they could be judged (first: n1, from 2026-03-01T00:18:45Z, up to "},
	} {
		f := resumed(t, opt)
		for n := range 80 {
			f.Feed(0, all(n, n+1), at(n))
			f.Tick(at(n))
		}
		state, err := f.State()
		if err != nil {
			t.Fatal(err)
		}
		g := follow.New(opt, []string{"agent.jsonl"})
		if err := g.Restore(state, at(100000)); err != nil {
			t.Fatal(err)
		}
		g.Feed(0, c.again, at(c.now))
		got := gaps(g.Tick(at(c.now)))
		if c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%s: gaps %q", name, got)
		}
	}
}

// With every node gone, the last judged time stays, so that its age grows.
func TestAllSilent(t *testing.T) {
	f := resumed(t, options())
	res, _ := run(f, 0, 20, "n1", "train")
	was := res.JudgedUntil
	res = f.Tick(at(40 * 240))
	if res.JudgedUntil.Before(was) || res.JudgedUntil.IsZero() || !strings.Contains(gaps(res), "no node has sent") {
		t.Errorf("judged until %s, was %s, gaps %q", res.JudgedUntil, was, res.Gaps)
	}
}

// A Slurm node's records are read and not judged: the run is not complete, it
// names the node, and the findings of the Kubernetes nodes still end.
func TestSlurmNodeIsNotJudged(t *testing.T) {
	f := resumed(t, options())
	var res follow.Result
	ended := 0
	for n := range 200 {
		var data string
		if n < 40 {
			data = round(n, "n1", "web")
		} else {
			data = round(n, "n1")
		}
		data += fmt.Sprintf(`{"schemaVersion":"1","type":"gpu_usage","source":"dcgm","time":"%s","node":"s1","gpu":"0","noPod":true,"gpuUtilPercent":99}`+"\n", at(n).Format(time.RFC3339))
		f.Feed(0, []byte(data), at(n))
		res = f.Tick(at(n))
		for _, c := range res.Changes {
			if c.Kind == "ended" {
				ended++
			}
		}
	}
	if ended != 1 || !strings.Contains(gaps(res), "--slurm-node") || !strings.Contains(gaps(res), "(s1)") || !res.Report.Incomplete() {
		t.Errorf("ended %d, gaps %q, rules %+v", ended, res.Gaps, res.Report.Rules)
	}
	for _, r := range res.Dataset.Telemetry {
		if r.Node == "s1" {
			t.Fatalf("a record of the Slurm node was judged: %+v", r.Record)
		}
	}
}

// Use that is held back for longer than the window was never judged: that is
// said, with its times, and not taken for a complete run.
func TestUseHeldBack(t *testing.T) {
	opt := options()
	opt.Window = 30 * time.Minute
	f := resumed(t, opt)
	run(f, 0, 40, "n1", "train")
	var held strings.Builder
	for n := 40; n < 400; n++ {
		lines := strings.SplitAfter(round(n, "n1", "train"), "\n")
		f.Feed(0, []byte(lines[0]+lines[1]), at(n))
		f.Tick(at(n))
		held.WriteString(lines[2] + lines[3])
	}
	f.Feed(0, []byte(held.String()), at(400))
	if res := f.Tick(at(400)); !strings.Contains(gaps(res), "before they could be judged") || !res.Report.Incomplete() {
		t.Errorf("gaps %q", res.Gaps)
	}
}

// While so little is kept that nothing is judged, the judged time stands.
func TestNothingJudgedStands(t *testing.T) {
	opt := options()
	opt.MaxRecords = 1000
	f := resumed(t, opt)
	res, _ := run(f, 0, 20, "n1", "train")
	was := res.JudgedUntil
	flood := strings.Repeat(strings.SplitAfter(round(0, "n1", "many"), "\n")[3], 1)
	for n := 20; n < 100; n++ {
		s := round(n, "n1", "train") + strings.Repeat(strings.Replace(flood, at(0).Format(time.RFC3339), at(n).Format(time.RFC3339), 1), 400)
		f.Feed(0, []byte(s), at(n))
		res = f.Tick(at(n))
	}
	if res.JudgedUntil.After(was.Add(2*time.Minute)) || !res.Report.Incomplete() {
		t.Errorf("judged until %s, was %s, gaps %q", res.JudgedUntil, was, res.Gaps)
	}
}

// Long names that are not cut count against the limit, so that the records
// held do not take many times the memory of their number.
func TestLongNamesCount(t *testing.T) {
	held := func(pod string) int {
		opt := options()
		opt.MaxRecords = 2000
		f := resumed(t, opt)
		var res follow.Result
		for n := range 40 {
			s := round(n, "n1", "train")
			for p := range 20 {
				s += fmt.Sprintf(`{"schemaVersion":"1","type":"gpu_process","source":"proc","time":"%s","node":"n1","namespace":"team-c","pod":"%s%d","pid":%d}`+"\n",
					at(n).Format(time.RFC3339), pod, p, n*100+p)
			}
			f.Feed(0, []byte(s), at(n))
			res = f.Tick(at(n))
		}
		return len(res.Dataset.Telemetry)
	}
	short, long := held("p"), held(strings.Repeat("a", 4000))
	if long*3 > short*2 {
		t.Errorf("%d records with long names, %d with short ones", long, short)
	}
}

// A pod that writes more process records than its part is named, and it is
// still judged by its use. The other pods are judged as before, and their
// findings end.
func TestOnePodFloods(t *testing.T) {
	opt := options()
	// A small limit, so that the run stays quick with the race detector.
	opt.MaxRecords = 20000
	f := resumed(t, opt)
	follow.SetParts(f, 5000, 100000)
	var res follow.Result
	var changes []string
	for n := range 200 {
		ts := at(n).Format(time.RFC3339)
		s := round(n, "n1", "train")
		if n < 40 {
			s = round(n, "n1", "train", "web")
		}
		var flood strings.Builder
		for p := range 200 {
			fmt.Fprintf(&flood, `{"schemaVersion":"1","type":"gpu_process","source":"proc","time":"%s","node":"n1","namespace":"team-c","pod":"many","pid":%d,"exe":"/opt/x%d"}`+"\n", ts, p+1, p)
		}
		fmt.Fprintf(&flood, `{"schemaVersion":"1","type":"pod","source":"kube","time":"%s","node":"n1","namespace":"team-c","pod":"many","podUid":"u9","gpuRequest":0}`+"\n"+
			`{"schemaVersion":"1","type":"gpu_usage","source":"dcgm","time":"%s","node":"n1","namespace":"team-c","pod":"many","gpu":"1","gpuUtilPercent":99}`+"\n", ts, ts)
		f.Feed(0, []byte(s+flood.String()), at(n))
		res = f.Tick(at(n))
		for _, c := range res.Changes {
			changes = append(changes, c.Kind+" "+c.Finding.Entities.Pod)
		}
	}
	slices.Sort(changes)
	if !slices.Equal(changes, []string{"ended web", "raised many", "raised web"}) || !strings.Contains(gaps(res), "pod team-c/many on node n1 held more than its part of 5000") || !res.Report.Incomplete() {
		t.Errorf("changes %q, gaps %q", changes, res.Gaps)
	}
}

// A record that arrives for a time that was judged, and has left the window, is
// said with its node, source and time.
func TestLateAfterJudged(t *testing.T) {
	opt := options()
	opt.Window = 30 * time.Minute
	f := follow.New(opt, []string{"a.jsonl", "b.jsonl"})
	for n := range 300 {
		f.Feed(0, []byte(round(n, "n1", "train")), at(n))
		f.Tick(at(n))
	}
	f.Feed(1, []byte(round(20, "n1", "web")), at(300))
	res := f.Tick(at(300))
	if got := gaps(res); !strings.Contains(got, "after their time had been judged") || !strings.Contains(got, "n1 ") || !strings.Contains(got, "gpuwarden correlate") || !res.Report.Incomplete() {
		t.Errorf("gaps %q", got)
	}
}

// Long paths are cut with a mark, and one that the operator allows is not.
func TestLongPathIsCut(t *testing.T) {
	opt := options()
	long := "/opt/" + strings.Repeat("a", 4000)
	for _, allowed := range []bool{false, true} {
		if allowed {
			opt.Config.HostAllow = []string{long}
		}
		f := resumed(t, opt)
		f.Feed(0, []byte(round(0, "n1")+fmt.Sprintf(`{"schemaVersion":"1","type":"gpu_process","source":"proc","time":"%s","node":"n1","pid":1,"exe":"%s"}`+"\n"+round(8, "n1"), at(0).Format(time.RFC3339), long)), at(8))
		for _, r := range f.Tick(at(8)).Dataset.Telemetry {
			if r.Exe != "" && (len(r.Exe) == len(long)) != allowed {
				t.Errorf("allowed %t: %d bytes, %q", allowed, len(r.Exe), r.Exe[len(r.Exe)-10:])
			}
		}
	}
}
