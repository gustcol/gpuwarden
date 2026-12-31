// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package follow_test

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/follow"
)

var start = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

const step = 15 * time.Second

func at(round int) time.Time { return start.Add(time.Duration(round) * step) }

// round is what the agent writes for one node at one time: the inventory, with
// a pod that asked for a GPU and one that did not, and the use of each pod that
// is named in busy.
func round(n int, node string, busy ...string) string {
	ts := at(n).Format(time.RFC3339)
	var b strings.Builder
	line := func(rest string) {
		fmt.Fprintf(&b, `{"schemaVersion":"1","time":"%s","node":"%s",%s}`+"\n", ts, node, rest)
	}
	line(`"type":"pod","source":"kube","namespace":"team-a","pod":"train","podUid":"u1","gpuRequest":1`)
	line(`"type":"pod","source":"kube","namespace":"team-b","pod":"web","podUid":"u2","gpuRequest":0`)
	if len(busy) == 0 { // the idle GPU
		line(`"type":"gpu_usage","source":"dcgm","gpu":"0","gpuUtilPercent":0`)
	}
	line(`"type":"source_state","source":"proc","state":"ok"`) // the processes were read
	for _, pod := range busy {
		ns, uid := "team-b", "u2"
		if pod == "train" {
			ns, uid = "team-a", "u1"
		}
		line(fmt.Sprintf(`"type":"gpu_usage","source":"dcgm","namespace":"%s","pod":"%s","gpu":"0","gpuUtilPercent":90`, ns, pod))
		line(fmt.Sprintf(`"type":"gpu_process","source":"proc","namespace":"%s","pod":"%s","podUid":"%s","pid":7,"comm":"python","devices":["/dev/nvidia0"],"cgroup":"kubepods"`, ns, pod, uid))
	}
	return b.String()
}

func options() follow.Options {
	return follow.Options{Config: correlate.DefaultConfig(), Window: 2 * time.Hour, Lateness: time.Minute, Stale: 5 * time.Minute, MaxRecords: 100000}
}

func findings(t *testing.T, list []correlate.Finding) string {
	t.Helper()
	data, err := json.MarshalIndent(list, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func batch(t *testing.T, content string) []correlate.Finding {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.jsonl")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	ds := correlate.NewDataset()
	if err := ds.LoadTelemetry(path); err != nil {
		t.Fatal(err)
	}
	cfg := correlate.DefaultConfig()
	cfg.Only = follow.Rules
	return correlate.Analyze(ds, cfg).Findings
}

// A recording fed in pieces of any size, with a tick after each, ends with the
// findings of one run over the whole file.
func TestPiecesGiveTheBatchFindings(t *testing.T) {
	var whole strings.Builder
	const rounds = 120
	for n := range rounds {
		for _, node := range []string{"n1", "n2"} {
			busy := []string{"train"}
			if node == "n1" && n >= 20 && n < 40 || node == "n2" && n >= 90 {
				busy = append(busy, "web")
			}
			whole.WriteString(round(n, node, busy...))
		}
	}
	content := whole.String()
	opt := options()
	opt.Lateness = 0
	// The newest round of a node waits for the next one, so the batch run is
	// over all rounds but the last.
	want := findings(t, batch(t, content[:strings.Index(content, `"time":"`+at(rounds-1).Format(time.RFC3339))-len(`{"schemaVersion":"1",`)]))
	if !strings.Contains(want, `"web"`) {
		t.Fatalf("the recording gives no finding:\n%s", want)
	}
	for seed := range 5 {
		r := rand.New(rand.NewPCG(uint64(seed), 1))
		f := resumed(t, opt)
		var res follow.Result
		raised := map[string]int{}
		for rest := content; rest != ""; {
			n := min(1+r.IntN(4000), len(rest))
			// The clock is that of the newest complete record.
			done := len(content) - len(rest) + n
			now := start
			if i := strings.LastIndex(content[:done], `"time":"`); i >= 0 && i+8+20 <= len(content) {
				now, _ = time.Parse(time.RFC3339, content[i+8:i+8+20])
			}
			f.Feed(0, []byte(rest[:n]), now.Add(time.Second))
			res = f.Tick(now.Add(time.Second))
			for _, c := range res.Changes {
				if c.Kind == "raised" {
					raised[c.Finding.Entities.Node+"/"+c.Finding.Entities.Pod]++
				}
			}
			rest = rest[n:]
		}
		if got := findings(t, res.Report.Findings); got != want {
			t.Errorf("seed %d: got\n%s\nwant\n%s", seed, got, want)
		}
		if len(raised) != 2 || raised["n1/web"] != 1 || raised["n2/web"] != 1 {
			t.Errorf("seed %d: raised %v, want each once", seed, raised)
		}
		if len(res.Gaps) != 0 {
			t.Errorf("seed %d: gaps %q", seed, res.Gaps)
		}
	}
}

// resumed is a follower that goes on from the state of an earlier run.
func resumed(t *testing.T, opt follow.Options) *follow.Follower {
	t.Helper()
	f := follow.New(opt, []string{"agent.jsonl"})
	if err := f.Restore([]byte(`{"version":1}`), at(0)); err != nil {
		t.Fatal(err)
	}
	return f
}

// run feeds the rounds from a to b of a node and ticks after each, at the time
// of the round.
func run(f *follow.Follower, a, b int, node string, busy ...string) (res follow.Result, changes []string) {
	for n := a; n < b; n++ {
		f.Feed(0, []byte(round(n, node, busy...)), at(n))
		res = f.Tick(at(n))
		for _, c := range res.Changes {
			changes = append(changes, fmt.Sprintf("%s %s at %d", c.Kind, c.Finding.Entities.Pod, n))
		}
	}
	return res, changes
}

func gaps(res follow.Result) string { return strings.Join(res.Gaps, "; ") }

// A finding ends when its use stopped a quarter of an hour ago and the input is
// complete. A node that sends nothing ends nothing, and is never clean.
func TestEndedAndSilent(t *testing.T) {
	f := resumed(t, options())
	_, changes := run(f, 0, 20, "n1", "web")
	_, more := run(f, 20, 100, "n1")
	changes = append(changes, more...)
	if len(changes) != 2 || !strings.HasPrefix(changes[0], "raised web") || !strings.HasPrefix(changes[1], "ended web") {
		t.Fatalf("changes %v", changes)
	}
	// The same pod uses a GPU again: a new raise.
	if _, again := run(f, 100, 120, "n1", "web"); len(again) != 1 || !strings.HasPrefix(again[0], "raised web") {
		t.Fatalf("changes %v", again)
	}
	res := f.Tick(at(120 + 200))
	if len(res.Changes) != 0 || len(res.Open) != 1 || res.Open[0].Checked {
		t.Fatalf("changes %v, open %+v", res.Changes, res.Open)
	}
	if !strings.Contains(gaps(res), "1 node(s) sent nothing") || !res.Report.Incomplete() {
		t.Errorf("gaps %q", res.Gaps)
	}
	if res.JudgedUntil.After(at(119)) {
		t.Errorf("judged until %s", res.JudgedUntil)
	}
}

// The newest round of a node may be half written, and its inventory would be
// read as not listing the pod. It is not judged, also when the node stops.
func TestHalfARoundIsNotJudged(t *testing.T) {
	opt := options()
	opt.Config.MinRounds = 1
	f := resumed(t, opt)
	run(f, 0, 10, "n1", "train")
	lines := strings.SplitAfter(round(10, "n1", "train"), "\n")
	f.Feed(0, []byte(lines[2]+lines[3]), at(10))
	for _, when := range []int{10, 200} {
		if res := f.Tick(at(when)); len(res.Report.Findings) != 0 {
			t.Errorf("at %d: %+v", when, res.Report.Findings)
		}
	}
}

// A restart with the state raises nothing twice. Without one, the run is
// incomplete until the window has been read.
func TestRestart(t *testing.T) {
	f := resumed(t, options())
	run(f, 0, 40, "n1", "web")
	state, err := f.State()
	if err != nil {
		t.Fatal(err)
	}
	g := follow.New(options(), []string{"agent.jsonl"})
	if err := g.Restore(state, at(100000)); err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for n := range 44 {
		all.WriteString(round(n, "n1", "web"))
	}
	g.Feed(0, []byte(all.String()), at(44))
	res := g.Tick(at(44))
	if len(res.Changes) != 0 || len(res.Open) != 1 || len(res.Gaps) != 0 {
		t.Errorf("changes %v, open %d, gaps %q", res.Changes, len(res.Open), res.Gaps)
	}
	fresh := follow.New(options(), []string{"agent.jsonl"})
	if err := fresh.Restore([]byte("{"), at(0)); err == nil {
		t.Error("a damaged state was taken")
	}
	fresh.Feed(0, []byte(all.String()), at(44))
	res = fresh.Tick(at(44))
	if len(res.Changes) != 1 || !strings.Contains(gaps(res), "no state from an earlier run") || !res.Report.Incomplete() {
		t.Errorf("changes %v, gaps %q", res.Changes, res.Gaps)
	}
	// A recording that goes back over the whole window fills it at once.
	long := follow.New(options(), []string{"agent.jsonl"})
	var hours strings.Builder
	for n := range 500 {
		hours.WriteString(round(n, "n1"))
	}
	long.Feed(0, []byte(hours.String()), at(500))
	if res := long.Tick(at(500)); len(res.Gaps) != 0 {
		t.Errorf("gaps %q", res.Gaps)
	}
}

func TestWhatIsLeftOutIsNamed(t *testing.T) {
	for name, c := range map[string]struct{ line, want string }{
		"broken":  {"{\n", "cannot be read"},
		"long":    {strings.Repeat("x", 3<<20) + "\n", "too long"},
		"future":  {round(9000, "n1"), "dated after now"},
		"late":    {round(0, "n1"), "after their time had been judged and had left the window"},
		"another": {`{"schemaVersion":"9"}` + "\n", "cannot be read"},
	} {
		opt := options()
		opt.Window = 10 * time.Minute
		f := resumed(t, opt)
		run(f, 0, 60, "n1", "web")
		half := len(c.line) / 2
		f.Feed(0, []byte(c.line[:half]), at(60))
		f.Feed(0, []byte(c.line[half:]), at(60))
		res, _ := run(f, 60, 62, "n1", "web")
		if !strings.Contains(gaps(res), c.want) || !res.Report.Incomplete() {
			t.Errorf("%s: gaps %q", name, res.Gaps)
		}
		if len(res.Report.Findings) != 1 {
			t.Errorf("%s: %d findings, the lines after it must still count", name, len(res.Report.Findings))
		}
		// It counts while the window may miss it.
		if res, _ := run(f, 62, 62+50, "n1", "web"); len(res.Gaps) != 0 {
			t.Errorf("%s: still %q", name, res.Gaps)
		}
	}
}

// Over the limit the oldest times go, for all at once: what is left of a round
// is whole, so no use is judged without its inventory.
func TestRecordLimit(t *testing.T) {
	opt := options()
	opt.MaxRecords = 400
	f := resumed(t, opt)
	var flood strings.Builder
	for n := range 40 {
		flood.WriteString(round(n, "n1", "web"))
		for pid := range 50 {
			fmt.Fprintf(&flood, `{"schemaVersion":"1","type":"gpu_process","source":"proc","time":"%s","node":"n1","namespace":"noisy","pod":"p","pid":%d,"comm":"w%[2]d","devices":["/dev/nvidia1"],"cgroup":"kubepods"}`+"\n", at(n).Format(time.RFC3339), pid)
		}
	}
	f.Feed(0, []byte(flood.String()), at(40))
	res := f.Tick(at(40))
	if !strings.Contains(gaps(res), "dropped to stay within the limit") || len(res.Dataset.Telemetry) > 400 {
		t.Errorf("%d records, gaps %q", len(res.Dataset.Telemetry), res.Gaps)
	}
	rounds := map[time.Time]int{}
	for _, r := range res.Dataset.Telemetry {
		rounds[r.Time]++
	}
	for when, n := range rounds {
		if n != 54 {
			t.Errorf("%s: %d records of 54", when, n)
		}
	}
	if len(rounds) == 0 || rounds[at(34)] == 0 {
		t.Errorf("the newest rounds are not kept: %v", rounds)
	}
}
