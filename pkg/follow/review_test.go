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

// A process record can name its pod by UID alone, when the pod list lacked the
// pod. Its use still counts as use of that pod: the finding does not end while
// the quiet time holds such a record.
func TestQuietTimeForAProcessNamedByUID(t *testing.T) {
	f := resumed(t, options())
	ended := -1
	for n := range 300 {
		s := round(n, "n1", "train")
		if n < 100 {
			who := `"podUid":"u2",`
			if n < 40 {
				who += `"namespace":"team-b","pod":"web",`
			}
			s += rec(n, `"type":"gpu_process","source":"proc",`+who+`"pid":8,"comm":"p","devices":["/dev/nvidia1"],"cgroup":"kubepods"`)
		}
		f.Feed(0, []byte(s), at(n))
		for _, c := range f.Tick(at(n)).Changes {
			if c.Kind == "ended" && c.Finding.Entities.Pod == "web" && ended < 0 {
				ended = n
			}
		}
	}
	if ended < 100+60 {
		t.Errorf("ended at %d, the use stops at 100", ended)
	}
}

// split feeds the lines of a round that have one of these texts to one file and
// the others, with a heartbeat, to another.
func split(f *follow.Follower, first, second, n int, data string, stalled bool, texts ...string) {
	f.Feed(first, []byte(lines(data, false, texts...)+beat(n)), at(n))
	if !stalled {
		f.Feed(second, []byte(lines(data, true, texts...)), at(n))
	}
}

// A heartbeat beside a file that stalled does not make the node count as read.
func TestStalledFileIsNamedDespiteHeartbeats(t *testing.T) {
	for name, texts := range map[string][]string{
		"use":       {`"type":"gpu_usage"`},
		"processes": {`"type":"gpu_process"`, `"type":"source_state"`},
	} {
		f := follow.New(options(), []string{"a", "b"})
		var res follow.Result
		for n := range 80 {
			split(f, 0, 1, n, round(n, "n1", "web"), n >= 40, texts...)
			res = f.Tick(at(n))
		}
		if !strings.Contains(gaps(res), "no GPU use or process records") {
			t.Errorf("%s: gaps %q", name, res.Gaps)
		}
	}
}

// Files split by kind, with new names each day: the heartbeat file of the second
// day does not take over from the use file, which stalled.
func TestSplitDayFiles(t *testing.T) {
	f := follow.New(options(), []string{"beats1", "use1", "beats2", "use2"})
	if err := f.Restore([]byte(`{"version":1}`), at(0)); err != nil {
		t.Fatal(err)
	}
	var res follow.Result
	for n := range 400 {
		data := round(n, "n1", "web")
		switch {
		case n < 100:
			f.Feed(0, []byte(lines(data, false, `"type":"gpu_usage"`)+beat(n)), at(n))
			f.Feed(1, []byte(lines(data, true, `"type":"gpu_usage"`)), at(n))
		default:
			f.Feed(2, []byte(lines(round(n, "n1"), false, `"type":"gpu_usage"`)+beat(n)), at(n))
		}
		res = f.Tick(at(n))
		for _, c := range res.Changes {
			if c.Kind == "ended" {
				t.Fatalf("ended at %d", n)
			}
		}
	}
	if len(res.Open) != 1 || len(res.Gaps) == 0 {
		t.Errorf("open %d, gaps %q", len(res.Open), res.Gaps)
	}
}

const leftUnjudged = "had left the window before they could be judged"

// Records that leave the window before they were judged are said: those that
// are old when they are read, and those that were waiting.
func TestUnjudgedRecordsAreSaid(t *testing.T) {
	f := resumed(t, options())
	run(f, 0, 40, "n1", "train")
	state, err := f.State()
	if err != nil {
		t.Fatal(err)
	}
	f = follow.New(options(), []string{"agent.jsonl"})
	if err := f.Restore(state, at(700)); err != nil {
		t.Fatal(err)
	}
	f.Feed(0, []byte(round(45, "n1", "train")+round(700, "n1", "train")), at(700))
	if res := f.Tick(at(700)); !strings.Contains(gaps(res), leftUnjudged) {
		t.Errorf("when read: gaps %q", res.Gaps)
	}

	f = resumed(t, options())
	run(f, 0, 40, "n1", "train")
	f.Feed(0, []byte(round(700, "n1", "train")), at(700))
	if res := f.Tick(at(700)); !strings.Contains(gaps(res), leftUnjudged) {
		t.Errorf("when waiting: gaps %q", res.Gaps)
	}
}

func TestLossesAreSaid(t *testing.T) {
	t.Run("nodes over the limit", func(t *testing.T) {
		f := resumed(t, options())
		var b strings.Builder
		for i := range 20001 {
			fmt.Fprintf(&b, `{"schemaVersion":"1","type":"source_state","source":"proc","time":"%s","node":"n%d","state":"ok"}`+"\n", at(0).Format("2006-01-02T15:04:05Z07:00"), i)
		}
		f.Feed(0, []byte(b.String()), at(0))
		if res := f.Tick(at(0)); !strings.Contains(gaps(res), "1 record(s) of nodes beyond the limit") {
			t.Errorf("gaps %.400q", res.Gaps)
		}
	})
	t.Run("findings over the limit", func(t *testing.T) {
		opt := options()
		opt.MaxRecords = 1_000_000
		f := resumed(t, opt)
		var res follow.Result
		for n := range 12 {
			var b strings.Builder
			ts := at(n).Format("2006-01-02T15:04:05Z07:00")
			for i := range 10001 {
				node := fmt.Sprintf("n%d", i/100)
				fmt.Fprintf(&b, `{"schemaVersion":"1","type":"pod","source":"kube","time":"%s","node":"%s","namespace":"team-b","pod":"p%d","podUid":"u%d","gpuRequest":0}`+"\n"+
					`{"schemaVersion":"1","type":"gpu_usage","source":"dcgm","time":"%s","node":"%s","namespace":"team-b","pod":"p%d","gpu":"%d","gpuUtilPercent":90}`+"\n",
					ts, node, i, i, ts, node, i, i%100)
			}
			f.Feed(0, []byte(b.String()), at(n))
		}
		res = f.Tick(at(12))
		if len(res.Open) != 10000 || !strings.Contains(gaps(res), "beyond the limit of open findings") {
			t.Errorf("open %d, gaps %.400q", len(res.Open), res.Gaps)
		}
	})
	t.Run("an unfinished line of a replaced file, also after a restart", func(t *testing.T) {
		f := resumed(t, options())
		run(f, 0, 10, "n1", "train")
		f.Feed(0, []byte(`{"schemaVersion":"1",`), at(10))
		f.Reopened(0, at(10))
		const said = "unfinished last line(s)"
		if res := f.Tick(at(10)); !strings.Contains(gaps(res), said) {
			t.Fatalf("gaps %q", res.Gaps)
		}
		state, err := f.State()
		if err != nil {
			t.Fatal(err)
		}
		f = follow.New(options(), []string{"agent.jsonl"})
		if err := f.Restore(state, at(11)); err != nil {
			t.Fatal(err)
		}
		if res := f.Tick(at(11)); !strings.Contains(gaps(res), said) {
			t.Errorf("after the restart: gaps %q", res.Gaps)
		}
	})
}

// NVIDIA's persistence daemon holds little. When a node is over its part, the
// large pods give up their oldest records and the daemon keeps all of its own:
// else it would seem to have started later, and be a finding.
func TestSmallHoldersKeepTheirRecords(t *testing.T) {
	// The large pods are named, or known by their UIDs only, which must not put
	// them together with the processes outside pods.
	for _, byUID := range []bool{false, true} {
		smallHolders(t, byUID)
	}
}

func smallHolders(t *testing.T, byUID bool) {
	t.Helper()
	opt := options()
	opt.MaxRecords = 20000
	f := resumed(t, opt)
	follow.SetParts(f, 100000, 5000)
	var res follow.Result
	var raised []string
	// least is the fewest records of a large pod after it had filled its part.
	least := 1 << 30
	for n := range 320 {
		s := round(n, "n1", "train") + rec(n, `"type":"gpu_process","source":"proc","pid":900,"comm":"nvidia-persiste","exe":"/usr/bin/nvidia-persistenced","devices":["/dev/nvidia0"],"cgroup":"system.slice/nvidia-persistenced.service"`)
		if n > 100 {
			many := procs(n, "noisy0", 50, false) + procs(n, "noisy1", 50, false)
			if byUID {
				for i := range 2 {
					many = strings.ReplaceAll(many, fmt.Sprintf(`"namespace":"team-c","pod":"noisy%d",`, i), fmt.Sprintf(`"podUid":"n%d",`, i))
				}
			}
			s += many
		}
		f.Feed(0, []byte(s), at(n))
		if n%4 != 3 {
			continue
		}
		res = f.Tick(at(n))
		if n >= 200 {
			large := 0
			for _, r := range res.Dataset.Telemetry {
				if r.Pod == "noisy0" || r.PodUID == "n0" {
					large++
				}
			}
			least = min(least, large)
		}
		for _, c := range res.Changes {
			raised = append(raised, c.Kind+" "+c.Finding.Entities.Namespace+"/"+c.Finding.Entities.Pod)
		}
	}
	if !strings.Contains(gaps(res), "node n1 held more than its part of 5000") {
		t.Fatalf("gaps %q", res.Gaps)
	}
	// Processes of pods known by their UIDs only are findings of their own.
	if !byUID && slices.Contains(raised, "raised /") {
		t.Errorf("the daemon is a finding: %q", raised)
	}
	daemon, first := 0, at(1000)
	for _, r := range res.Dataset.Telemetry {
		if r.PID != nil && *r.PID == 900 {
			daemon++
			if r.Time.Before(first) {
				first = r.Time
			}
		}
		if (r.Pod == "noisy0" || r.PodUID == "n0") && r.Time.Before(at(150)) {
			t.Fatal("the large pod keeps old records")
		}
	}
	// The large pod keeps its share of the node, not next to nothing.
	if least < 500 {
		t.Errorf("a large pod was cut to %d records", least)
	}
	if daemon < 310 || first.After(at(1)) {
		t.Errorf("%d records of the daemon, the first at %s", daemon, first)
	}
}

// Together the holders get no more than all, and the small ones all they have.
func TestFairShare(t *testing.T) {
	for _, c := range []struct {
		sizes []int
		all   int
		share int
		over  bool
	}{
		{[]int{10, 20, 30}, 100, 0, false},
		{[]int{10, 500, 500}, 100, 45, true},
		{[]int{10, 40, 500}, 100, 50, true},
		{[]int{500, 500}, 100, 50, true},
	} {
		if share, over := follow.FairShare(c.sizes, c.all); share != c.share || over != c.over {
			t.Errorf("%v of %d: %d %v", c.sizes, c.all, share, over)
		}
	}
}

// A window that does not fit says what it takes and what to run with.
func TestWindowThatDoesNotFitSaysWhatItNeeds(t *testing.T) {
	opt := options()
	opt.MaxRecords = 20_000
	opt.MemoryFor = func(records int) int64 { return int64(records) * 2000 }
	f := resumed(t, opt)
	var res follow.Result
	// 500 records a round are 240,000 in 2 hours.
	for n := range 80 {
		f.Feed(0, []byte(round(n, "n1", "train")+procs(n, "many", 495, false)), at(n))
		if n%5 == 4 {
			res = f.Tick(at(n))
		}
	}
	i := slices.IndexFunc(res.Gaps, func(s string) bool { return strings.Contains(s, "does not fit") })
	if i < 0 {
		t.Fatalf("gaps %q", res.Gaps)
	}
	// The tenant with the most is named before more memory is asked for.
	said := res.Gaps[i]
	name := strings.Index(said, "Namespace team-c sent the most, 9")
	memory := strings.Index(said, "set --max-records ")
	if !strings.Contains(said, "limit of 20000 records") || name < 0 || memory < name || !strings.Contains(said, "at least 1 GiB") {
		t.Fatal(said)
	}
	if set := asked(said); set < 240_000 || set > 320_000 {
		t.Errorf("%s", said)
	}
}

const stateLine = `"type":"source_state","source":"%s","state":"degraded","unreadableProcesses":1`

// The memory of pod states that were kept is bounded: a tenant chooses the
// names of pods.
func TestSampledPodStatesAreBounded(t *testing.T) {
	opt := options()
	opt.MaxRecords = 1_000_000
	f := resumed(t, opt)
	var b strings.Builder
	b.WriteString(rec(0, fmt.Sprintf(stateLine, "proc")))
	for i := range 100_010 {
		b.WriteString(rec(0, fmt.Sprintf(stateLine+`,"namespace":"team-c","pod":"p%d"`, "proc", i)))
	}
	f.Feed(0, []byte(b.String()), at(0))
	if n := follow.Sampled(f); n > 100_000 {
		t.Errorf("%d pod states are remembered", n)
	}
}

// Only the states of the proc source are sampled.
func TestOtherSourcesAreNotSampled(t *testing.T) {
	f := resumed(t, options())
	var res follow.Result
	for n := range 20 {
		s := round(n, "n1", "train") + rec(n, fmt.Sprintf(stateLine, "proc")) +
			rec(n, fmt.Sprintf(stateLine+`,"namespace":"team-c","pod":"p"`, "dcgm"))
		f.Feed(0, []byte(s), at(n))
		res = f.Tick(at(n))
	}
	proc, dcgm := 0, 0
	for _, r := range res.Dataset.States {
		switch {
		case r.State != "degraded":
		case r.Source == "dcgm":
			dcgm++
		case r.Source == "proc":
			proc++
		}
	}
	if dcgm != proc || dcgm < 10 {
		t.Errorf("%d dcgm states, %d of proc", dcgm, proc)
	}
}

// Long names count against the limit: a tenant chooses them.
func TestLongNamesFillTheBudget(t *testing.T) {
	held := func(length int) int {
		opt := options()
		opt.MaxRecords = 2000
		f := resumed(t, opt)
		var res follow.Result
		for n := range 60 {
			s := round(n, "n1", "train")
			for p := range 100 {
				s += rec(n, fmt.Sprintf(`"type":"gpu_process","source":"proc","namespace":"team-c","pod":"p","pid":%d,"exe":"/opt/%d/%d/%s"`, p+1, n, p, strings.Repeat("x", length)))
			}
			f.Feed(0, []byte(s), at(n))
			res = f.Tick(at(n))
		}
		return len(res.Dataset.Telemetry)
	}
	if short, long := held(1), held(500); long*10 > short*8 {
		t.Errorf("%d records with long names, %d with short ones", long, short)
	}
}

// asked is the limit that a gap says to set, or 0.
func asked(said string) (n int) {
	if _, after, found := strings.Cut(said, "set --max-records "); found {
		fmt.Sscanf(after, "%d", &n)
	}
	return n
}

// Nothing is said of a window that is projected over the limit while nothing
// was dropped.
func TestNoSizeWithoutALoss(t *testing.T) {
	opt := options()
	opt.MaxRecords = 100_000
	f := resumed(t, opt)
	for n := range 20 {
		f.Feed(0, []byte(round(n, "n1", "train")+procs(n, "many", 495, false)), at(n))
		if res := f.Tick(at(n)); strings.Contains(gaps(res), "does not fit") {
			t.Fatalf("round %d: %q", n, res.Gaps)
		}
	}
}

// What the limit refuses when it is read counts for what the window takes.
func TestRefusedRecordsCountForTheSize(t *testing.T) {
	size := func(late bool) int {
		opt := options()
		opt.MaxRecords = 10_000
		f := follow.New(opt, []string{"a", "b"})
		if err := f.Restore([]byte(`{"version":1}`), at(0)); err != nil {
			t.Fatal(err)
		}
		var res follow.Result
		for n := range 61 {
			f.Feed(0, []byte(round(n, "n1", "train")+procs(n, "many", 495, false)), at(n))
			if n == 60 && late {
				for old := range 20 {
					f.Feed(1, []byte(procs(old, "other", 500, false)), at(n))
				}
			}
			res = f.Tick(at(n))
		}
		return asked(gaps(res))
	}
	if without, with := size(false), size(true); without == 0 || with <= without {
		t.Errorf("asks for %d, and for %d with old records that are refused", without, with)
	}
}

// The size goes by the window: what arrived before it does not count.
func TestSizeForgetsOldMinutes(t *testing.T) {
	opt := options()
	opt.Window = 10 * time.Minute
	opt.MaxRecords = 50_000
	f := resumed(t, opt)
	var res follow.Result
	for n := range 100 {
		f.Feed(0, []byte(round(n, "n1", "train")+procs(n, "many", 1995, false)), at(n))
		// A tick a minute and more, to keep the test short.
		if n%10 == 9 {
			res = f.Tick(at(n))
		}
	}
	// 40 rounds of 2000 records.
	if n := asked(gaps(res)); n < 80_000 || n > 100_000 {
		t.Errorf("asks for %d: %q", n, res.Gaps)
	}
}
