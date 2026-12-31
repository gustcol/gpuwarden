// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

var followStart = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

func followAt(n int) time.Time { return followStart.Add(time.Duration(n) * 15 * time.Second) }

// followRounds is what the agent writes for rounds a to b: a pod without a GPU
// request that uses a GPU when busy.
func followRounds(a, b int, busy bool) string {
	var s strings.Builder
	for n := a; n < b; n++ {
		ts := followAt(n).Format(time.RFC3339)
		fmt.Fprintf(&s, `{"schemaVersion":"1","type":"pod","source":"kube","time":"%s","node":"n1","namespace":"team-b","pod":"web","podUid":"u2","gpuRequest":0}`+"\n", ts)
		// A pod that asked for its GPU, so that the gpu and host layers are
		// there also when web does nothing.
		fmt.Fprintf(&s, `{"schemaVersion":"1","type":"gpu_usage","source":"dcgm","time":"%s","node":"n1","namespace":"team-a","pod":"train","gpu":"1","gpuUtilPercent":50}`+"\n", ts)
		fmt.Fprintf(&s, `{"schemaVersion":"1","type":"pod","source":"kube","time":"%s","node":"n1","namespace":"team-a","pod":"train","podUid":"u1","gpuRequest":1}`+"\n", ts)
		fmt.Fprintf(&s, `{"schemaVersion":"1","type":"gpu_process","source":"proc","time":"%s","node":"n1","namespace":"team-a","pod":"train","podUid":"u1","pid":8,"comm":"python","devices":["/dev/nvidia1"],"cgroup":"kubepods"}`+"\n", ts)
		if busy {
			fmt.Fprintf(&s, `{"schemaVersion":"1","type":"gpu_usage","source":"dcgm","time":"%s","node":"n1","namespace":"team-b","pod":"web","gpu":"0","gpuUtilPercent":90}`+"\n", ts)
			fmt.Fprintf(&s, `{"schemaVersion":"1","type":"gpu_process","source":"proc","time":"%s","node":"n1","namespace":"team-b","pod":"web","podUid":"u2","pid":7,"comm":"python","devices":["/dev/nvidia0"],"cgroup":"kubepods"}`+"\n", ts)
		}
	}
	return s.String()
}

func followAppend(t *testing.T, path, data string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(data); err != nil {
		t.Fatal(err)
	}
}

type followed struct {
	*followRun
	out, errs bytes.Buffer
}

func startFollow(t *testing.T, args ...string) *followed {
	t.Helper()
	f := &followed{}
	r, _, code := newFollow(append([]string{"--follow"}, args...), &f.out, &f.errs)
	if r == nil {
		t.Fatalf("exit %d: %s", code, f.errs.String())
	}
	f.followRun = r
	return f
}

func readText(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestFollow(t *testing.T) {
	dir := t.TempDir()
	in, state := filepath.Join(dir, "agent.jsonl"), filepath.Join(dir, "state.json")
	sarif, prom := filepath.Join(dir, "open.ocsf.jsonl"), filepath.Join(dir, "gpuwarden.prom")
	args := []string{"--telemetry", in, "--state", state, "--ocsf", sarif, "--metrics", prom}

	// The file is not there yet: nothing is judged, and it is said.
	f := startFollow(t, args...)
	f.tick(followAt(0))
	if !strings.Contains(f.errs.String(), "cannot read agent.jsonl") || !strings.Contains(readText(t, prom), `gpuwarden_run_complete{command="correlate"} 0`) {
		t.Fatalf("errs %q\n%s", f.errs.String(), readText(t, prom))
	}

	followAppend(t, in, followRounds(0, 20, true))
	f.tick(followAt(20))
	if !strings.Contains(f.out.String(), "raised XLR-001") || !strings.Contains(f.out.String(), "team-b/web") {
		t.Fatalf("out %q", f.out.String())
	}
	metrics := readText(t, prom)
	for _, want := range []string{`gpuwarden_findings{command="correlate",rule="XLR-001",severity="high"} 1`,
		`gpuwarden_judged_until_timestamp_seconds{command="correlate"}`, fmt.Sprintf("%d\n", followAt(20).Unix())} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics lack %q:\n%s", want, metrics)
		}
	}
	events := readText(t, sarif)
	for _, want := range []string{"XLR-001", "web", "follow mode judges XLR-001 only", "less than the window"} {
		if !strings.Contains(events, want) {
			t.Errorf("events lack %q", want)
		}
	}
	for _, not := range []string{"XLR-002", "--rdma", "--events", "--lists", "network layer"} {
		if strings.Contains(events, not) {
			t.Errorf("events name %q:\n%s", not, events)
		}
	}
	if info, err := os.Stat(state); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("state: %v %v", info, err)
	}

	// The agent's file is replaced by a new one: nothing is lost.
	f.out.Reset()
	f.errs.Reset()
	followAppend(t, in, followRounds(20, 30, true))
	if err := os.Rename(in, in+".1"); err != nil {
		t.Fatal(err)
	}
	followAppend(t, in, followRounds(30, 40, true))
	f.tick(followAt(40))
	if f.out.Len() != 0 || strings.Contains(f.errs.String(), "cut") || len(f.f.Tick(followAt(40)).Dataset.Telemetry) != 6*31 {
		t.Errorf("after rename: out %q errs %q, %d records", f.out.String(), f.errs.String(), len(f.f.Tick(followAt(40)).Dataset.Telemetry))
	}

	// A restart raises nothing again.
	g := startFollow(t, args...)
	followAppend(t, in, followRounds(40, 50, true))
	g.tick(followAt(50))
	if g.out.Len() != 0 || strings.Contains(g.errs.String(), "cut") {
		t.Errorf("after restart: out %q errs %q", g.out.String(), g.errs.String())
	}

	// The file was written over while the follower was down.
	if err := os.WriteFile(in, []byte(followRounds(50, 90, true)), 0o600); err != nil {
		t.Fatal(err)
	}
	h := startFollow(t, args...)
	h.tick(followAt(90))
	if !strings.Contains(h.errs.String(), "cut or written over") {
		t.Errorf("written over while down: %q", h.errs.String())
	}

	// And while it runs.
	h.errs.Reset()
	h.said = ""
	if err := os.WriteFile(in, []byte(followRounds(90, 92, true)), 0o600); err != nil {
		t.Fatal(err)
	}
	h.tick(followAt(92))
	if !strings.Contains(h.errs.String(), "2 time(s) a file was cut") {
		t.Errorf("written over while running: %q", h.errs.String())
	}

	// Nothing new: the OCSF file is left as it is, and the metrics are
	// written again, so that a follower that stopped is seen by their age.
	h.tick(followAt(93))
	before, err := os.Stat(sarif)
	if err != nil {
		t.Fatal(err)
	}
	old := before.ModTime().Add(-time.Hour)
	if err := os.Chtimes(sarif, old, old); err != nil {
		t.Fatal(err)
	}
	h.tick(followAt(94))
	if after, err := os.Stat(sarif); err != nil || !after.ModTime().Equal(old) {
		t.Errorf("the OCSF file was written again without a change (%v)", err)
	}
	if want := fmt.Sprintf(`gpuwarden_last_run_timestamp_seconds{command="correlate"} %d`, followAt(94).Unix()); !strings.Contains(readText(t, prom), want) {
		t.Errorf("metrics lack %q", want)
	}

	// Quiet for long, but the input was not whole: nothing ends until the
	// loss has left the window of two hours.
	quiet := func(a, b int) {
		for n := a; n < b; n += 4 {
			followAppend(t, in, followRounds(n, n+4, false))
			h.tick(followAt(n + 4))
		}
	}
	quiet(92, 200)
	if strings.Contains(h.out.String(), "ended") {
		t.Fatalf("ended with the input not whole: %q", h.out.String())
	}
	if !strings.Contains(readText(t, sarif), "not checked at present") {
		t.Error("the open finding does not say that it is not checked")
	}
	quiet(200, 640)
	if !strings.Contains(h.out.String(), "ended XLR-001") {
		t.Errorf("out %q errs %q", h.out.String(), h.errs.String())
	}
}

// Follow mode refuses what it cannot judge, and does not write over its input.
func TestFollowRefuses(t *testing.T) {
	in := filepath.Join(t.TempDir(), "agent.jsonl")
	followAppend(t, in, followRounds(0, 1, true))
	for name, args := range map[string][]string{
		"no input":        {"--follow"},
		"sacct":           {"--follow", "--telemetry", in, "--sacct", in},
		"flows":           {"--follow", "--telemetry", in, "--flows", in},
		"events":          {"--follow=true", "--telemetry", in, "--events", in},
		"fail on":         {"--follow", "--telemetry", in, "--fail-on", "low"},
		"state on input":  {"--follow", "--telemetry", in, "--state", in},
		"metrics on in":   {"--follow", "--telemetry", in, "--metrics", in},
		"ocsf on input":   {"--follow", "--telemetry", in, "--ocsf", in},
		"one file twice":  {"--follow", "--telemetry", in, "--telemetry", in},
		"short window":    {"--follow", "--telemetry", in, "--window", "1m"},
		"long lateness":   {"--follow", "--telemetry", in, "--lateness", "1h"},
		"follow flag off": {"--telemetry", in, "--state", in + ".s"},
	} {
		var code int
		capture(t, func() int { code = runCorrelate(args); return code })
		if code != 2 {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	if readText(t, in) != followRounds(0, 1, true) {
		t.Error("the input was changed")
	}
}

// A shipper that puts a longer copy in the file's place, as rsync does, loses
// nothing and is read on. A steady finding is not written out again every tick.
func TestFollowReplacedCopy(t *testing.T) {
	dir := t.TempDir()
	in, out := filepath.Join(dir, "agent.jsonl"), filepath.Join(dir, "open.ocsf.jsonl")
	f := startFollow(t, "--telemetry", in, "--ocsf", out, "--state", filepath.Join(dir, "state"))
	f.f.Restore([]byte(`{"version":1}`), time.Now())
	writes, last := 0, ""
	for n := 0; n < 720; n += 4 {
		tmp := filepath.Join(dir, "tmp")
		if err := os.WriteFile(tmp, []byte(followRounds(0, n+4, true)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, in); err != nil {
			t.Fatal(err)
		}
		f.tick(followAt(n + 4))
		if now := readText(t, out); now != last {
			writes, last = writes+1, now
		}
	}
	if f.errs.Len() != 0 {
		t.Errorf("errs %q", f.errs.String())
	}
	// Once at first, once when the finding is raised, and once an hour.
	if writes > 6 {
		t.Errorf("the OCSF file was written %d times in 3 hours", writes)
	}
}

// A state file that others could have written, or that was not written by a
// run, is not taken.
func TestFollowStateIsNotTrusted(t *testing.T) {
	dir := t.TempDir()
	in, state := filepath.Join(dir, "agent.jsonl"), filepath.Join(dir, "state")
	followAppend(t, in, followRounds(0, 20, true))
	f := startFollow(t, "--telemetry", in, "--state", state)
	f.tick(followAt(20))
	good := readText(t, state)
	if g := startFollow(t, "--telemetry", in, "--state", state); g.errs.Len() != 0 {
		t.Fatalf("its own state: %q", g.errs.String())
	}
	for name, c := range map[string]struct {
		data string
		mode os.FileMode
		want string
	}{
		"others may write": {good, 0o620, "others can write"},
		"trailing":         {good + "{}", 0o600, "more than a state"},
		"no files":         {`{"follower":{"version":1}}`, 0o600, "cannot be read"},
		"future":           {strings.Replace(good, `"ended":{}`, `"ended":{"x":"2099-01-01T00:00:00Z"}`, 1), 0o600, "have not come yet"},
	} {
		if err := os.WriteFile(state, []byte(c.data), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(state, c.mode); err != nil {
			t.Fatal(err)
		}
		if g := startFollow(t, "--telemetry", in, "--state", state); !strings.Contains(g.errs.String(), c.want) {
			t.Errorf("%s: %q", name, g.errs.String())
		}
	}
}

// The command a gap gives judges that stretch and nothing else.
func TestCorrelateFromTo(t *testing.T) {
	in := filepath.Join(t.TempDir(), "agent.jsonl")
	followAppend(t, in, followRounds(0, 40, false)+followRounds(40, 60, true)+followRounds(60, 100, false))
	for _, c := range []struct {
		from, to int
		code     int
	}{{0, 39, 0}, {40, 59, 1}, {60, 99, 0}} {
		var code int
		capture(t, func() int {
			code = run([]string{"correlate", "--telemetry", in, "--from", followAt(c.from).Format(time.RFC3339), "--to", followAt(c.to).Format(time.RFC3339), "--fail-on", "low", "--allow-skipped"})
			return code
		})
		if code != c.code {
			t.Errorf("rounds %d to %d: exit %d", c.from, c.to, code)
		}
	}
	for _, args := range [][]string{{"--from", "yesterday"}, {"--to", "2026-03-01T00:00:00Z", "--sacct", in}} {
		var code int
		capture(t, func() int { code = run(append([]string{"correlate", "--telemetry", in}, args...)); return code })
		if code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

func TestFollowMemoryGoal(t *testing.T) {
	before := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(before)
	t.Setenv("GOMEMLIMIT", "")
	debug.SetMemoryLimit(math.MaxInt64)
	followMemoryGoal(1_500_000, 0)
	if got := debug.SetMemoryLimit(-1); got != 1_500_000*1750 {
		t.Fatalf("default limit: %d", got)
	}
	followMemoryGoal(10_000_000, 0)
	if got := debug.SetMemoryLimit(-1); got != 1_500_000*1750 {
		t.Fatalf("a smaller goal from before must stay: %d", got)
	}
	followMemoryGoal(1000, 0)
	if got := debug.SetMemoryLimit(-1); got != 256<<20 {
		t.Fatalf("floor: %d", got)
	}
	// With a container limit the goal is a share of it, whatever was set.
	followMemoryGoal(1000, 3<<30)
	if got := debug.SetMemoryLimit(-1); got != (3<<30)/100*85 {
		t.Fatalf("in a container: %d", got)
	}
	t.Setenv("GOMEMLIMIT", "3GiB")
	debug.SetMemoryLimit(math.MaxInt64)
	followMemoryGoal(1_500_000, 3<<30)
	if got := debug.SetMemoryLimit(-1); got != math.MaxInt64 {
		t.Fatalf("GOMEMLIMIT must win: %d", got)
	}
}

func TestFitRecords(t *testing.T) {
	for memory, want := range map[int64]int{
		200 << 20: 0, 512 << 20: 189_792, 1 << 30: 458_227, 1500 << 20: 707_788,
		2 << 30: 995_098, 3 << 30: 1_531_969,
	} {
		if got := fitRecords(memory); got != want {
			t.Errorf("%d MiB: %d records, want %d", memory>>20, got, want)
		}
	}
	for _, n := range []int{100_000, 1_500_000, 2_000_000} {
		if got := fitRecords(memoryFor(n)); got != n {
			t.Errorf("the memory for %d records holds %d", n, got)
		}
	}
	// 800 GPUs with one pod each are 1.3 million records: 3 GiB keeps the
	// default limit, and 2 GiB does not.
	if fitRecords(2<<30) >= 1_250_000 || fitRecords(3<<30) < 1_300_000 {
		t.Error("the limit is not what the measurements allow")
	}
}

func TestFollowContainerMemory(t *testing.T) {
	before := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(before)
	t.Setenv("GOMEMLIMIT", "")
	dir := t.TempDir()
	file := func(name, data string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	none := filepath.Join(dir, "none")
	for name, c := range map[string]struct {
		v2, v1 string
		want   int64
		unread bool
	}{
		"v2":             {file("max", "2147483648\n"), none, 1610612736, false},
		"v2 no limit":    {file("open", "max\n"), none, 0, false},
		"v1":             {none, file("limit", "536870912\n"), 402653184, false},
		"neither is had": {none, none, 0, true},
	} {
		if got, read := followContainerMemory(c.v2, c.v1); got != c.want || read == c.unread {
			t.Errorf("%s: %d read %t, want %d", name, got, read, c.want)
		}
	}
	if n, _ := followContainerMemory(none, file("unlimited", "9223372036854771712\n")); fitRecords(n/3*4) < 1_300_000 {
		t.Error("cgroup v1 without a limit lowers the records")
	}
}

// The command tells the follower what memory records take, so that a window
// that does not fit says what to give it.
func TestFollowSaysTheMemoryToGive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.jsonl")
	start := time.Now().Add(-30 * time.Minute)
	var b strings.Builder
	for n := range 120 {
		for p := range 100 {
			fmt.Fprintf(&b, `{"schemaVersion":"1","type":"gpu_process","source":"proc","time":"%s","node":"n1","namespace":"team-c","pod":"p","pid":%d,"exe":"/opt/x%d"}`+"\n",
				start.Add(time.Duration(n)*15*time.Second).UTC().Format(time.RFC3339), p+1, p)
		}
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	f := startFollow(t, "--telemetry", path, "--max-records", "5000")
	f.tick(time.Now())
	if said := f.errs.String(); !strings.Contains(said, "GiB of memory") {
		t.Errorf("%s", said)
	}
}

// The follower keeps the memory limit of its container, which the goal of the
// garbage collector goes by. Without a limit there is nothing to check.
func TestFollowKeepsTheContainerLimit(t *testing.T) {
	limit, _ := followContainerMemory(cgroupMemoryMax, cgroupV1MemoryMax)
	if limit == 0 {
		t.Skip("no memory limit can be read here")
	}
	path := filepath.Join(t.TempDir(), "agent.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f := startFollow(t, "--telemetry", path, "--max-records", "1000")
	if f.memory != limit/3*4 {
		t.Errorf("limit %d, kept %d", limit/3*4, f.memory)
	}
}
