// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/events"
)

// cpuUse adds CPU use records of a pod, one a minute, cores of limit (0: no
// limit).
func cpuUse(t *testing.T, d *Dataset, from, to int, ns, pod, job string, cores, limit float64) {
	t.Helper()
	var evs []events.Event
	for i := from; i < to; i++ {
		u := &events.Usage{CPUCores: cores, WindowSeconds: 60}
		if limit > 0 {
			u.CPULimitCores = &limit
		}
		evs = append(evs, events.Event{Kind: events.KindUsage, Source: "cgroup", Time: at(i + 1), Node: "n1", Namespace: ns, Pod: pod, JobID: job, Usage: u})
	}
	if err := d.AddEvents("usage.jsonl", evs); err != nil {
		t.Fatal(err)
	}
}

// talk adds connection records, one a minute, with the given bytes each way.
func talk(t *testing.T, d *Dataset, from, to int, ns, pod, ip, name string, sent, received *uint64) {
	t.Helper()
	var evs []events.Event
	for i := from; i < to; i++ {
		evs = append(evs, events.Event{Kind: events.KindFlow, Source: "ss", Time: at(i + 1), Node: "n1", Namespace: ns, Pod: pod,
			Flow: &events.Flow{Direction: "egress", DstIP: ip, DstPort: 443, DstName: name, DstClass: "public", Bytes: sent, BytesReceived: received, WindowSeconds: 60}})
	}
	if err := d.AddEvents("conns.jsonl", evs); err != nil {
		t.Fatal(err)
	}
}

func n(v uint64) *uint64 { return &v }

func cpuWorld(t *testing.T, gpus int) *Dataset {
	t.Helper()
	w := &world{}
	w.pod(0, 300, "n1", "a", "p", gpus)
	return w.ds(t)
}

func TestCPUMiner(t *testing.T) {
	for _, c := range []struct {
		name     string
		gpus     int
		cores    float64
		limit    float64
		minutes  int
		ip       string
		bytes    *uint64
		severity anomaly.Severity // "" for no finding
		unjudged string
	}{
		{name: "pool", cores: 7.8, limit: 8, minutes: 200, ip: "203.0.113.9", bytes: n(100), severity: anomaly.Medium},
		{name: "quiet", cores: 7.8, limit: 8, minutes: 200, ip: "203.0.113.200", bytes: n(100), severity: anomaly.Low},
		{name: "busy connection", cores: 7.8, limit: 8, minutes: 200, ip: "203.0.113.200", bytes: n(5 << 20)},
		{name: "no byte counts", cores: 7.8, limit: 8, minutes: 200, ip: "203.0.113.200", unjudged: "no byte counts"},
		{name: "below the limit", cores: 6, limit: 8, minutes: 200, ip: "203.0.113.9", bytes: n(100)},
		{name: "too short", cores: 8, limit: 8, minutes: 110, ip: "203.0.113.9", bytes: n(100)},
		{name: "holds a GPU", gpus: 1, cores: 8, limit: 8, minutes: 200, ip: "203.0.113.9", bytes: n(100)},
		{name: "no limit, pool", cores: 8, minutes: 200, ip: "203.0.113.9", bytes: n(100), severity: anomaly.Medium},
		{name: "no limit, quiet", cores: 1.2, minutes: 200, ip: "203.0.113.200", bytes: n(100), severity: anomaly.Low},
		{name: "no limit, busy connection", cores: 8, minutes: 200, ip: "203.0.113.200", bytes: n(5 << 20)},
	} {
		d := cpuWorld(t, c.gpus)
		cpuUse(t, d, 0, c.minutes, "a", "p", "", c.cores, c.limit)
		talk(t, d, 0, c.minutes, "a", "p", c.ip, "", c.bytes, c.bytes)
		rep := withLists(t, d, miningLists)
		fs := findings(rep, IDCPUMiner)
		switch {
		case c.severity == "" && len(fs) != 0:
			t.Errorf("%s: %+v", c.name, fs)
		case c.severity != "" && (len(fs) != 1 || fs[0].Severity != c.severity || fs[0].Entities.Pod != "p"):
			t.Errorf("%s: %+v", c.name, fs)
		}
		st := status(rep, IDCPUMiner)
		if c.unjudged != "" && (st.Status != StatusDegraded || !strings.Contains(st.Reason, c.unjudged)) {
			t.Errorf("%s: %+v", c.name, st)
		}
	}
}

// A record without byte counts, as of a second source that counts none, takes
// nothing from the counted records of the same connection.
func TestCPUMinerContactInQuietConnection(t *testing.T) {
	contact := func(i int) Flow {
		return Flow{SchemaVersion: FlowSchemaVersion, Type: TypeContact, NoOut: true, NoIn: true, Time: at(i), Node: "n1",
			Namespace: "a", Pod: "p", Peer: "203.0.113.200", PeerPort: 443, PeerScope: ScopeExternal}
	}
	// A flow of a source that has no counts, as NetObserv can write one.
	uncounted := contact(100)
	uncounted.Type = TypeFlow
	var only []Flow
	for i := range 200 {
		only = append(only, contact(i))
	}
	large := contact(100)
	large.Type, large.NoOut, large.BytesOut = TypeFlow, false, 1<<30
	for name, c := range map[string]struct {
		counted [][2]int // minutes with counted records
		extra   []Flow
		found   bool
	}{
		"contact inside":          {[][2]int{{0, 200}}, []Flow{contact(100)}, true},
		"uncounted flow":          {[][2]int{{0, 200}}, []Flow{uncounted}, true},
		"only uncounted":          {nil, only, false},
		"only contacts bridge":    {[][2]int{{0, 50}, {80, 130}}, []Flow{contact(53), contact(58), contact(63), contact(68), contact(73), contact(77)}, false},
		"one count, and it large": {[][2]int{{0, 200}}, []Flow{large}, false},
	} {
		d := cpuWorld(t, 0)
		cpuUse(t, d, 0, 200, "a", "p", "", 7.8, 8)
		for _, m := range c.counted {
			talk(t, d, m[0], m[1], "a", "p", "203.0.113.200", "", n(100), n(100))
		}
		d.AddFlows("contacts", c.extra)
		rep := withLists(t, d, miningLists)
		fs := findings(rep, IDCPUMiner)
		if (len(fs) == 1) != c.found {
			t.Errorf("%s: %+v", name, fs)
		}
		// The finding says how many records it did not count.
		if c.found && len(fs) == 1 && !strings.Contains(fmt.Sprint(fs[0].Evidence), "not counting 1 record(s)") {
			t.Errorf("%s: %+v", name, fs[0].Evidence)
		}
		st := status(rep, IDCPUMiner)
		if st.Status != StatusDegraded || !strings.Contains(st.Reason, "no byte counts") {
			t.Errorf("%s: %+v", name, st)
		}
	}
}

// Pauses do not reset the time, and two sources of one pod count once.
func TestCPUMinerPinnedTime(t *testing.T) {
	d := cpuWorld(t, 0)
	for from := 0; from < 280; from += 70 {
		cpuUse(t, d, from, from+35, "a", "p", "", 8, 8)
	}
	talk(t, d, 0, 280, "a", "p", "203.0.113.9", "", n(1), n(1))
	if fs := findings(withLists(t, d, miningLists), IDCPUMiner); len(fs) != 1 {
		t.Errorf("paused: %+v", fs)
	}
	d = cpuWorld(t, 0)
	cpuUse(t, d, 0, 70, "a", "p", "", 8, 8)
	cpuUse(t, d, 0, 70, "a", "p", "", 8, 8)
	talk(t, d, 0, 70, "a", "p", "203.0.113.9", "", n(1), n(1))
	if fs := findings(withLists(t, d, miningLists), IDCPUMiner); len(fs) != 0 {
		t.Errorf("two sources: %+v", fs)
	}
}

func TestCPUMinerNeedsItsInputs(t *testing.T) {
	d := cpuWorld(t, 0)
	cpuUse(t, d, 0, 200, "a", "p", "", 8, 8)
	rep := run(t, d)
	notEvaluated(t, rep, IDCPUMiner, "network")
	if !rep.Incomplete() {
		t.Error("complete")
	}
	// Without --events the rule is not listed.
	if st := status(run(t, cpuWorld(t, 0)), IDCPUMiner); st.ID != "" {
		t.Errorf("%+v", st)
	}
	// A pod that the inventory does not have cannot be said to hold no GPU.
	d = cpuWorld(t, 0)
	cpuUse(t, d, 0, 200, "a", "other", "", 8, 8)
	talk(t, d, 0, 200, "a", "other", "203.0.113.9", "", n(1), n(1))
	st := status(withLists(t, d, miningLists), IDCPUMiner)
	if st.Findings != 0 || !strings.Contains(st.Reason, "could not be checked for a GPU") {
		t.Errorf("%+v", st)
	}
}

// A listed DNS name is matched. A name that is on no list appears nowhere in
// the report, whichever input carried it.
func TestUnlistedNamesAreNotKept(t *testing.T) {
	const secret = "hidden-name.example.com"
	d := cpuWorld(t, 0)
	cpuUse(t, d, 0, 200, "a", "p", "", 8, 8)
	talk(t, d, 0, 200, "a", "p", "203.0.113.201", "Pool.Example.com.", n(1), n(1))
	talk(t, d, 0, 200, "a", "p", "203.0.113.202", secret, n(1), n(1))
	talk(t, d, 0, 200, "a", "p", "", "second-"+secret, n(1), n(1))
	dir := t.TempDir()
	flows := filepath.Join(dir, "flows.jsonl")
	var b strings.Builder
	for i := range 20 {
		for _, peer := range []string{"third-" + secret, "x"} {
			line, _ := json.Marshal(Flow{SchemaVersion: "1", Type: "flow", Time: at(i * 5), Node: "n1", Namespace: "a", Pod: "p",
				Peer: peer, PeerName: "fourth-" + secret, PeerScope: ScopeExternal, BytesOut: 10 << 30})
			b.Write(append(line, '\n'))
		}
	}
	if err := os.WriteFile(flows, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.LoadFlows(flows); err != nil {
		t.Fatal(err)
	}
	rep := withLists(t, d, miningLists)
	out, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(out)), "hidden-name") {
		t.Errorf("%s", out)
	}
	f := one(t, rep, IDCPUMiner)
	if !strings.Contains(reasons(f), "entry pool.example.com") || f.Severity != anomaly.Medium || f.Entities.Peer != "203.0.113.201:443" {
		t.Errorf("%+v %s", f, reasons(f))
	}
	if !strings.Contains(string(out), "5 DNS name(s) on none of your lists") {
		t.Errorf("%s", out)
	}
}

// Errors of the events reader can quote the file, so they are not repeated.
func TestEventsErrorsDoNotQuote(t *testing.T) {
	p := filepath.Join(t.TempDir(), "e.jsonl")
	if err := os.WriteFile(p, []byte(`{"schemaVersion":"1","kind":"flow","source":"ss","time":"hidden-name.example.com","flow":{}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := NewDataset()
	err := d.LoadEvents(p)
	if err == nil || strings.Contains(err.Error(), "hidden-name") || !strings.Contains(err.Error(), "line 1") {
		t.Fatalf("%v", err)
	}
	out, _ := json.Marshal(Analyze(d, DefaultConfig()))
	if strings.Contains(string(out), "hidden-name") {
		t.Errorf("%s", out)
	}
}

func TestFlowsWithoutByteCounts(t *testing.T) {
	w := &world{}
	w.pod(0, 60, "n1", "a", "p", 1)
	d := w.ds(t)
	p := filepath.Join(t.TempDir(), "flows.jsonl")
	var b strings.Builder
	for i := range 60 {
		b.WriteString(`{"schemaVersion":"1","type":"flow","time":"` + at(i).Format(time.RFC3339) + `","node":"n1","namespace":"a","pod":"p","peer":"203.0.113.200","peerScope":"external"}` + "\n")
	}
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.LoadFlows(p); err != nil {
		t.Fatal(err)
	}
	rep := run(t, d)
	notEvaluated(t, rep, IDOutflow, "byte counts")
	// Regular contacts of unknown size are not small ones.
	none(t, rep, IDHiddenMiner)
	if st := status(rep, IDHiddenMiner); !strings.Contains(st.Reason, "no byte count") {
		t.Errorf("%+v", st)
	}
}

// A process on the operator's list is supporting evidence: it takes a signal
// of the GPU layer and one of the network layer besides it to rate high.
func TestListedProcessNeverMakesHighAlone(t *testing.T) {
	for _, gpu := range []bool{false, true} {
		for _, beacon := range []bool{false, true} {
			w := &world{}
			w.pod(0, 60, "n1", "a", "p", 1)
			w.proc(0, 60, "n1", "a", "p", "listedminer")
			if gpu {
				w.usage(0, 60, "n1", "a", "p", flat(97))
			}
			if beacon {
				for i := range 12 {
					w.flow(i*2, "n1", "a", "p", 100, func(f *Flow) { f.Peer = "203.0.113.200" })
				}
			}
			f := minerFinding(t, withLists(t, w.ds(t), miningLists))
			want := anomaly.Low
			switch {
			case gpu && beacon:
				want = anomaly.High
			case gpu || beacon:
				want = anomaly.Medium
			}
			if f.Severity != want {
				t.Errorf("gpu %v beacon %v: %s %s", gpu, beacon, f.Severity, reasons(f))
			}
		}
	}
}

// A private address is left out, unless the operator listed it as a pool.
func TestListedPrivatePool(t *testing.T) {
	d := cpuWorld(t, 0)
	cpuUse(t, d, 0, 200, "a", "p", "", 8, 8)
	var evs []events.Event
	for i := range 200 {
		for _, ip := range []string{"10.9.9.9", "10.8.8.8"} {
			evs = append(evs, events.Event{Kind: events.KindFlow, Source: "ss", Time: at(i + 1), Node: "n1", Namespace: "a", Pod: "p",
				Flow: &events.Flow{Direction: "egress", DstIP: ip, DstPort: 443, DstClass: "private", Bytes: n(1), BytesReceived: n(1), WindowSeconds: 60}})
		}
	}
	if err := d.AddEvents("conns.jsonl", evs); err != nil {
		t.Fatal(err)
	}
	rep := withLists(t, d, "pools: [\"10.9.9.9:443\"]\n")
	f := one(t, rep, IDCPUMiner)
	if f.Severity != anomaly.Medium || f.Entities.Peer != "10.9.9.9:443" {
		t.Errorf("%+v", f)
	}
	if st := status(rep, IDCPUMiner); !strings.Contains(st.Reason, "200 flow record(s) of --events go to an address") {
		t.Errorf("%+v", st)
	}
}

// Finding 4: an IPv6 zone is free text and reaches no output.
func TestZonesAreCut(t *testing.T) {
	const secret = "secret-clinic.example"
	for _, c := range [][2]string{{"2001:db8::1%" + secret, ""}, {"", "::1%" + secret}, {"2001:DB8::1%" + secret, "::1%" + secret}} {
		d := cpuWorld(t, 0)
		cpuUse(t, d, 0, 200, "a", "p", "", 8, 8)
		talk(t, d, 0, 200, "a", "p", c[0], c[1], n(1), n(1))
		p := filepath.Join(t.TempDir(), "flows.jsonl")
		var b strings.Builder
		for i := range 20 {
			line, _ := json.Marshal(Flow{SchemaVersion: "1", Type: "flow", Time: at(i * 5), Node: "n1", Namespace: "a", Pod: "p",
				Peer: "2001:db8::5%secret-zone.example", PeerName: "::2%" + secret, PeerScope: ScopeExternal, BytesOut: 100})
			b.Write(append(line, '\n'))
		}
		if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := d.LoadFlows(p); err != nil {
			t.Fatal(err)
		}
		rep := withLists(t, d, miningLists)
		if len(rep.Findings) == 0 {
			t.Errorf("%v: no finding to look at", c)
		}
		out, _ := json.Marshal(rep)
		if strings.Contains(string(out), "secret") {
			t.Errorf("%v: %s", c, out)
		}
	}
}

func beaconNames(t *testing.T, byPod map[string][]string) Report {
	t.Helper()
	w := &world{}
	for pod, names := range byPod {
		w.pod(0, 60, "n1", "a", pod, 1)
		for k, name := range names {
			for i := range 12 {
				w.flow(i*2+k, "n1", "a", pod, 100, func(f *Flow) { f.Peer = name })
			}
		}
	}
	return run(t, w.ds(t))
}

// Finding 5: an unlisted name is one constant, and the finding's identity
// counts the names of its own pod.
func TestUnlistedNameIdentity(t *testing.T) {
	entities := func(byPod map[string][]string) Entities {
		t.Helper()
		for _, f := range beaconNames(t, byPod).Findings {
			if f.Entities.Pod == "p" {
				out, _ := json.Marshal(f)
				if strings.Contains(string(out), "example") || strings.Contains(string(out), "unlisted-name-") || strings.Contains(string(out), "\\u001f") {
					t.Errorf("%s", out)
				}
				return f.Entities
			}
		}
		t.Fatalf("%v: no finding", byPod)
		return Entities{}
	}
	one := entities(map[string][]string{"p": {"m.example"}})
	if one.Peer != "unlisted-name:443" && one.Peer != "unlisted-name" || one.UnlistedNames != 1 {
		t.Errorf("%+v", one)
	}
	// Another pod's names do not change it.
	if got := entities(map[string][]string{"p": {"m.example"}, "q": {"a.example"}}); got != one {
		t.Errorf("%+v %+v", one, got)
	}
	// One more name of its own does, whatever its place in the alphabet.
	for _, more := range []string{"q-other.example", "a.example"} {
		if got := entities(map[string][]string{"p": {"m.example", more}}); got.UnlistedNames != 2 {
			t.Errorf("%s: %+v", more, got)
		}
	}
}

// Finding 9: the spelling of a listed name does not change the finding.
func TestListedNameIsSpelledOneWay(t *testing.T) {
	var seen []Entities
	for _, name := range []string{"pool.example.com", "POOL.Example.com."} {
		d := cpuWorld(t, 0)
		cpuUse(t, d, 0, 200, "a", "p", "", 8, 8)
		talk(t, d, 0, 200, "a", "p", "", name, n(1), n(1))
		seen = append(seen, one(t, withLists(t, d, miningLists), IDCPUMiner).Entities)
	}
	if seen[0] != seen[1] || seen[0].Peer != "pool.example.com:443" {
		t.Errorf("%+v", seen)
	}
}

// A record without a pod, a UID or a job is a static pod's. It is never given
// to the node's jobs or a tenant. A listed pool is a low finding; everything
// else is a note and leaves every rule as it was.
func TestStaticPodRecords(t *testing.T) {
	report := func(cores float64, ip, class string) Report {
		d := cpuWorld(t, 0)
		cpuUse(t, d, 0, 200, "a", "p", "", 0.1, 8)
		talk(t, d, 0, 200, "a", "p", "203.0.113.200", "", n(5<<20), n(1))
		var evs []events.Event
		for i := range 200 {
			if cores > 0 {
				evs = append(evs, events.Event{Kind: events.KindUsage, Source: "cgroup", Time: at(i + 1), Node: "n1", Usage: &events.Usage{CPUCores: cores, WindowSeconds: 60}})
			}
			if ip != "" {
				evs = append(evs, events.Event{Kind: events.KindFlow, Source: "ss", Time: at(i + 1), Node: "n1",
					Flow: &events.Flow{Direction: "egress", DstIP: ip, DstPort: 443, DstClass: class, Bytes: n(10), BytesReceived: n(1), WindowSeconds: 60}})
			}
		}
		if len(evs) > 0 {
			if err := d.AddEvents("static.jsonl", evs); err != nil {
				t.Fatal(err)
			}
		}
		return withLists(t, d, miningLists)
	}
	base := report(0, "", "")
	for _, c := range []struct {
		cores     float64
		ip, class string
		note      string
		pool      bool
	}{
		{0.4, "10.0.0.9", "cluster", "", false},
		{1.2, "", "", "200 CPU use record(s)", false},
		{0, "203.0.113.200", "public", "with 2000 bytes sent", false},
		{0, "10.0.0.9", "private", "with 2000 bytes sent", false},
		{3, "203.0.113.200", "public", "bytes sent", false},
		{3, "203.0.113.9", "public", "bytes sent", true},
		{0, "203.0.113.9", "cluster", "", true},
	} {
		rep := report(c.cores, c.ip, c.class)
		if rep.Incomplete() != base.Incomplete() {
			t.Errorf("%+v: incomplete changed", c)
		}
		for i, r := range rep.Rules {
			if r.Status != base.Rules[i].Status {
				t.Errorf("%+v: %s %s %s", c, r.ID, r.Status, r.Reason)
			}
		}
		want := len(base.Findings)
		if c.pool {
			want++
			found := false
			for _, f := range findings(rep, IDHiddenMiner) {
				if f.Entities.Pod == "" && f.Entities.Job == "" && f.Entities.Tenant == "" && f.Entities.Node == "n1" {
					found = f.Severity == anomaly.Low && strings.Contains(reasons(f), "a static pod, which has no UID")
				}
			}
			if !found {
				t.Errorf("%+v: %+v", c, rep.Findings)
			}
		}
		if len(rep.Findings) != want {
			t.Errorf("%+v: %+v", c, rep.Findings)
		}
		if c.note != "" {
			for _, id := range []string{IDHiddenMiner, IDCPUMiner} {
				if !strings.Contains(ruleNotes(rep, id), c.note) {
					t.Errorf("%+v: %s %s", c, id, ruleNotes(rep, id))
				}
			}
		}
	}
}

// Finding D of the second review: a declared peer matches however the address
// is spelled.
func TestKnownPeerSpellings(t *testing.T) {
	for _, c := range [][2]string{
		{"2001:0db8::1", "2001:0db8::1"}, {"fe80::1%eth0", "fe80::1%eth0"},
		{"2001:db8:0:0::1", "2001:db8:0:0::1:443"}, {"2001:db8::1", "[2001:DB8:0::1]:443"},
		{"192.0.2.1", "::ffff:192.0.2.1"}, {"2001:db8::1", "2001:DB8:0000::0001"},
	} {
		if peer, _ := canonAddr(c[0]); !knownName([]string{c[1]}, peer, 443) {
			t.Errorf("%v", c)
		}
	}
	if knownName([]string{"2001:db8::2", "192.0.2.1:80"}, "192.0.2.1", 443) {
		t.Error("another port")
	}
}

// A count that is missing is unknown, not 0.
func TestStaticPodBytesUnknown(t *testing.T) {
	for _, c := range []struct {
		bytes []*uint64
		want  string
	}{
		{[]*uint64{nil, nil}, "with an unknown number of bytes sent"},
		{[]*uint64{n(7), nil}, "with 7 bytes sent and 1 more record(s) with an unknown count"},
	} {
		d := cpuWorld(t, 0)
		var evs []events.Event
		for i, b := range c.bytes {
			evs = append(evs, events.Event{Kind: events.KindFlow, Source: "ss", Time: at(i + 1), Node: "n1",
				Flow: &events.Flow{Direction: "egress", DstIP: "203.0.113.200", DstPort: 443, DstClass: "public", Bytes: b, WindowSeconds: 60}})
		}
		if err := d.AddEvents("static.jsonl", evs); err != nil {
			t.Fatal(err)
		}
		if got := ruleNotes(withLists(t, d, miningLists), IDHiddenMiner); !strings.Contains(got, c.want) {
			t.Errorf("%s: %s", c.want, got)
		}
	}
}

// A workload comes back under the same name, so an earlier pinned run must not
// hide a later one without a limit.
func TestCPUMinerPinnedDoesNotHideNoLimit(t *testing.T) {
	for _, ip := range []string{"203.0.113.9", "203.0.113.200"} { // a pool, a quiet peer
		w := &world{}
		w.pod(0, 720, "n1", "a", "p", 0) // the inventory covers both runs
		d := w.ds(t)
		cpuUse(t, d, 0, 200, "a", "p", "", 1, 1)
		cpuUse(t, d, 350, 699, "a", "p", "", 3, 0)
		talk(t, d, 350, 699, "a", "p", ip, "", n(100), n(100))
		fs := findings(withLists(t, d, miningLists), IDCPUMiner)
		if len(fs) != 1 || !strings.Contains(reasons(fs[0]), "no CPU limit was known") {
			t.Errorf("%s: %+v", ip, fs)
		}
	}
}

// Pinned time that is too short by itself adds to the time without a limit,
// and two sources of one pod give one finding.
func TestCPUMinerMixedLimits(t *testing.T) {
	d := cpuWorld(t, 0)
	cpuUse(t, d, 0, 110, "a", "p", "", 8, 8)
	cpuUse(t, d, 110, 220, "a", "p", "", 8, 0)
	talk(t, d, 0, 220, "a", "p", "203.0.113.9", "", n(1), n(1))
	fs := findings(withLists(t, d, miningLists), IDCPUMiner)
	if len(fs) != 1 || !strings.Contains(reasons(fs[0]), "for part of that time") {
		t.Errorf("mixed: %+v", fs)
	}
	d = cpuWorld(t, 0)
	cpuUse(t, d, 0, 200, "a", "p", "", 8, 8)
	cpuUse(t, d, 0, 200, "a", "p", "", 8, 0)
	talk(t, d, 0, 200, "a", "p", "203.0.113.9", "", n(1), n(1))
	if fs := findings(withLists(t, d, miningLists), IDCPUMiner); len(fs) != 1 || strings.Contains(reasons(fs[0]), "no CPU limit") {
		t.Errorf("two sources: %+v", fs)
	}
}

// Another pool of the list is another finding of a static pod, and it stays the
// same finding whichever address of the pool comes first.
func TestStaticPodEveryPoolEntry(t *testing.T) {
	report := func(list string, ips ...string) []Finding {
		d := cpuWorld(t, 0)
		var evs []events.Event
		for i, ip := range ips {
			evs = append(evs, events.Event{Kind: events.KindFlow, Source: "ss", Time: at(i + 1), Node: "n1",
				Flow: &events.Flow{Direction: "egress", DstIP: ip, DstPort: 443, DstClass: "public", Bytes: n(1), WindowSeconds: 60}})
		}
		if err := d.AddEvents("static.jsonl", evs); err != nil {
			t.Fatal(err)
		}
		return findings(withLists(t, d, "pools: ["+list+"]\n"), IDHiddenMiner)
	}
	two := report("198.51.100.0/24, 203.0.113.9", "198.51.100.1", "198.51.100.2", "203.0.113.9")
	if len(two) != 2 || two[0].Entities.Peer == two[1].Entities.Peer {
		t.Errorf("two entries: %+v", two)
	}
	for _, ips := range [][]string{{"198.51.100.1"}, {"198.51.100.2", "198.51.100.1"}} {
		fs := report("198.51.100.0/24", ips...)
		if len(fs) != 1 || fs[0].Entities.Peer != "198.51.100.0/24" {
			t.Errorf("%v: %+v", ips, fs)
		}
	}
	var entries, ips []string
	for i := range shownPeers + 3 {
		ips = append(ips, fmt.Sprintf("203.0.113.%d", i+1))
		entries = append(entries, ips[i])
	}
	if fs := report(strings.Join(entries, ", "), ips...); len(fs) != shownPeers+1 {
		t.Errorf("cap: %d findings", len(fs))
	}
}

// A source with a limit and gaps, and one without a limit and none, give one
// finding.
func TestCPUMinerGappedSecondSource(t *testing.T) {
	w := &world{}
	w.pod(0, 720, "n1", "a", "p", 0)
	d := w.ds(t)
	for i := 0; i < 699; i += 2 {
		cpuUse(t, d, i, i+1, "a", "p", "", 8, 8)
	}
	cpuUse(t, d, 0, 699, "a", "p", "", 8, 0)
	talk(t, d, 0, 699, "a", "p", "203.0.113.9", "", n(1), n(1))
	if fs := findings(withLists(t, d, miningLists), IDCPUMiner); len(fs) != 1 {
		t.Errorf("%+v", fs)
	}
}

// A tenant chooses how many records there are, so the time must not grow with
// their square.
func TestCPUStretchesManyRecords(t *testing.T) {
	const count = 200_000
	var pinned, unlimited []span
	for i := range count {
		p := span{start: at(0).Add(time.Duration(i) * time.Second), cores: 3}
		p.end = p.start.Add(time.Second)
		if i%2 == 0 {
			p.limit = 3
			pinned = append(pinned, p)
		} else {
			unlimited = append(unlimited, p)
		}
	}
	// And long records over all of them.
	for range 1000 {
		unlimited = append(unlimited, span{start: at(0), end: at(0).Add(24 * time.Hour), cores: 3})
	}
	start := time.Now()
	if len(cpuStretches(pinned, unlimited)) == 0 {
		t.Error("nothing")
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("%s", took)
	}
}
