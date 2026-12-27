// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
	"strings"
	"testing"
)

// gpuPod writes a pod with one GPU, its load and its own process for two hours.
func gpuPod(w *world, util func(int) float64, memMiB float64) {
	w.pod(0, 120, "n1", "team-a", "p", 1)
	from := len(w.recs)
	w.usage(0, 120, "n1", "team-a", "p", util)
	for i := from; i < len(w.recs); i++ {
		m := memMiB
		w.recs[i].FBUsedMiB = &m
	}
	w.proc(0, 120, "n1", "team-a", "p", "python3")
}

// talk sends one small flow at each of the ticks.
func talkTo(w *world, peer string, out, in int64, ticks ...int) {
	for _, t := range ticks {
		w.flow(t, "n1", "team-a", "p", out+int64(t%5), func(f *Flow) { f.Peer, f.BytesIn = peer, in })
	}
}

func every(step int) []int {
	var out []int
	for t := 0; t <= 120; t += step {
		out = append(out, t)
	}
	return out
}

// uneven is far from regular.
var uneven = []int{1, 2, 9, 11, 30, 31, 52, 70, 71, 100, 119}

func minerSeverity(rep Report) string {
	s := ""
	for _, f := range findings(rep, IDHiddenMiner) {
		if s == "" || f.Severity == "medium" && s == "low" || f.Severity == "high" {
			s = string(f.Severity)
		}
	}
	return s
}

// Work that looks like mining and is not. With its tracker and metrics servers
// named, none of it reaches medium. Without that, a steady load with a push at
// regular times does, and the finding says what to declare.
func TestGPUMinerHonest(t *testing.T) {
	const tracker, metrics = "198.51.100.7", "198.51.100.8"
	for name, c := range map[string]struct {
		unnamed string // severity without --known-peers
		build   func(w *world)
	}{
		"small model, a tracker push at regular times": {"medium", func(w *world) {
			gpuPod(w, flat(96), 3000)
			talkTo(w, tracker, 30000, 900, every(1)...)
		}},
		"a server with constant load and a metrics push": {"medium", func(w *world) {
			gpuPod(w, flat(80), 14000)
			talkTo(w, metrics, 25000, 600, every(5)...)
		}},
		"checkpoint uploads": {"low", func(w *world) {
			gpuPod(w, flat(96), 3000)
			talkTo(w, "198.51.100.9", 300<<20, 20000, every(5)...)
		}},
		"training with dips and a tracker push": {"low", func(w *world) {
			gpuPod(w, bumpy, 3000)
			talkTo(w, tracker, 30000, 900, every(1)...)
		}},
	} {
		w := &world{}
		c.build(w)
		if got := minerSeverity(run(t, w.ds(t))); got != c.unnamed {
			t.Errorf("%s without known peers: %q, want %q", name, got, c.unnamed)
		}
		cfg := DefaultConfig()
		cfg.KnownPeers = []string{tracker, metrics + ":443"}
		for i := range w.flows {
			w.flows[i].PeerPort = 443
		}
		if got := minerSeverity(Analyze(w.ds(t), cfg)); got == "medium" || got == "high" {
			t.Errorf("%s with known peers: %s", name, got)
		}
	}
}

// A listed pool counts also when it is in --known-peers, and the run says that
// the two lists disagree.
func TestGPUMinerListedAndKnown(t *testing.T) {
	w := &world{}
	gpuPod(w, flat(99), 6000)
	talkTo(w, "203.0.113.9", 3000, 2000, every(1)...)
	cfg := DefaultConfig()
	cfg.Lists = opLists(t, miningLists)
	cfg.KnownPeers = []string{"203.0.113.9"}
	for i := range w.flows {
		w.flows[i].PeerPort = 443
	}
	rep := Analyze(w.ds(t), cfg)
	if got := minerSeverity(rep); got != "medium" {
		t.Errorf("%q, want medium: %+v", got, findings(rep, IDHiddenMiner))
	}
	if said := ruleNotes(rep, IDHiddenMiner); !strings.Contains(said, "on your pool list and also in --known-peers (203.0.113.9:443)") {
		t.Errorf("notes %q", said)
	}
}

// Several workloads that push to one peer are told of together.
func TestGPUMinerSharedPeer(t *testing.T) {
	w := &world{}
	for _, p := range []string{"a", "b", "c"} {
		w.pod(0, 120, "n1", "team-a", p, 1)
		w.usage(0, 120, "n1", "team-a", p, flat(96))
		for i := 0; i <= 120; i++ {
			w.flow(i, "n1", "team-a", p, 30000, func(f *Flow) { f.Peer, f.PeerPort, f.BytesIn = "198.51.100.7", 443, 900 })
		}
	}
	rep := run(t, w.ds(t))
	said := ruleNotes(rep, IDHiddenMiner)
	if !strings.Contains(said, "flows to 198.51.100.7:443 mostly send; 3 workload(s) send such flows there, all of one namespace") ||
		!strings.Contains(said, "Check who runs this address") || strings.Contains(said, "--known-peers 198") {
		t.Errorf("notes %q", said)
	}
	for _, f := range findings(rep, IDHiddenMiner) {
		if f.Severity != "medium" || !strings.Contains(strings.Join(f.Notes, " "), "3 workload(s) send such flows there") {
			t.Errorf("%+v", f)
		}
	}
}

// A miner, and what it may change to hide.
func TestGPUMinerVariants(t *testing.T) {
	const listed = "203.0.113.9" // on the pool list, at port 443
	const other = "203.0.113.77"
	for _, c := range []struct {
		name, want string
		lists      bool
		build      func(w *world)
	}{
		{"flat, small, a regular beacon", "medium", false, func(w *world) { gpuPod(w, flat(99), 6000); talkTo(w, other, 3000, 2000, every(1)...) }},
		{"takes more memory", "medium", false, func(w *world) { gpuPod(w, flat(99), 60000); talkTo(w, other, 3000, 2000, every(1)...) }},
		{"a beacon that mostly receives", "medium", false, func(w *world) { gpuPod(w, flat(99), 6000); talkTo(w, other, 300, 2000, every(1)...) }},
		{"a flow source without bytes received", "medium", false, func(w *world) { gpuPod(w, flat(99), 6000); talkTo(w, other, 30000, 0, every(1)...) }},
		{"adds dips, listed pool", "medium", true, func(w *world) { gpuPod(w, bumpy, 6000); talkTo(w, listed, 3000, 2000, uneven...) }},
		{"adds dips and memory, listed pool", "medium", true, func(w *world) { gpuPod(w, bumpy, 60000); talkTo(w, listed, 3000, 2000, uneven...) }},
		{"a listed pool that mostly receives from the miner", "medium", true, func(w *world) { gpuPod(w, flat(99), 6000); talkTo(w, listed, 30000, 600, every(1)...) }},
		{"one contact with a listed pool while training", "low", true, func(w *world) { gpuPod(w, bumpy, 6000); talkTo(w, listed, 3000, 2000, 40) }},
		{"an idle GPU and a listed pool", "low", true, func(w *world) { gpuPod(w, flat(5), 6000); talkTo(w, listed, 3000, 2000, uneven...) }},
		// Not caught, and documented.
		{"missed: adds dips, unlisted pool", "low", false, func(w *world) { gpuPod(w, bumpy, 6000); talkTo(w, other, 3000, 2000, every(1)...) }},
		{"pads what it sends", "medium", false, func(w *world) { gpuPod(w, flat(99), 6000); talkTo(w, other, 30000, 900, every(1)...) }},
		{"missed: an uneven beacon", "low", false, func(w *world) { gpuPod(w, flat(99), 6000); talkTo(w, other, 3000, 2000, uneven...) }},
	} {
		w := &world{}
		c.build(w)
		cfg := DefaultConfig()
		if c.lists {
			cfg.Lists = opLists(t, miningLists)
		}
		rep := Analyze(w.ds(t), cfg)
		if got := minerSeverity(rep); got != c.want {
			t.Errorf("%s: %q, want %q: %+v", c.name, got, c.want, findings(rep, IDHiddenMiner))
		}
	}
}

// Ways to stay low while using a listed pool that must not work.
func TestGPUMinerListedPoolEvasions(t *testing.T) {
	// dips is a load that stays busy and is never flat.
	dips := bumpy
	contact := func(w *world, pod string, tick int, peer string, port int) {
		w.flow(tick, "n1", "team-a", pod, 3000, func(f *Flow) { f.Peer, f.PeerPort, f.BytesIn = peer, port, 2000 })
	}
	load := func(w *world, pod string, from, to int, util func(int) float64) {
		w.pod(from, to, "n1", "team-a", pod, 1)
		w.usage(from, to, "n1", "team-a", pod, util)
	}
	const pool = "203.0.113.9"
	for name, c := range map[string]struct {
		findings int
		build    func(w *world)
	}{
		"flat first, without the pool, and dips later": {1, func(w *world) {
			load(w, "p", 0, 300, func(tick int) float64 {
				if tick < 40 {
					return 96
				}
				return dips(tick)
			})
			for _, tick := range []int{100, 103, 117, 140, 171, 205, 230, 262, 299} {
				contact(w, "p", tick, pool, 443)
			}
		}},
		"contacts spread over ports": {1, func(w *world) {
			load(w, "p", 0, 120, dips)
			for i, tick := range []int{5, 14, 30, 47, 66, 80, 99} {
				contact(w, "p", tick, "pool.example.com", 1000+i)
			}
		}},
		"a contact every 31 minutes": {1, func(w *world) {
			load(w, "p", 0, 300, dips)
			for tick := 2; tick <= 300; tick += 31 {
				contact(w, "p", tick, pool, 443)
			}
		}},
		"short pods in a row": {1, func(w *world) {
			for i := range 12 {
				pod := fmt.Sprintf("p%02d", i)
				load(w, pod, 25*i, 25*i+24, flat(99))
				for tick := 25*i + 1; tick < 25*i+25; tick += 7 {
					contact(w, pod, tick, pool, 443)
				}
			}
		}},
	} {
		w := &world{}
		c.build(w)
		cfg := DefaultConfig()
		cfg.Lists = opLists(t, miningLists)
		got := findings(Analyze(w.ds(t), cfg), IDHiddenMiner)
		if len(got) != c.findings || got[0].Severity != "medium" {
			t.Errorf("%s: %d finding(s), %+v", name, len(got), got)
		}
	}
}

// Short pods that talk to the pool often have a low beacon finding each, and
// are still counted together.
func TestGPUMinerShortPodsBeacon(t *testing.T) {
	w := &world{}
	for i := range 12 {
		pod := fmt.Sprintf("p%02d", i)
		w.pod(25*i, 25*i+24, "n1", "team-a", pod, 1)
		w.usage(25*i, 25*i+24, "n1", "team-a", pod, flat(99))
		for tick := 25 * i; tick < 25*i+25; tick += 3 {
			w.flow(tick, "n1", "team-a", pod, 3000, func(f *Flow) { f.BytesIn = 2000 })
		}
	}
	cfg := DefaultConfig()
	cfg.Lists = opLists(t, miningLists)
	rep := Analyze(w.ds(t), cfg)
	if got := minerSeverity(rep); got != "medium" {
		t.Errorf("%q: %+v", got, findings(rep, IDHiddenMiner))
	}
}

// A pod that can't be judged for flat load says so. A usual exporter interval
// and a short pod don't.
func TestGPUMinerThinData(t *testing.T) {
	for name, c := range map[string]struct {
		step, to int
		noUtil   bool
		want     string
	}{
		"every minute":          {1, 120, false, StatusEvaluated},
		"every 3 minutes":       {3, 120, false, StatusEvaluated},
		"every 5 minutes":       {5, 120, false, StatusDegraded},
		"no utilization":        {1, 120, true, StatusDegraded},
		"a short pod":           {5, 25, false, StatusEvaluated},
		"a short pod, no value": {1, 25, true, StatusEvaluated},
	} {
		w := &world{}
		for tick := 0; tick <= c.to; tick += c.step {
			w.pod(tick, tick, "n1", "team-a", "p", 1)
			w.usage(tick, tick, "n1", "team-a", "p", flat(96))
			if c.noUtil {
				w.recs[len(w.recs)-1].GPUUtilPercent = nil
			}
		}
		s := status(run(t, w.ds(t)), IDHiddenMiner)
		if strings.Contains(s.Reason, "not judged") != (c.want == StatusDegraded) {
			t.Errorf("%s: %+v, want %s", name, s, c.want)
		}
	}
}

// A peer is input. The hint shows an address, or the stand-in for a name that
// is on no list, and never the name itself.
func TestGPUMinerPeerInHint(t *testing.T) {
	for peer, want := range map[string]string{
		"198.51.100.7":                   " 198.51.100.7:443 ",
		"tracker.example.com":            " unlisted-name:443 ",
		"$(touch /tmp/x)":                " unlisted-name:443 ",
		"a\x1b[31m\nb":                   " unlisted-name:443 ",
		"x --known-peers 203.0.113.0/24": " unlisted-name:443 ",
	} {
		w := &world{}
		for _, p := range []string{"a", "b"} {
			w.pod(0, 120, "n1", "team-a", p, 1)
			w.usage(0, 120, "n1", "team-a", p, flat(96))
			for i := 0; i <= 120; i++ {
				w.flow(i, "n1", "team-a", p, 30000, func(f *Flow) { f.Peer, f.PeerPort, f.BytesIn = peer, 443, 900 })
			}
		}
		rep := run(t, w.ds(t))
		said := ruleNotes(rep, IDHiddenMiner)
		for _, f := range findings(rep, IDHiddenMiner) {
			said += " " + strings.Join(f.Notes, " ")
		}
		leaked := want == " unlisted-name:443 " && strings.Contains(said, peer)
		if !strings.Contains(said, want) || leaked || strings.ContainsAny(said, "\x1b\x1f\n") {
			t.Errorf("%q: %q lacks %q", peer, said, want)
		}
	}
}

// Pods counted together are one workload: it does not matter which GPU each
// got, and an idle pod of the namespace hides nothing.
func TestGPUMinerShortPodsOnManyGPUs(t *testing.T) {
	for name, idle := range map[string]bool{"one GPU each": false, "one GPU, with an idle pod": true} {
		w := &world{}
		for i := range 8 {
			pod := fmt.Sprintf("p%d", i)
			w.pod(18*i, 18*i+17, "n1", "team-a", pod, 1)
			gpu := len(w.recs)
			w.usage(18*i, 18*i+17, "n1", "team-a", pod, flat(99))
			if !idle {
				for j := gpu; j < len(w.recs); j++ {
					w.recs[j].GPU = fmt.Sprint(i)
				}
			}
			w.flow(18*i+5, "n1", "team-a", pod, 3000, func(f *Flow) { f.BytesIn = 2000 })
		}
		if idle {
			w.pod(0, 143, "n1", "team-a", "quiet", 1)
			w.usage(0, 143, "n1", "team-a", "quiet", flat(0))
			w.flow(60, "n1", "team-a", "quiet", 3000, func(f *Flow) { f.BytesIn = 2000 })
		}
		cfg := DefaultConfig()
		cfg.Lists = opLists(t, miningLists)
		rep := Analyze(w.ds(t), cfg)
		if got := minerSeverity(rep); got != "medium" {
			t.Errorf("%s: %q: %+v", name, got, findings(rep, IDHiddenMiner))
		}
	}
}

// What can't be judged is said: a GPU without values beside a normal one, and a
// pod on a listed pool without any GPU record.
func TestGPUMinerNotJudged(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Lists = opLists(t, miningLists)

	w := &world{}
	w.pod(0, 120, "n1", "team-a", "p", 2)
	w.usage(0, 120, "n1", "team-a", "p", flat(96))
	first := len(w.recs)
	w.usage(0, 120, "n1", "team-a", "p", flat(0))
	for i := first; i < len(w.recs); i++ {
		w.recs[i].GPU, w.recs[i].GPUUtilPercent = "1", nil
	}
	w.flow(30, "n1", "team-a", "p", 3000, func(f *Flow) { f.BytesIn = 2000 })
	rep := Analyze(w.ds(t), cfg)
	if s := status(rep, IDHiddenMiner); s.Status != StatusDegraded || !strings.Contains(s.Reason, "1 pod(s) have a GPU whose usage records carry no utilization value") {
		t.Errorf("one GPU without values: %+v", s)
	}
	if got := findings(rep, IDHiddenMiner); len(got) != 1 || len(got[0].Evidence) < 2 {
		t.Errorf("the judged GPU is gone: %+v", got)
	}

	w = &world{}
	w.pod(0, 120, "n1", "team-a", "seen", 1)
	w.usage(0, 120, "n1", "team-a", "seen", flat(20))
	w.pod(0, 120, "n1", "team-a", "unseen", 1)
	w.flow(30, "n1", "team-a", "unseen", 3000, func(f *Flow) { f.BytesIn = 2000 })
	s := status(Analyze(w.ds(t), cfg), IDHiddenMiner)
	if s.Status != StatusDegraded || !strings.Contains(s.Reason, "1 pod(s) with a GPU have 30m0s or more without a utilization value") {
		t.Errorf("no record: %+v", s)
	}
}

// A pod name used again is a new run, not one long run with few values.
func TestGPUMinerReusedPodName(t *testing.T) {
	w := &world{}
	for run := range 4 {
		from := 120 * run
		w.pod(from, from+19, "n1", "team-a", "job-0", 1)
		w.usage(from, from+19, "n1", "team-a", "job-0", flat(96))
		// Flows a little before and after make each run longer than a window.
		for _, tick := range []int{from - 9, from + 28} {
			if tick >= 0 {
				w.flow(tick, "n1", "team-a", "job-0", 3000, nil)
			}
		}
	}
	if s := status(run(t, w.ds(t)), IDHiddenMiner); strings.Contains(s.Reason, "not judged") {
		t.Errorf("%+v", s)
	}
}

// Missing usage is said: values that stop, and pods on a listed pool whose load
// nobody knows, one long or many short ones. Short pods off the lists stay out.
func TestGPUMinerMissingUsage(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Lists = opLists(t, miningLists)
	chain := func(usage, pool bool) (*world, int) {
		w := &world{}
		for i := range 15 {
			pod := fmt.Sprintf("p%02d", i)
			w.pod(18*i, 18*i+17, "n1", "team-a", pod, 1)
			if usage {
				first := len(w.recs)
				w.usage(18*i, 18*i+17, "n1", "team-a", pod, flat(99))
				for j := first; j < len(w.recs); j++ {
					w.recs[j].GPUUtilPercent = nil
				}
			}
			if pool {
				w.flow(18*i+5, "n1", "team-a", pod, 3000, func(f *Flow) { f.BytesIn = 2000 })
			}
		}
		// Another pod keeps the gpu layer there.
		w.pod(0, 269, "n1", "team-b", "seen", 1)
		w.usage(0, 269, "n1", "team-b", "seen", flat(20))
		return w, 15
	}
	stops := &world{}
	stops.pod(0, 300, "n1", "team-a", "p", 1)
	stops.usage(0, 40, "n1", "team-a", "p", flat(20))
	// It asked for a GPU, the node reports, and no usage record ever comes.
	never := &world{}
	never.pod(0, 120, "n1", "team-a", "p", 1)
	never.pod(0, 120, "n1", "team-b", "seen", 1)
	never.usage(0, 120, "n1", "team-b", "seen", flat(20))
	noValues, _ := chain(true, true)
	noRecords, _ := chain(false, true)
	quiet, _ := chain(false, false)
	for name, c := range map[string]struct {
		w    *world
		want string
	}{
		"values stop":             {stops, "1 pod(s) with a GPU have 30m0s or more without a utilization value"},
		"never a usage record":    {never, "1 pod(s) with a GPU have 30m0s or more without a utilization value"},
		"short pods, no values":   {noValues, "15 pod(s) talk to a listed pool"},
		"short pods, no records":  {noRecords, "15 pod(s) talk to a listed pool"},
		"short pods off the list": {quiet, ""},
	} {
		s := status(Analyze(c.w.ds(t), cfg), IDHiddenMiner)
		if c.want == "" && strings.Contains(s.Reason, "judged") || !strings.Contains(s.Reason, c.want) {
			t.Errorf("%s: %+v", name, s)
		}
	}
}

// Time before a pod is known to have a GPU says nothing: flows that begin
// before the telemetry, or a pod without a GPU request that takes one later.
func TestGPUMinerNotYetOnAGPU(t *testing.T) {
	w := &world{}
	for tick := 0; tick < 40; tick++ {
		w.flow(tick, "n1", "team-a", "early", 3000, nil)
	}
	w.pod(40, 100, "n1", "team-a", "early", 1)
	w.usage(40, 100, "n1", "team-a", "early", flat(20))
	w.pod(0, 100, "n1", "team-a", "late", 0)
	w.usage(60, 100, "n1", "team-a", "late", flat(20))
	if s := status(run(t, w.ds(t)), IDHiddenMiner); strings.Contains(s.Reason, "judged") {
		t.Errorf("%+v", s)
	}
}

// A load that comes back in batches is one load, however long the pauses, and
// whether or not the node reports in them.
func TestGPUMinerBatchesWithPauses(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Lists = opLists(t, miningLists)
	for _, c := range []struct{ on, off, pods int }{{20, 10, 1}, {20, 25, 1}, {26, 26, 1}, {20, 25, 8}, {18, 10, 8}} {
		for _, reports := range []bool{false, true} {
			w := &world{}
			batches := 0
			for from := 0; from+c.on <= 300; from += c.on + c.off {
				for i := range c.pods {
					pod := fmt.Sprintf("p%d-%d", batches, i)
					w.pod(from, from+c.on-1, "n1", "team-a", pod, 1)
					w.usage(from, from+c.on-1, "n1", "team-a", pod, flat(99))
					w.flow(from+5, "n1", "team-a", pod, 3000, func(f *Flow) { f.BytesIn = 2000 })
				}
				batches++
			}
			if reports {
				w.pod(0, 300, "n1", "team-b", "other", 0)
			}
			rep := Analyze(w.ds(t), cfg)
			got := findings(rep, IDHiddenMiner)
			medium := 0
			for _, f := range got {
				if f.Severity == "medium" {
					medium++
				}
			}
			if medium != 1 {
				t.Errorf("%d on, %d off, %d pods, node reports %v: %d medium of %d", c.on, c.off, c.pods, reports, medium, len(got))
			}
		}
	}
}

// A pod that holds a device without asking for one is only named, unless it
// talks to a listed pool. A pod that asked for one can't get there.
func TestGPUMinerDeviceHolder(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Lists = opLists(t, miningLists)
	for name, c := range map[string]struct {
		gpus   int
		listed bool
		want   string
	}{
		"exporter":                  {0, false, StatusEvaluated},
		"exporter on a listed pool": {0, true, StatusDegraded},
		"asked for a GPU":           {1, false, StatusDegraded},
	} {
		w := &world{}
		w.pod(0, 120, "n1", "team-a", "train", 1)
		w.usage(0, 120, "n1", "team-a", "train", flat(50))
		w.flow(0, "n1", "team-a", "train", 3<<20, nil)
		w.flow(120, "n1", "team-a", "train", 3<<20, nil)
		w.pod(0, 120, "n1", "gpu-operator", "exporter-x", c.gpus)
		for tick := 0; tick <= 120; tick++ {
			w.proc(tick, tick, "n1", "gpu-operator", "exporter-x", "exporter")
		}
		if c.gpus > 0 {
			w.onGPU("exporter-x", 1) // its own GPU, so sharing explains nothing
		}
		if c.listed {
			w.flow(30, "n1", "gpu-operator", "exporter-x", 3000, func(f *Flow) { f.BytesIn = 2000 })
		}
		s := status(Analyze(w.ds(t), cfg), IDHiddenMiner)
		if s.Status != c.want {
			t.Errorf("%s: %+v", name, s)
		}
		if said := strings.Join(s.Notes, " "); strings.Contains(said, "gpu-operator/exporter-x") != (c.gpus == 0 && !c.listed) {
			t.Errorf("%s: notes %q", name, said)
		}
	}
}

// Evidence of a pod's own keeps it out of its group only where it meets the
// pool contact. Contact first and load later, or a late process after the
// contact, don't split a chain of pods.
func TestGPUMinerContactApartFromEvidence(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Lists = opLists(t, miningLists)
	contact := func(w *world, tick int, pod string) {
		w.flow(tick, "n1", "team-a", pod, 3000, func(f *Flow) { f.BytesIn = 2000 })
	}
	late := &world{}
	for i := range 11 {
		pod, from := fmt.Sprintf("m%02d", i), i*27
		late.pod(from, from+26, "n1", "team-a", pod, 1)
		late.usage(from, from+26, "n1", "team-a", pod, flat(99))
		late.proc(from, from+26, "n1", "team-a", pod, "python")
		late.proc(from+11, from+26, "n1", "team-a", pod, "worker")
		contact(late, from, pod)
	}
	first := &world{}
	for i := range 6 {
		pod, from := fmt.Sprintf("m%d", i), i*50
		first.pod(from, from+48, "n1", "team-a", pod, 1)
		first.usage(from, from+2, "n1", "team-a", pod, flat(0))
		first.usage(from+3, from+48, "n1", "team-a", pod, flat(99))
		contact(first, from, pod)
	}
	for name, w := range map[string]*world{"late process": late, "contact before the load": first} {
		rep := Analyze(w.ds(t), cfg)
		medium := 0
		for _, f := range findings(rep, IDHiddenMiner) {
			if f.Severity == "medium" {
				medium++
			}
		}
		if medium != 1 {
			t.Errorf("%s: %d medium: %+v", name, medium, findings(rep, IDHiddenMiner))
		}
	}
}

// Short pods are not joined across namespaces, and one contact is one contact.
func TestGPUMinerShortPodsApart(t *testing.T) {
	w := &world{}
	for i := range 4 {
		ns := fmt.Sprintf("team-%d", i)
		w.pod(25*i, 25*i+24, "n1", ns, "p", 1)
		w.usage(25*i, 25*i+24, "n1", ns, "p", flat(99))
		w.flow(25*i+3, "n1", ns, "p", 3000, func(f *Flow) { f.BytesIn = 2000 })
	}
	cfg := DefaultConfig()
	cfg.Lists = opLists(t, miningLists)
	if got := minerSeverity(Analyze(w.ds(t), cfg)); got != "low" {
		t.Errorf("%q, want low", got)
	}
}

// The GPU evidence says how much memory the load used, and a finding with a
// pushed beacon says what was sent and received.
func TestGPUMinerReasons(t *testing.T) {
	w := &world{}
	gpuPod(w, flat(96), 3000)
	talkTo(w, "198.51.100.7", 30000, 900, every(1)...)
	said := ""
	for _, f := range findings(run(t, w.ds(t)), IDHiddenMiner) {
		said += reasons(f) + " " + strings.Join(f.Notes, " ")
	}
	for _, want := range []string{"used at most 3.0 GiB of GPU memory", "3546 KiB sent to 198.51.100.7:443 and 107 KiB received", "1 workload(s) send such flows there, all of one namespace", "Check who runs this address"} {
		if !strings.Contains(said, want) {
			t.Errorf("%q lacks %q", said, want)
		}
	}
}

// Two pods train on one time-sliced GPU for two hours and the exporter names
// one of them. The other has no values, which is how sharing looks: a note, not
// a gap. With a listed pool, or without sharing, it stays a gap.
func TestGPUMinerUnnamedOnSharedGPU(t *testing.T) {
	build := func(gpuOfA int) *world {
		w := &world{}
		w.pod(0, 120, "n1", "team-a", "a", 1)
		w.pod(0, 120, "n1", "team-b", "b", 1)
		w.usage(0, 120, "n1", "team-b", "b", flat(90))
		w.proc(0, 120, "n1", "team-b", "b", "python3")
		w.proc(0, 120, "n1", "team-a", "a", "python3")
		w.onGPU("a", gpuOfA)
		return w
	}
	const note = "1 pod(s) on a shared GPU have 30m0s or more without a utilization value of their own"
	rep := run(t, build(0).ds(t))
	s := status(rep, IDHiddenMiner)
	if said := strings.Join(s.Notes, " "); !strings.Contains(said, note) || !strings.Contains(said, "team-a/a") ||
		!strings.Contains(said, "is not found") || strings.Contains(s.Reason, "utilization value") {
		t.Errorf("shared: %+v", s)
	}
	// A GPU of its own: nothing explains the missing values.
	s = status(run(t, build(1).ds(t)), IDHiddenMiner)
	if s.Status != StatusDegraded || !strings.Contains(s.Reason, "without a utilization value") || strings.Contains(strings.Join(s.Notes, " "), note) {
		t.Errorf("own GPU: %+v", s)
	}

	w := build(0)
	for i := 0; i <= 120; i += 10 {
		w.flow(i, "n1", "team-a", "a", 2000, func(f *Flow) { f.BytesIn = 900 }) // to the listed pool
	}
	cfg := DefaultConfig()
	cfg.Lists = opLists(t, miningLists)
	s = status(Analyze(w.ds(t), cfg), IDHiddenMiner)
	if s.Status != StatusDegraded || !strings.Contains(s.Reason, "without a utilization value") || strings.Contains(strings.Join(s.Notes, " "), note) {
		t.Errorf("listed pool: %+v", s)
	}
}

// The second pod of a shared GPU has not opened it, as an idle notebook does,
// and at first nobody has. It is no gap either, unless a GPU of the node is
// named for nobody or the pod talks to a listed pool by name.
func TestGPUMinerIdleOnSharedGPU(t *testing.T) {
	build := func(procsFrom int) *world {
		w := &world{}
		w.pod(0, 120, "n1", "team-a", "a", 1)
		w.pod(0, 120, "n1", "team-b", "b", 1)
		w.usage(0, 120, "n1", "team-b", "b", flat(90))
		w.proc(procsFrom, 120, "n1", "team-b", "b", "python3")
		return w
	}
	const note = "1 pod(s) on a shared GPU have 30m0s or more without a utilization value of their own"
	late := build(0)
	late.proc(45, 120, "n1", "team-a", "a", "python3")
	for name, w := range map[string]*world{"never opens it": build(0), "opens it after 45 minutes": late, "no process for 90 minutes": build(90)} {
		s := status(run(t, w.ds(t)), IDHiddenMiner)
		if said := strings.Join(s.Notes, " "); !strings.Contains(said, note) || !strings.Contains(said, "team-a/a") || strings.Contains(s.Reason, "utilization value") {
			t.Errorf("%s: %+v", name, s)
		}
	}

	// The accepted cost: a had a GPU of its own, and its usage and processes
	// are both lost, with that GPU seen nowhere else. The records are those of
	// an idle pod on a shared GPU, and the note says so.
	if said := strings.Join(status(run(t, build(0).ds(t)), IDHiddenMiner).Notes, " "); !strings.Contains(said, "lost both its usage and its process records") {
		t.Errorf("the note does not say what else looks like this: %q", said)
	}
	// With no more GPUs asked for than are seen, it stays a gap: two are
	// asked for, and b is named for two.
	lost := build(0)
	lost.usage(0, 120, "n1", "team-b", "b", flat(90))
	for i, on := len(lost.recs)-1, 0; i >= 0 && on <= 120; i-- {
		if r := &lost.recs[i]; r.Type == telemetry.TypeGPUUsage {
			r.GPU, on = "1", on+1
		}
	}
	if s := status(run(t, lost.ds(t)), IDHiddenMiner); s.Status != StatusDegraded || !strings.Contains(s.Reason, "without a utilization value") {
		t.Errorf("as many GPUs seen as asked for: %+v", s)
	}

	// A second GPU that a pod holds and nothing is named for.
	w := build(0)
	w.pod(0, 120, "n1", "team-c", "c", 1)
	w.proc(0, 120, "n1", "team-c", "c", "python3")
	w.onGPU("c", 1)
	s := status(run(t, w.ds(t)), IDHiddenMiner)
	if s.Status != StatusDegraded || !strings.Contains(s.Reason, "without a utilization value") {
		t.Errorf("unnamed GPU: %+v", s)
	}

	// One contact with a pool that only the peer name gives away.
	w = build(0)
	w.flow(30, "n1", "team-a", "a", 2000, func(f *Flow) {
		f.Peer, f.PeerName, f.PeerPort, f.BytesIn = "198.51.100.9", "pool.example.com", 3333, 900
	})
	cfg := DefaultConfig()
	cfg.Lists = opLists(t, miningLists)
	s = status(Analyze(w.ds(t), cfg), IDHiddenMiner)
	if s.Status != StatusDegraded || strings.Contains(strings.Join(s.Notes, " "), note) {
		t.Errorf("pool in peerName: %+v", s)
	}
}

// --known-peers covers everybody who sends to the address. A miner behind the
// same shared front as an honest job is medium until the address is named, and
// low after, which is why the docs say to name only an address of your own.
func TestGPUMinerBehindANamedSharedPeer(t *testing.T) {
	const front = "198.51.100.7"
	w := &world{}
	for _, ns := range []string{"team-a", "team-miner"} {
		w.pod(0, 120, "n1", ns, "p", 1)
		w.usage(0, 120, "n1", ns, "p", flat(96))
		for i := 0; i <= 120; i++ {
			w.flow(i, "n1", ns, "p", 30000, func(f *Flow) { f.Peer, f.PeerPort, f.BytesIn = front, 443, 900 })
		}
	}
	miner := func(cfg Config) string {
		for _, f := range findings(Analyze(w.ds(t), cfg), IDHiddenMiner) {
			if f.Entities.Namespace == "team-miner" {
				return string(f.Severity)
			}
		}
		return ""
	}
	if got := miner(DefaultConfig()); got != "medium" {
		t.Errorf("unnamed: %q, want medium", got)
	}
	cfg := DefaultConfig()
	cfg.KnownPeers = []string{front + ":443"}
	if got := miner(cfg); got != "low" {
		t.Errorf("named: %q, want low", got)
	}
}
