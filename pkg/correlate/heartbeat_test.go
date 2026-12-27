// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

func (w *world) beat(tick int, node, run string, seq uint64) *events.Heartbeat {
	r := w.rec(tick, node, telemetry.TypeHeartbeat, telemetry.SourceAgent)
	r.Heartbeat = &events.Heartbeat{Seq: seq, RunID: run, IntervalSeconds: 60, BootID: "boot-" + node, AgentVersion: "v1", ConfigHash: "aaaa",
		Sources: map[string]string{"kube": "ok", "dcgm": "ok", "proc": "ok"}}
	w.recs = append(w.recs, r)
	return r.Heartbeat
}

// run writes the heartbeats of one run, one a minute, numbered from first.
func (w *world) run(from, to int, node, run string, first uint64) {
	for t := from; t <= to; t++ {
		w.beat(t, node, run, first+uint64(t-from))
	}
}

func TestHeartbeat(t *testing.T) {
	const n = "n1"
	edit := func(w *world, f func(tick int, h *events.Heartbeat)) {
		for i := range w.recs {
			if h := w.recs[i].Heartbeat; h != nil {
				f(int(w.recs[i].Time.Sub(t0).Minutes()), h)
			}
		}
	}
	for _, c := range []struct {
		name     string
		build    func(w *world)
		findings []string // a part of each reason, in order
		note     string   // a part of a note or of the reason the rule is degraded
		status   string
	}{
		{"steady", func(w *world) { w.run(0, 60, n, "a", 1) }, nil, "", StatusEvaluated},
		{"starts in the middle of a run", func(w *world) { w.run(0, 60, n, "a", 500) }, nil, "", StatusEvaluated},
		{"one round late", func(w *world) { w.run(0, 30, n, "a", 1); w.run(32, 60, n, "a", 32) }, nil, "", StatusEvaluated},
		{"one heartbeat lost", func(w *world) { w.run(0, 30, n, "a", 1); w.run(32, 60, n, "a", 33) }, nil, "1 heartbeat(s) are missing", StatusDegraded},
		{"records removed", func(w *world) { w.run(0, 30, n, "a", 1); w.run(50, 60, n, "a", 51) }, []string{"19 heartbeat(s) of the sequence are missing"}, "", StatusEvaluated},
		{"paused", func(w *world) { w.run(0, 30, n, "a", 1); w.run(50, 60, n, "a", 32) }, []string{"no number is missing"}, "", StatusEvaluated},
		{"quick restart", func(w *world) { w.run(0, 30, n, "a", 1); w.run(32, 60, n, "b", 1) }, nil, "restarted 1 time(s)", StatusEvaluated},
		{"down and restarted", func(w *world) { w.run(0, 30, n, "a", 1); w.run(50, 60, n, "b", 1) }, []string{"came back as a new run"}, "restarted 1 time(s)", StatusEvaluated},
		{"restart, first rounds removed", func(w *world) { w.run(0, 30, n, "a", 1); w.run(32, 60, n, "b", 9) }, nil, "8 heartbeat(s) are missing", StatusDegraded},
		{"rebooted", func(w *world) {
			w.run(0, 30, n, "a", 1)
			w.run(50, 60, n, "b", 1)
			edit(w, func(tick int, h *events.Heartbeat) {
				if tick >= 50 {
					h.BootID = "boot-2"
				}
			})
		}, nil, "n1 sent no heartbeat for 20m0s", StatusEvaluated},
		{"rebooted and off for long", func(w *world) {
			w.run(0, 30, n, "a", 1)
			w.run(70, 90, n, "b", 1)
			edit(w, func(tick int, h *events.Heartbeat) {
				if tick >= 70 {
					h.BootID = "boot-2"
				}
			})
		}, nil, "n1 sent no heartbeat for 40m0s", StatusDegraded},
		{"setting changed", func(w *world) {
			w.run(0, 30, n, "a", 1)
			w.run(31, 60, n, "b", 1)
			edit(w, func(tick int, h *events.Heartbeat) {
				if tick > 30 {
					h.ConfigHash = "bbbb"
				}
			})
		}, []string{"settings of the agent on n1 changed"}, "", StatusEvaluated},
		{"upgraded", func(w *world) {
			w.run(0, 30, n, "a", 1)
			w.run(31, 60, n, "b", 1)
			edit(w, func(tick int, h *events.Heartbeat) {
				if tick > 30 {
					h.ConfigHash, h.AgentVersion = "bbbb", "v2"
				}
			})
		}, []string{"the version went from v1 to v2"}, "", StatusEvaluated},
		{"stopped", func(w *world) { w.run(0, 30, n, "a", 1); w.run(0, 60, "n2", "c", 1) }, []string{"no heartbeat from n1 after"}, "", StatusEvaluated},
		{"copied record", func(w *world) { w.run(0, 60, n, "a", 1); w.beat(10, n, "a", 11) }, nil, "appear more than once", StatusDegraded},
		{"old record copied with a new time", func(w *world) { w.run(0, 60, n, "a", 1); w.beat(61, n, "a", 11) }, []string{"two different heartbeats with number 11"}, "", StatusEvaluated},
		{"old run replayed", func(w *world) {
			w.run(0, 20, n, "a", 1)
			w.run(21, 40, n, "b", 1)
			w.beat(41, n, "a", 30)
		}, []string{"two runs of the agent"}, "", StatusEvaluated},
		{"clock went back", func(w *world) { w.run(0, 60, n, "a", 1); w.beat(61, n, "a", 100); w.beat(62, n, "a", 90) }, []string{"the clock went back"}, "", StatusDegraded},
		{"one failed scrape", func(w *world) {
			w.run(0, 60, n, "a", 1)
			edit(w, func(tick int, h *events.Heartbeat) {
				if tick == 5 {
					h.Sources["dcgm"] = "error"
				}
			})
		}, nil, "1 heartbeat(s) say that the dcgm source on n1 failed", StatusEvaluated},
		{"scrapes fail for long", func(w *world) {
			w.run(0, 60, n, "a", 1)
			edit(w, func(tick int, h *events.Heartbeat) {
				if tick >= 10 && tick <= 20 {
					h.Sources["dcgm"] = "error"
				}
			})
		}, nil, "the dcgm source on n1 was not read in full from", StatusDegraded},
		{"pods not listed from the start", func(w *world) {
			w.run(0, 60, n, "a", 1)
			edit(w, func(_ int, h *events.Heartbeat) { h.Sources["kube"] = "error" })
		}, nil, "the kube source on n1 was not read in full from", StatusDegraded},
		{"inventory not read from the start", func(w *world) {
			w.run(0, 60, n, "a", 1)
			edit(w, func(_ int, h *events.Heartbeat) { h.Sources["kube"] = "partial" })
			for _, r := range w.recs {
				w.recs = append(w.recs, telemetry.Record{SchemaVersion: telemetry.SchemaVersion, Type: telemetry.TypeSourceState,
					Source: telemetry.SourceKube, State: telemetry.StatePartial, Node: r.Node, Time: r.Time})
			}
		}, nil, "the kube source on n1 was not read in full from", StatusDegraded},
		{"claims unresolved from the start", func(w *world) {
			w.run(0, 60, n, "a", 1)
			edit(w, func(_ int, h *events.Heartbeat) { h.Sources["kube"] = "partial" })
		}, nil, "61 heartbeat(s) say that the kube source on n1", StatusEvaluated},
		{"read in part from the start", func(w *world) {
			w.run(0, 60, n, "a", 1)
			edit(w, func(_ int, h *events.Heartbeat) { h.Sources["dcgm"] = "partial" })
		}, nil, "61 heartbeat(s) say that the dcgm source on n1", StatusEvaluated},
		{"a metric lost for long", func(w *world) {
			w.run(0, 60, n, "a", 1)
			edit(w, func(tick int, h *events.Heartbeat) {
				if tick > 30 {
					h.Sources["dcgm"] = "partial"
				}
			})
		}, nil, "the dcgm source on n1 was not read in full from", StatusDegraded},
		{"no run id", func(w *world) { w.run(0, 60, n, "a", 1); w.beat(61, n, "", 1) }, nil, "no run id, sequence number or interval", StatusDegraded},
		{"two rounds", func(w *world) { w.run(0, 1, n, "a", 1) }, nil, "", StatusEvaluated},
		{"a node without heartbeats", func(w *world) { w.run(0, 60, n, "a", 1); w.pod(0, 60, "n2", "t", "p", 1) }, nil, "have no heartbeat while others do (n2)", StatusDegraded},
		{"single rounds", func(w *world) {
			for i, tick := range []int{0, 5, 60, 200} {
				w.beat(tick, n, fmt.Sprint("r", i), 1).Once = true
			}
			w.beat(400, n, "r9", 1).Once = true
			w.recs[len(w.recs)-1].Heartbeat.ConfigHash = "bbbb"
		}, nil, "1 node(s) are not watched", StatusEvaluated},
		{"a single round does not fill a pause", func(w *world) {
			w.run(0, 30, n, "a", 1)
			w.beat(45, n, "o", 1).Once = true
			w.run(60, 70, n, "a", 32)
		}, []string{"no number is missing"}, "single rounds", StatusEvaluated},
		{"stops after its first rounds", func(w *world) { w.run(0, 1, n, "a", 1); w.run(0, 60, "n2", "c", 1) }, []string{"no heartbeat from n1 after"}, "", StatusEvaluated},
		{"slow agent", func(w *world) {
			for i := range 12 {
				w.beat(5*i, n, "a", uint64(i+1)).IntervalSeconds = 300
			}
		}, nil, "", StatusEvaluated},
		{"interval raised", func(w *world) {
			w.run(0, 60, n, "a", 1)
			for i := range 20 {
				h := w.beat(61+5*i, n, "b", uint64(i+1))
				h.IntervalSeconds, h.ConfigHash = 300, "bbbb"
			}
		}, []string{"settings of the agent on n1 changed"}, "", StatusEvaluated},
		{"a pause after the interval was lowered", func(w *world) {
			for i := range 200 {
				w.beat(10*i, n, "a", uint64(i+1)).IntervalSeconds = 600
			}
			w.run(1991, 2030, n, "b", 1)
			w.run(2065, 2100, n, "b", 41)
			for i := range w.recs[200:] {
				w.recs[200+i].Heartbeat.ConfigHash = "bbbb"
			}
		}, []string{"settings of the agent on n1 changed", "no heartbeat from n1 for 35m0s"}, "", StatusEvaluated},
		{"slower than it says", func(w *world) {
			w.run(0, 120, "n2", "c", 1)
			for i := range 5 {
				w.beat(30*i, n, "a", uint64(i+1))
			}
		}, []string{"set to report every 1m0s", "set to report every", "set to report every", "set to report every"}, "", StatusEvaluated},
		{"much longer interval than the others", func(w *world) {
			w.run(0, 120, "n2", "c", 1)
			w.run(0, 120, "n3", "d", 1)
			for i := range 5 {
				w.beat(30*i, n, "a", uint64(i+1)).IntervalSeconds = 1800
			}
		}, nil, "the agent on n1 is set to report every 30m0s", StatusEvaluated},
		{"telemetry after the last heartbeat", func(w *world) { w.pod(0, 120, n, "t", "p", 1); w.run(0, 60, n, "a", 1) },
			[]string{"no heartbeat from n1 after"}, "n1 has telemetry until 2026-03-01T02:00:00Z", StatusDegraded},
		{"first heartbeats removed", func(w *world) { w.pod(0, 120, n, "t", "p", 1); w.run(60, 120, n, "a", 61) }, nil, "n1 has telemetry from 2026-03-01T00:00:00Z, and its first heartbeat that counts is at 2026-03-01T01:00:00Z", StatusDegraded},
		{"starts long after the others", func(w *world) { w.run(0, 120, "n2", "c", 1); w.run(60, 120, n, "a", 1) }, nil, "n1 first seen at 2026-03-01T01:00:00Z", StatusEvaluated},
		{"starts late in the middle of a run", func(w *world) { w.run(0, 120, "n2", "c", 1); w.run(60, 120, n, "a", 61) },
			nil, "with number 61, well after the recording starts", StatusDegraded},
		{"starts late, with flows from before", func(w *world) {
			w.run(0, 120, "n2", "c", 1)
			w.run(60, 120, n, "a", 1)
			w.flow(10, n, "", "", 1, nil)
			w.flow(20, n, "", "", 1, nil)
		}, nil, "n1 first seen at 2026-03-01T01:00:00Z, after the recording starts at 2026-03-01T00:00:00Z; it has flow records from 2026-03-01T00:10:00Z", StatusEvaluated},
		{"starts late, the peer of a flow from before", func(w *world) {
			w.run(0, 120, "n2", "c", 1)
			w.run(60, 120, n, "a", 1)
			w.flow(10, "n2", "", "", 1, func(f *Flow) { f.PeerNode = n })
		}, nil, "it has flow records from 2026-03-01T00:10:00Z", StatusEvaluated},
		{"starts late with number 61 and flows from before", func(w *world) {
			w.run(0, 120, "n2", "c", 1)
			w.run(60, 120, n, "a", 61)
			w.flow(10, n, "", "", 1, nil)
		}, nil, "with number 61, well after the recording starts", StatusDegraded},
		{"the start removed on every node, flows go back further", func(w *world) {
			w.run(60, 120, n, "a", 61)
			w.flow(0, n, "", "", 1, nil)
		}, nil, "flow records begin at 2026-03-01T00:00:00Z, before the first telemetry round or heartbeat at 2026-03-01T01:00:00Z", StatusEvaluated},
		{"a job that began before the recording", func(w *world) {
			w.run(60, 120, n, "a", 61)
			w.job("1", "a", n, 0, 100)
		}, nil, "Slurm jobs begin at 2026-03-01T00:00:00Z, before the first telemetry round or heartbeat at 2026-03-01T01:00:00Z", StatusEvaluated},
		{"starts late, with a job from before", func(w *world) {
			w.run(0, 120, "n2", "c", 1)
			w.run(60, 120, n, "a", 1)
			w.job("1", "a", n, 10, 100)
		}, nil, "n1 has a job from 2026-03-01T00:10:00Z", StatusDegraded},
		{"starts late, with a job older than the recording", func(w *world) {
			w.run(0, 120, "n2", "c", 1)
			w.run(60, 120, n, "a", 1)
			w.job("1", "a", n, -500, 0)
		}, nil, "n1 first seen at", StatusEvaluated},
		{"copied from another node", func(w *world) { w.run(0, 60, n, "a", 1); w.run(0, 60, "n2", "a", 1) },
			[]string{"one run of the agent reports for n1 and for n2", "one run of the agent reports for n2 and for n1"}, "", StatusEvaluated},
		{"copied records do not cover a stopped agent", func(w *world) {
			// n1 stops at 30, and the later records of n2 are given its name.
			w.pod(0, 120, n, "t", "p", 1)
			w.run(0, 30, n, "a", 1)
			w.run(0, 30, "n2", "c", 1)
			from := len(w.recs)
			w.run(31, 120, "n2", "c", 32)
			for i := from; i < len(w.recs); i++ {
				w.recs[i].Node = n
			}
		}, []string{"one run of the agent reports for n1", "one run of the agent reports for n2", "no heartbeat from n1 after", "no heartbeat from n2 after"},
			"n1 has telemetry until", StatusDegraded},
		{"one boot id on two nodes", func(w *world) {
			w.run(0, 60, n, "a", 1)
			w.run(0, 60, "n2", "c", 1)
			edit(w, func(_ int, h *events.Heartbeat) { h.BootID = "same" })
		}, nil, "these nodes run on one machine, as they report one boot id (container nodes, or a node that was renamed): n1, n2", StatusEvaluated},
		{"a pause on one of two nodes of one machine", func(w *world) {
			w.run(0, 30, n, "a", 1)
			w.run(50, 60, n, "a", 32)
			w.run(0, 60, "n2", "c", 1)
			edit(w, func(_ int, h *events.Heartbeat) { h.BootID = "same" })
		}, []string{"no heartbeat from n1"}, "one machine", StatusEvaluated},
		{"a restart that a partial source outlives", func(w *world) {
			w.run(0, 11, n, "a", 1)
			w.run(12, 120, n, "b", 1)
			edit(w, func(tick int, h *events.Heartbeat) {
				if tick >= 10 {
					h.Sources["dcgm"] = "partial"
				}
			})
		}, nil, "the dcgm source on n1 was not read in full from", StatusDegraded},
		{"errors that keep coming back to a partial source", func(w *world) {
			w.run(0, 120, n, "a", 1)
			edit(w, func(tick int, h *events.Heartbeat) {
				h.Sources["dcgm"] = "partial"
				if tick%4 != 3 {
					h.Sources["dcgm"] = "error"
				}
			})
		}, nil, "the dcgm source on n1 was not read in full from", StatusDegraded},
		{"a source this version does not know", func(w *world) {
			w.run(0, 60, n, "a", 1)
			edit(w, func(_ int, h *events.Heartbeat) { h.Sources["new"] = "ok" })
		}, nil, "this version does not know", StatusDegraded},
		{"an interval no agent may have", func(w *world) { w.run(0, 60, n, "a", 1); w.beat(61, n, "a", 62).IntervalSeconds = 86401 }, nil, "were not read", StatusDegraded},
		{"a node with flows and no agent", func(w *world) {
			w.run(0, 60, n, "a", 1)
			w.flow(10, "n3", "", "", 1, nil)
		}, nil, "neither telemetry nor a heartbeat, so it is not known whether an agent ran there (n3)", StatusEvaluated},
		{"a node with a job and no agent", func(w *world) {
			w.run(0, 60, n, "a", 1)
			w.job("1", "a", "n3", 10, 20)
		}, nil, "whether an agent ran there (n3)", StatusEvaluated},
		{"a GPU without utilization", func(w *world) {
			w.run(0, 60, n, "a", 1)
			r := w.rec(5, n, telemetry.TypeGPUUsage, telemetry.SourceDCGM)
			r.GPU, r.FBUsedMiB = "3", new(float64)
			w.recs = append(w.recs, r)
			edit(w, func(_ int, h *events.Heartbeat) { h.Sources["dcgm"] = "partial" })
		}, nil, "GPU 3 has records without utilization", StatusEvaluated},
		{"a source turned off within a run", func(w *world) {
			w.run(0, 60, n, "a", 1)
			edit(w, func(tick int, h *events.Heartbeat) {
				if tick > 30 {
					h.Sources["proc"] = "off"
				}
			})
		}, nil, "no agent writes", StatusDegraded},
		{"no sources", func(w *world) {
			w.run(0, 60, n, "a", 1)
			edit(w, func(_ int, h *events.Heartbeat) { h.Sources = nil })
		}, nil, "no agent writes", StatusDegraded},
		{"a new boot id within a run", func(w *world) {
			w.run(0, 60, n, "a", 1)
			edit(w, func(tick int, h *events.Heartbeat) {
				if tick > 30 {
					h.BootID = "boot-2"
				}
			})
		}, nil, "no agent writes", StatusDegraded},
		{"no interval", func(w *world) { w.run(0, 60, n, "a", 1); w.beat(61, n, "a", 62).IntervalSeconds = 0 }, nil, "were not read", StatusDegraded},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := &world{}
			c.build(w)
			rep := Analyze(w.ds(t), DefaultConfig())
			s := status(rep, IDHeartbeat)
			var got []Finding
			for _, f := range rep.Findings {
				if f.ID == IDHeartbeat {
					got = append(got, f)
					if f.Severity != "low" || f.Entities.Node == "" || f.Window.End.Before(f.Window.Start) {
						t.Errorf("finding %+v", f)
					}
				}
			}
			if len(got) != len(c.findings) {
				t.Fatalf("findings %+v status %+v", got, s)
			}
			for i, part := range c.findings {
				if !strings.Contains(reasons(got[i]), part) {
					t.Errorf("reason %q lacks %q", reasons(got[i]), part)
				}
			}
			if said := s.Reason + " " + strings.Join(s.Notes, " "); s.Status != c.status || !strings.Contains(said, c.note) {
				t.Errorf("status %+v, want %s with %q", s, c.status, c.note)
			}
		})
	}
}

// A recording of an older agent holds no heartbeat. That is not judged, is no
// finding, and does not make the report incomplete.
func TestHeartbeatAbsent(t *testing.T) {
	rep := run(t, base().ds(t))
	s := status(rep, IDHeartbeat)
	if s.Status != StatusNotEvaluated || !strings.Contains(s.Reason, "before heartbeats existed") || strings.HasSuffix(s.Reason, "()") ||
		len(rep.Findings) != 0 || rep.Incomplete() {
		t.Errorf("status %+v findings %+v incomplete %v", s, rep.Findings, rep.Incomplete())
	}
	// A heartbeat that can't be read is another matter.
	w := base()
	w.beat(0, "n1", "", 0)
	rep = run(t, w.ds(t))
	if s = status(rep, IDHeartbeat); !rep.Incomplete() || !strings.Contains(s.Reason, "none could be read") {
		t.Errorf("unreadable heartbeat: %+v", s)
	}
}

// When one node sends heartbeats and another does not, that is a gap: the rule
// is degraded, names the node, and the report is incomplete.
func TestHeartbeatMissingOnSomeNodes(t *testing.T) {
	w := &world{}
	w.pod(0, 60, "n1", "t", "a", 1)
	w.pod(0, 60, "n2", "t", "b", 1)
	w.run(0, 60, "n1", "a", 1)
	rep := run(t, w.ds(t))
	s := status(rep, IDHeartbeat)
	if s.Status != StatusDegraded || !strings.Contains(s.Reason, "have no heartbeat while others do (n2)") || !rep.Incomplete() {
		t.Errorf("status %+v incomplete %v", s, rep.Incomplete())
	}
}

// A record copied to another node adds findings. It takes none away about the
// node it was taken from.
func TestHeartbeatCopyRemovesNothing(t *testing.T) {
	build := func(copied bool) Report {
		w := &world{}
		w.run(0, 30, "n1", "a", 1)
		w.run(92, 120, "n1", "a", 93)
		for i := len(w.recs) - 10; i < len(w.recs); i++ {
			w.recs[i].Heartbeat.ConfigHash = "bbbb"
		}
		w.run(0, 120, "n2", "c", 1)
		if copied {
			r := w.recs[0]
			r.Node = "n2"
			w.recs = append(w.recs, r)
		}
		return Analyze(w.ds(t), DefaultConfig())
	}
	of := func(rep Report) []string {
		var out []string
		for _, f := range rep.Findings {
			if f.ID == IDHeartbeat {
				out = append(out, reasons(f))
			}
		}
		return out
	}
	before, after := of(build(false)), of(build(true))
	if len(before) != 2 {
		t.Fatalf("findings %q", before)
	}
	for _, want := range before {
		if !slices.Contains(after, want) {
			t.Errorf("the copy removed %q, left are %q", want, after)
		}
	}
}

// Flows that begin within the limit of the recording are not noted.
func TestHeartbeatFlowsJustBefore(t *testing.T) {
	w := &world{}
	w.run(3, 60, "n1", "a", 1)
	w.flow(0, "n1", "", "", 1, nil)
	s := status(Analyze(w.ds(t), DefaultConfig()), IDHeartbeat)
	if s.Status != StatusEvaluated || strings.Contains(strings.Join(s.Notes, " "), "begin at") {
		t.Errorf("status %+v", s)
	}
}

// A telemetry file that can't be read may hold heartbeats.
func TestHeartbeatUnreadableFile(t *testing.T) {
	w := &world{}
	w.run(0, 60, "n1", "a", 1)
	d := w.ds(t)
	d.problems = map[Layer]string{Scheduler: "telemetry.jsonl: broken"}
	s := status(Analyze(d, DefaultConfig()), IDHeartbeat)
	if s.Status != StatusDegraded || !strings.Contains(s.Reason, "a telemetry file could not be read in full") {
		t.Errorf("status %+v", s)
	}
}

func TestHeartbeatFindingsAreBounded(t *testing.T) {
	w := &world{}
	w.run(0, 100, "n1", "a", 1)
	for i := range w.recs {
		w.recs[i].Heartbeat.ConfigHash = fmt.Sprint(i % 2)
	}
	rep := run(t, w.ds(t))
	s := status(rep, IDHeartbeat)
	if len(rep.Findings) != maxBeatFindings || !strings.Contains(s.Reason, "80 more") {
		t.Errorf("%d findings, %+v", len(rep.Findings), s)
	}
}

func FuzzHeartbeat(f *testing.F) {
	const line = `{"schemaVersion":"1","type":"heartbeat","source":"agent","time":"2026-03-01T12:00:00Z","node":"n","heartbeat":{"seq":1,"intervalSeconds":15,"runId":"a","bootId":"b","configHash":"c","sources":{"proc":"ok"}}}`
	f.Add(line, line)
	f.Add(line, `{"schemaVersion":"1","type":"heartbeat","time":"9999-12-31T23:59:59Z","node":"n","heartbeat":{"seq":18446744073709551615,"runId":"a"}}`)
	f.Add(`{"schemaVersion":"1","type":"heartbeat","time":"0001-01-02T00:00:00Z","node":"n"}`, line)
	f.Fuzz(func(t *testing.T, a, b string) {
		recs, _, err := readTelemetry(strings.NewReader(a+"\n"+b+"\n"+a), 0)
		if err != nil {
			return
		}
		d := NewDataset()
		d.source("t")
		for _, r := range recs {
			d.addRecord(r)
		}
		Analyze(d, DefaultConfig())
	})
}
