// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package scenario

// The inputs of a review: the unedited rdma-benign recording of seed 9001 with
// records added or taken away.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/ocsf"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

func clock(h, m, s int) time.Time { return time.Date(2026, 3, 2, h, m, s, 0, time.UTC) }

func owned(node string, at time.Time, pid int, cgroup, exe, uid, job, id string) events.Event {
	return events.Event{SchemaVersion: "1", Kind: events.KindRDMAResource, Source: "rdma_tool", Time: at, Node: node, PodUID: uid, JobID: job,
		RDMAResource: &events.RDMAResource{Device: "mlx5_0", Port: 1, Type: "qp", ID: id, State: "RTS", PID: &pid, Comm: "x", Cgroup: cgroup, Exe: exe}}
}

func review(t *testing.T, edit func(o *Output)) (correlate.Report, []correlate.Finding, map[string]correlate.RuleStatus) {
	t.Helper()
	o, err := Generate(Options{Name: "rdma-benign", Seed: 9001})
	if err != nil {
		t.Fatal(err)
	}
	edit(&o)
	ds, err := o.Dataset()
	if err != nil {
		t.Fatal(err)
	}
	cfg := correlate.DefaultConfig()
	cfg.PlatformTenants, cfg.SlurmNodes, cfg.HostAllow = o.Labels.PlatformTenants, o.Labels.SlurmNodes, o.Labels.HostAllow
	rep := correlate.Analyze(ds, cfg)
	states := map[string]correlate.RuleStatus{}
	for _, r := range rep.Rules {
		states[r.ID] = r
	}
	var fs []correlate.Finding
	for _, f := range rep.Findings {
		if f.ID >= correlate.IDRDMAOrphan {
			fs = append(fs, f)
		}
	}
	return rep, fs, states
}

// 1: job 4138 ended at 10:02 and 4139 of another tenant holds the node.
func TestRDMAReviewEndedJob(t *testing.T) {
	for _, job := range []string{"", "slurm:999999"} {
		_, fs, _ := review(t, func(o *Output) {
			fields := strings.Split(strings.Split(o.Sacct, "\n")[1], "|")
			id := job
			if id == "" {
				id = "slurm:" + fields[0]
			}
			for h := 11; h <= 13; h++ {
				o.RDMA = append(o.RDMA, owned("slurm-node-0", clock(h, 0, 0), 7777, "slurm", "/usr/bin/x", "", id, "900"))
			}
		})
		if len(fs) != 1 || fs[0].ID != correlate.IDRDMAOrphan || fs[0].Severity != anomaly.Medium {
			t.Errorf("%q: %+v", job, fs)
		}
	}
	// A SLUID cannot be compared with what sacct prints.
	_, fs, states := review(t, func(o *Output) {
		o.RDMA = append(o.RDMA, owned("slurm-node-0", clock(11, 0, 0), 7777, "slurm", "/usr/bin/x", "", "slurm:s0123456789AB", "900"))
	})
	if s := states[correlate.IDRDMAOrphan]; len(fs) != 0 || s.Status != correlate.StatusDegraded || !strings.Contains(s.Reason, "can't be compared") {
		t.Errorf("sluid: %v %s %s", fs, s.Status, s.Reason)
	}
}

// 2: a pod leaves the inventory at 09:00 and its queue pairs stay.
func TestRDMAReviewDeletedPod(t *testing.T) {
	const uid = "uid-tenant-a-train-a"
	_, fs, _ := review(t, func(o *Output) {
		o.Telemetry = slices.DeleteFunc(o.Telemetry, func(r telemetry.Record) bool {
			return r.Namespace == "tenant-a" && r.Pod == "train-a" && !r.Time.Before(clock(9, 0, 0))
		})
		o.RDMA = slices.DeleteFunc(o.RDMA, func(e events.Event) bool { return e.PodUID == uid && !e.Time.Before(clock(9, 0, 0)) })
		for h := 11; h <= 16; h++ {
			o.RDMA = append(o.RDMA, owned("gpu-node-0", clock(h, 0, 0), 7777, "kubepods", "/usr/bin/x", uid, "", "900"))
		}
	})
	if len(fs) != 1 || fs[0].Severity != anomaly.Medium || fs[0].Entities.PodUID != uid {
		t.Errorf("%+v", fs)
	}
}

// 3: the RDMA records stop after 40 minutes of 12 hours.
func TestRDMAReviewRecordsStopEarly(t *testing.T) {
	_, _, states := review(t, func(o *Output) {
		o.RDMA = slices.DeleteFunc(o.RDMA, func(e events.Event) bool { return !e.Time.Before(clock(6, 50, 0)) })
	})
	for _, id := range []string{correlate.IDRDMAOrphan, correlate.IDRDMAErrors, correlate.IDRDMALink} {
		if s := states[id]; s.Status != correlate.StatusDegraded || !strings.Contains(s.Reason, "gpu-node-0 from 2026-03-02T06:4") {
			t.Errorf("%s: %s %s", id, s.Status, s.Reason)
		}
	}
}

// 5a: connection IDs only, no list of queue pairs.
func TestRDMAReviewNoQPList(t *testing.T) {
	_, _, states := review(t, func(o *Output) {
		for _, e := range o.RDMA {
			if e.RDMAResource != nil {
				e.RDMAResource.Type = "cm_id"
			}
			if e.Heartbeat != nil {
				e.Heartbeat.Sources["rdma_qp"] = "off"
			}
		}
	})
	if s := states[correlate.IDRDMAOrphan]; s.Status != correlate.StatusDegraded || !strings.Contains(s.Reason, "no list of RDMA queue pairs") {
		t.Errorf("%s %s", s.Status, s.Reason)
	}
}

// 5b: a counter at 5000 until 12:00 and 0 after it.
func TestRDMAReviewClearedCounter(t *testing.T) {
	_, _, states := review(t, func(o *Output) {
		for _, e := range o.RDMA {
			if c := e.RDMACounter; c != nil && c.Name == "resp_remote_access_errors" && e.Node == "gpu-node-0" {
				c.Value = 0
				if e.Time.Before(clock(12, 0, 0)) {
					c.Value = 5000
				}
			}
		}
	})
	if s := states[correlate.IDRDMAErrors]; s.Status != correlate.StatusDegraded || !strings.Contains(s.Reason, "went back on 1 node(s) (gpu-node-0)") {
		t.Errorf("%s %s", s.Status, s.Reason)
	}
}

// 6: the two files of one collection, saved a second apart.
func TestRDMAReviewOneCollection(t *testing.T) {
	_, fs, _ := review(t, func(o *Output) {
		for s := range 2 {
			o.RDMA = append(o.RDMA, owned("gpu-node-0", clock(12, 0, s), 4242, "host", "/usr/bin/y", "", "", fmt.Sprint(900+s)))
		}
	})
	if len(fs) != 1 || fs[0].Severity != anomaly.Low || !strings.Contains(fmt.Sprint(fs[0].Evidence), "seen in 1 snapshot(s)") {
		t.Errorf("%+v", fs)
	}
}

// 7: two unlisted pods must not share an identity.
func TestRDMAReviewPodIdentity(t *testing.T) {
	uids := map[string]bool{}
	for g := 1; g <= 2; g++ {
		rep, _, _ := review(t, func(o *Output) {
			for h := 11; h <= 12; h++ {
				for i := range 2 {
					o.RDMA = append(o.RDMA, owned("gpu-node-0", clock(h, 0, 0), 100*g+i, "kubepods", "/usr/bin/python3.11",
						fmt.Sprintf("uid-ghost-%d", g), "", fmt.Sprint(900+i)))
				}
			}
		})
		data, err := ocsf.Correlate(rep, ocsf.Run{Version: "1", At: clock(20, 0, 0)})
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
			var e struct {
				Info struct {
					UID      string `json:"uid"`
					Analytic struct {
						UID string `json:"uid"`
					} `json:"analytic"`
				} `json:"finding_info"`
			}
			if err := json.Unmarshal(line, &e); err != nil {
				t.Fatal(err)
			}
			if e.Info.Analytic.UID == correlate.IDRDMAOrphan {
				uids[e.Info.UID] = true
			}
		}
	}
	if len(uids) != 2 {
		t.Errorf("identities: %v", uids)
	}
}

// 8: the allowed path, but not checked to be the program that runs.
func TestRDMAReviewSpoofedAllowedPath(t *testing.T) {
	_, fs, _ := review(t, func(o *Output) {
		for h := 11; h <= 12; h++ {
			o.RDMA = append(o.RDMA, owned("gpu-node-0", clock(h, 0, 0), 7777, "host", "/usr/sbin/opensm", "", "", "900"))
		}
	})
	if len(fs) != 1 || fs[0].Severity != anomaly.Medium {
		t.Errorf("%+v", fs)
	}
}

// C: lists an hour and three seconds apart are hourly collection, not a gap.
func TestRDMAReviewHourlyLists(t *testing.T) {
	_, _, states := review(t, func(o *Output) {
		var kept []events.Event
		last := map[string]time.Time{}
		for _, e := range o.RDMA {
			if e.RDMAResource == nil && e.Heartbeat == nil {
				kept = append(kept, e)
			}
		}
		for _, e := range o.RDMA {
			if h := e.Heartbeat; h != nil && e.Time.Sub(last[e.Node]) >= time.Hour {
				last[e.Node] = e.Time
			}
		}
		for node := range last {
			for at := clock(6, 0, 0); !at.After(clock(18, 5, 0)); at = at.Add(time.Hour + 3*time.Second) {
				kept = append(kept, events.Event{SchemaVersion: "1", Kind: events.KindHeartbeat, Source: "agent", Time: at, Node: node,
					Heartbeat: &events.Heartbeat{Sources: map[string]string{"rdma_qp": "ok"}}})
			}
		}
		o.RDMA = kept
	})
	if s := states[correlate.IDRDMAOrphan]; s.Status != correlate.StatusEvaluated {
		t.Errorf("%s: %s", s.Status, s.Reason)
	}
}

// Lists a few minutes off an hourly or two-hourly run are not a gap.
func TestRDMAReviewUsualDistance(t *testing.T) {
	for _, every := range []time.Duration{time.Hour + 4*time.Minute, 2*time.Hour + 5*time.Minute} {
		_, _, states := review(t, func(o *Output) {
			nodes := map[string]bool{}
			o.RDMA = slices.DeleteFunc(o.RDMA, func(e events.Event) bool {
				nodes[e.Node] = true
				return e.RDMAResource != nil || e.Heartbeat != nil
			})
			for node := range nodes {
				at := clock(6, 0, 0)
				for i := 0; !at.After(clock(18, 0, 0).Add(every)); i++ {
					o.RDMA = append(o.RDMA, events.Event{SchemaVersion: "1", Kind: events.KindHeartbeat, Source: "agent", Time: at, Node: node,
						Heartbeat: &events.Heartbeat{Sources: map[string]string{"rdma_qp": "ok"}}})
					at = at.Add(every - time.Duration(i%2)*4*time.Minute)
				}
			}
		})
		if s := states[correlate.IDRDMAOrphan]; s.Status != correlate.StatusEvaluated {
			t.Errorf("%v: %s: %s", every, s.Status, s.Reason)
		}
	}
}

// A running program renamed between snapshots is still one owner.
func TestRDMAReviewRenamedProgram(t *testing.T) {
	_, fs, _ := review(t, func(o *Output) {
		for i := range 9 {
			o.RDMA = append(o.RDMA, owned("gpu-node-0", clock(8+i, 0, 0), 7777, "host", fmt.Sprintf("/tmp/a%d", 8+i), "", "", "900"))
		}
		for i := range 3 {
			o.RDMA = append(o.RDMA, owned("slurm-node-0", clock(11+i, 0, 0), 8888, "slurm", fmt.Sprintf("/tmp/b%d", i), "", "slurm:4138", "901"))
		}
	})
	if len(fs) != 2 {
		t.Fatalf("%+v", fs)
	}
	for _, f := range fs {
		if f.Severity != anomaly.Medium {
			t.Errorf("%s: %s %v", f.Entities.Node, f.Severity, f.Notes)
		}
	}
}

// The reason names the node where an owner is hidden.
func TestRDMAReviewHiddenOwnerNode(t *testing.T) {
	_, _, states := review(t, func(o *Output) {
		e := owned("gpu-node-1", clock(11, 0, 0), 7777, "", "", "", "", "900")
		e.RDMAResource.PID = nil
		o.RDMA = append(o.RDMA, e)
	})
	if s := states[correlate.IDRDMAOrphan]; !strings.Contains(s.Reason, "not judged, on gpu-node-1") {
		t.Errorf("%s: %s", s.Status, s.Reason)
	}
}

// A process of which it is not known whether it is a pod's or the host's gets
// a low finding that names no owner, and the rule is degraded.
func TestRDMAReviewUnjudgedCgroup(t *testing.T) {
	_, fs, states := review(t, func(o *Output) {
		for h := 11; h <= 13; h++ {
			o.RDMA = append(o.RDMA, owned("gpu-node-0", clock(h, 0, 0), 7777, "unjudged", "/tmp/x", "", "", "900"))
		}
	})
	s := states[correlate.IDRDMAOrphan]
	if s.Status != correlate.StatusDegraded || !strings.Contains(s.Reason, "to a pod or to the host, on gpu-node-0") {
		t.Errorf("%s: %s", s.Status, s.Reason)
	}
	if len(fs) != 1 || fs[0].Severity != anomaly.Low || fs[0].Entities.Job != "" || fs[0].Entities.Namespace != "" ||
		!strings.Contains(fmt.Sprint(fs[0].Evidence), "not known whether it belongs to a pod or to the host") {
		t.Errorf("%+v", fs)
	}
}

// An orphan that takes such a name halfway keeps its finding, with the same
// entities and so the same fingerprint.
func TestRDMAReviewOrphanTakesAName(t *testing.T) {
	run := func(last string) []correlate.Finding {
		_, fs, _ := review(t, func(o *Output) {
			for h := 11; h <= 14; h++ {
				cgroup := "host"
				if h >= 13 {
					cgroup = last
				}
				o.RDMA = append(o.RDMA, owned("gpu-node-0", clock(h, 0, 0), 7777, cgroup, "/tmp/x", "", "", "900"))
			}
		})
		return fs
	}
	plain, named := run("host"), run("unjudged")
	if len(plain) != 1 || len(named) != 1 || named[0].Severity != anomaly.Medium || fmt.Sprint(plain[0].Entities.Node, plain[0].Entities.Process, *plain[0].Entities.PID) != fmt.Sprint(named[0].Entities.Node, named[0].Entities.Process, *named[0].Entities.PID) {
		t.Errorf("%+v\n%+v", plain, named)
	}
	// Also when it was seen outside only once before.
	_, fs, _ := review(t, func(o *Output) {
		o.RDMA = append(o.RDMA, owned("gpu-node-0", clock(11, 0, 0), 7777, "host", "/tmp/x", "", "", "900"),
			owned("gpu-node-0", clock(12, 0, 0), 7777, "unjudged", "/tmp/x", "", "", "900"))
	})
	if len(fs) != 1 || fs[0].Severity != anomaly.Medium {
		t.Errorf("%+v", fs)
	}
}
