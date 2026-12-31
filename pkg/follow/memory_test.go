// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package follow_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/follow"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// A record is large, and a buffer that grows is held twice while it does. So
// the buffer of the window is either small or has all its room, whether it got
// there at the start or while records arrived.
func TestRoomTakenInOneStep(t *testing.T) {
	opt := options()
	opt.MaxRecords = 80000
	check := func(name string, f *follow.Follower) {
		t.Helper()
		if has, most := follow.Room(f); has > most/8 && has != most {
			t.Errorf("%s: room for %d records, which grows to %d later", name, has, most)
		}
	}
	// The files at the start hold about half of a window.
	f := follow.New(opt, []string{"a"})
	f.Reserve(50000)
	check("reserved", f)
	if has, most := follow.Room(f); has != most {
		t.Errorf("reserved: room for %d of %d", has, most)
	}
	// They hold little, and the window fills later.
	f = resumed(t, opt)
	f.Reserve(100)
	for n := range 60 {
		f.Feed(0, []byte(round(n, "n1", "train")+procs(n, "many", 500, false)), at(n))
		check(fmt.Sprintf("round %d", n), f)
	}
	if has, most := follow.Room(f); has != most {
		t.Errorf("filled: room for %d of %d", has, most)
	}
}

// What is kept for folding does not grow with the number of different
// processes.
func TestFoldingIsBounded(t *testing.T) {
	opt := options()
	opt.MaxRecords = 4000
	f := follow.New(opt, []string{"a"})
	for p := range 5000 {
		follow.Folded(f, &correlate.TRec{Record: telemetry.Record{Type: telemetry.TypeGPUProcess, Time: at(1), Node: "n1", Exe: fmt.Sprintf("/opt/x%d", p)}})
	}
	if n := follow.Alike(f); n > opt.MaxRecords/4 {
		t.Errorf("%d kinds are kept, the bound is %d", n, opt.MaxRecords/4)
	}
}

// Long lists count against the limit, as long names do: a tenant chooses how
// many devices a process has open.
func TestLongListsCount(t *testing.T) {
	held := func(devices int) int {
		opt := options()
		opt.MaxRecords = 2000
		f := resumed(t, opt)
		var list []string
		for d := range devices {
			list = append(list, fmt.Sprintf(`"/dev/nvidia%d"`, d))
		}
		var res follow.Result
		for n := range 40 {
			s := round(n, "n1", "train")
			for p := range 20 {
				s += fmt.Sprintf(`{"schemaVersion":"1","type":"gpu_process","source":"proc","time":"%s","node":"n1","namespace":"team-c","pod":"p","pid":%d,"exe":"/opt/x%d","devices":[%s]}`+"\n",
					at(n).Format(time.RFC3339), p+1, p, strings.Join(list, ","))
			}
			f.Feed(0, []byte(s), at(n))
			res = f.Tick(at(n))
		}
		return len(res.Dataset.Telemetry)
	}
	short, long := held(1), held(200)
	if long*2 > short {
		t.Errorf("%d records with long lists, %d with short ones", long, short)
	}
}

// The records of every type are in one buffer, and the parts of a Dataset are
// stretches of it, each in the order its records arrived.
func TestPartsKeepTheirOrder(t *testing.T) {
	f := resumed(t, options())
	var res follow.Result
	for n := range 60 {
		f.Feed(0, []byte(beat(n)+round(n, "n1", "train", "web")+
			fmt.Sprintf(`{"schemaVersion":"1","type":"heartbeat","source":"agent","time":"%s","node":"n1"}`+"\n", at(n).Format(time.RFC3339))), at(n))
		res = f.Tick(at(n))
	}
	ds := res.Dataset
	// The newest rounds wait: the lateness is a minute.
	judged := len(ds.Beats)
	if judged < 50 || len(ds.States) != judged || len(ds.Telemetry) != 6*judged {
		t.Fatalf("%d heartbeats, %d states, %d others", judged, len(ds.States), len(ds.Telemetry))
	}
	for name, c := range map[string]struct {
		recs []correlate.TRec
		typ  string
	}{"states": {ds.States, telemetry.TypeSourceState}, "heartbeats": {ds.Beats, telemetry.TypeHeartbeat}, "telemetry": {ds.Telemetry, ""}} {
		for i, r := range c.recs {
			if c.typ != "" && r.Type != c.typ || c.typ == "" && (r.Type == telemetry.TypeSourceState || r.Type == telemetry.TypeHeartbeat) {
				t.Fatalf("%s: a %s record", name, r.Type)
			}
			if i > 0 && (r.Time.Before(c.recs[i-1].Time) || r.Ref.Line <= c.recs[i-1].Ref.Line) {
				t.Fatalf("%s: record %d is out of order", name, i)
			}
		}
	}
}

// Names that are new in every round count against the limit, also short ones:
// no record shares them, so each takes its own memory.
func TestNewNamesCount(t *testing.T) {
	held := func(fresh bool) int {
		opt := options()
		opt.MaxRecords = 1000
		f := resumed(t, opt)
		var res follow.Result
		for n := range 40 {
			s := round(n, "n1", "train")
			for p := range 20 {
				name := 0
				if fresh {
					name = n
				}
				s += fmt.Sprintf(`{"schemaVersion":"1","type":"gpu_process","source":"proc","time":"%s","node":"n1","namespace":"team-c","pod":"p","pid":%d,"exe":"/opt/%s/%d-%d"}`+"\n",
					at(n).Format(time.RFC3339), p+1, strings.Repeat("x", 200), name, p)
			}
			f.Feed(0, []byte(s), at(n))
			res = f.Tick(at(n))
		}
		return len(res.Dataset.Telemetry)
	}
	same, changing := held(false), held(true)
	if changing*10 > same*9 {
		t.Errorf("%d records with new names, %d with the same ones", changing, same)
	}
}

// That processes of a pod could not be read is kept once in a while, and that
// those of the node could not is kept for every round. The report says the
// same about the pods as one over all records.
func TestUnreadPodsDoNotFillTheWindow(t *testing.T) {
	f := resumed(t, options())
	var res follow.Result
	for n := range 100 {
		ts := at(n).Format(time.RFC3339)
		s := round(n, "n1", "train") + fmt.Sprintf(`{"schemaVersion":"1","type":"source_state","source":"proc","time":"%s","node":"n1","state":"partial","unreadableProcesses":60}`+"\n", ts)
		for p := range 30 {
			s += fmt.Sprintf(`{"schemaVersion":"1","type":"source_state","source":"proc","time":"%s","node":"n1","state":"partial","unreadableProcesses":2,"podUid":"u%d","namespace":"team-c","pod":"p%d"}`+"\n", ts, p, p)
		}
		f.Feed(0, []byte(s), at(n))
		res = f.Tick(at(n))
	}
	ofPods, ofNode := 0, 0
	for _, r := range res.Dataset.States {
		switch {
		case r.PodUID != "":
			ofPods++
		case r.State != telemetry.StateOK:
			ofNode++
		}
	}
	// 25 minutes are judged, less the lateness.
	if ofNode < 90 || ofPods > 30*5 || ofPods < 30*4 {
		t.Errorf("%d records of the node, %d of its pods", ofNode, ofPods)
	}
	for _, l := range res.Report.Layers {
		if l.Layer == correlate.Host && len(l.UnreadPods) != 30 {
			t.Errorf("unread pods %d", len(l.UnreadPods))
		}
	}
}

// Without the record of the whole node for the same round, those of its pods
// are all that says when it was, and each one is kept.
func TestPodStatesAloneAreKept(t *testing.T) {
	f := resumed(t, options())
	var res follow.Result
	for n := range 60 {
		f.Feed(0, []byte(round(n, "n1", "train")+fmt.Sprintf(`{"schemaVersion":"1","type":"source_state","source":"proc","time":"%s","node":"n1","state":"partial","unreadableProcesses":2,"podUid":"u9","namespace":"team-c","pod":"p"}`+"\n",
			at(n).Format(time.RFC3339))), at(n))
		res = f.Tick(at(n))
	}
	ofPod := 0
	for _, r := range res.Dataset.States {
		if r.PodUID == "u9" {
			ofPod++
		}
	}
	if ofPod < 50 {
		t.Errorf("%d records of the pod", ofPod)
	}
}
