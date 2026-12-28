// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package records

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
)

// The JSON export of Tetragon holds one GetEventsResponse per line, with the
// field names of the protobuf definitions:
// https://github.com/cilium/tetragon/blob/v1.8.0/api/v1/tetragon/events.proto
// https://github.com/cilium/tetragon/blob/v1.8.0/api/v1/tetragon/tetragon.proto
// https://tetragon.io/docs/concepts/events/
// The flags of a process:
// https://github.com/cilium/tetragon/blob/v1.8.0/pkg/reader/exec/exec.go
//
// The arguments, working directory and environment of a process have no field
// here, so they are never decoded.
type tetragonProcess struct {
	ExecID string     `json:"exec_id"`
	PID    *int64     `json:"pid"`
	UID    *int64     `json:"uid"`
	Binary string     `json:"binary"`
	Flags  string     `json:"flags"`
	Start  *time.Time `json:"start_time"`
	Docker string     `json:"docker"`
	Pod    *struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
		UID       string `json:"uid"`
	} `json:"pod"`
}

type tetragonEvent struct {
	Process *tetragonProcess `json:"process"`
	Parent  *tetragonProcess `json:"parent"`
}

const maxPID = 1<<31 - 1

// Other events of Tetragon, which hold no process start or exit.
var tetragonOther = []string{"process_kprobe", "process_tracepoint", "process_loader", "process_uprobe",
	"process_lsm", "process_usdt", "test"}

// Tetragon reads saved exports of Tetragon and returns one proc event for
// every process that a process_exec or process_exit event names, with its end
// where the exit is there too.
func Tetragon(logs []io.Reader) ([]events.Event, Stats, error) {
	var st Stats
	var out []events.Event
	type seenAt struct {
		i    int
		exec bool // written from a process_exec
	}
	at := map[[2]string]seenAt{} // node and exec_id
	disputed := map[int]bool{}   // processes that two lines describe differently
	dup := repeats{}
	cluster := ""
	for _, r := range logs {
		err := eachJSONLine(r, &st, func(_ int, line []byte) error {
			if len(bytes.TrimSpace(line)) == 0 {
				return nil
			}
			var keys map[string]json.RawMessage
			if json.Unmarshal(line, &keys) != nil {
				st.notJudged("Tetragon " + reasonBadLine)
				return nil
			}
			var head struct {
				Node    string     `json:"node_name"`
				Cluster string     `json:"cluster_name"`
				Time    *time.Time `json:"time"`
			}
			if json.Unmarshal(line, &head) != nil {
				st.notJudged("Tetragon " + reasonBadLine)
				return nil
			}
			if head.Cluster != "" {
				if cluster != "" && head.Cluster != cluster {
					return errors.New("the input holds events of more than one cluster; convert them one at a time")
				}
				cluster = strings.Clone(head.Cluster)
			}
			exit := false
			raw, ok := keys["process_exec"]
			if !ok {
				raw, ok = keys["process_exit"]
				exit = ok
			}
			if !ok {
				switch {
				case keys["rate_limit_info"] != nil:
					st.notJudged("Tetragon reports events that it dropped at its rate limit")
				case keys["process_throttle"] != nil:
					st.notJudged("Tetragon reports that it throttled the events of a cgroup")
				case slices.ContainsFunc(tetragonOther, func(k string) bool { return keys[k] != nil }):
					st.note("events that are no process start or exit were not read")
				default:
					st.notJudged("lines that are not a Tetragon event")
				}
				return nil
			}
			if dup.seen(line, &st) {
				return nil
			}
			var e tetragonEvent
			if json.Unmarshal(raw, &e) != nil || e.Process == nil {
				st.notJudged("Tetragon " + reasonBadLine)
				return nil
			}
			p := e.Process
			if p.PID == nil || *p.PID <= 0 || *p.PID > maxPID || p.Start == nil || head.Node == "" || len(head.Node) > 253 {
				st.notJudged("process events without a usable PID, start time or node name")
				return nil
			}
			proc := &events.Proc{PID: int(*p.PID)}
			if p.UID != nil && *p.UID >= 0 && *p.UID <= 1<<32-1 {
				uid := int(*p.UID)
				proc.UID = &uid
			}
			flags := strings.Fields(p.Flags)
			if p.Binary == "" || slices.ContainsFunc(flags, func(f string) bool { return f == "miss" || f == "errorFilename" || f == "unknown" }) {
				st.notJudged("processes whose program path Tetragon did not get")
			}
			proc.Binary = text(clip(p.Binary))
			if q := e.Parent; q != nil {
				if q.PID != nil && *q.PID > 0 && *q.PID <= maxPID {
					proc.PPID = int(*q.PID)
				}
				proc.ParentBinary = text(clip(q.Binary))
			}
			ev := events.Event{Kind: events.KindProc, Source: "tetragon", Node: text(head.Node), Proc: proc}
			switch {
			case p.Pod != nil && p.Pod.Name != "" && p.Pod.Namespace != "":
				proc.Cgroup = "kubepods"
				ev.Namespace, ev.Pod, ev.PodUID = text(clip(p.Pod.Namespace)), text(clip(p.Pod.Name)), text(clip(p.Pod.UID))
			case p.Docker != "" || p.Pod != nil:
				st.notJudged("processes of a container whose pod Tetragon did not name")
			default:
				proc.Cgroup = "host"
			}
			ev.Time = p.Start.UTC()
			if exit && head.Time != nil {
				if end := head.Time.UTC(); end.Before(ev.Time) {
					st.notJudged("process exits dated before the start")
				} else {
					proc.End = &end
				}
			}
			id := [2]string{head.Node, p.ExecID}
			if was, seen := at[id]; seen && p.ExecID != "" {
				if disputed[was.i] {
					return nil
				}
				old := &out[was.i]
				// Tetragon gives every start its own exec_id.
				if old.Proc.PID != proc.PID || old.Proc.Binary != proc.Binary || !sameUID(old.Proc.UID, proc.UID) ||
					!old.Time.Equal(ev.Time) || old.Pod != ev.Pod || old.Namespace != ev.Namespace || old.PodUID != ev.PodUID {
					// Neither line wins: one of them is wrong.
					st.notJudged("processes that two events give different identities")
					disputed[was.i] = true
					return nil
				}
				if old.Proc.End != nil && proc.End != nil && !old.Proc.End.Equal(*proc.End) {
					st.notJudged("processes with two different exits")
					disputed[was.i] = true
					return nil
				}
				if old.Proc.End == nil {
					old.Proc.End = proc.End
				}
				// The exec says more than an exit that came before it.
				if !exit && !was.exec {
					end := old.Proc.End
					*old = ev
					old.Proc.End = end
					at[id] = seenAt{was.i, true}
				}
				return nil
			}
			var err error
			n := len(out)
			if out, err = add(out, ev, &st); err == nil && len(out) > n && p.ExecID != "" {
				at[[2]string{strings.Clone(id[0]), strings.Clone(id[1])}] = seenAt{n, !exit}
			}
			return err
		})
		if err != nil {
			return nil, st, err
		}
	}
	if len(disputed) > 0 {
		kept := out[:0]
		for i, e := range out {
			if !disputed[i] {
				kept = append(kept, e)
			}
		}
		out = kept
	}
	return out, st, nil
}

func sameUID(a, b *int) bool {
	return a == b || a != nil && b != nil && *a == *b
}

// clip bounds a value that is kept.
func clip(s string) string {
	if len(s) > maxNameBytes {
		return strings.ToValidUTF8(s[:maxNameBytes], "") + "..."
	}
	return s
}
