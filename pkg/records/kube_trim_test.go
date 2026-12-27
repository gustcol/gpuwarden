// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package records

import (
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"testing"
)

const trimList = `{"kind":"List","items":[
 {"kind":"Pod","apiVersion":"v1","metadata":{"uid":"u1","name":"train-abc","generateName":"train-","namespace":"team-a","creationTimestamp":"2026-03-02T06:00:00Z",
   "annotations":{"note":"SECRET1"},"labels":{"l":"SECRET2"},"managedFields":[{"manager":"SECRET3"}],
   "ownerReferences":[{"apiVersion":"batch/v1","kind":"Job","uid":"j1","controller":true,"name":"SECRET4"}]},
  "spec":{"nodeName":"node-1","volumes":[{"name":"SECRET5"}],"hostname":"SECRET6",
   "containers":[{"name":"c","image":"SECRET7","command":["SECRET8"],"args":["SECRET9"],"env":[{"name":"TOKEN","value":"SECRET10"}],
     "resources":{"limits":{"nvidia.com/gpu":"2"},"requests":{"nvidia.com/gpu":"2","cpu":"1"},"claims":[{"name":"SECRET11"}]}}],
   "initContainers":[{"restartPolicy":"Always","env":[{"value":"SECRET12"}],"resources":{"limits":{"nvidia.com/gpu":1}}}]},
  "status":{"phase":"Succeeded","startTime":"2026-03-02T06:00:05Z","message":"SECRET13",
   "containerStatuses":[{"name":"SECRET14","state":{"terminated":{"finishedAt":"2026-03-02T07:00:00Z","message":"SECRET15"}}}]}},
 {"kind":"Job","apiVersion":"batch/v1","metadata":{"uid":"j1","name":"train","namespace":"team-a","creationTimestamp":"2026-03-02T06:00:00Z"},
  "spec":{"parallelism":2,"template":{"metadata":{"annotations":{"a":"SECRET16"}},"spec":{"containers":[{"env":[{"value":"SECRET17"}],"resources":{"limits":{"nvidia.com/gpu":"4"}}}]}}},
  "status":{"active":1,"conditions":[{"type":"Failed","status":"True","lastTransitionTime":"2026-03-02T08:00:00Z","message":"SECRET18"}]}},
 {"kind":"Pod","apiVersion":"v1","metadata":{"uid":"u2","name":"dra","namespace":"team-b","creationTimestamp":"2026-03-02T06:00:00Z"},
  "spec":{"resourceClaims":[{"name":"SECRET19"}],"containers":[{}]},"status":{"phase":"Pending"}}
]}`

// The trimmed object gives the same events and holds nothing else.
func TestTrimKubeObject(t *testing.T) {
	var list struct{ Items []map[string]any }
	if err := json.Unmarshal([]byte(trimList), &list); err != nil {
		t.Fatal(err)
	}
	var items []any
	for _, o := range list.Items {
		items = append(items, TrimKubeObject(o))
	}
	trimmed, err := json.Marshal(map[string]any{"kind": "List", "items": items})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(trimmed), "SECRET") {
		t.Fatal(string(trimmed))
	}
	want, wantStats, err := Kube([]io.Reader{strings.NewReader(trimList)}, nil)
	if err != nil || len(want) != 3 {
		t.Fatal(len(want), err)
	}
	got, gotStats, err := Kube([]io.Reader{strings.NewReader(string(trimmed))}, nil)
	if err != nil || !reflect.DeepEqual(got, want) || !reflect.DeepEqual(gotStats, wantStats) {
		t.Fatalf("%v\n%+v %+v\n%+v %+v", err, got, gotStats, want, wantStats)
	}
}

func FuzzTrimKubeObject(f *testing.F) {
	f.Add(`{"kind":"Pod","spec":{"containers":[{"env":[1]},2],"initContainers":{}},"status":{"containerStatuses":[null]}}`)
	f.Add(`{"metadata":{"ownerReferences":"x","name":{"a":{"b":1}}},"spec":{"template":[]}}`)
	f.Fuzz(func(t *testing.T, s string) {
		var o map[string]any
		if json.Unmarshal([]byte(s), &o) != nil {
			return
		}
		if _, err := json.Marshal(TrimKubeObject(o)); err != nil {
			t.Fatal(err)
		}
	})
}

// A DRA claim is a property of the pod, not something missing from the input.
func TestKubeClaimsAreNotIncomplete(t *testing.T) {
	evs, st, err := Kube([]io.Reader{strings.NewReader(`{"kind":"List","items":[
 {"kind":"Pod","metadata":{"uid":"u","name":"p","namespace":"n","creationTimestamp":"2026-03-02T06:00:00Z"},"spec":{"resourceClaims":[{}],"containers":[{}]}},
 {"kind":"Job","metadata":{"uid":"j","name":"j","namespace":"n","creationTimestamp":"2026-03-02T06:00:00Z"},"spec":{"template":{"spec":{"resourceClaims":[{}],"containers":[{}]}}}}]}`)}, nil)
	if err != nil || len(evs) != 2 || evs[0].Job.GPUs != -1 || evs[1].Job.GPUs != -1 || st.Incomplete() {
		t.Fatalf("%v %+v %+v", err, evs, st)
	}
	_, st, err = Kube([]io.Reader{strings.NewReader(`{"kind":"List","items":[
 {"kind":"Pod","metadata":{"uid":"u","name":"p","namespace":"n","creationTimestamp":"2026-03-02T06:00:00Z"},"spec":{"containers":[{"resources":{"limits":{"nvidia.com/gpu":"lots"}}}]}}]}`)}, nil)
	if err != nil || !st.Incomplete() {
		t.Fatalf("a quantity that cannot be read: %v %+v", err, st)
	}
	_, st, err = Kube([]io.Reader{strings.NewReader(`{"kind":"List","items":[
 {"kind":"Pod","metadata":{"uid":"u","name":"p","namespace":"n","creationTimestamp":"2026-03-02T06:00:00Z"},"spec":{"resourceClaims":[{}],"containers":[{"resources":{"limits":{"nvidia.com/gpu":"lots"}}}]}}]}`)}, nil)
	if err != nil || !st.Incomplete() {
		t.Fatalf("a claim does not excuse a quantity that cannot be read: %v %+v", err, st)
	}
}
