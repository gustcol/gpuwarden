// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Only what is counted stays in memory: what is dropped from a pod is freed.
func TestDroppedPartsOfPodsAreNotKept(t *testing.T) {
	var names []string
	for i := range 20_000 {
		names = append(names, fmt.Sprintf(`"example.com/r%d":"0"`, i))
	}
	containers := `{"resources":{"limits":{` + strings.Join(names, ",") + `,"nvidia.com/gpu":"1"}}}` + strings.Repeat(`,{"name":"c"}`, 20_000)
	statuses := `{"state":{"running":{}}}` + strings.Repeat(`,{}`, 20_000)
	var pods []string
	for i := range 20 {
		pods = append(pods, fmt.Sprintf(`{"metadata":{"uid":"u%d","name":"p%d","namespace":"t"},"spec":{"nodeName":"n1","containers":[%s]},"status":{"containerStatuses":[%s]}}`, i, i, containers, statuses))
	}
	k := fakeClaims(t, pods, largeClaim)
	before := heap()
	pl, err := k.pods(context.Background())
	kept := heap() - before
	if err != nil || len(pl.Items) != 20 {
		t.Fatal(err)
	}
	if kept > 1<<20 {
		t.Errorf("%d bytes of heap kept for %d small pods", kept, len(pl.Items))
	}
	runtime.KeepAlive(pl)
}

// A request that hangs is ended when the time of the round is up, whether it is
// for the node or the pods, and the next round opens a new one.
func TestHangingAPIServerDoesNotHoldTheAgent(t *testing.T) {
	for _, what := range []string{"/api/v1/nodes/n1", "/api/v1/pods"} {
		var hang atomic.Bool
		stop := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hang.Load() && r.URL.Path == what {
				// A byte at a time, and never the end.
				for {
					_, _ = fmt.Fprint(w, " ")
					w.(http.Flusher).Flush()
					select {
					case <-stop:
						return
					case <-r.Context().Done():
						return
					case <-time.After(10 * time.Millisecond):
					}
				}
			}
			switch r.URL.Path {
			case "/api/v1/pods":
				fmt.Fprintf(w, `{"items":[%s]}`, claimPod("t", "p"))
			case "/api/v1/nodes/n1":
				fmt.Fprint(w, `{"status":{"allocatable":{"nvidia.com/gpu":"1"}}}`)
			default:
				http.NotFound(w, r)
			}
		}))
		k := &KubePods{Node: "n1", Base: srv.URL, Client: srv.Client(), apiTime: 300 * time.Millisecond}
		a := NewAgent(Config{Node: "n1", Pods: k})
		hang.Store(true)
		done := make(chan []Record)
		go func() {
			recs, _ := a.Collect(context.Background())
			done <- recs
		}()
		select {
		case recs := <-done:
			// The node only says which names it offers; the pods are the inventory.
			if what == "/api/v1/pods" && (len(recs) != 1 || recs[0].State != StateError) {
				t.Errorf("%s hangs: %+v", what, recs)
			}
			if what != "/api/v1/pods" && k.NodeNotice() == "" {
				t.Errorf("%s hangs: no notice", what)
			}
		case <-time.After(20 * time.Second):
			close(stop)
			t.Fatalf("%s hangs: the round did not end", what)
		}
		hang.Store(false)
		pods, err := k.Pods(context.Background())
		if err != nil || len(pods) != 1 || k.NodeNotice() != "" {
			t.Errorf("after %s hung: %+v, %v, %q", what, pods, err, k.NodeNotice())
		}
		close(stop)
		srv.Close()
	}
}

// A pod list cut off by the time limit does not make claims of the pods that
// were not reached count as removed.
func TestCutOffPodListLosesNoClaim(t *testing.T) {
	var hang atomic.Bool
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch resourcePath(r.URL.Path) {
		case "/api/v1/pods":
			if r.URL.Query().Get("continue") == "" {
				fmt.Fprintf(w, `{"metadata":{"continue":"2"},"items":[%s]}`, claimPod("t", "first"))
				return
			}
			if hang.Load() {
				select {
				case <-stop:
				case <-r.Context().Done():
				}
				return
			}
			fmt.Fprintf(w, `{"items":[%s]}`, claimPod("t", "second", "c"))
		case "/apis/resource.k8s.io/v1/resourceclaims":
			// The claim is gone, which makes it lost after two rounds.
			fmt.Fprint(w, `{"items":[]}`)
		case "/apis/resource.k8s.io/v1/deviceclasses":
			fmt.Fprint(w, `{"items":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	defer close(stop)
	k := &KubePods{Node: "n1", Base: srv.URL, Client: srv.Client(), apiTime: 300 * time.Millisecond}
	for round, tc := range []struct {
		hang bool
		pods int
		lost int
	}{{false, 2, 0}, {true, 1, 0}, {true, 1, 0}, {false, 2, 1}} {
		hang.Store(tc.hang)
		pods, err := k.Pods(context.Background())
		if err != nil || len(pods) != tc.pods || pods[len(pods)-1].LostClaims != tc.lost {
			t.Fatalf("round %d: %+v, %v", round, pods, err)
		}
		if tc.hang && !strings.Contains(k.ClaimNotice(), "not all read within") {
			t.Errorf("round %d: %q", round, k.ClaimNotice())
		}
	}
}

// An answer without items on a later page is not the end of the list, and for a
// claim it does not say that the claim is gone.
func TestAnswerWithoutItemsIsAnError(t *testing.T) {
	var broken atomic.Value
	broken.Store("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := resourcePath(r.URL.Path)
		second := r.URL.Query().Get("continue") != ""
		switch {
		case broken.Load() == path && (path != "/api/v1/pods" || second):
			fmt.Fprint(w, `{"metadata":{}}`)
		case path == "/api/v1/pods" && !second:
			fmt.Fprintf(w, `{"metadata":{"continue":"2"},"items":[%s]}`, claimPod("t", "first", "c"))
		case path == "/api/v1/pods":
			fmt.Fprintf(w, `{"items":[%s]}`, claimPod("t", "second"))
		case path == "/apis/resource.k8s.io/v1/resourceclaims":
			fmt.Fprint(w, `{"items":[{"metadata":{"name":"c","namespace":"t"},"spec":{}}]}`)
		case path == "/apis/resource.k8s.io/v1/deviceclasses":
			fmt.Fprint(w, `{"items":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	k := &KubePods{Node: "n1", Base: srv.URL, Client: srv.Client()}
	if _, err := k.Pods(context.Background()); err != nil {
		t.Fatal(err)
	}
	broken.Store("/apis/resource.k8s.io/v1/resourceclaims")
	for range 3 {
		pods, err := k.Pods(context.Background())
		if err != nil || len(pods) != 2 || pods[0].LostClaims != 0 || k.ClaimNotice() == "" {
			t.Fatalf("claims: %+v, %v, %q", pods, err, k.ClaimNotice())
		}
	}
	broken.Store("/api/v1/pods")
	// What was read is kept, and the list is said to be cut.
	recs, err := NewAgent(Config{Node: "n1", Pods: k}).Collect(context.Background())
	if err != nil || len(recs) != 2 || !recs[0].PodListCut || recs[1].Pod != "first" || !k.PodListCut() {
		t.Errorf("pods: %+v, %v", recs, err)
	}
}
