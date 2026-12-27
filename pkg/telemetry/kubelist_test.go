// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// The pod list is read in pages and the claims by name, with large objects.
func TestKubePodsReadsPagesAndClaimsByName(t *testing.T) {
	big := strings.Repeat("x", 250_000)
	pod := func(i int) string {
		return fmt.Sprintf(`{"metadata":{"uid":"u%d","name":"p%03d","namespace":"t","annotations":{"a":%q}},"spec":{"nodeName":"n1","containers":[{}],`+
			`"resourceClaims":[{"name":"g","resourceClaimName":"c%d"}]},"status":{"phase":"Running","containerStatuses":[{"state":{"running":{}}}]}}`, i, i, big, i)
	}
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/pods":
			from, _ := strconv.Atoi(r.URL.Query().Get("continue"))
			to := min(from+2, 5)
			var items []string
			for i := from; i < to; i++ {
				items = append(items, pod(i))
			}
			next := ""
			if to < 5 {
				next = strconv.Itoa(to)
			}
			fmt.Fprintf(w, `{"kind":"PodList","metadata":{"continue":%q},"items":[%s]}`, next, strings.Join(items, ","))
		case r.URL.Path == "/apis/resource.k8s.io/v1/namespaces/t/resourceclaims":
			name := strings.TrimPrefix(r.URL.Query().Get("fieldSelector"), "metadata.name=")
			if status != http.StatusOK {
				w.WriteHeader(status)
				return
			}
			fmt.Fprintf(w, `{"items":[{"metadata":{"name":%q,"namespace":"t","annotations":{"a":%q}},"spec":{"devices":{"requests":[{"name":"r","exactly":{"deviceClassName":"nic.example.com"}}]}}}]}`, name, big)
		case strings.HasSuffix(r.URL.Path, "/deviceclasses"):
			fmt.Fprint(w, `{"items":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	k := &KubePods{Node: "n1", Base: srv.URL, Client: srv.Client()}
	for _, tc := range []struct {
		status     int
		unresolved int
		notice     bool
	}{
		{http.StatusOK, 0, false},
		{http.StatusForbidden, 1, false},
		{http.StatusInternalServerError, 1, true},
	} {
		status = tc.status
		pods, err := k.Pods(context.Background())
		if err != nil || len(pods) != 5 {
			t.Fatalf("%d: %d pods, %v", tc.status, len(pods), err)
		}
		if pods[4].UnresolvedClaims != tc.unresolved || (k.ClaimNotice() != "") != tc.notice {
			t.Errorf("%d: %+v, notice %q", tc.status, pods[4], k.ClaimNotice())
		}
		recs, err := NewAgent(Config{Node: "n1", Pods: k}).Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if said := len(recs) > 0 && recs[0].Type == TypeSourceState && recs[0].State == StatePartial; said != tc.notice {
			t.Errorf("%d: source state %v", tc.status, said)
		}
	}
}

func TestDecodeListRefusesWhatIsNoList(t *testing.T) {
	none := func([]byte, *objectID) error { return nil }
	for _, body := range []string{
		``, `[]`, `{}`, `{"items":[{}`, `{"items":{}}`, `{"items":[]`, `{"items":[{} {}]}`, `{"items":[{"a":"]}]}`,
		`{"kind":"PodList","metadata":{}}`, `{"kind":"Status","items":[]}`, `{"items":5}`,
	} {
		if _, err := decodeList(strings.NewReader(body), "Pod", maxObject, none); err == nil {
			t.Errorf("%q was taken as a list", body)
		}
	}
	// What an API server sends for no objects.
	for _, body := range []string{
		`{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"1"},"items":[]}`,
		`{"items":null,"kind":"PodList"}`,
	} {
		if _, err := decodeList(strings.NewReader(body+"\n"), "Pod", maxObject, none); err != nil {
			t.Errorf("%q: %v", body, err)
		}
	}
}

// An item over the limit is skipped while it is read, and is still known.
func TestDecodeListSkipsALargeItem(t *testing.T) {
	big := `{"metadata":{"annotations":{"name":"no","x":"` + strings.Repeat(`\"]}`, 20_000) + `"},"name":"big","namespace":"t","uid":"u","ownerReferences":[{"name":"owner","uid":"o"}]},"spec":{"name":"no"}}`
	body := `{"items":[{"a":1}, ` + big + ` ,{"b":[true,null,-1.5e3]}],"metadata":{"continue":"c"}}`
	var got []string
	next, err := decodeList(iotest.OneByteReader(strings.NewReader(body)), "Pod", 1000, func(item []byte, id *objectID) error {
		if id != nil {
			got = append(got, id.namespace+"/"+id.name+"/"+id.uid)
		} else {
			got = append(got, string(item))
		}
		return nil
	})
	want := []string{`{"a":1}`, "t/big/u", `{"b":[true,null,-1.5e3]}`}
	if err != nil || next != "c" || !slices.Equal(got, want) {
		t.Errorf("%q %q %v", got, next, err)
	}
}

func TestLargeObjectIsNotHeld(t *testing.T) {
	huge := strings.Repeat("x", maxObject)
	big := `{"metadata":{"uid":"u-big","name":"big","namespace":"a","annotations":{"a":"` + huge + `"}}}`
	bigClaim := func(name string) string { return `{"metadata":{"name":"` + name + `","a":"` + huge + `"}}` }
	k := fakeClaims(t, []string{big, claimPod("b", "one", "c")}, bigClaim)
	pods, err := k.Pods(context.Background())
	if err != nil || len(pods) != 2 {
		t.Fatalf("%+v, %v", pods, err)
	}
	if pods[0].NotRead != notReadLarge || pods[0].Name != "big" || !slices.Equal(pods[1].LargeClaims, []string{"b/c"}) || pods[1].LostClaims != 0 {
		t.Errorf("%+v", pods)
	}
}

// An answer that never ends is cut off, and what was read before it counts.
func TestPodListThatNeverEnds(t *testing.T) {
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path != "/api/v1/pods":
			http.NotFound(w, r)
		case r.URL.Query().Get("continue") == "":
			fmt.Fprintf(w, `{"metadata":{"continue":"2"},"items":[%s]}`, claimPod("t", "first"))
		default:
			fmt.Fprint(w, `{"items":[`)
			w.(http.Flusher).Flush()
			<-stop
		}
	}))
	defer srv.Close()
	defer close(stop)
	k := &KubePods{Node: "n1", Base: srv.URL, Client: srv.Client(), apiTime: 300 * time.Millisecond}
	recs, err := NewAgent(Config{Node: "n1", Pods: k}).Collect(context.Background())
	if err != nil || len(recs) != 2 || recs[0].State != StatePartial || recs[1].Pod != "first" {
		t.Fatalf("%+v, %v", recs, err)
	}
	if !recs[0].PodListCut || !strings.Contains(KubeGapNote(recs), "cut short") {
		t.Errorf("%+v %q", recs[0], KubeGapNote(recs))
	}
	if !strings.Contains(k.ClaimNotice(), "not all read within") {
		t.Errorf("%q", k.ClaimNotice())
	}
}

// resourcePath is the path without the namespace of a resource.k8s.io list.
func resourcePath(path string) string {
	if before, after, ok := strings.Cut(path, "/namespaces/"); ok {
		_, kind, _ := strings.Cut(after, "/")
		return before + "/" + kind
	}
	return path
}

func TestFailedClaimReadIsNotALostClaim(t *testing.T) {
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch resourcePath(r.URL.Path) {
		case "/api/v1/pods":
			fmt.Fprint(w, `{"items":[{"metadata":{"uid":"u","name":"p","namespace":"t"},"spec":{"nodeName":"n1","containers":[{}],"resourceClaims":[{"name":"g","resourceClaimName":"c"}]},"status":{"containerStatuses":[{"state":{"running":{}}}]}}]}`)
		case "/apis/resource.k8s.io/v1/resourceclaims":
			if fail {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			fmt.Fprint(w, `{"items":[]}`)
		case "/apis/resource.k8s.io/v1/deviceclasses":
			fmt.Fprint(w, `{"items":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	k := &KubePods{Node: "n1", Base: srv.URL, Client: srv.Client()}
	for round, tc := range []struct {
		fail bool
		lost int
	}{{false, 0}, {true, 0}, {true, 0}, {false, 0}, {false, 1}} {
		fail = tc.fail
		pods, err := k.Pods(context.Background())
		if err != nil || len(pods) != 1 || pods[0].LostClaims != tc.lost {
			t.Fatalf("round %d: %+v, %v", round, pods, err)
		}
	}
}

func TestKubeGapNote(t *testing.T) {
	r := Record{Type: TypeSourceState, Source: SourceKube, State: StatePartial, Node: "n1"}
	lost := r
	lost.State, lost.Node = StateError, "n2"
	got := KubeGapNote([]Record{r, lost})
	if !strings.Contains(got, "claims in some rounds on n1") || !strings.Contains(got, "list the pods in some rounds on n2") {
		t.Errorf("%q", got)
	}
	r.Source = SourceProc
	if got := KubeGapNote([]Record{r}); got != "" {
		t.Errorf("%q", got)
	}
}

// Containers that can give no GPU are not kept, however many there are.
func TestSlimContainers(t *testing.T) {
	var in []container
	for range 3 {
		var c container
		c.Resources.Requests = map[string]string{"cpu": "1", "memory": "1Gi"}
		in = append(in, c)
	}
	in[1].Resources.Limits = map[string]string{"nvidia.com/gpu": "1", "cpu": "1", "nvidia.com/none": "0", "example.com/nic": "1"}
	got := slimContainers(in, nil)
	if len(got) != 1 || len(got[0].Resources.Limits) != 1 || got[0].Resources.Requests != nil && len(got[0].Resources.Requests) != 0 {
		t.Errorf("%+v", got)
	}
}

// A shutdown cuts a round off; it is not a gap in what the API server gave.
func TestShutdownRoundHasNoKubeState(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	k := &KubePods{Node: "n1", Base: "http://127.0.0.1:1", Client: http.DefaultClient}
	recs, _ := NewAgent(Config{Node: "n1", Pods: k}).Collect(ctx)
	if len(recs) != 0 {
		t.Errorf("%+v", recs)
	}
}

// largeClaim is the largest claim the API takes: 32 requests with 8
// alternatives each.
func largeClaim(name string) string {
	var requests []string
	for i := range 32 {
		var alts []string
		for j := range 8 {
			alts = append(alts, fmt.Sprintf(`{"name":"a%d","deviceClassName":"class-%d.example.com","allocationMode":"ExactCount","count":1}`, j, j))
		}
		requests = append(requests, fmt.Sprintf(`{"name":"request-%d","firstAvailable":[%s]}`, i, strings.Join(alts, ",")))
	}
	return fmt.Sprintf(`{"metadata":{"name":%q,"namespace":"t","uid":"0f0f0f0f-0000-0000-0000-000000000000"},"spec":{"devices":{"requests":[%s]}}}`, name, strings.Join(requests, ","))
}

func claimPod(ns, name string, claims ...string) string {
	var refs []string
	for i, c := range claims {
		refs = append(refs, fmt.Sprintf(`{"name":"g%d","resourceClaimName":%q}`, i, c))
	}
	return fmt.Sprintf(`{"metadata":{"uid":"u-%s","name":%q,"namespace":%q},"spec":{"nodeName":"n1","containers":[{}],"resourceClaims":[%s]},"status":{"phase":"Running","containerStatuses":[{"state":{"running":{}}}]}}`,
		name, name, ns, strings.Join(refs, ","))
}

// fakeClaims serves the pods, and for every claim name the object claim gives.
func fakeClaims(t *testing.T, pods []string, claim func(name string) string) *KubePods {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch resourcePath(r.URL.Path) {
		case "/api/v1/pods":
			fmt.Fprintf(w, `{"items":[%s]}`, strings.Join(pods, ","))
		case "/apis/resource.k8s.io/v1/resourceclaims":
			fmt.Fprintf(w, `{"items":[%s]}`, claim(strings.TrimPrefix(r.URL.Query().Get("fieldSelector"), "metadata.name=")))
		case "/apis/resource.k8s.io/v1/deviceclasses":
			fmt.Fprint(w, `{"items":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return &KubePods{Node: "n1", Base: srv.URL, Client: srv.Client()}
}

func heap() int64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

// The budgets are meant to bound memory, so this measures the heap the index
// keeps, not the size of the JSON.
func TestLargeClaimsStayWithinTheBudgetOnTheHeap(t *testing.T) {
	var refs []draRef
	for i := range 900 {
		refs = append(refs, draRef{"resourceclaims", "ResourceClaim", "t", fmt.Sprintf("claim-%d", i)})
	}
	k := fakeClaims(t, nil, largeClaim)
	k.watch.read = map[string]bool{}
	before := heap()
	got := k.draIndex(context.Background(), refs)
	kept := heap() - before
	if got.idx == nil || got.failed == nil || len(got.missed) == 0 || len(got.missed) == len(refs) {
		t.Fatalf("%d claims missed, %v", len(got.missed), got.failed)
	}
	t.Logf("%d claims read, %d bytes of heap kept", len(refs)-len(got.missed), kept)
	if kept > draBudgetB*3/2 {
		t.Errorf("the index keeps %d bytes of heap, the budget is %d", kept, draBudgetB)
	}
	runtime.KeepAlive(got)
}

// One pod that is too large is left out alone, and is still known.
func TestLargePodIsLeftOutAlone(t *testing.T) {
	var names []string
	for i := range 5000 {
		names = append(names, fmt.Sprintf(`"nvidia.com/gpu.%d":"1"`, i))
	}
	large := fmt.Sprintf(`{"metadata":{"uid":"u-big","name":"big","namespace":"a"},"spec":{"nodeName":"n1","containers":[{"resources":{"limits":{%s}}}]},"status":{"phase":"Running"}}`, strings.Join(names, ","))
	gpu := `{"metadata":{"uid":"u-gpu","name":"gpu","namespace":"b"},"spec":{"nodeName":"n1","containers":[{"resources":{"limits":{"nvidia.com/gpu":"2"}}}]},"status":{"phase":"Running","containerStatuses":[{"state":{"running":{}}}]}}`
	k := fakeClaims(t, []string{large, gpu}, largeClaim)
	recs, err := NewAgent(Config{Node: "n1", Pods: k}).Collect(context.Background())
	if err != nil || len(recs) != 3 {
		t.Fatalf("%+v, %v", recs, err)
	}
	if recs[0].State != StatePartial || recs[1].PodNotRead != notReadLarge || recs[1].UnresolvedClaims != 1 || *recs[2].GPURequest != 2 || recs[2].PodNotRead != "" {
		t.Errorf("%+v", recs)
	}
	if notes := LargeNotes(recs); len(notes) != 1 || !strings.Contains(notes[0], "pod a/big on n1") {
		t.Errorf("%q", notes)
	}
}

// Many claims in one namespace do not push out another's.
func TestClaimBudgetIsSharedOverNamespaces(t *testing.T) {
	var mine []string
	for i := range 900 {
		mine = append(mine, fmt.Sprintf("claim-%d", i))
	}
	var pods0 []string
	for i := range 9 {
		pods0 = append(pods0, claimPod("a", fmt.Sprintf("many-%d", i), mine[i*100:(i+1)*100]...))
	}
	k := fakeClaims(t, append(pods0, claimPod("b", "one", "other")), largeClaim)
	pods, err := k.Pods(context.Background())
	if err != nil || len(pods) != 10 {
		t.Fatalf("%d pods, %v", len(pods), err)
	}
	if len(pods[8].UnreadClaims) == 0 || len(pods[9].UnreadClaims) != 0 || k.ClaimNotice() == "" {
		t.Errorf("%d and %v not read, %q", len(pods[8].UnreadClaims), pods[9].UnreadClaims, k.ClaimNotice())
	}
}
