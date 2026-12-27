// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// Parts of a claim on node n1 that was there before its pod started.
const (
	onNode   = `"nodeSelector":{"nodeSelectorTerms":[{"matchFields":[{"key":"metadata.name","operator":"In","values":["n1"]}]}]},`
	oldClaim = `"creationTimestamp":"2026-01-01T00:00:00Z"`
	podStart = `"startTime":"2026-01-01T00:00:01Z"`
)

// A claim is a GPU request of a running pod only when a container is certain to
// get an NVIDIA GPU from it.
func TestKubePodsClaimsNeedAGPU(t *testing.T) {
	const (
		gpu   = `{"name":"gpu","exactly":{"deviceClassName":"gpu.nvidia.com"}}`
		nic   = `{"name":"nic","exactly":{"deviceClassName":"nic.example.com"}}`
		mixed = `{"name":"dev","firstAvailable":[{"name":"a","deviceClassName":"gpu.nvidia.com"},{"name":"b","deviceClassName":"nic.example.com"}]}`
		all   = `{"name":"gpu","exactly":{"deviceClassName":"gpu.nvidia.com","allocationMode":"All"}}`
	)
	results := func(pairs ...string) string {
		var out []string
		for i := 0; i < len(pairs); i += 2 {
			out = append(out, fmt.Sprintf(`{"request":%q,"driver":%q,"pool":"p","device":"d%d"}`, pairs[i], pairs[i+1], i))
		}
		return `,"status":{"allocation":{` + onNode + `"devices":{"results":[` + strings.Join(out, ",") + `]}}}`
	}
	const empty = `,"status":{"allocation":{` + onNode + `"devices":{}}}`
	claim := func(name, requests, status string) string {
		return `{"metadata":{"name":"` + name + `","namespace":"t",` + oldClaim + `},"spec":{"devices":{"requests":[` + requests + `]}}` + status + `}`
	}
	template := func(name, requests string) string {
		return `{"metadata":{"name":"` + name + `","namespace":"t"},"spec":{"spec":{"devices":{"requests":[` + requests + `]}}}}`
	}
	named := `{"name":"g","resourceClaimName":"c"}`
	templated := `{"name":"g","resourceClaimTemplateName":"tpl"}`
	const takes = `{"name":"g"}`

	for _, tc := range []struct {
		name, entry, uses, made, claims, templates string
		gpus, unresolved                           int
	}{
		{"GPU claim", named, takes, "", claim("c", gpu, results("gpu", "gpu.nvidia.com")), "", 1, 0},
		{"GPU claim not allocated", named, takes, "", claim("c", gpu, ""), "", 0, 1},
		{"GPU claim no container names", named, "", "", claim("c", gpu, results("gpu", "gpu.nvidia.com")), "", 0, 1},
		{"NIC claim", named, takes, "", claim("c", nic, ""), "", 0, 0},
		{"GPU or NIC, not allocated", named, takes, "", claim("c", mixed, ""), "", 0, 1},
		{"GPU or NIC, got the GPU", named, takes, "", claim("c", mixed, results("dev/a", "gpu.nvidia.com")), "", 1, 0},
		{"GPU or NIC, got the NIC", named, takes, "", claim("c", mixed, results("dev/b", "nic.example.com")), "", 0, 0},
		{"All with no device", named, takes, "", claim("c", all, empty), "", 0, 0},
		{"All with a device", named, takes, "", claim("c", all, results("gpu", "gpu.nvidia.com")), "", 1, 0},
		{"takes the request with the GPU", named, `{"name":"g","request":"gpu"}`, "", claim("c", gpu+","+nic, results("gpu", "gpu.nvidia.com", "nic", "nic.example.com")), "", 1, 0},
		{"takes only the NIC request", named, `{"name":"g","request":"nic"}`, "", claim("c", gpu+","+nic, results("gpu", "gpu.nvidia.com", "nic", "nic.example.com")), "", 0, 1},
		{"made claim, template since replaced", templated, takes, `{"name":"g","resourceClaimName":"c"}`, claim("c", nic, results("nic", "nic.example.com")), template("tpl", gpu), 0, 0},
		{"made claim not read", templated, takes, `{"name":"g","resourceClaimName":"c"}`, "", template("tpl", gpu), 0, 1},
		{"template only", templated, takes, "", "", template("tpl", gpu), 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pods := `{"items":[{"metadata":{"uid":"u","name":"p","namespace":"t"},"spec":{"nodeName":"n1","containers":[{"resources":{"claims":[` +
				tc.uses + `]}}],"resourceClaims":[` + tc.entry + `]},"status":{"phase":"Running",` + podStart + `,"containerStatuses":[{"state":{"running":{}}}],"resourceClaimStatuses":[` + tc.made + `]}}]}`
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch resourcePath(r.URL.Path) {
				case "/api/v1/pods":
					fmt.Fprint(w, pods)
				case "/apis/resource.k8s.io/v1/resourceclaims":
					fmt.Fprintf(w, `{"items":[%s]}`, tc.claims)
				case "/apis/resource.k8s.io/v1/resourceclaimtemplates":
					fmt.Fprintf(w, `{"items":[%s]}`, tc.templates)
				case "/apis/resource.k8s.io/v1/deviceclasses":
					fmt.Fprint(w, `{"items":[]}`)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			got, err := (&KubePods{Node: "n1", Base: srv.URL, Client: srv.Client()}).Pods(context.Background())
			if err != nil || len(got) != 1 {
				t.Fatalf("%+v, %v", got, err)
			}
			if got[0].GPURequest != tc.gpus || got[0].UnresolvedClaims != tc.unresolved {
				t.Errorf("gpus %d, unresolved %d, want %d and %d", got[0].GPURequest, got[0].UnresolvedClaims, tc.gpus, tc.unresolved)
			}
		})
	}
}

// A pod that has not started holds no claim yet, whatever it names, and a
// DRA-backed extended resource is what its claim gives.
func TestKubePodsStartedAndExtendedClaims(t *testing.T) {
	const (
		nvidia  = `"driver":"gpu.nvidia.com"`
		nic     = `"driver":"nic.example.com"`
		running = `"containerStatuses":[{"state":{"running":{}}}]`
		waiting = `"containerStatuses":[{"state":{"waiting":{"reason":"ContainerCreating"}}}]`
		crashed = `"containerStatuses":[{"state":{"waiting":{}},"lastState":{"terminated":{}}}]`
		byClaim = `"containers":[{"name":"c","resources":{"claims":[{"name":"g"}]}}],"resourceClaims":[{"name":"g","resourceClaimName":"c"}]`
		byName  = `"containers":[{"name":"c","resources":{"limits":{"nvidia.com/gpu":"2"}}}]`
		mapped  = `,"extendedResourceClaimStatus":{"resourceClaimName":"c","requestMappings":[{"containerName":"c","resourceName":"nvidia.com/gpu","requestName":"r0"}]}`
	)
	claim := func(class, driver string) string {
		return `{"items":[{"metadata":{"name":"c","namespace":"t",` + oldClaim + `},"spec":{"devices":{"requests":[{"name":"r0","exactly":{"deviceClassName":"` + class +
			`"}}]}},"status":{"allocation":{` + onNode + `"devices":{"results":[{"request":"r0",` + driver + `,"pool":"p","device":"d0"}]}}}}]}`
	}
	gpuClaim, nicClaim := claim("gpu.nvidia.com", nvidia), claim("nic.example.com", nic)

	for _, tc := range []struct {
		name, spec, status, claims string
		gpus, unresolved, waiting  int
	}{
		{"waiting pod, claim allocated to another", byClaim, waiting, gpuClaim, 0, 0, 1},
		{"no container status at all", byClaim, `"phase":"Pending"`, gpuClaim, 0, 0, 1},
		{"waiting pod, NIC claim", byClaim, waiting, nicClaim, 0, 0, 0},
		{"restarting container", byClaim, crashed, gpuClaim, 1, 0, 0},
		{"extended resource of the NVIDIA driver", byName, running + mapped, gpuClaim, 2, 0, 0},
		{"extended resource of another driver", byName, running + mapped, nicClaim, 0, 0, 0},
		{"extended resource, claim not read", byName, running + mapped, `{"items":[]}`, 0, 1, 0},
		{"extended resource, waiting", byName, waiting + mapped, gpuClaim, 0, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pods := `{"items":[{"metadata":{"uid":"u","name":"p","namespace":"t"},"spec":{"nodeName":"n1",` + tc.spec + `},"status":{` + podStart + `,` + tc.status + `}}]}`
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch resourcePath(r.URL.Path) {
				case "/api/v1/pods":
					fmt.Fprint(w, pods)
				case "/apis/resource.k8s.io/v1/resourceclaims":
					fmt.Fprint(w, tc.claims)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			got, err := (&KubePods{Node: "n1", Base: srv.URL, Client: srv.Client()}).Pods(context.Background())
			if err != nil || len(got) != 1 {
				t.Fatalf("%+v, %v", got, err)
			}
			if p := got[0]; p.GPURequest != tc.gpus || p.UnresolvedClaims != tc.unresolved || p.WaitingClaims != tc.waiting {
				t.Errorf("gpus %d, unresolved %d, waiting %d, want %d, %d and %d",
					p.GPURequest, p.UnresolvedClaims, p.WaitingClaims, tc.gpus, tc.unresolved, tc.waiting)
			}
		})
	}
}

// Waiting claims are reported only in a round that sees GPU use by the pod.
func TestReportWaitingClaims(t *testing.T) {
	pods := map[[2]string]PodInfo{{"t", "p"}: {Namespace: "t", Name: "p", WaitingClaims: 1}}
	for _, tc := range []struct {
		name string
		use  Record
		want int
	}{
		{"usage", Record{Type: TypeGPUUsage, Namespace: "t", Pod: "p"}, 1},
		{"process", Record{Type: TypeGPUProcess, Namespace: "t", Pod: "p"}, 1},
		{"use by another pod", Record{Type: TypeGPUUsage, Namespace: "t", Pod: "q"}, 0},
	} {
		recs := []Record{{Type: TypePod, Namespace: "t", Pod: "p"}, tc.use}
		sources := map[string]string{SourceKube: StateOK}
		reportWaiting(recs, pods, sources)
		if recs[0].UnresolvedClaims != tc.want || (sources[SourceKube] == StatePartial) != (tc.want > 0) {
			t.Errorf("%s: %+v, %v", tc.name, recs[0], sources)
		}
	}
}

// The claim of a running pod has to be for its node and as old as the pod, and
// one that is gone or replaced in two rounds in a row gives it nothing.
func TestKubePodsClaimOfAnotherPod(t *testing.T) {
	claim := func(uid, created, selector string) string {
		return `{"metadata":{"name":"c","namespace":"t","uid":"` + uid + `",` + created + `},"spec":{"devices":{"requests":[{"name":"r0","exactly":{"deviceClassName":"gpu.nvidia.com"}}]}},` +
			`"status":{"allocation":{` + selector + `"devices":{"results":[{"request":"r0","driver":"gpu.nvidia.com","pool":"p","device":"d0"}]}}}}`
	}
	good := claim("1", oldClaim, onNode)
	later := claim("2", `"creationTimestamp":"2026-01-01T00:02:00Z"`, onNode)
	// Another object that the times cannot tell from the first one.
	quick := claim("2", oldClaim, onNode)
	const gone, unread = "", "unread"
	type want struct{ gpus, unresolved, lost int }
	ok, unsure, lost := want{1, 0, 0}, want{0, 1, 0}, want{0, 0, 1}
	for _, tc := range []struct {
		name     string
		deleting bool
		rounds   []string
		want     []want
	}{
		{"other node", false, []string{claim("1", oldClaim, strings.ReplaceAll(onNode, `"n1"`, `"n2"`))}, []want{unsure}},
		{"no node", false, []string{claim("1", oldClaim, "")}, []want{unsure}},
		{"two nodes", false, []string{claim("1", oldClaim, strings.ReplaceAll(onNode, `["n1"]`, `["n1","n2"]`))}, []want{unsure}},
		{"younger than the pod", false, []string{later, later, later}, []want{unsure, unsure, unsure}},
		{"younger, then removed", false, []string{later, gone, gone}, []want{unsure, unsure, lost}},
		{"gone", false, []string{good, gone, gone, later}, []want{ok, unsure, lost, lost}},
		{"gone before the first round", false, []string{gone, gone}, []want{unsure, lost}},
		{"replaced", false, []string{good, later, later}, []want{ok, unsure, lost}},
		{"replaced at once", false, []string{good, quick, quick}, []want{ok, unsure, lost}},
		{"missing once", false, []string{good, gone, good, gone}, []want{ok, unsure, ok, unsure}},
		{"list not read", false, []string{good, gone, unread, gone}, []want{ok, unsure, unsure, unsure}},
		{"pod being deleted and kept running", true, []string{good, gone, gone}, []want{ok, unsure, lost}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deleting, round := "", 0
			if tc.deleting {
				deleting = `,"deletionTimestamp":"2026-01-01T00:01:00Z"`
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/api/v1/pods":
					fmt.Fprint(w, `{"items":[{"metadata":{"uid":"u","name":"p","namespace":"t"`+deleting+`},"spec":{"nodeName":"n1","containers":[{"resources":{"claims":[{"name":"g"}]}}],`+
						`"resourceClaims":[{"name":"g","resourceClaimName":"c"}]},"status":{`+podStart+`,"containerStatuses":[{"state":{"running":{}}}]}}]}`)
				case strings.HasSuffix(r.URL.Path, "/resourceclaims") && tc.rounds[round] != unread:
					fmt.Fprintf(w, `{"items":[%s]}`, tc.rounds[round])
				case strings.HasSuffix(r.URL.Path, "/deviceclasses"):
					fmt.Fprint(w, `{"items":[]}`)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			k := &KubePods{Node: "n1", Base: srv.URL, Client: srv.Client()}
			for ; round < len(tc.rounds); round++ {
				got, err := k.Pods(context.Background())
				if err != nil || len(got) != 1 {
					t.Fatalf("%+v, %v", got, err)
				}
				if g := (want{got[0].GPURequest, got[0].UnresolvedClaims, got[0].LostClaims}); g != tc.want[round] {
					t.Errorf("round %d: %+v, want %+v", round, g, tc.want[round])
				}
			}
		})
	}
}

// The time a pod was scheduled counts before the node's start time: the API
// server writes it, as it stamps the claim.
func TestParsePodListClaimAgainstScheduling(t *testing.T) {
	for _, tc := range []struct {
		name, scheduled, started string
		gpus, unresolved         int
	}{
		{"node clock behind", "00:00:05", "00:00:00", 1, 0},
		{"claim younger than the scheduling", "00:00:04", "00:00:09", 0, 1},
		{"no condition", "", "00:00:09", 1, 0},
	} {
		idx := model.NewDRAIndex([]model.Resource{{"apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaim",
			"metadata": map[string]any{"name": "c", "namespace": "t", "creationTimestamp": "2026-01-01T00:00:05Z"},
			"spec":     map[string]any{"devices": map[string]any{"requests": []any{map[string]any{"name": "r", "deviceClassName": "gpu.nvidia.com"}}}},
			"status": map[string]any{"allocation": map[string]any{
				"nodeSelector": map[string]any{"nodeSelectorTerms": []any{map[string]any{"matchFields": []any{map[string]any{"key": "metadata.name", "operator": "In", "values": []any{"n1"}}}}}},
				"devices":      map[string]any{"results": []any{map[string]any{"request": "r", "driver": "gpu.nvidia.com"}}}}}}})
		conditions := ""
		if tc.scheduled != "" {
			conditions = `,"conditions":[{"type":"PodScheduled","status":"True","lastTransitionTime":"2026-01-01T` + tc.scheduled + `Z"}]`
		}
		pods, err := ParsePodListDRA([]byte(`{"items":[{"metadata":{"uid":"u","name":"p","namespace":"t"},"spec":{"nodeName":"n1","containers":[{"resources":{"claims":[{"name":"g"}]}}],`+
			`"resourceClaims":[{"name":"g","resourceClaimName":"c"}]},"status":{"startTime":"2026-01-01T`+tc.started+`Z","containerStatuses":[{"state":{"running":{}}}]`+conditions+`}}]}`), "n1", idx)
		if err != nil || len(pods) != 1 || pods[0].GPURequest != tc.gpus || pods[0].UnresolvedClaims != tc.unresolved {
			t.Errorf("%s: %+v, %v", tc.name, pods, err)
		}
	}
}
