// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package anomaly

import (
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

const draPods = `{"items":[
 {"metadata":{"uid":"1","name":"shared","namespace":"t"},"spec":{"nodeName":"n1","containers":[{"resources":{"limits":{"nvidia.com/gpu.shared":"1"}}}]},"status":{"startTime":"2026-01-01T00:00:01Z","phase":"Running","containerStatuses":[{"state":{"running":{}}}]}},
 {"metadata":{"uid":"2","name":"dra-tpl","namespace":"t"},"spec":{"nodeName":"n1","containers":[{"resources":{"claims":[{"name":"g"}]}}],"resourceClaims":[{"name":"g","resourceClaimTemplateName":"one-gpu"}]},"status":{"startTime":"2026-01-01T00:00:01Z","phase":"Running","resourceClaimStatuses":[{"name":"g","resourceClaimName":"dra-tpl-g"}],"containerStatuses":[{"state":{"running":{}}}]}},
 {"metadata":{"uid":"3","name":"dra-claim","namespace":"t"},"spec":{"nodeName":"n1","containers":[{"resources":{"claims":[{"name":"g"}]}}],"resourceClaims":[{"name":"g","resourceClaimName":"my-gpu"}]},"status":{"startTime":"2026-01-01T00:00:01Z","phase":"Running","containerStatuses":[{"state":{"running":{}}}]}},
 {"metadata":{"uid":"4","name":"nic","namespace":"t"},"spec":{"nodeName":"n1","containers":[{"resources":{"claims":[{"name":"n"}]}}],"resourceClaims":[{"name":"n","resourceClaimName":"my-nic"}]},"status":{"startTime":"2026-01-01T00:00:01Z","phase":"Running","containerStatuses":[{"state":{"running":{}}}]}},
 {"metadata":{"uid":"5","name":"cpu","namespace":"t"},"spec":{"nodeName":"n1","containers":[{}]},"status":{"startTime":"2026-01-01T00:00:01Z","phase":"Running","containerStatuses":[{"state":{"running":{}}}]}}]}`

const draObjects = `
apiVersion: resource.k8s.io/v1
kind: DeviceClass
metadata: {name: gpu.nvidia.com}
spec: {selectors: [{cel: {expression: "device.driver == 'gpu.nvidia.com'"}}]}
---
apiVersion: resource.k8s.io/v1
kind: DeviceClass
metadata: {name: nic.example.com}
spec: {selectors: [{cel: {expression: "device.driver == 'nic.example.com'"}}]}
---
apiVersion: resource.k8s.io/v1
kind: ResourceClaimTemplate
metadata: {name: one-gpu, namespace: t}
spec: {spec: {devices: {requests: [{name: g, exactly: {deviceClassName: gpu.nvidia.com}}]}}}
---
apiVersion: resource.k8s.io/v1
kind: ResourceClaim
metadata: {name: my-gpu, namespace: t, creationTimestamp: "2026-01-01T00:00:00Z"}
spec: {devices: {requests: [{name: g, exactly: {deviceClassName: gpu.nvidia.com}}]}}
status: {allocation: {nodeSelector: {nodeSelectorTerms: [{matchFields: [{key: metadata.name, operator: In, values: [n1]}]}]}, devices: {results: [{request: g, driver: gpu.nvidia.com, pool: p, device: d0}]}}}
---
apiVersion: resource.k8s.io/v1
kind: ResourceClaim
metadata: {name: dra-tpl-g, namespace: t, creationTimestamp: "2026-01-01T00:00:00Z"}
spec: {devices: {requests: [{name: g, exactly: {deviceClassName: gpu.nvidia.com}}]}}
status: {allocation: {nodeSelector: {nodeSelectorTerms: [{matchFields: [{key: metadata.name, operator: In, values: [n1]}]}]}, devices: {results: [{request: g, driver: gpu.nvidia.com, pool: p, device: d0}]}}}
---
apiVersion: resource.k8s.io/v1
kind: ResourceClaim
metadata: {name: my-nic, namespace: t}
spec: {devices: {requests: [{name: n, exactly: {deviceClassName: nic.example.com}}]}}
`

// A pod that holds a GPU through DRA, or through nvidia.com/gpu.shared, has a
// GPU request, so GPU usage in it is not ANM-001. Without the claim index the
// agent cannot tell, so the pod is reported as ANM-007 instead of being
// credited a GPU it may not have.
func TestDRAAndSharedPodsGiveNoUsageWithoutRequest(t *testing.T) {
	objs, err := collect.Decode([]byte(draObjects))
	if err != nil {
		t.Fatal(err)
	}
	idx := model.NewDRAIndex(objs)
	for name, parse := range map[string]func() ([]telemetry.PodInfo, error){
		"with the claims": func() ([]telemetry.PodInfo, error) { return telemetry.ParsePodListDRA([]byte(draPods), "n1", idx) },
		"without claims":  func() ([]telemetry.PodInfo, error) { return telemetry.ParsePodList([]byte(draPods), "n1") },
	} {
		pods, err := parse()
		if err != nil {
			t.Fatal(err)
		}
		var recs []telemetry.Record
		for _, p := range pods {
			r := podRec(p.Namespace, p.Name, p.GPURequest, p.OwnerKind)
			r.UnresolvedClaims = p.UnresolvedClaims
			recs = append(recs, r, usage(p.Namespace, p.Name))
		}
		anm1, anm7 := map[string]bool{}, map[string]bool{}
		for _, f := range Analyze(recs, DefaultConfig()) {
			switch f.ID {
			case IDUsageNoRequest:
				anm1[f.Pod] = true
			case IDUnresolvedClaims:
				anm7[f.Pod] = true
				if f.Severity != Medium {
					t.Errorf("%s: ANM-007 on %s has severity %s", name, f.Pod, f.Severity)
				}
			}
		}
		if anm1["shared"] || anm7["shared"] {
			t.Errorf("%s: gpu.shared pod flagged: %v %v", name, anm1, anm7)
		}
		// A pod with no GPU request and no claims still trips ANM-001.
		if !anm1["cpu"] || anm7["cpu"] {
			t.Errorf("%s: ANM-001 should fire on the CPU pod only: %v %v", name, anm1, anm7)
		}
		if name == "with the claims" {
			for _, pod := range []string{"dra-tpl", "dra-claim"} {
				if anm1[pod] || anm7[pod] {
					t.Errorf("%s: %s holds a GPU claim, nothing should fire: %v %v", name, pod, anm1, anm7)
				}
			}
			// A claim of another driver is known and is not a GPU.
			if !anm1["nic"] || anm7["nic"] {
				t.Errorf("%s: ANM-001 should fire on the NIC claim pod: %v %v", name, anm1, anm7)
			}
			continue
		}
		// Without the index no claim is credited: the claim pods are ANM-007,
		// not silent and not a certain ANM-001.
		for _, pod := range []string{"dra-tpl", "dra-claim", "nic"} {
			if anm1[pod] || !anm7[pod] {
				t.Errorf("%s: %s should be ANM-007 only: %v %v", name, pod, anm1, anm7)
			}
		}
	}
}
