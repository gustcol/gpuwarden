// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The kubelet starts a pod with nodeName even when it asks for a resource the
// node does not have. Counting it would hide GPU use nobody accounted for.
func TestAgentCountsWhatTheNodeOffers(t *testing.T) {
	pod := func(name, res string) string {
		return `{"metadata":{"uid":"` + name + `","name":"` + name + `","namespace":"t"},"spec":{"nodeName":"n1","containers":[{"resources":{"limits":{"` + res + `":"1"}}}]},"status":{"containerStatuses":[{"state":{"running":{}}}]}}`
	}
	pods := `{"items":[` + strings.Join([]string{pod("gpu", "nvidia.com/gpu"), pod("fake", "nvidia.com/mig-none"),
		pod("mig", "nvidia.com/mig-1g.5gb"), pod("vgpu", "nvidia.com/vgpu"), pod("amd", "amd.com/gpu"),
		pod("intel", "gpu.intel.com/none"), pod("renamed", "nvidia.com/gpu.a100")}, ",") + `]}`
	for name, c := range map[string]struct {
		status int
		node   string
		want   map[string]int
		notice bool
	}{
		"node read": {200, `{"status":{"allocatable":{"nvidia.com/gpu":"8","nvidia.com/vgpu":"2","amd.com/gpu":"1"}}}`,
			map[string]int{"gpu": 1, "vgpu": 1}, false},
		"node refused":      {403, "no", map[string]int{"gpu": 1, "mig": 1, "renamed": 1}, true},
		"empty allocatable": {200, `{}`, map[string]int{"gpu": 1, "mig": 1, "renamed": 1}, true},
		"not JSON":          {200, `x`, map[string]int{"gpu": 1, "mig": 1, "renamed": 1}, true},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/pods":
				io.WriteString(w, pods)
			case "/api/v1/nodes/n1":
				w.WriteHeader(c.status)
				io.WriteString(w, c.node)
			default:
				http.NotFound(w, r)
			}
		}))
		k := &KubePods{Node: "n1", Base: srv.URL, Client: srv.Client()}
		got, err := k.Pods(context.Background())
		srv.Close()
		if err != nil {
			t.Fatal(name, err)
		}
		for _, p := range got {
			if p.GPURequest != c.want[p.Name] {
				t.Errorf("%s: %s = %d, want %d", name, p.Name, p.GPURequest, c.want[p.Name])
			}
		}
		if (k.NodeNotice() != "") != c.notice {
			t.Errorf("%s: notice = %q", name, k.NodeNotice())
		}
	}
}
