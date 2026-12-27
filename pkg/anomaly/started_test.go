// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package anomaly

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// A GPU request counts for a pod that has started, or that the exporter names.
// One agent round each, through to the findings.
func TestStartedPodsAndGPUUse(t *testing.T) {
	pod := func(name, status string) string {
		return `{"metadata":{"uid":"` + name + `","name":"` + name + `","namespace":"t"},"spec":{"nodeName":"n1",` +
			`"containers":[{"resources":{"limits":{"nvidia.com/gpu":"1"}}}]},"status":{` + status + `}}`
	}
	const (
		waiting  = `"phase":"Pending","containerStatuses":[{"state":{"waiting":{}}}]`
		initRuns = `"phase":"Pending","initContainerStatuses":[{"state":{"running":{}}}],"containerStatuses":[{"state":{"waiting":{}}}]`
		initDone = `"phase":"Pending","initContainerStatuses":[{"state":{"terminated":{}}}],"containerStatuses":[{"state":{"waiting":{}}}]`
		rejected = `"phase":"Failed"`
		ended    = `"phase":"Succeeded","containerStatuses":[{"state":{"terminated":{}}}]`
	)
	for _, tc := range []struct {
		name, pods, user string
		fb, request      int
		want             []string
	}{
		{"starting, no use", pod("p", waiting), "other", 0, 0, nil},
		{"starting, the exporter names it", pod("p", waiting), "p", 0, 1, nil},
		{"starting, use seen before the status", pod("p", waiting), "p", 900, 1, nil},
		{"no status yet, use seen", pod("p", `"phase":"Pending"`), "p", 900, 1, nil},
		{"init container on the GPU", pod("p", initRuns), "p", 900, 1, nil},
		{"between init and main containers", pod("p", initDone), "p", 0, 1, nil},
		{"just ended, memory freed", pod("p", ended), "p", 0, -1, nil},
		{"never starts, use by an unlisted pod", pod("p", waiting), "other", 900, 0, []string{IDOtherNode}},
		{"rejected, use by an unlisted pod", pod("p", rejected), "other", 900, -1, []string{IDOtherNode}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "pods.json")
			if err := os.WriteFile(file, []byte(`{"items":[`+tc.pods+`,{"metadata":{"uid":"web","name":"web","namespace":"t"},"spec":{"nodeName":"n1","containers":[{}]},"status":{"phase":"Running"}}]}`), 0o600); err != nil {
				t.Fatal(err)
			}
			labels := `{gpu="0",UUID="GPU-1",namespace="t",pod="` + tc.user + `",container="c"}`
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintf(w, "DCGM_FI_DEV_FB_USED%s %d\nDCGM_FI_DEV_GPU_UTIL%s 0\n", labels, tc.fb, labels)
			}))
			defer srv.Close()
			a := telemetry.NewAgent(telemetry.Config{Node: "n1", Pods: telemetry.FilePods(file), DCGMURL: srv.URL, Client: srv.Client()})
			recs, err := a.Collect(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			request := -1
			for _, r := range recs {
				if r.Type == telemetry.TypePod && r.Pod == "p" && r.GPURequest != nil {
					request = *r.GPURequest
				}
			}
			if request != tc.request {
				t.Errorf("request %d, want %d", request, tc.request)
			}
			var got []string
			for _, f := range Analyze(recs, DefaultConfig()) {
				if strings.HasPrefix(f.ID, "ANM-") {
					got = append(got, f.ID)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("findings %v, want %v", got, tc.want)
			}
		})
	}
}

// A finding on a pod whose claims were taken away says so.
func TestLostClaimsAreSaid(t *testing.T) {
	r := podRec("t", "p", 0, "None")
	r.LostClaims = 1
	got := Analyze([]telemetry.Record{r, usage("t", "p")}, DefaultConfig())
	if len(got) != 1 || got[0].ID != IDUsageNoRequest || !strings.Contains(got[0].Reason, "removed or replaced") {
		t.Errorf("%+v", got)
	}
}
