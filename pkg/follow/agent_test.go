// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package follow_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/follow"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

type agentPods struct{}

func (agentPods) Pods(context.Context) ([]telemetry.PodInfo, error) {
	return []telemetry.PodInfo{{Namespace: "team-b", Name: "web", UID: "u2"}}, nil
}

// The real agent writes no usage record for an idle GPU that no pod holds. Its
// heartbeat is what shows that the exporter and the processes were read: the
// node is judged on, and the finding of a use that stopped ends. With an
// exporter that cannot be read, neither happens.
func TestIdleNodeAsTheAgentWritesIt(t *testing.T) {
	for _, broken := range []bool{false, true} {
		n := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			pod, ns, util := "web", "team-b", 90
			if n >= 40 {
				if broken {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				pod, ns, util = "", "", 0
			}
			fmt.Fprintf(w, "DCGM_FI_DEV_GPU_UTIL{gpu=\"0\",UUID=\"GPU-1\",namespace=\"%s\",pod=\"%s\",container=\"\"} %d\nDCGM_FI_DEV_FB_USED{gpu=\"0\",UUID=\"GPU-1\",namespace=\"%s\",pod=\"%s\",container=\"\"} %d\n", ns, pod, util, ns, pod, util*10)
		}))
		defer srv.Close()
		f := resumed(t, options())
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var out bytes.Buffer
		var res follow.Result
		var changes []string
		step := func() {
			f.Feed(0, out.Bytes(), at(n))
			out.Reset()
			res = f.Tick(at(n))
			for _, c := range res.Changes {
				changes = append(changes, c.Kind)
			}
			if n++; n == 240 {
				cancel()
			}
		}
		a := telemetry.NewAgent(telemetry.Config{Node: "n1", Interval: time.Millisecond, Pods: agentPods{}, DCGMURL: srv.URL,
			HostPID: true, ProcRoot: t.TempDir(), Now: func() time.Time { return at(n) }, Out: &out, Logf: func(string, ...any) {}})
		// One round at a time, so that the clock is that of the test.
		for n < 240 {
			if err := a.Run(ctx, true); err != nil && !broken {
				t.Fatal(err)
			}
			step()
		}
		want := []string{"raised", "ended"}
		if broken {
			want = want[:1]
		}
		if !slices.Equal(changes, want) || broken == (len(res.Gaps) == 0) || res.JudgedUntil.Before(at(200)) != broken {
			t.Errorf("broken %t: changes %q, judged until %s, gaps %q", broken, changes, res.JudgedUntil, res.Gaps)
		}
	}
}
