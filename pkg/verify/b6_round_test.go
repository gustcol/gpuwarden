// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// What an answer holds cannot stall the client, redirect it or pass for a GPU
// metric.
func TestB6Answers(t *testing.T) {
	needClientTools(t)
	control, open := stubServer(t, 200, stubMetrics), stubServer(t, 200, stubMetrics)
	// One line that a scan which copies the rest of the line on each label
	// needs minutes for.
	oneLine := stubServer(t, 200, "# TYPE DCGM_FI_x gauge\nDCGM_FI_x{"+strings.Repeat(`namespace="tenant-b",`, 400_000)+"} 1\n")
	noBreaks := stubServer(t, 200, "# TYPE a gauge\n"+strings.Repeat("x", 7<<20))
	node := stubServer(t, 200, "# TYPE node_load1 gauge\nnode_load1 0.1\n")
	labels := func(name string) string {
		return stubServer(t, 200, "# TYPE xpum_power gauge\nxpum_power{"+name+"=\"secret-team\"} 1\n")
	}
	var followed bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		followed = true
		_, _ = w.Write([]byte(stubMetrics))
	}))
	t.Cleanup(target.Close)
	redirect := httptest.NewServer(http.RedirectHandler(target.URL+"/metrics", http.StatusFound))
	t.Cleanup(redirect.Close)

	for name, c := range map[string]struct {
		addresses []string
		want      Outcome
		say       string
	}{
		"one long line then open": {[]string{oneLine, open}, Found, "other namespaces are visible"},
		"no line breaks":          {[]string{noBreaks}, Errored, "other"},
		"only node metrics":       {[]string{node}, Errored, "other metrics"},
		"redirect":                {[]string{strings.TrimPrefix(redirect.URL, "http://")}, Errored, "status 302"},
		"kube_namespace":          {[]string{labels("kube_namespace")}, Found, "other namespaces are visible"},
		"pod_namespace":           {[]string{labels("pod_namespace")}, Found, "other namespaces are visible"},
	} {
		var targets []Target
		for _, a := range c.addresses {
			targets = append(targets, Target{a, proofLive})
		}
		ctx, stop := context.WithTimeout(context.Background(), 30*time.Second)
		cmd := exec.CommandContext(ctx, "sh", "-c", b6ClientScript(targets, control, 2, time.Minute, 0))
		cmd.WaitDelay = time.Second
		start := time.Now()
		out, err := cmd.Output()
		stop()
		got, detail := parseOutcome(string(out))
		if err != nil || got != c.want || !strings.Contains(detail, c.say) || time.Since(start) > 20*time.Second {
			t.Errorf("%s: %v after %s: %s %q, want %s %q", name, err, time.Since(start), got, detail, c.want, c.say)
		}
	}
	if followed {
		t.Error("the redirect was followed")
	}
}

// labeled builds a pod of the list. containers is the JSON of its containers.
func labeled(name, uid, phase, ready, containers string) string {
	return `{"metadata":{"namespace":"gpu-operator","name":"` + name + `","uid":"` + uid + `"},"spec":{"containers":[` + containers +
		`]},"status":{"phase":"` + phase + `","podIP":"10.0.0.1","conditions":[{"type":"Ready","status":"` + ready + `"}]}}`
}

const dcgmContainer = `{"image":"nvcr.io/nvidia/k8s/dcgm-exporter:4","ports":[{"containerPort":9400}],"readinessProbe":{"httpGet":{"port":9400}}}`

// A pod that was not tested leaves nothing to call blocked.
func TestB6SkippedPods(t *testing.T) {
	const dropped = "RESULT NOT_FOUND the connect timed out\n"
	tested := labeled("e1", "u1", "Running", "True", dcgmContainer)
	for name, pods := range map[string]string{
		"one not ready":      tested + "," + labeled("e2", "u2", "Running", "False", dcgmContainer),
		"being deleted":      tested + "," + strings.Replace(labeled("e2", "u2", "Running", "True", dcgmContainer), `"uid":"u2"`, `"uid":"u2","deletionTimestamp":"2026-01-01T00:00:00Z"`, 1),
		"pending":            tested + "," + labeled("e2", "u2", "Pending", "False", dcgmContainer),
		"the only ready one": labeled("e1", "u1", "Running", "False", dcgmContainer) + `,` + labeled("t", "u3", "Running", "True", dcgmContainer),
	} {
		r := runList(t, pods, pods, dropped)
		if r.Verdict != Inconclusive || !strings.Contains(r.Reason, "not tested") || !strings.Contains(r.Reason, "gpu-operator/e") {
			t.Errorf("%s: %s %s", name, r.Verdict, r.Reason)
		}
		if r := runList(t, pods, pods, "RESULT FOUND http://10.0.0.1:9400/metrics\n"); r.Verdict != Leak {
			t.Errorf("%s, reachable: %s %s", name, r.Verdict, r.Reason)
		}
	}
	// A finished pod serves nothing.
	done := tested + "," + labeled("old", "u9", "Failed", "False", dcgmContainer)
	if r := runList(t, done, done, dropped); r.Verdict != Pass || !strings.Contains(r.Isolated.Detail, "gpu-operator/e1") {
		t.Errorf("finished: %s %s", r.Verdict, r.Reason)
	}
	// The pod was replaced while the client ran.
	after := labeled("e1", "u2", "Running", "True", dcgmContainer)
	if r := runList(t, tested, after, dropped); r.Verdict != Inconclusive || !strings.Contains(r.Reason, "changed") {
		t.Errorf("replaced: %s %s", r.Verdict, r.Reason)
	}
}

// Every declared TCP port of a tested pod is tried, whichever container has it.
func TestB6SidecarPorts(t *testing.T) {
	pod := labeled("e1", "u1", "Running", "True", dcgmContainer+`,{"image":"nginx","ports":[{"containerPort":8080},{"containerPort":53,"protocol":"UDP"}]}`)
	found, err := b6Fake(pod, "").env(t, nil).C.ExporterTargets(context.Background())
	got, total := found.Targets, found.Total
	want := []Target{{"10.0.0.1:9400", proofLive}, {"10.0.0.1:8080", proofNone}}
	if err != nil || total != 2 || len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("%v %d %v", got, total, err)
	}
}

func runList(t *testing.T, before, after, isolated string) ProbeResult {
	t.Helper()
	f := b6Fake(before, isolated)
	f.podListLater = `{"items":[` + after + `]}`
	return runB6(t, f, nil)
}
