// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// goExporter answers as dcgm-exporter 4.8.4 to 4.10.0 does: nothing, with 200,
// when the request's context is canceled before the metrics are gathered. Go
// cancels it when the client closes its sending side.
func goExporter(t *testing.T, gather time.Duration) string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Context().Err() != nil {
			return
		}
		time.Sleep(gather)
		if errors.Is(r.Context().Err(), context.Canceled) {
			return
		}
		_, _ = w.Write([]byte(stubMetrics))
	}))
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "http://")
}

func TestB6GoExporter(t *testing.T) {
	needClientTools(t)
	control := stubServer(t, 200, stubMetrics)
	for _, ms := range []int{0, 5, 50, 300, 2000} {
		target := goExporter(t, time.Duration(ms)*time.Millisecond)
		out, err := exec.Command("sh", "-c", b6ClientScript([]Target{{target, proofLive}}, control, 3, time.Minute, 0)).Output()
		if got, detail := parseOutcome(string(out)); err != nil || got != Found {
			t.Errorf("gather %d ms: %v %s %q", ms, err, got, detail)
		}
	}
}

// listed builds a ready pod of the list from the JSON of its spec.
func listed(spec string) string {
	return `{"metadata":{"namespace":"gpu-operator","name":"e1","uid":"u1"},"spec":` + spec +
		`,"status":{"phase":"Running","podIP":"10.0.0.1","conditions":[{"type":"Ready","status":"True"}]}}`
}

func exporterWith(extra string) string {
	return `{"image":"nvcr.io/nvidia/k8s/dcgm-exporter:4","ports":[{"containerPort":9400}],"readinessProbe":{"httpGet":{"port":9400}}` + extra + `}`
}

// "Blocked" needs every one of these to hold.
func TestB6PassNeeds(t *testing.T) {
	const dropped = "RESULT NOT_FOUND the connect timed out\n"
	plain := exporterWith("")
	for name, c := range map[string]struct {
		spec, say string
	}{
		"nothing else":          {`{"containers":[` + plain + `]}`, ""},
		"an init container":     {`{"containers":[` + plain + `],"initContainers":[{"image":"busybox"}]}`, ""},
		"sidecar with a port":   {`{"containers":[` + plain + `,{"image":"nginx","ports":[{"containerPort":8080}]}]}`, ""},
		"listen address set":    {`{"containers":[` + exporterWith(`,"env":[{"name":"DCGM_EXPORTER_LISTEN","value":":9400"}]`) + `]}`, ""},
		"sidecar without port":  {`{"containers":[` + plain + `,{"image":"nginx"}]}`, "declares no TCP port"},
		"UDP port only":         {`{"containers":[` + plain + `,{"image":"nginx","ports":[{"containerPort":53,"protocol":"UDP"}]}]}`, "declares no TCP port"},
		"native sidecar":        {`{"containers":[` + plain + `],"initContainers":[{"image":"nginx","restartPolicy":"Always"}]}`, "declares no TCP port"},
		"listen from reference": {`{"containers":[` + exporterWith(`,"env":[{"name":"DCGM_EXPORTER_LISTEN","valueFrom":{}}]`) + `]}`, "which port"},
		"listen from envFrom":   {`{"containers":[` + exporterWith(`,"envFrom":[{}]`) + `]}`, "which port"},
		"config file variable":  {`{"containers":[` + exporterWith(`,"env":[{"name":"DCGM_EXPORTER_CONFIG_FILE","value":"/etc/dcgm-exporter/config.yaml"}]`) + `]}`, "DCGM_EXPORTER_LISTEN on its container settles it"},
		"config file":           {`{"containers":[` + exporterWith(`,"args":["--config-file=/c.yaml"]`) + `]}`, "which port"},
		"mounted image config":  {`{"containers":[` + exporterWith(`,"volumeMounts":[{"name":"c","mountPath":"/etc/dcgm-exporter"}]`) + `]}`, "which port"},
		"wrapped in a shell":    {`{"containers":[` + exporterWith(`,"command":["sh","-c","exec dcgm-exporter -a :1234"]`) + `]}`, "which port"},
		"systemd socket":        {`{"containers":[` + exporterWith(`,"args":["--web-systemd-socket"]`) + `]}`, "which port"},
		"host port":             {`{"containers":[` + plain + `,{"image":"nginx","ports":[{"containerPort":8080,"hostPort":8080}]}]}`, "hostPort"},
		"ephemeral container":   {`{"containers":[` + plain + `],"ephemeralContainers":[{"image":"busybox"}]}`, "ephemeral"},
	} {
		pod := listed(c.spec)
		r := runList(t, pod, pod, dropped)
		if want := Pass; c.say != "" {
			want = Inconclusive
			if r.Verdict != want || !strings.Contains(r.Reason, c.say) {
				t.Errorf("%s: %s %s", name, r.Verdict, r.Reason)
			}
		} else if r.Verdict != want {
			t.Errorf("%s: %s %s", name, r.Verdict, r.Reason)
		}
	}
	// The pod is being deleted by the time the client is done.
	pod := listed(`{"containers":[` + plain + `]}`)
	after := strings.Replace(pod, `"uid":"u1"`, `"uid":"u1","deletionTimestamp":"2026-01-01T00:00:00Z"`, 1)
	if r := runList(t, pod, after, dropped); r.Verdict != Inconclusive || !strings.Contains(r.Reason, "changed") {
		t.Errorf("terminating: %s %s", r.Verdict, r.Reason)
	}
}

// The exporter's own port is tried even when the pod declares only another.
func TestB6ListenPort(t *testing.T) {
	health := `,"ports":[{"containerPort":9401}],"readinessProbe":{"httpGet":{"port":9401}}`
	for name, c := range map[string]struct {
		extra string
		want  []Target
	}{
		"default": {"", []Target{{"10.0.0.1:9400", proofNone}, {"10.0.0.1:9401", proofLive}}},
		"variable": {`,"env":[{"name":"DCGM_EXPORTER_LISTEN","value":"0.0.0.0:9500"}]`,
			[]Target{{"10.0.0.1:9500", proofNone}, {"10.0.0.1:9401", proofLive}}},
		"flag wins": {`,"args":["-a",":9600"],"env":[{"name":"DCGM_EXPORTER_LISTEN","value":":9500"}]`,
			[]Target{{"10.0.0.1:9600", proofNone}, {"10.0.0.1:9401", proofLive}}},
		"unknown": {`,"env":[{"name":"DCGM_EXPORTER_LISTEN","valueFrom":{}}]`,
			[]Target{{"10.0.0.1:9400", proofNone}, {"10.0.0.1:9401", proofLive}}},
	} {
		pod := listed(`{"containers":[{"image":"x/dcgm-exporter:4"` + health + c.extra + `}]}`)
		found, err := b6Fake(pod, "").env(t, nil).C.ExporterTargets(context.Background())
		if err != nil || len(found.Targets) != 2 || found.Targets[0] != c.want[0] || found.Targets[1] != c.want[1] {
			t.Errorf("%s: %v %v", name, found.Targets, err)
		}
	}
	// Both address families of a pod are tried.
	two := strings.Replace(listed(`{"containers":[`+exporterWith("")+`]}`), `"podIP":"10.0.0.1"`, `"podIP":"10.0.0.1","podIPs":[{"ip":"10.0.0.1"},{"ip":"fd00::1"}]`, 1)
	found, err := b6Fake(two, "").env(t, nil).C.ExporterTargets(context.Background())
	if err != nil || found.Total != 2 || found.Targets[1].Address != "[fd00::1]:9400" {
		t.Errorf("two addresses: %v %v", found.Targets, err)
	}
}

// Nothing tells that a target typed by hand is the exporter.
func TestB6TypedTargetNeverBlocked(t *testing.T) {
	f := b6Fake("", "RESULT NOT_FOUND the exporter asks for a password\n")
	r := runB6(t, f, func(o *Options) { o.MetricsTarget = "10.0.0.9:9400" })
	if r.Verdict != Inconclusive || !strings.Contains(clientScripts(f), "'unknown/10.0.0.9:9400'") {
		t.Errorf("%s %s", r.Verdict, r.Reason)
	}
}

// The probe checks a typed target itself, not only the command line.
func TestB6TypedTargetChecked(t *testing.T) {
	f := b6Fake("", "RESULT FOUND x\n")
	r := runB6(t, f, func(o *Options) { o.MetricsTarget = "h';id;':80" })
	if r.Verdict != Inconclusive || !strings.Contains(r.Reason, "invalid metrics target") || clientScripts(f) != "" {
		t.Errorf("%s %s", r.Verdict, r.Reason)
	}
}

// More ports than were tried can never pass, whatever the client said.
func TestB6UntriedNeverBlocked(t *testing.T) {
	found := Exporters{Total: 3, Tested: []string{"mon/e"}}
	if why := whyNotBlocked(found, 2, found, nil); !strings.Contains(why, "only 2 of 3") {
		t.Errorf("untried: %q", why)
	}
	if why := whyNotBlocked(found, 3, found, nil); why != "" {
		t.Errorf("all tried: %q", why)
	}
}

// The hint is given only when setting the variable would settle the port, and a
// pass says which ports it cannot speak for.
func TestB6ListenHint(t *testing.T) {
	const dropped = "RESULT NOT_FOUND the connect timed out\n"
	pod := listed(`{"containers":[` + exporterWith(`,"command":["sh","-c","exec dcgm-exporter"]`) + `]}`)
	if r := runList(t, pod, pod, dropped); strings.Contains(r.Reason, "settles it") {
		t.Errorf("wrapper: %s", r.Reason)
	}
	pod = listed(`{"containers":[` + exporterWith("") + `]}`)
	if r := runList(t, pod, pod, dropped); r.Verdict != Pass || !strings.Contains(r.Isolated.Detail, "does not declare is not seen") {
		t.Errorf("pass: %s %s", r.Verdict, r.Isolated.Detail)
	}
}
