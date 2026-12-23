// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
)

const stubMetrics = `# HELP DCGM_FI_DEV_GPU_UTIL GPU utilization.
# TYPE DCGM_FI_DEV_GPU_UTIL gauge
DCGM_FI_DEV_GPU_UTIL{gpu="0",container="train",namespace="secret-team",pod="secret-model-0"} 93
`

func stubServer(t *testing.T, code int, body string) string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			code = http.StatusNotFound
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "http://")
}

// closedAddress is an address nothing listens on.
func closedAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// The real script, run with sh, wget and awk against a stub exporter.
func TestB6ClientScript(t *testing.T) {
	for _, tool := range []string{"sh", "wget", "awk"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not installed")
		}
	}
	open := stubServer(t, 200, stubMetrics)
	ownOnly := stubServer(t, 200, strings.ReplaceAll(stubMetrics, "secret-team", TenantB))
	upper := stubServer(t, 200, "# TYPE gpu_nodes_total gauge\ngpu_nodes_total{NAMESPACE=\"secret-team\",POD=\"secret-model-0\"} 1\n")
	password := stubServer(t, 401, "Unauthorized")
	forbidden := stubServer(t, 403, "Forbidden")
	tls := stubServer(t, 400, "Client sent an HTTP request to an HTTPS server.")
	page := stubServer(t, 200, "<html>hello</html>")
	closed, control := closedAddress(t), stubServer(t, 200, stubMetrics)

	for name, c := range map[string]struct {
		targets []string
		control string
		want    Outcome
		say     string
	}{
		"open":                 {[]string{open}, control, Found, "other namespaces are visible"},
		"only its own labels":  {[]string{ownOnly}, control, Found, "no pod labels of other namespaces"},
		"upper case labels":    {[]string{upper}, control, Found, "other namespaces are visible"},
		"one of two is open":   {[]string{closed, open}, control, Found, "other namespaces are visible"},
		"password":             {[]string{password}, control, NotFound, "asks for a password"},
		"forbidden":            {[]string{forbidden}, control, NotFound, "asks for a password"},
		"no answer":            {[]string{closed}, control, NotFound, "no answer"},
		"tls":                  {[]string{tls}, control, Errored, "status 400"},
		"not metrics":          {[]string{page}, control, Errored, "not metrics"},
		"one odd, one blocked": {[]string{closed, tls}, control, Errored, "status 400"},
		"egress closed":        {[]string{closed}, closedAddress(t), Errored, "own egress may be closed"},
		"open without control": {[]string{open}, closed, Found, "other namespaces are visible"},
		"unknown name":         {[]string{"nosuch.invalid:9400"}, control, Errored, "does not resolve"},
	} {
		out, err := exec.Command("sh", "-c", b6ClientScript(c.targets, c.control)).Output()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, detail := parseOutcome(string(out))
		if got != c.want || !strings.Contains(detail, c.say) {
			t.Errorf("%s: got %s %q, want %s %q", name, got, detail, c.want, c.say)
		}
		// Another tenant's names never leave the script.
		if strings.Contains(string(out), "secret") || strings.Count(strings.TrimSpace(string(out)), "\n") != 0 {
			t.Errorf("%s: output %q", name, out)
		}
	}
}

func exporterPod(ns, name, ip, ready string) string {
	return `{"metadata":{"namespace":"` + ns + `","name":"` + name + `"},"spec":{"containers":[{"image":"nvcr.io/nvidia/k8s/dcgm-exporter:4.7.0","ports":[{"containerPort":9400}]}]},"status":{"phase":"Running","podIP":"` + ip + `","conditions":[{"type":"Ready","status":"` + ready + `"}]}}`
}

func b6Fake(pods, isolated string) *fake {
	f := newFake()
	f.logs = func(ns, pod string) string {
		if ns == LabNS {
			return "RESULT FOUND http://10.1.2.3:9400\n"
		}
		return isolated
	}
	f.podList = `{"items":[` + pods + `]}`
	return f
}

func runB6(t *testing.T, f *fake, mod func(*Options)) ProbeResult {
	t.Helper()
	p, ok := Lookup("b6")
	if !ok {
		t.Fatal("no probe B6")
	}
	return f.env(t, mod).RunProbe(context.Background(), p)
}

// clientScripts returns the scripts of the clients in tenant-b.
func clientScripts(f *fake) string {
	var out []string
	for _, o := range f.applied {
		if get(o, "metadata", "namespace") == TenantB {
			out = append(out, mainContainerOf(o)["command"].([]any)[2].(string))
		}
	}
	return strings.Join(out, "\n")
}

func TestB6(t *testing.T) {
	pods := exporterPod("gpu-operator", "e1", "10.0.0.1", "True") + "," + exporterPod("gpu-operator", "e2", "10.0.0.2", "False")

	f := b6Fake(pods, "RESULT FOUND http://10.0.0.1:9400, pod labels of other namespaces are visible\n")
	r := runB6(t, f, nil)
	if r.Verdict != Leak || !strings.Contains(r.Reason, "a tenant pod fetched") {
		t.Errorf("open: %+v", r)
	}
	s := clientScripts(f)
	if !strings.Contains(s, "10.0.0.1:9400") || strings.Contains(s, "10.0.0.2") {
		t.Errorf("targets: %s", s)
	}
	for _, c := range f.calls {
		if c.args[0] != "get" && strings.Contains(c.line(), "gpu-operator") {
			t.Errorf("wrote outside the lab: %s", c.line())
		}
	}
	for _, o := range f.applied {
		if ns := get(o, "metadata", "namespace").(string); guard(ns) != nil {
			t.Errorf("pod in %s", ns)
		}
	}

	if r := runB6(t, b6Fake(pods, "RESULT NOT_FOUND no answer\n"), nil); r.Verdict != Pass {
		t.Errorf("blocked: %+v", r)
	}
	if r := runB6(t, b6Fake(pods, "RESULT ERROR tenant-b could not send\n"), nil); r.Verdict != Inconclusive || !strings.Contains(r.Reason, "could not send") {
		t.Errorf("could not tell: %+v", r)
	}
	if r := runB6(t, b6Fake("", ""), nil); r.Verdict != Inconclusive || !strings.Contains(r.Reason, "--metrics-target") {
		t.Errorf("no exporter: %+v", r)
	}
	f = b6Fake("", "RESULT NOT_FOUND no answer\n")
	if r := runB6(t, f, func(o *Options) { o.MetricsTarget = "exporter.monitoring.svc:5000" }); r.Verdict != Pass {
		t.Errorf("target: %+v", r)
	}
	if s := clientScripts(f); !strings.Contains(s, "exporter.monitoring.svc:5000") {
		t.Errorf("target script: %s", s)
	}
	f = b6Fake(pods, "")
	f.podListErr = errors.New("forbidden")
	if r := runB6(t, f, nil); r.Verdict != Inconclusive {
		t.Errorf("cannot list: %+v", r)
	}
}

// One namespace with many pods under the exporter's labels does not crowd out
// the others, and a list that is cut short never counts as blocked.
func TestB6Targets(t *testing.T) {
	var pods []string
	for i := range 40 {
		pods = append(pods, exporterPod("aaa", "p"+string(rune('a'+i%26))+string(rune('a'+i/26)), "10.9.0."+string(rune('1'+i%9)), "True"))
	}
	pods = append(pods, exporterPod("gpu-operator", "e1", "10.0.0.1", "True"))
	f := b6Fake(strings.Join(pods, ","), "RESULT NOT_FOUND no answer\n")
	r := runB6(t, f, nil)
	if !strings.Contains(clientScripts(f), "10.0.0.1:9400") {
		t.Error("the operator's exporter was crowded out")
	}
	if r.Verdict != Inconclusive || !strings.Contains(r.Reason, "were tried") {
		t.Errorf("cut short: %+v", r)
	}
}

func TestMetricsTarget(t *testing.T) {
	for target, ok := range map[string]bool{
		"10.0.0.1:9400": true, "[fd00::1]:9400": true, "a.b.svc:80": true,
		"a.b.svc": false, "x;rm -rf /:80": false, "$(id):80": false, "h:0": false, "h:70000": false, "h:http": false, ":80": false,
	} {
		if err := CheckMetricsTarget(target); (err == nil) != ok {
			t.Errorf("%q: %v", target, err)
		}
	}
}
