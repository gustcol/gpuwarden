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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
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
	for _, tool := range []string{"sh", "wget", "awk", "timeout", "head"} {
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

	rawFake := rawServer(t, "HTTP/1.1 500 \x1b[31mConnection refused\r\nContent-Length: 0\r\n\r\n")
	longCode := rawServer(t, "HTTP/1.1 4010000 no\r\n\r\n")
	bodyFake := stubServer(t, 200, "  HTTP/1.1 401 Unauthorized\nwget: server returned error: HTTP/1.1 401 x\n")
	silent := rawServer(t, "")
	drip := rawServer(t, "HTTP/1.1 200 OK\r\n\r\nnothing yet\n")
	dripMetrics := rawServer(t, "HTTP/1.1 200 OK\r\n\r\n"+stubMetrics)
	// A byte now and then keeps wget's own read timeout from ever firing.
	trickle := trickleServer(t)
	huge := stubServer(t, 200, strings.Repeat("x", b6MaxBytes+1)+"\n"+stubMetrics)

	one := func(proof, address string) []Target { return []Target{{address, proof}} }
	for name, c := range map[string]struct {
		targets []Target
		control string
		want    Outcome
		say     string
	}{
		"open":                 {one(proofLive, open), control, Found, "other namespaces are visible"},
		"only its own labels":  {one(proofLive, ownOnly), control, Found, "no pod labels of other namespaces"},
		"upper case labels":    {one(proofLive, upper), control, Found, "other namespaces are visible"},
		"one of two is open":   {[]Target{{closed, proofLive}, {open, proofLive}}, control, Found, "other namespaces are visible"},
		"password":             {one(proofNone, password), control, NotFound, "asks for a password"},
		"forbidden":            {one(proofNone, forbidden), control, NotFound, "asks for a password"},
		"silent and live":      {one(proofLive, silent), control, NotFound, "no answer"},
		"another port closed":  {[]Target{{closed, proofOther}, {silent, proofLive}}, control, NotFound, "no answer"},
		"silent, no proof":     {one(proofNone, silent), control, Errored, "nothing shows"},
		"wrong port":           {one(proofNone, closed), control, Errored, "nothing shows"},
		"live but refused":     {one(proofLive, closed), control, Errored, "refused"},
		"only other ports":     {one(proofOther, closed), control, Errored, "no answer"},
		"tls":                  {one(proofLive, tls), control, Errored, "status 400"},
		"not metrics":          {one(proofLive, page), control, Errored, "not metrics"},
		"one odd":              {[]Target{{silent, proofLive}, {tls, proofLive}}, control, Errored, "status 400"},
		"egress closed":        {one(proofLive, silent), silent, Errored, "own egress may be closed"},
		"open without control": {one(proofLive, open), closed, Found, "other namespaces are visible"},
		"unknown name":         {one(proofNone, "nosuch.invalid:9400"), control, Errored, "does not resolve"},
		// Nothing in an answer reads as another status or reaches the output.
		"reason phrase":   {one(proofLive, rawFake), control, Errored, "status 500"},
		"four digit code": {one(proofLive, longCode), control, Errored, ""},
		"status in body":  {one(proofLive, bodyFake), control, Errored, "not metrics"},
		// One slow or endless answer does not hide the next target.
		"silent then open":       {[]Target{{silent, proofLive}, {open, proofLive}}, control, Found, "other namespaces are visible"},
		"endless then open":      {[]Target{{drip, proofLive}, {open, proofLive}}, control, Found, "other namespaces are visible"},
		"endless":                {one(proofLive, drip), control, Errored, "not metrics"},
		"endless with metrics":   {one(proofLive, dripMetrics), control, Found, "visible"},
		"trickle then open":      {[]Target{{trickle, proofLive}, {open, proofLive}}, control, Found, "other namespaces are visible"},
		"too large":              {one(proofLive, huge), control, Errored, "not metrics"},
		"own, then silent stays": {[]Target{{ownOnly, proofLive}, {silent, proofLive}}, control, Found, "no pod labels of other"},
	} {
		start := time.Now()
		out, err := exec.Command("sh", "-c", b6ClientScript(c.targets, c.control, 1)).Output()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if d := time.Since(start); d > 12*time.Second {
			t.Errorf("%s: took %s", name, d)
		}
		got, detail := parseOutcome(string(out))
		if got != c.want || !strings.Contains(detail, c.say) {
			t.Errorf("%s: got %s %q, want %s %q", name, got, detail, c.want, c.say)
		}
		// Another tenant's names and the server's own words never leave.
		if strings.ContainsAny(string(out), "\x1b") || strings.Contains(string(out), "secret") || strings.Contains(string(out), "[31m") {
			t.Errorf("%s: output %q", name, out)
		}
	}
}

func trickleServer(t *testing.T) string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for r.Context().Err() == nil {
			if _, err := w.Write([]byte("x\n")); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(200 * time.Millisecond)
		}
	}))
	t.Cleanup(func() {
		s.CloseClientConnections()
		s.Close()
	})
	return strings.TrimPrefix(s.URL, "http://")
}

// rawServer answers every connection with the same bytes and then holds it
// open. With no bytes it stays silent.
func rawServer(t *testing.T, answer string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		l.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			go func() {
				buf := make([]byte, 4096)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte(answer))
			}()
		}
	}()
	return l.Addr().String()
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
	return f.env(t, func(o *Options) {
		o.Timeout = 3 * time.Minute
		if mod != nil {
			mod(o)
		}
	}).RunProbe(context.Background(), p)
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

func TestB6Proof(t *testing.T) {
	pod := func(ports, probe string) string {
		return `{"metadata":{"namespace":"mon","name":"e"},"spec":{"containers":[{"image":"mirror/dcgm-exporter@sha256:0","ports":` + ports + probe + `}]},"status":{"phase":"Running","podIP":"10.0.0.1","conditions":[{"type":"Ready","status":"True"}]}}`
	}
	two := `[{"containerPort":8081,"name":"debug"},{"containerPort":9500,"name":"metrics"}]`
	for name, c := range map[string]struct {
		pod  string
		want []Target
	}{
		"named metrics first, probe by name": {pod(two, `,"readinessProbe":{"httpGet":{"port":"metrics"}}`),
			[]Target{{"10.0.0.1:9500", proofLive}, {"10.0.0.1:8081", proofOther}}},
		"probe port that is not declared": {pod(`[]`, `,"readinessProbe":{"tcpSocket":{"port":9999}}`), []Target{{"10.0.0.1:9999", proofLive}}},
		"no probe":                        {pod(two, ""), []Target{{"10.0.0.1:9500", proofNone}, {"10.0.0.1:8081", proofNone}}},
		"probe of another host":           {pod(`[]`, `,"readinessProbe":{"httpGet":{"port":9400,"host":"x"}}`), []Target{{"10.0.0.1:9400", proofNone}}},
	} {
		f := b6Fake(c.pod, "")
		got, total, err := f.env(t, nil).C.ExporterTargets(context.Background())
		if err != nil || total != len(c.want) || !slices.Equal(got, c.want) {
			t.Errorf("%s: %v %d %v", name, got, total, err)
		}
	}
}

// What the client said before it was cut off still counts.
func TestB6FoundSurvivesFailure(t *testing.T) {
	pods := exporterPod("gpu-operator", "e1", "10.0.0.1", "True")
	f := b6Fake(pods, "RESULT FOUND http://10.0.0.1:9400/metrics\n")
	f.podStatus = func(ns, pod string) string {
		switch {
		case ns == TenantB:
			return "Failed/False"
		case strings.Contains(pod, "-server-") || strings.Contains(pod, "-stub-"):
			return "Running/True"
		}
		return "Succeeded/False"
	}
	if r := runB6(t, f, nil); r.Verdict != Leak {
		t.Errorf("%+v", r)
	}
}

func TestWriteTextEscapes(t *testing.T) {
	bad := "a\x1b[31mb\u202ec\rd\nsecond\x07"
	var out strings.Builder
	WriteText(&out, Report{Probes: []ProbeResult{{ID: "B6", Reason: bad, Isolated: &ModeResult{Detail: bad}}}})
	if strings.ContainsAny(out.String(), "\x1b\u202e\r\x07") || !strings.Contains(out.String(), "\n      second") {
		t.Errorf("%q", out.String())
	}
}
