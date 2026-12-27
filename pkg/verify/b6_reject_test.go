// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A refused connection counts only for a port the control pod read. A closed
// port alone never passes, not even one the kubelet's probe answered on.
func TestB6RefusedNeedsTheControlPod(t *testing.T) {
	needClientTools(t)
	control, closed, open := stubServer(t, 200, stubMetrics), closedAddress(t), stubServer(t, 200, stubMetrics)
	for name, c := range map[string]struct {
		targets []Target
		control string
		want    Outcome
	}{
		"read by the control pod":          {[]Target{{closed, proofSeen}}, control, NotFound},
		"live by the kubelet probe only":   {[]Target{{closed, proofLive}}, control, Errored},
		"nothing shows it":                 {[]Target{{closed, proofNone}}, control, Errored},
		"exporter not identified":          {[]Target{{closed, proofUnknown}}, control, Errored},
		"one port read, one not":           {[]Target{{closed, proofSeen}, {closedAddress(t), proofNone}}, control, Errored},
		"the stub refuses too":             {[]Target{{closed, proofSeen}}, closedAddress(t), Errored},
		"refused port beside an open one":  {[]Target{{closed, proofSeen}, {open, proofSeen}}, control, Found},
		"asks for a password, other shuts": {[]Target{{closed, proofSeen}, {stubServer(t, 401, "no"), proofLive}}, control, NotFound},
	} {
		out, err := exec.Command("sh", "-c", b6ClientScript(c.targets, c.control, 1, time.Minute, time.Second)).Output()
		if got, detail := parseOutcome(string(out)); err != nil || got != c.want {
			t.Errorf("%s: %s %q (%v), want %s", name, got, detail, err, c.want)
		}
	}
}

func TestB6WitnessScript(t *testing.T) {
	needClientTools(t)
	open := stubServer(t, 200, stubMetrics)
	password := stubServer(t, 401, "no")
	unidentified := stubServer(t, 401, "no")
	targets := []Target{{open, proofNone}, {password, proofNone}, {unidentified, proofUnknown},
		{stubServer(t, 200, "<html>SERVES 192.0.2.1:9400</html>\n"), proofLive}, {closedAddress(t), proofLive}}
	out, err := exec.Command("sh", "-c", b6WitnessScript(targets, 1, time.Minute, time.Second, 0)).Output()
	if err != nil {
		t.Fatal(err)
	}
	served := b6Served(string(out), targets)
	if len(served) != 2 || !served[open] || !served[password] {
		t.Errorf("%v\n%s", served, out)
	}
	if strings.Contains(string(out), "secret-team") {
		t.Errorf("metrics were printed: %s", out)
	}
	if got := b6Served("SERVES 192.0.2.1:9400\nSERVES "+open+" x\n", targets); len(got) != 0 {
		t.Errorf("an address that was not asked for: %v", got)
	}
}

// witnessFake is a cluster whose control pod logs before, then one more round
// every time it is read.
func witnessFake(pods, client, before, later string) *fake {
	f := b6Fake(pods, client)
	// later is what the control pod logs once the client has run.
	reads, ran := 0, false
	f.logs = func(ns, pod string) string {
		switch {
		case strings.Contains(pod, "witness"):
			log := before + "ROUND 100\n"
			if ran {
				log += later
			}
			for i := range reads {
				log += fmt.Sprintf("ROUND %d\n", 101+i)
			}
			reads++
			return log
		case ns == LabNS:
			return "RESULT FOUND http://10.1.2.3:9400\n"
		}
		ran = true
		return client
	}
	return f
}

const (
	serves    = "SERVES 10.0.0.1:9400\n"
	seenProof = "'seen/10.0.0.1:9400'"
	refusedOK = "REFUSED 10.0.0.1:9400\nRESULT NOT_FOUND refused\n"
)

func TestB6ControlPodRuns(t *testing.T) {
	pods := exporterPod("gpu-operator", "e1", "10.0.0.1", "True")
	for name, c := range map[string]struct {
		before, later, client string
		want                  Verdict
		say                   string
		seen                  bool
	}{
		"watched all along":  {serves, "", refusedOK, Pass, "watched 1 refused of 1 ports while the client ran; a port closed for less than 5 seconds", true},
		"closed for a while": {serves, "LOST 10.0.0.1:9400\n", refusedOK, Inconclusive, "may be a closed port", true},
		"a long gap":         {serves, "ROUND 140\n", refusedOK, Inconclusive, "often enough", true},
		"two slow rounds":    {serves, "ROUND 103\nROUND 106\n", refusedOK, Inconclusive, "often enough", true},
		"never read":         {"", "", "RESULT ERROR 10.0.0.1:9400 refused the connection: x\n", Inconclusive, "allow gpuwarden-e4", false},
		"leak":               {serves, "", "RESULT FOUND http://10.0.0.1:9400, x\n", Leak, "fetched", true},
	} {
		f := witnessFake(pods, c.client, c.before, c.later)
		r := runB6(t, f, nil)
		if r.Verdict != c.want || !strings.Contains(r.Isolated.Detail+r.Reason, c.say) || strings.Contains(clientScripts(f), seenProof) != c.seen {
			t.Errorf("%s: %s %q %q", name, r.Verdict, r.Reason, r.Isolated.Detail)
		}
		for _, o := range f.applied {
			if get(o, "metadata", "namespace") == TenantB && c.seen && get(o, "spec", "nodeName") != "node1" {
				t.Errorf("%s: the client is not on the node of the control pod: %v", name, o["spec"])
			}
		}
	}
}

// A control pod that stopped reading proves nothing about the client's run.
func TestB6ControlPodStopped(t *testing.T) {
	f := witnessFake(exporterPod("gpu-operator", "e1", "10.0.0.1", "True"), refusedOK, serves, "")
	f.logs = func(ns, pod string) string {
		switch {
		case strings.Contains(pod, "witness"):
			return serves + "ROUND 100\n"
		case ns == LabNS:
			return "RESULT FOUND http://10.1.2.3:9400\n"
		}
		return refusedOK
	}
	if r := runB6(t, f, nil); r.Verdict != Inconclusive || !strings.Contains(r.Reason, "stopped reading") {
		t.Errorf("%s %q", r.Verdict, r.Reason)
	}
}

// A node may let its own pods in to a port on the host network and turn others
// away, so a refusal there never counts.
func TestB6HostNetworkRefusal(t *testing.T) {
	pod := strings.Replace(exporterPod("gpu-operator", "e1", "10.0.0.1", "True"), `"spec":{`, `"spec":{"hostNetwork":true,`, 1)
	f := witnessFake(pod, "RESULT ERROR 10.0.0.1:9400 refused the connection: x\n", serves, "")
	r := runB6(t, f, nil)
	if r.Verdict != Inconclusive || strings.Contains(clientScripts(f), seenProof) || !strings.Contains(r.Reason, "host network") {
		t.Errorf("%s %q", r.Verdict, r.Reason)
	}
}

// A node's firewall may drop what comes from other nodes and let its own pods
// and the kubelet in, so a dropped connection on the host network never counts.
func TestB6HostNetworkDrop(t *testing.T) {
	needClientTools(t)
	pod := strings.Replace(listed(`{"hostNetwork":true,"containers":[`+exporterWith("")+`]}`), "u1", "u2", 1)
	f := witnessFake(pod, "RESULT NOT_FOUND timed out\n", "", "")
	runB6(t, f, nil)
	if s := clientScripts(f); strings.Contains(s, "'live/10.0.0.1:9400'") || !strings.Contains(s, "'none/10.0.0.1:9400'") {
		t.Error("the kubelet's probe counts for a port on the host network")
	}
}

// The client's own egress rules can close what it cannot reach, also when they
// let it reach the stub in the lab namespace.
func TestB6TenantEgress(t *testing.T) {
	const toLab = `{"spec":{"podSelector":{},"policyTypes":["Egress"],"egress":[{"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"gpuwarden-e4"}}}]}]}}`
	const all = `{"spec":{"podSelector":{},"policyTypes":["Egress"],"egress":[{}]}}`
	const deny = `{"spec":{"podSelector":{},"policyTypes":["Ingress","Egress"]}}`
	const allSome = `{"spec":{"podSelector":{"matchLabels":{"app":"x"}},"policyTypes":["Egress"],"egress":[{}]}}`
	const ingress = `{"spec":{"podSelector":{},"policyTypes":["Ingress"]}}`
	const ingressRules = `{"spec":{"podSelector":{},"policyTypes":["Ingress"],"egress":[{}]}}`
	pods := exporterPod("gpu-operator", "e1", "10.0.0.1", "True")
	for name, c := range map[string]struct {
		items, client string
		want          Verdict
	}{
		"only to the lab":             {toLab, refusedOK, Inconclusive},
		"only to the lab, dropped":    {toLab, "RESULT NOT_FOUND timed out\n", Inconclusive},
		"deny":                        {deny, refusedOK, Inconclusive},
		"allow all for other pods":    {toLab + "," + allSome, refusedOK, Inconclusive},
		"lab procedure":               {deny + "," + all, refusedOK, Pass},
		"ingress only":                {ingress, refusedOK, Pass},
		"ingress only with egress":    {toLab + "," + ingressRules, refusedOK, Inconclusive},
		"a password, whatever egress": {toLab, "RESULT NOT_FOUND " + b6Password + "\n", Pass},
	} {
		f := witnessFake(pods, c.client, serves, "")
		f.netpols = `{"items":[` + c.items + `]}`
		if r := runB6(t, f, nil); r.Verdict != c.want {
			t.Errorf("%s: %s %q", name, r.Verdict, r.Reason)
		}
	}
}

// flaky listens on an address that the test can close and open again.
type flaky struct {
	address string
	server  *http.Server
}

func (f *flaky) open(t *testing.T) {
	t.Helper()
	l, err := net.Listen("tcp", f.address)
	if err != nil {
		t.Error(err)
		return
	}
	f.server = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(stubMetrics)) })}
	go func() { _ = f.server.Serve(l) }()
}

// The control pod's own script sees an exporter that stops listening for as
// long as the client takes to call a port refused.
func TestB6WitnessSeesAClosedSpell(t *testing.T) {
	needClientTools(t)
	exporter := &flaky{address: closedAddress(t)}
	exporter.open(t)
	targets := []Target{{exporter.address, proofNone}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(4 * time.Second)
		_ = exporter.server.Close()
		time.Sleep(b6Refused * time.Second)
		exporter.open(t)
	}()
	out, err := exec.Command("sh", "-c", b6WitnessScript(targets, 1, time.Minute, time.Second, 14*time.Second)).Output()
	<-done
	_ = exporter.server.Close()
	if err != nil {
		t.Fatal(err)
	}
	if why := b6Watched(string(out), targets, b6Refused); !strings.Contains(why, "closed") {
		t.Errorf("%q\n%s", why, out)
	}
}

// A port that is refused only for a moment is not called refused.
func TestB6ShortRefusalIsNotOne(t *testing.T) {
	needClientTools(t)
	exporter := &flaky{address: closedAddress(t)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(2 * time.Second)
		exporter.open(t)
	}()
	out, err := exec.Command("sh", "-c", b6ClientScript([]Target{{exporter.address, proofSeen}}, stubServer(t, 200, stubMetrics), 1, time.Minute, 0)).Output()
	<-done
	_ = exporter.server.Close()
	if got, detail := parseOutcome(string(out)); err != nil || got != Found {
		t.Errorf("%s %q %v", got, detail, err)
	}
}

// An exporter that restarted while the probe ran is not the one that was read.
func TestB6RestartVoidsThePass(t *testing.T) {
	pod := func(restarts string) string {
		return strings.Replace(exporterPod("gpu-operator", "e1", "10.0.0.1", "True"), `"phase"`, `"containerStatuses":[{"restartCount":`+restarts+`}],"phase"`, 1)
	}
	f := b6Fake(pod("0"), "RESULT NOT_FOUND no answer\n")
	f.podListLater = `{"items":[` + pod("1") + `]}`
	if r := runB6(t, f, nil); r.Verdict != Inconclusive || !strings.Contains(r.Reason, "changed") {
		t.Errorf("%s %q", r.Verdict, r.Reason)
	}
}

// Many ports make the rounds of the control pod slow. A timeout needs no watch,
// and the client waits longer between the two connects of a refusal.
func TestB6SlowRounds(t *testing.T) {
	pods := exporterPod("gpu-operator", "e1", "10.0.0.1", "True")
	slow := "ROUND 80\nROUND 87\nROUND 94\n"
	f := witnessFake(pods, "RESULT NOT_FOUND timed out\n", serves+slow, "ROUND 200\n")
	if r := runB6(t, f, nil); r.Verdict != Pass || strings.Contains(r.Reason, "control pod") {
		t.Errorf("dropped: %s %q", r.Verdict, r.Reason)
	}
	for log, want := range map[string]int{
		"ROUND 1\nROUND 2\nROUND 3\n":    5,
		"ROUND 1\nROUND 8\nROUND 15\n":   29,
		"ROUND 1\nROUND 90\nROUND 180\n": b6RefusedMax,
		"ROUND 1\n":                      b6RefusedMax,
	} {
		if got := b6Gap(log); got != want {
			t.Errorf("%q: gap %d, want %d", log, got, want)
		}
	}
	targets := []Target{{"10.0.0.1:9400", proofSeen}}
	if why := b6Watched("ROUND 1\nROUND 8\nROUND 15\n", targets, 29); why != "" {
		t.Error(why)
	}
	if s := b6ClientScript(targets, "10.0.0.2:9400", 1, time.Minute, 0, 29); !strings.Contains(s, "sleep 29;") {
		t.Error("the client does not wait for the gap")
	}
}
