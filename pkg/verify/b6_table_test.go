// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Stand-ins for nc and wget that answer as BusyBox 1.37 does, chosen by the
// host name "<connect>-<answer>". The connect outcomes cannot all be had from
// a test server: a dropped connect needs a firewall.
const fakeNC = `#!/bin/sh
for a; do h=$p; p=$a; done
case "$h" in
refused-*) exit 1 ;;
timedout-*) echo "nc: $h ($h:$p): Connection timed out" >&2; exit 1 ;;
*) echo "$h ($h:$p) open" >&2; exit 0 ;;
esac`

const fakeWget = `#!/bin/sh
for a; do url=$a; done
h=${url#http://}; h=${h%%:*}
status() { printf '  HTTP/1.1 %s\r\n' "$1" >&2; }
case "$h" in
refused-*) echo "wget: can't connect to remote host ($h): Connection refused" >&2; exit 1 ;;
timedout-*) echo "wget: download timed out" >&2; exit 1 ;;
*-metrics) status "200 OK"; printf '%s\n' '# TYPE m gauge' 'm{namespace="other"} 1' ;;
*-status) status "500 Oops"; echo "wget: server returned error: HTTP/1.1 500 Oops" >&2; exit 1 ;;
*-password) status "401 Unauthorized"; echo "wget: server returned error: HTTP/1.1 401 Unauthorized" >&2; exit 1 ;;
*-content) status "200 OK"; echo '<html></html>' ;;
*-none) echo "wget: download timed out" >&2; exit 1 ;;
*-cut) status "200 OK"; echo 'half a li'; sleep 5 ;;
esac`

// NOT_FOUND has two rows only: a connect that times out on a live port, and a
// 401 from an exporter that was identified. Everything else that is not
// metrics is "could not tell".
func TestB6Table(t *testing.T) {
	dir := t.TempDir()
	for name, script := range map[string]string{"nc": fakeNC, "wget": fakeWget} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	run := func(control string, targets ...Target) (Outcome, string) {
		cmd := exec.Command("sh", "-c", b6ClientScript(targets, control, 1))
		cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		return parseOutcome(string(out))
	}
	const stub = "opened-metrics:9400"
	to := func(proof, host string) Target { return Target{host + ":9400", proof} }
	for _, proof := range []string{"live", "none", "unknown"} {
		for _, connect := range []string{"refused", "timedout", "opened"} {
			for _, answer := range []string{"metrics", "status", "password", "content", "none", "cut"} {
				want := Errored
				switch {
				case connect == "opened" && answer == "metrics":
					want = Found
				case connect == "opened" && answer == "password" && proof != "unknown":
					want = NotFound
				case connect == "timedout" && proof == "live":
					want = NotFound
				}
				if got, detail := run(stub, to(proof, connect+"-"+answer)); got != want {
					t.Errorf("proof %s, connect %s, answer %s: got %s %q, want %s", proof, connect, answer, got, detail, want)
				}
			}
		}
	}
	dropped := to("live", "timedout-x")
	for name, c := range map[string]struct {
		control string
		targets []Target
		want    Outcome
		say     string
	}{
		"every target dropped":       {stub, []Target{dropped, dropped}, NotFound, ""},
		"one of them not live":       {stub, []Target{dropped, to("none", "timedout-x")}, Errored, ""},
		"one of them refused":        {stub, []Target{dropped, to("live", "refused-x")}, Errored, "refused"},
		"one of them open and quiet": {stub, []Target{dropped, to("live", "opened-none")}, Errored, "reachable"},
		"the stub is dropped too":    {"timedout-x:9400", []Target{dropped}, Errored, "own egress may be closed"},
		"found after all of these":   {stub, []Target{dropped, to("live", "opened-none"), to("none", "opened-metrics")}, Found, ""},
	} {
		if got, detail := run(c.control, c.targets...); got != c.want || !strings.Contains(detail, c.say) {
			t.Errorf("%s: got %s %q, want %s %q", name, got, detail, c.want, c.say)
		}
	}
}

// A pod under the labels whose exporter cannot be told from its other
// containers never counts as blocked.
func TestB6Unidentified(t *testing.T) {
	pod := `{"metadata":{"namespace":"mon","name":"e"},"spec":{"containers":[{"image":"mirror/gpu-telemetry:1","ports":[{"containerPort":9400}],"readinessProbe":{"httpGet":{"port":9400}}},{"image":"other","ports":[{"containerPort":8080}]}]},"status":{"phase":"Running","podIP":"10.0.0.1","conditions":[{"type":"Ready","status":"True"}]}}`
	got, total, err := b6Fake(pod, "").env(t, nil).C.ExporterTargets(context.Background())
	want := []Target{{"10.0.0.1:9400", "unknown"}, {"10.0.0.1:8080", "unknown"}}
	if err != nil || total != 2 || len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("%v %d %v", got, total, err)
	}
}
