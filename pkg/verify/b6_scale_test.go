// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeTools puts stand-ins on the path: nc drops every connect to a host
// "d..." and serves the stub at "stub", and date adds step seconds per call.
func fakeTools(t *testing.T, step int) (env []string, calls func() int) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	for name, script := range map[string]string{
		"nc": `#!/bin/sh
connect=
for a; do [ "$a" = -z ] && connect=1; h=$p; p=$a; done
if [ -n "$connect" ]; then
  echo "$h" >>` + log + `
  case "$h" in
  d*) echo "nc: $h ($h:$p): Connection timed out" >&2; exit 1 ;;
  *) echo "$h ($h:$p) open" >&2; exit 0 ;;
  esac
fi
read -r _
printf 'HTTP/1.1 200 OK\r\n\r\n# TYPE gpu_m gauge\ngpu_m{namespace="other"} 1\n'`,
		"date": `#!/bin/sh
n=$(cat ` + dir + `/clock 2>/dev/null || echo 0); n=$((n+` + fmt.Sprint(step) + `)); echo $n >` + dir + `/clock; echo $n`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH")), func() int {
		b, _ := os.ReadFile(log)
		return strings.Count(string(b), "\n")
	}
}

func runScript(t *testing.T, env []string, script string) (Outcome, string) {
	t.Helper()
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return parseOutcome(string(out))
}

func dropped(n int) (out []Target) {
	for i := range n {
		out = append(out, Target{fmt.Sprintf("d%d:9400", i), proofLive})
	}
	return out
}

// With no --timeout given, every one of many targets is tried.
func TestB6ManyTargets(t *testing.T) {
	for _, n := range []int{1, 8, 50, 500} {
		env, calls := fakeTools(t, 0)
		budget := b6Budget(b6Wait(n, false, 3*time.Minute))
		got, detail := runScript(t, env, b6ClientScript(dropped(n), "stub:9400", 1, budget, 0))
		// Two connects for each dropped target, one for the stub.
		if got != NotFound || calls() != 2*n+1 {
			t.Errorf("%d targets: %s %q, %d connects", n, got, detail, calls())
		}
		// A blocked run fits well inside the time given.
		if need := time.Duration((n+b6Parallel-1)/b6Parallel*2*(b6Connect+1)) * time.Second; need > budget {
			t.Errorf("%d targets need %s of %s", n, need, budget)
		}
	}
}

// Out of time is never "blocked", and says what would be enough.
func TestB6OutOfTime(t *testing.T) {
	env, calls := fakeTools(t, 10)
	got, detail := runScript(t, env, b6ClientScript(dropped(500), "stub:9400", 1, 60*time.Second, 0))
	if got != Errored || !strings.Contains(detail, "of 500") || !strings.Contains(detail, "are left; --timeout ") {
		t.Errorf("%s %q", got, detail)
	}
	if calls() >= 1000 || calls() == 0 {
		t.Errorf("%d connects", calls())
	}
	// What was found before the time ran out stands.
	env, _ = fakeTools(t, 10)
	targets := append([]Target{{"open:9400", proofLive}}, dropped(500)...)
	if got, detail := runScript(t, env, b6ClientScript(targets, "stub:9400", 1, 60*time.Second, 0)); got != Found {
		t.Errorf("found: %s %q", got, detail)
	}
}

func TestB6Wait(t *testing.T) {
	def := 3 * time.Minute
	for name, c := range map[string]struct {
		got, want time.Duration
	}{
		"one":        {b6Wait(1, false, def), def},
		"fifty":      {b6Wait(50, false, def), b6Need(50)},
		"many":       {b6Wait(500, false, def), b6Cap},
		"user value": {b6Wait(500, true, time.Minute), time.Minute},
	} {
		if c.got != c.want {
			t.Errorf("%s: %s, want %s", name, c.got, c.want)
		}
	}
	if b6Need(50) <= def || b6Need(500) <= b6Cap {
		t.Errorf("%s %s", b6Need(50), b6Need(500))
	}
}

// The run says up front how long it may take, and waits that long.
func TestB6Progress(t *testing.T) {
	var pods []string
	for i := range 50 {
		pods = append(pods, exporterPod("gpu-operator", fmt.Sprintf("e%02d", i), fmt.Sprintf("10.0.0.%d", i+1), "True"))
	}
	var log strings.Builder
	f := b6Fake(strings.Join(pods, ","), "RESULT NOT_FOUND no answer\n")
	p, _ := Lookup("b6")
	r := f.env(t, func(o *Options) { o.Timeout, o.Log = 3*time.Minute, &log }).RunProbe(t.Context(), p)
	if r.Verdict != Pass || !strings.Contains(log.String(), "50 exporter ports") || !strings.Contains(log.String(), "up to "+b6Need(50).String()) {
		t.Errorf("%s %s\n%s", r.Verdict, r.Reason, log.String())
	}
}

// A client that was killed leaves no result line, which is never a pass.
func TestB6NoResultLine(t *testing.T) {
	for _, logs := range []string{"", "some noise\n"} {
		r := runB6(t, b6Fake(exporterPod("gpu-operator", "e1", "10.0.0.1", "True"), logs), nil)
		if r.Verdict != Inconclusive || !strings.Contains(r.Reason, "did not finish") {
			t.Errorf("%q: %s %s", logs, r.Verdict, r.Reason)
		}
	}
}

// An answer that is in does not wait out the deadline.
func TestB6ReadsEndEarly(t *testing.T) {
	needClientTools(t)
	open := stubServer(t, 200, strings.ReplaceAll(stubMetrics, "secret-team", TenantB))
	targets := make([]Target, 8)
	for i := range targets {
		targets[i] = Target{open, proofLive}
	}
	start := time.Now()
	out, err := exec.Command("sh", "-c", b6ClientScript(targets, open, 5, time.Hour, 0)).Output()
	got, detail := parseOutcome(string(out))
	if took := time.Since(start); err != nil || got != Found || took > 20*time.Second {
		t.Errorf("%v %s %q after %s", err, got, detail, took)
	}
}
