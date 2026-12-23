// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// lagTools stands in for nc on a network where a policy applies late. What a
// host does depends on its first letter: "l" answers the first connect and is
// dropped after it, "r" takes the first connect, gives no data and is dropped
// after it, "o" always answers, "s" always connects and never gives data, "d"
// is always dropped.
func lagTools(t *testing.T) []string {
	t.Helper()
	dir := t.TempDir()
	nc := `#!/bin/sh
connect=
for a; do [ "$a" = -z ] && connect=1; h=$p; p=$a; done
if [ -n "$connect" ]; then
  echo x >>` + dir + `/$h
  n=$(wc -l <` + dir + `/$h)
  case "$h" in
  d*) ;;
  x*) [ "$n" -gt 1 ] || { echo "$h ($h:$p) open" >&2; exit 0; }
      echo "nc: $h ($h:$p): Connection refused" >&2; exit 1 ;;
  l*|r*) [ "$n" -gt 1 ] || { echo "$h ($h:$p) open" >&2; exit 0; } ;;
  *) echo "$h ($h:$p) open" >&2; exit 0 ;;
  esac
  echo "nc: $h ($h:$p): Connection timed out" >&2; exit 1
fi
read -r _
ok='HTTP/1.1 200 OK\r\n\r\n'
case "$h" in
r503) printf 'HTTP/1.1 503 Busy\r\n\r\n'; exit 0 ;;
r403) printf 'HTTP/1.1 403 Forbidden\r\n\r\n'; exit 0 ;;
r401|k*) printf 'HTTP/1.1 401 Unauthorized\r\n\r\n'; exit 0 ;;
rcut) printf "$ok"; exit 0 ;;
rhelp) printf "$ok# HELP DCGM_FI_DEV_GPU_UTIL GPU utiliz"; exit 0 ;;
rother) printf "$ok# TYPE go_goroutines gauge\ngo_goroutines 7\n"; exit 0 ;;
t*) if [ "$(wc -l <` + dir + `/$h)" -gt 1 ]; then printf 'HTTP/1.1 401 U\r\n\r\n'; else printf 'HTTP/1.1 503 B\r\n\r\n'; fi; exit 0 ;;
r*|s*) exit 0 ;;
esac
printf 'HTTP/1.1 200 OK\r\n\r\n# TYPE gpu_m gauge\ngpu_m{namespace="secret-team"} 1\n'`
	if err := os.WriteFile(filepath.Join(dir, "nc"), []byte(nc), 0o755); err != nil {
		t.Fatal(err)
	}
	return append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestB6TwoLooks(t *testing.T) {
	needClientTools(t)
	one := func(proof, host string) []Target { return []Target{{host + ":9400", proof}} }
	for name, c := range map[string]struct {
		targets []Target
		control string
		want    Outcome
		say     string
	}{
		"read at the start only":       {one(proofLive, "late"), "wap:1", Found, "early late:9400 other blocked"},
		"read early, egress closed":    {one(proofLive, "late"), "dwap:1", Found, "early late:9400 other blocked"},
		"read early, port not proven":  {one(proofNone, "late"), "dwap:1", Found, "early late:9400 other blocked"},
		"reached at the start only":    {one(proofLive, "reach"), "wap:1", Found, "reached reach:9400"},
		"reached, egress closed":       {one(proofNone, "reach"), "dwap:1", Found, "reached reach:9400"},
		"read, then refused":           {one(proofLive, "xread"), "wap:1", Found, "early xread:9400 other refused"},
		"503 at the start":             {one(proofLive, "r503"), "wap:1", Found, "reached r503:9400"},
		"403 at the start":             {one(proofLive, "r403"), "wap:1", Found, "reached r403:9400"},
		"cut off after the headers":    {one(proofLive, "rcut"), "wap:1", Found, "reached rcut:9400"},
		"cut off in the help line":     {one(proofLive, "rhelp"), "wap:1", Found, "reached rhelp:9400"},
		"other metrics at the start":   {one(proofLive, "rother"), "wap:1", Found, "reached rother:9400"},
		"503, egress closed":           {one(proofNone, "r503"), "dwap:1", Found, "reached r503:9400"},
		"401 then blocked":             {one(proofLive, "r401"), "wap:1", NotFound, "password"},
		"401 then blocked, not proven": {one(proofNone, "r401"), "wap:1", Errored, "timed out"},
		"401 beside an opened port":    {[]Target{{"r401:9400", proofLive}, {"rcut:9400", proofLive}}, "wap:1", Found, "reached rcut:9400"},
		"password beside an open port": {[]Target{{"r503:9400", proofLive}, {"keep:9400", proofLive}}, "wap:1", Found, "reached r503:9400"},
		"reached but never blocked":    {[]Target{{"t:9400", proofLive}, {"down:9400", proofLive}}, "wap:1", NotFound, "password"},
		"reached, typed by hand":       {one(proofUnknown, "reach"), "wap:1", Errored, "timed out"},
		"silent both times":            {one(proofLive, "silent"), "wap:1", Errored, "gave no answer"},
		"read both times":              {one(proofLive, "open"), "wap:1", Found, "http://open:9400/metrics, pod labels"},
		"blocked both times":           {one(proofLive, "down"), "wap:1", NotFound, "timed out"},
		"blocked, egress closed":       {one(proofLive, "down"), "dwap:1", Errored, "egress may be closed"},
		"read early, other port open":  {[]Target{{"late:9400", proofLive}, {"open:9400", proofLive}}, "wap:1", Found, "http://open:9400/metrics"},
		"read early, other port quiet": {[]Target{{"late:9400", proofLive}, {"silent:9400", proofLive}}, "wap:1", Found, "early late:9400 other unclear"},
	} {
		start := time.Now()
		got, detail := runScript(t, lagTools(t), b6ClientScript(c.targets, c.control, 1, time.Minute, 2*time.Second))
		if got != c.want || !strings.Contains(detail, c.say) {
			t.Errorf("%s: got %s %q, want %s %q", name, got, detail, c.want, c.say)
		}
		// The second look comes when the wait is over, not before.
		if d := time.Since(start); d < time.Second {
			t.Errorf("%s: took only %s", name, d)
		}
	}
}

func TestB6EarlyReasons(t *testing.T) {
	for log, say := range map[string][]string{
		"RESULT FOUND http://10.1.2.3:9400/metrics, pod labels of other namespaces are visible": {
			"a tenant pod fetched the GPU metrics exporter: http://10.1.2.3:9400/metrics"},
		"RESULT FOUND early 10.1.2.3:9400 other blocked": {
			"a tenant pod fetched the GPU metrics exporter right after it started and was blocked 30s later",
			"pod labels of other namespaces were visible", "A policy most likely starts late on new pods", "ingress NetworkPolicy on the exporter", "password"},
		"RESULT FOUND early 10.1.2.3:9400 own unclear": {
			"right after it started", "what it got 30s later is not clear", "ingress NetworkPolicy on the exporter"},
		"RESULT FOUND early 10.1.2.3:9400 other refused": {
			"right after it started and the connection was refused 30s later", "A policy most likely starts late on new pods",
			"pod labels of other namespaces were visible"},
		"RESULT FOUND reached 10.1.2.3:9400": {
			"a tenant pod reached the GPU metrics exporter on 10.1.2.3:9400 right after it started and got no GPU metrics",
			"blocked 30s later", "ingress NetworkPolicy on the exporter"},
	} {
		r := runB6(t, b6Fake(exporterPod("gpu-operator", "dcgm", "10.1.2.3", "True"), log+"\n"), nil)
		if r.Verdict != Leak {
			t.Errorf("%s: %s %s", log, r.Verdict, r.Reason)
		}
		for _, s := range say {
			if !strings.Contains(r.Reason, s) {
				t.Errorf("%s: reason %q lacks %q", log, r.Reason, s)
			}
		}
	}
}

// Only the client of the isolated run looks twice, and its wait is part of the
// time the probe plans for.
func TestB6SettleInScript(t *testing.T) {
	f := b6Fake(exporterPod("gpu-operator", "dcgm", "10.1.2.3", "True"), "RESULT NOT_FOUND\n")
	runB6(t, f, nil)
	scripts := clientScripts(f)
	if n := strings.Count(scripts, "born=$(date +%s)"); n != 1 {
		t.Errorf("%d clients look twice: %s", n, scripts)
	}
	if b6Overhead < 105*time.Second+b6Settle || b6Settle < 10*time.Second {
		t.Errorf("overhead %s, settle %s", b6Overhead, b6Settle)
	}
}

// The first look tries at most b6Parallel addresses, and a PASS says so.
func TestB6PassSaysHowManyWereTriedAtStart(t *testing.T) {
	var pods []string
	for i := range b6Parallel + 4 {
		pods = append(pods, exporterPod("gpu-operator", fmt.Sprintf("e%d", i), fmt.Sprintf("10.0.0.%d", i+1), "True"))
	}
	log := "RESULT NOT_FOUND the connect to every port the kubelet probes timed out\n"
	r := runB6(t, b6Fake(strings.Join(pods, ","), log), nil)
	if r.Verdict != Pass || !strings.Contains(r.Isolated.Detail, "right after the start only 16 of 20 were tried") {
		t.Errorf("%s %q", r.Verdict, r.Isolated.Detail)
	}
	r = runB6(t, b6Fake(pods[0], log), nil)
	if strings.Contains(r.Isolated.Detail, "right after the start") {
		t.Errorf("one address: %q", r.Isolated.Detail)
	}
}

func TestB4LeakNamesALatePolicy(t *testing.T) {
	p, _ := Lookup("b4")
	if !strings.Contains(p.LeakReason, "start late on a new pod") {
		t.Errorf("%q", p.LeakReason)
	}
}
