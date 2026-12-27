// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collection"
)

// runAt collects once into its own folder and dates the run to an hour of one
// day, so that a test can say what came before what.
func runAt(t *testing.T, hour, everySeconds int, collector, sources string) string {
	t.Helper()
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	config := put(t, filepath.Join(dir, "c.yaml"), "collector: "+collector+"\nsources: ["+sources+"]\n")
	collectCode(t, "--config", config, "--out", out)
	runs := runFolders(t, out)
	if len(runs) != 1 {
		t.Fatal("no run was written for", sources)
	}
	path := filepath.Join(runs[0], "manifest.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m collection.Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	m.Started, m.EverySeconds = time.Date(2026, 3, 2, hour, 0, 0, 0, time.UTC), int64(everySeconds)
	data, _ = json.Marshal(m)
	put(t, path, string(data))
	return runs[0]
}

// judged runs correlate on the runs and returns the rules by id, as status and
// reason, and what was written to the log.
func judged(t *testing.T, runs ...string) (map[string]string, string) {
	t.Helper()
	var args []string
	for _, r := range runs {
		args = append(args, "--collection", r)
	}
	_, text, errs := correlateCode(t, append(args, "--format", "json")...)
	var rep struct {
		Rules []struct{ ID, Status, Reason string }
	}
	if err := json.Unmarshal([]byte(text), &rep); err != nil {
		t.Fatal(err, errs)
	}
	out := map[string]string{}
	for _, r := range rep.Rules {
		out[r.ID] = r.Status + " " + r.Reason
	}
	return out, errs
}

// An RDMA source that a collector loses reaches the RDMA rules.
func TestCorrelateLostRDMASource(t *testing.T) {
	dir := t.TempDir()
	counters := filepath.Join(dir, "sys", "class", "infiniband", "mlx5_0", "ports", "1", "hw_counters")
	if err := os.MkdirAll(counters, 0o700); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(counters, "resp_remote_access_errors"), "3\n")
	put(t, filepath.Join(counters, "symbol_error"), "3\n")
	acct := "{name: acct, type: sacct, in: [" + put(t, filepath.Join(dir, "s.txt"), sacctHead+sacctRow) + "]}"
	qp := put(t, filepath.Join(dir, "qp.json"), "[]")
	rdma := fmt.Sprintf("{name: ib, type: rdma, live: true, options: {node: node-1, root: %s, qp: %s}}", dir, qp)
	got, errs := judged(t, runAt(t, 1, 0, "c", acct+", "+rdma), runAt(t, 2, 0, "c", acct))
	for _, id := range []string{"XLR-021", "XLR-022"} {
		if !strings.HasPrefix(got[id], "degraded ") || !strings.Contains(got[id], "not in the run of") {
			t.Error(id, got[id], errs)
		}
	}
}

// Only a later run of the same collector excuses a single scrape.
func TestCorrelateWarmupOtherCollector(t *testing.T) {
	dir := t.TempDir()
	a := put(t, filepath.Join(dir, "a.prom"), fmt.Sprintf(nodeCadvisor, 10, 1767225600000))
	b := put(t, filepath.Join(dir, "b.prom"), fmt.Sprintf(nodeCadvisor, 250, 1767225660000))
	node := func(files string) string {
		return "{name: node, type: node, options: {node: n1, cadvisor: [" + files + "]}}"
	}
	_, errs := judged(t, runAt(t, 1, 0, "one", node(a)), runAt(t, 2, 0, "other", node(a+", "+b)))
	if !strings.Contains(errs, "source node: partial: needs a second scrape") {
		t.Error("another collector excused it:", errs)
	}
}

// A gap line names the sources that miss the runs.
func TestCorrelateGapNamesSources(t *testing.T) {
	dir := t.TempDir()
	in := put(t, filepath.Join(dir, "s.txt"), sacctHead+sacctRow)
	sources := "{name: zz, type: sacct, in: [" + in + "]}, {name: aa, type: sacct, in: [" + in + "]}"
	_, errs := judged(t, runAt(t, 1, 3600, "c", sources), runAt(t, 5, 3600, "c", sources))
	if !strings.Contains(errs, "collector c: no run between 2026-03-02T01:00:00Z and 2026-03-02T05:00:00Z (source aa, zz)") {
		t.Error(errs)
	}
}

// A node source without CPU records is not the same as no node source.
func TestCorrelateNodeSourceWithoutCPU(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "kubepods.slice"), 0o700); err != nil {
		t.Fatal(err)
	}
	got, errs := judged(t, runAt(t, 1, 0, "c",
		"{name: node, type: node, live: true, options: {node: n1, cgroup-root: "+root+", interval: 1s}}"))
	if !strings.Contains(got["XLR-030"], "its node source gave none") {
		t.Error(got["XLR-030"], errs)
	}
}
