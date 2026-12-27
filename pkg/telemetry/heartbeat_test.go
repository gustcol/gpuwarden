// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A round with nothing to report still writes a heartbeat, and a source that
// failed says so.
func TestHeartbeatOfAnEmptyRound(t *testing.T) {
	root := t.TempDir()
	boot := filepath.Join(root, "sys", "kernel", "random")
	if err := os.MkdirAll(boot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(boot, "boot_id"), []byte("abc-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	a := NewAgent(Config{Node: "n", HostPID: true, ProcRoot: root, DCGMURL: "http://127.0.0.1:1/metrics", Out: &out, Version: "v9"})
	_ = a.Run(context.Background(), true)
	_ = a.Run(context.Background(), true)
	recs, err := ReadAll(&out)
	if err != nil {
		t.Fatal(err)
	}
	var beats []Record
	for _, r := range recs {
		if r.Type == TypeHeartbeat {
			beats = append(beats, r)
		}
	}
	if len(beats) != 2 {
		t.Fatalf("records %+v", recs)
	}
	first, second := beats[0].Heartbeat, beats[1].Heartbeat
	if !first.Once || !second.Once {
		t.Errorf("--once rounds are not marked: %+v then %+v", first, second)
	}
	if first.Seq != 1 || second.Seq != 2 || first.RunID == "" || first.RunID != second.RunID || first.ConfigHash != second.ConfigHash {
		t.Errorf("%+v then %+v", first, second)
	}
	if first.BootID != "abc-123" || first.AgentVersion != "v9" || first.Sources["dcgm"] != StateError || first.Sources["kube"] != StateOff || first.Sources["proc"] != StateOK {
		t.Errorf("heartbeat %+v", first)
	}
	if b := NewAgent(Config{Node: "n", ProcRoot: root}); b.beat.RunID == first.RunID {
		t.Error("two runs share a run id")
	}
}

func TestConfigHash(t *testing.T) {
	base := Config{Node: "n1", Version: "v1", Interval: 15 * time.Second, DCGMURL: "http://192.0.2.1:9400/metrics", ProcRoot: "/proc", HostPID: true, Pods: &KubePods{}}
	with := func(f func(*Config)) string {
		c := base
		f(&c)
		return configHash(c)
	}
	same := configHash(base)
	// Host names and other paths are not in the hash, so it can't be used to
	// guess them.
	url := func(u string) string { return with(func(c *Config) { c.DCGMURL = u }) }
	if url("http://gpu-1.example.com:1/metrics") != url("http://gpu-2.example.com:1/metrics") {
		t.Error("two host names give two hashes")
	}
	if url("http://192.0.2.1:9400/pin/1") != url("http://192.0.2.1:9400/metrics") {
		t.Error("two paths give two hashes")
	}
	// The node's own name, short or with a domain, is the node's.
	own := func(node, u string) string { return with(func(c *Config) { c.Node, c.DCGMURL = node, u }) }
	if own("gpu-1", "http://gpu-1.example.com:1/metrics") != own("gpu-2", "http://gpu-2:1/metrics") {
		t.Error("two nodes with their own names give two hashes")
	}
	if own("gpu-1", "http://gpu-1:1/metrics") == own("gpu-1", "http://dcgm.example.com:1/metrics") {
		t.Error("the node's own name hashes like another name")
	}
	for name, f := range map[string]func(*Config){
		"another node":        func(c *Config) { c.Node, c.DCGMURL = "n2", "http://198.51.100.7:9400/metrics" },
		"a password":          func(c *Config) { c.DCGMURL = "http://u:secret@192.0.2.1:9400/metrics" },
		"a token in a query":  func(c *Config) { c.DCGMURL = "http://192.0.2.1:9400/metrics?token=secret" },
		"another output file": func(c *Config) { c.Out = &bytes.Buffer{} },
	} {
		if got := with(f); got != same {
			t.Errorf("%s changed the hash", name)
		}
	}
	for name, f := range map[string]func(*Config){
		"version":        func(c *Config) { c.Version = "v2" },
		"interval":       func(c *Config) { c.Interval = time.Hour },
		"no dcgm":        func(c *Config) { c.DCGMURL = "" },
		"dcgm loopback":  func(c *Config) { c.DCGMURL = "http://127.0.0.1:9400/metrics" },
		"dcgm host name": func(c *Config) { c.DCGMURL = "http://example.com:9400/metrics" },
		"dcgm port":      func(c *Config) { c.DCGMURL = "http://192.0.2.1:9999/metrics" },
		"no dcgm path":   func(c *Config) { c.DCGMURL = "http://192.0.2.1:9400" },
		"no host pid":    func(c *Config) { c.HostPID = false },
		"proc root":      func(c *Config) { c.ProcRoot = "/tmp/proc" },
		"pods file":      func(c *Config) { c.Pods = FilePods("x") },
		"no pods":        func(c *Config) { c.Pods = nil },
		"slurm node":     func(c *Config) { c.SlurmNode = true },
	} {
		if with(f) == same {
			t.Errorf("%s did not change the hash", name)
		}
	}
}

// "ok" means that all of it was read.
func TestHeartbeatDCGMState(t *testing.T) {
	const fb = `DCGM_FI_DEV_FB_USED{gpu="0",namespace="t",pod="p",container="c"} 10` + "\n"
	const util = `DCGM_FI_DEV_GPU_UTIL{gpu="0",namespace="t",pod="p",container="c"} 10` + "\n"
	body, code := "", http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(code)
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	a := NewAgent(Config{Node: "n", DCGMURL: srv.URL, Interval: time.Second})
	for _, c := range []struct {
		name, body string
		code       int
		want       string
	}{
		{"all", fb + util, 200, StateOK},
		{"no utilization", fb, 200, StatePartial},
		{"an unusable value", fb + util + `DCGM_FI_DEV_GPU_UTIL{gpu="1",namespace="t",pod="p",container="c"} -5` + "\n", 200, StatePartial},
		{"a cut line", fb + util + `DCGM_FI_DEV_GPU_UTIL{gpu="1",na`, 200, StatePartial},
		{"refused", "", 500, StateError},
	} {
		body, code = c.body, c.code
		_, _ = a.Collect(context.Background())
		if got := a.heartbeat.Heartbeat.Sources["dcgm"]; got != c.want {
			t.Errorf("%s: dcgm %q, want %q", c.name, got, c.want)
		}
	}
}

// A round cut off by a shutdown gets no heartbeat.
func TestNoHeartbeatOnShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out bytes.Buffer
	a := NewAgent(Config{Node: "n", DCGMURL: "http://127.0.0.1:1/metrics", Interval: time.Second, Out: &out})
	if err := a.Run(ctx, false); err != nil || strings.Contains(out.String(), "heartbeat") {
		t.Errorf("err %v, output %s", err, out.String())
	}
}

// A claim that could not be resolved leaves the pod inventory incomplete.
func TestHeartbeatUnresolvedClaim(t *testing.T) {
	var out bytes.Buffer
	a := NewAgent(Config{Node: "n", Pods: StaticPods{{Namespace: "t", Name: "p", UID: "u", UnresolvedClaims: 1}}, Out: &out})
	if err := a.Run(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	recs, err := ReadAll(&out)
	if err != nil || len(recs) == 0 {
		t.Fatalf("records %+v, %v", recs, err)
	}
	if h := recs[len(recs)-1].Heartbeat; h == nil || h.Sources[SourceKube] != StatePartial {
		t.Errorf("heartbeat %+v, want kube read in part", h)
	}
}
