// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// The bodies written in this file follow the names and units in
// dcgm-exporter's etc/default-counters.csv (4.8.4 for the old names, 4.9.0 for
// the new ones). The files in testdata were recorded from exporters 4.8.4 and
// 4.10.0 on an idle RTX A6000 in Docker, with identifiers replaced and the
// metric list cut down. They carry no pod labels.

const podLabels = `gpu="0",UUID="GPU-aaa",namespace="team-a",pod="train-0",container="main"`

func line(name, value string) string {
	return name + "{" + podLabels + "} " + value + "\n"
}

type dcgmRun struct {
	usage   []Record
	err     error
	logs    []string
	metrics string
}

// collectDCGM runs rounds collection rounds against an exporter that serves
// body, with DCGM as the only source. It returns the last round.
func collectDCGM(t *testing.T, body string, rounds int) dcgmRun {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	var run dcgmRun
	a := NewAgent(Config{Node: "n", DCGMURL: srv.URL, Logf: func(f string, v ...any) {
		run.logs = append(run.logs, fmt.Sprintf(f, v...))
	}})
	for i := 0; i < rounds; i++ {
		run.usage, run.err = a.Collect(context.Background())
	}
	run.metrics = a.Metrics.Render()
	return run
}

func show(p *float64) string {
	if p == nil {
		return "none"
	}
	return fmt.Sprint(*p)
}

func wantValues(t *testing.T, name, body, fb, util string) {
	t.Helper()
	run := collectDCGM(t, body, 1)
	if run.err != nil || len(run.usage) != 1 {
		t.Errorf("%s: records=%+v err=%v", name, run.usage, run.err)
		return
	}
	r := run.usage[0]
	if show(r.FBUsedMiB) != fb || show(r.GPUUtilPercent) != util {
		t.Errorf("%s: fbUsedMiB=%s gpuUtilPercent=%s, want %s and %s", name, show(r.FBUsedMiB), show(r.GPUUtilPercent), fb, util)
	}
}

func TestDCGMNewNamesAreConverted(t *testing.T) {
	wantValues(t, "new names",
		line("DCGM_FI_DEV_FB_USED_BYTES", "21474836480")+line("DCGM_FI_DEV_GPU_UTIL_RATIO", "0.87"), "20480", "87")
	// 0.07*100 is 7.000000000000001 in floating point.
	wantValues(t, "rounding",
		line("DCGM_FI_DEV_FB_USED_BYTES", "524288")+line("DCGM_FI_DEV_GPU_UTIL_RATIO", "0.07"), "0.5", "7")
	wantValues(t, "zero",
		line("DCGM_FI_DEV_FB_USED_BYTES", "0")+line("DCGM_FI_DEV_GPU_UTIL_RATIO", "0"), "0", "0")
}

// The name decides the unit, never the size of the value.
func TestDCGMOldNamesAreUnchanged(t *testing.T) {
	wantValues(t, "small percent",
		line("DCGM_FI_DEV_FB_USED", "3")+line("DCGM_FI_DEV_GPU_UTIL", "1"), "3", "1")
	wantValues(t, "percent above 100",
		line("DCGM_FI_DEV_FB_USED", "20480")+line("DCGM_FI_DEV_GPU_UTIL", "150"), "20480", "150")
}

func TestDCGMBothNames(t *testing.T) {
	old := line("DCGM_FI_DEV_FB_USED", "100") + line("DCGM_FI_DEV_GPU_UTIL", "10")
	cur := line("DCGM_FI_DEV_FB_USED_BYTES", "209715200") + line("DCGM_FI_DEV_GPU_UTIL_RATIO", "0.2")
	wantValues(t, "old first", old+cur, "200", "20")
	wantValues(t, "new first", cur+old, "200", "20")
	bad := line("DCGM_FI_DEV_FB_USED_BYTES", "NaN") + line("DCGM_FI_DEV_GPU_UTIL_RATIO", "-1")
	wantValues(t, "new unusable", bad+old, "100", "10")
	wantValues(t, "new unusable, old first", old+bad, "100", "10")
}

func TestDCGMUnusableValues(t *testing.T) {
	fb := line("DCGM_FI_DEV_FB_USED_BYTES", "1048576")
	for _, v := range []string{"-0.5", "NaN", "+Inf", "-Inf"} {
		wantValues(t, "ratio "+v, fb+line("DCGM_FI_DEV_GPU_UTIL_RATIO", v), "1", "none")
	}
	// The exporter adds up the processes of a pod, so a ratio can pass 1.
	for _, v := range []string{"1", "1.5", "4"} {
		wantValues(t, "ratio "+v, fb+line("DCGM_FI_DEV_GPU_UTIL_RATIO", v), "1", "100")
	}
	util := line("DCGM_FI_DEV_GPU_UTIL_RATIO", "0.5")
	for _, v := range []string{"-1", "NaN", "+Inf"} {
		wantValues(t, "bytes "+v, util+line("DCGM_FI_DEV_FB_USED_BYTES", v), "none", "50")
	}
	run := collectDCGM(t, fb+line("DCGM_FI_DEV_GPU_UTIL_RATIO", "NaN"), 1)
	if !strings.Contains(run.metrics, "gpuwarden_agent_dcgm_invalid_samples 1\n") {
		t.Errorf("invalid sample not counted:\n%s", run.metrics)
	}
}

func TestDCGMOneMetricMissing(t *testing.T) {
	for name, c := range map[string]struct{ body, missing string }{
		"memory only":      {line("DCGM_FI_DEV_FB_USED_BYTES", "1048576"), "GPU utilization"},
		"utilization only": {line("DCGM_FI_DEV_GPU_UTIL_RATIO", "0.5"), "GPU memory"},
	} {
		run := collectDCGM(t, c.body, 3)
		if run.err != nil || len(run.usage) != 1 {
			t.Errorf("%s: records=%+v err=%v", name, run.usage, run.err)
		}
		// Said once, not every round.
		if len(run.logs) != 1 || !strings.Contains(run.logs[0], "no usable "+c.missing) {
			t.Errorf("%s: logs = %q", name, run.logs)
		}
		if !strings.Contains(run.metrics, "gpuwarden_agent_dcgm_missing_metrics 1\n") {
			t.Errorf("%s: metrics:\n%s", name, run.metrics)
		}
	}
}

func TestDCGMNoKnownMetricIsMissingCoverage(t *testing.T) {
	for name, body := range map[string]string{
		"empty":              "",
		"other metrics only": line("DCGM_FI_DEV_POWER_USAGE_WATTS", "250") + line("DCGM_FI_PROF_GR_ENGINE_ACTIVE", "0.9"),
		"unknown spelling":   line("DCGM_FI_DEV_GPU_UTIL_PERCENT", "80"),
		"only unusable":      line("DCGM_FI_DEV_GPU_UTIL_RATIO", "NaN") + line("DCGM_FI_DEV_FB_USED_BYTES", "-1"),
		"not an exposition":  "<html>hello</html>\n",
	} {
		run := collectDCGM(t, body, 1)
		if run.err == nil || len(run.usage) != 0 {
			t.Errorf("%s: records=%+v err=%v, want a failed round", name, run.usage, run.err)
		}
		if len(run.logs) != 1 || !strings.Contains(run.logs[0], "GPU use on this node is unknown, not zero") {
			t.Errorf("%s: logs = %q", name, run.logs)
		}
		for _, want := range []string{`gpuwarden_agent_source_errors_total{source="dcgm"} 1`, "gpuwarden_agent_dcgm_missing_metrics 2\n"} {
			if !strings.Contains(run.metrics, want) {
				t.Errorf("%s: metrics miss %q:\n%s", name, want, run.metrics)
			}
		}
	}
}

// Idle GPUs have no pod labels. That is coverage, not a failure.
func TestDCGMUnattributedSamplesAreCoverage(t *testing.T) {
	run := collectDCGM(t, `DCGM_FI_DEV_FB_USED_BYTES{gpu="0"} 0
DCGM_FI_DEV_GPU_UTIL_RATIO{gpu="0"} 0
`, 1)
	if run.err != nil || len(run.usage) != 0 || len(run.logs) != 0 {
		t.Errorf("records=%+v err=%v logs=%q", run.usage, run.err, run.logs)
	}
	for _, want := range []string{"gpuwarden_agent_dcgm_unattributed_samples 2\n", "gpuwarden_agent_dcgm_missing_metrics 0\n"} {
		if !strings.Contains(run.metrics, want) {
			t.Errorf("metrics miss %q:\n%s", want, run.metrics)
		}
	}
}

func recorded(t *testing.T, version string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/dcgm-exporter-" + version + ".prom")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// As recorded, no sample has a pod: there is nothing to attribute, and that is
// still full coverage.
func TestDCGMRecordedWithoutPods(t *testing.T) {
	for _, v := range []string{"4.8.4", "4.10.0"} {
		run := collectDCGM(t, recorded(t, v), 1)
		if run.err != nil || len(run.usage) != 0 || len(run.logs) != 0 {
			t.Errorf("%s: records=%+v err=%v logs=%q", v, run.usage, run.err, run.logs)
		}
		for _, want := range []string{
			"gpuwarden_agent_dcgm_unattributed_samples 2\n",
			"gpuwarden_agent_dcgm_invalid_samples 0\n",
			"gpuwarden_agent_dcgm_missing_metrics 0\n",
		} {
			if !strings.Contains(run.metrics, want) {
				t.Errorf("%s: metrics miss %q:\n%s", v, want, run.metrics)
			}
		}
	}
}

// Both recordings are of the same idle GPU. Pod labels are added here to get
// records out of them. The old name reports whole MiB, so memory may differ
// by less than 1.
func TestDCGMRecordedOldAndNewAgree(t *testing.T) {
	get := func(v string) Record {
		body := strings.ReplaceAll(recorded(t, v), `{gpu="0",`, `{namespace="ns",pod="p",container="c",gpu="0",`)
		run := collectDCGM(t, body, 1)
		if run.err != nil || len(run.usage) != 1 || run.usage[0].FBUsedMiB == nil || run.usage[0].GPUUtilPercent == nil {
			t.Fatalf("%s: records=%+v err=%v", v, run.usage, run.err)
		}
		return run.usage[0]
	}
	old, cur := get("4.8.4"), get("4.10.0")
	if *old.FBUsedMiB != 9612 || math.Abs(*cur.FBUsedMiB-*old.FBUsedMiB) >= 1 {
		t.Errorf("memory: old %v MiB, new %v MiB", *old.FBUsedMiB, *cur.FBUsedMiB)
	}
	if *old.GPUUtilPercent != 0 || *cur.GPUUtilPercent != 0 {
		t.Errorf("utilization: old %v, new %v", *old.GPUUtilPercent, *cur.GPUUtilPercent)
	}
}
