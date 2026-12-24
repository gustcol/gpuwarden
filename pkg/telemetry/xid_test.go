// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func xidLines(recs []Record) string {
	var out []string
	for _, r := range recs {
		if r.Type != TypeGPUXid {
			continue
		}
		code := "none"
		if r.Xid != nil {
			code = fmt.Sprint(*r.Xid)
		}
		out = append(out, strings.Join([]string{r.GPU, r.GPUInstance, r.GPUUUID, r.Namespace, r.Pod, code}, "|"))
	}
	return strings.Join(out, " ")
}

func TestXidIsReadUnderBothNames(t *testing.T) {
	util := line("DCGM_FI_DEV_GPU_UTIL", "0")
	for name, body := range map[string]string{
		"up to 4.8.4": util + line("DCGM_FI_DEV_XID_ERRORS", "31"),
		"from 4.9.0":  util + line("DCGM_FI_DEV_XID_ERROR", "31"),
		"new wins":    util + line("DCGM_FI_DEV_XID_ERROR", "31") + line("DCGM_FI_DEV_XID_ERRORS", "13"),
	} {
		run := collectDCGM(t, body, 1)
		if got, want := xidLines(run.usage), "0||GPU-aaa|team-a|train-0|31"; run.err != nil || got != want {
			t.Errorf("%s: %q err=%v, want %q", name, got, run.err, want)
		}
	}
}

// 0 is written: it is what says that the exporter serves the field.
func TestXidZeroUnlabeledAndShared(t *testing.T) {
	body := `DCGM_FI_DEV_GPU_UTIL{gpu="0"} 0
DCGM_FI_DEV_XID_ERRORS{gpu="1",UUID="GPU-b"} 0
DCGM_FI_DEV_XID_ERRORS{gpu="0",UUID="GPU-a",namespace="b",pod="q",container="c",vgpu="1"} 43
DCGM_FI_DEV_XID_ERRORS{gpu="0",UUID="GPU-a",exported_namespace="a",exported_pod="p",container="c",vgpu="0"} 43
DCGM_FI_DEV_XID_ERRORS{gpu="0",UUID="GPU-a",namespace="a",pod="p",container="d"} 43
DCGM_FI_DEV_XID_ERRORS{gpu="2",UUID="GPU-m",GPU_I_ID="3",namespace="a",pod="m"} 13
`
	run := collectDCGM(t, body, 1)
	want := "0||GPU-a|a|p|43 0||GPU-a|b|q|43 1||GPU-b|||0 2|3|GPU-m|a|m|13"
	if got := xidLines(run.usage); got != want {
		t.Errorf("records = %q, want %q", got, want)
	}
}

func TestXidUnusableValues(t *testing.T) {
	body := line("DCGM_FI_DEV_GPU_UTIL", "0")
	for i, v := range []string{"NaN", "+Inf", "-1", "1.5", "9223372036854775794"} {
		body += fmt.Sprintf("DCGM_FI_DEV_XID_ERRORS{gpu=\"%d\"} %s\n", i, v)
	}
	run := collectDCGM(t, body, 1)
	if got := xidLines(run.usage); got != "" {
		t.Errorf("records = %q, want none", got)
	}
	if want := "gpuwarden_agent_dcgm_invalid_samples 5\n"; !strings.Contains(run.metrics, want) {
		t.Errorf("metrics miss %q:\n%s", want, run.metrics)
	}
}

// A driver fault is recorded even when the exporter serves no usage metric.
// The scrape still counts as missing GPU coverage.
func TestXidWithoutUsageMetrics(t *testing.T) {
	body, status := line("DCGM_FI_DEV_XID_ERRORS", "79"), http.StatusOK
	a, logs := swapAgent(t, &body, &status)
	recs, err := a.Collect(context.Background())
	if got := xidLines(recs); got != "0||GPU-aaa|team-a|train-0|79" {
		t.Errorf("records = %q", got)
	}
	if err == nil || len(*logs) != 1 || !strings.Contains((*logs)[0], "unknown, not zero") {
		t.Errorf("err=%v logs=%q", err, *logs)
	}
	status = http.StatusForbidden
	if recs, err = a.Collect(context.Background()); err == nil || xidLines(recs) != "" {
		t.Errorf("rejected scrape: records=%+v err=%v", recs, err)
	}
}
