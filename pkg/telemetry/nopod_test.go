// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const slurmExposition = `DCGM_FI_DEV_GPU_UTIL{gpu="0",UUID="GPU-a",hpc_job="999"} 99
DCGM_FI_DEV_FB_USED{gpu="0",UUID="GPU-a",hpc_job="999"} 5000
DCGM_FI_DEV_GPU_UTIL{gpu="1",UUID="GPU-b",GPU_I_ID="1"} 10
DCGM_FI_DEV_GPU_UTIL{gpu="1",UUID="GPU-b",GPU_I_ID="2"} 40
DCGM_FI_DEV_FB_USED{gpu="1",UUID="GPU-b",GPU_I_ID="1"} 100
DCGM_FI_DEV_FB_USED{gpu="1",UUID="GPU-b",GPU_I_ID="2"} 200
DCGM_FI_DEV_GPU_UTIL{gpu="2",UUID="GPU-c",namespace="team-a",pod="web",container="c"} 50
DCGM_FI_DEV_GPU_UTIL{gpu="2",UUID="GPU-c"} 1
`

func TestSlurmNodeUsage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(slurmExposition))
	}))
	defer srv.Close()
	proc := t.TempDir()
	dir := filepath.Join(proc, "driver", "nvidia", "gpus", "0000:3b:00.0")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	info := "Model: \t\t x\nGPU UUID: \t GPU-a\nDevice Minor: \t 3\n"
	if err := os.WriteFile(filepath.Join(dir, "information"), []byte(info), 0o644); err != nil {
		t.Fatal(err)
	}
	usage := func(slurm bool) []Record {
		a := NewAgent(Config{Node: "n1", DCGMURL: srv.URL, ProcRoot: proc, SlurmNode: slurm})
		recs, err := a.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		var out []Record
		for _, r := range recs {
			if r.Type == TypeGPUUsage {
				out = append(out, r)
			}
		}
		return out
	}

	// Off a Slurm node, only the pod's usage is written, as before.
	got := usage(false)
	if len(got) != 1 || got[0].Pod != "web" || got[0].NoPod {
		t.Fatalf("without --slurm-node: %+v", got)
	}

	got = usage(true)
	if len(got) != 3 {
		t.Fatalf("want the pod and two GPUs without one, got %+v", got)
	}
	a, b := got[1], got[2]
	if !a.NoPod || a.Pod != "" || a.Namespace != "" || a.GPU != "0" || a.GPUUUID != "GPU-a" || *a.GPUUtilPercent != 99 ||
		len(a.GPUMinors) != 1 || a.GPUMinors[0] != 3 || a.MIG || a.SlurmJob != "" {
		t.Errorf("GPU 0: %+v", a)
	}
	if !b.NoPod || !b.MIG || b.GPU != "1" || *b.FBUsedMiB != 300 || *b.GPUUtilPercent != 40 || b.GPUMinors != nil {
		t.Errorf("GPU 1, MIG and no driver file: %+v", b)
	}
	// The job label of the exporter is never taken for an owner.
	var line strings.Builder
	if err := NewWriter(&line).Write(a); err != nil || strings.Contains(line.String(), "999") {
		t.Errorf("record %q, %v", line.String(), err)
	}
}
