// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package anomaly

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// GPU use with no pod, from a Slurm node, changes nothing here.
func TestUsageWithoutPodIsLeftOut(t *testing.T) {
	t.Parallel()
	var recs, more []telemetry.Record
	start := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 120; i++ {
		at, pid, util, fb := start.Add(time.Duration(i)*time.Minute), 7, 1.0, 100.0
		// A jump that the baseline rule would report for a namespace.
		if i >= 90 {
			util, fb = 99, 90000
		}
		recs = append(recs, telemetry.Record{Type: telemetry.TypeGPUProcess, Time: at, Node: "n1", PID: &pid, Cgroup: telemetry.CgroupHost, Comm: "python3", Devices: []string{"/dev/nvidia0"}})
		more = append(more, telemetry.Record{Type: telemetry.TypeGPUUsage, Time: at, Node: "n1", NoPod: true, GPU: "0", GPUUtilPercent: &util, FBUsedMiB: &fb})
	}
	cfg := DefaultConfig()
	all := append(append([]telemetry.Record{}, recs...), more...)
	if a, b := Analyze(recs, cfg), Analyze(all, cfg); !reflect.DeepEqual(a, b) {
		t.Errorf("findings differ:\n%+v\n%+v", a, b)
	}
	a, b := Assess(recs, cfg), Assess(all, cfg)
	// The exporter was read, and the note must not say otherwise.
	if !strings.Contains(b.XidReason, "served other DCGM fields") {
		t.Errorf("Xid reason: %s", b.XidReason)
	}
	a.XidReason, b.XidReason = "", ""
	if !reflect.DeepEqual(a, b) {
		t.Errorf("coverage differs:\n%+v\n%+v", a, b)
	}
}
