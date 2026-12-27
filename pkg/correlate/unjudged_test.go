// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"testing"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// A process that may not be a host process is not covered by --host-allow,
// and no job is named for it.
func TestUnjudgedProcess(t *testing.T) {
	cfg := DefaultConfig()
	cfg.HostAllow = []string{"/usr/sbin/opensm"}
	ix := &index{cfg: cfg}
	r := &TRec{}
	r.Exe, r.Cgroup = "/usr/sbin/opensm", telemetry.CgroupHost
	if ok, _ := ix.hostAllowed(r); !ok {
		t.Fatal("the allowed path of a host process was not accepted")
	}
	r.Cgroup = telemetry.CgroupUnjudged
	if ok, _ := ix.hostAllowed(r); ok {
		t.Error("an unjudged process was allowed")
	}
	if j, why := (&attribution{ix: ix}).processJob(r); j != nil || why == "" {
		t.Errorf("job %v, %q", j, why)
	}
}
