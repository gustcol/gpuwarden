// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

func TestPlatformHint(t *testing.T) {
	build := func(owner string, namespaces ...string) *world {
		w := &world{}
		for _, ns := range namespaces {
			w.pod(0, 30, "n1", ns, "agent", 0)
			w.proc(0, 30, "n1", ns, "agent", "python3")
		}
		for i := range w.recs {
			if r := &w.recs[i]; r.Type == telemetry.TypePod {
				r.OwnerKind = owner
			}
		}
		return w
	}
	rep := run(t, build("DaemonSet", "team-x", "gpu-operator").ds(t))
	if len(rep.Hints) != 1 || !strings.Contains(rep.Hints[0], ": gpu-operator, team-x.") {
		t.Fatalf("hints %q", rep.Hints)
	}

	// The hint changes nothing, and goes once the option is there.
	cfg := DefaultConfig()
	cfg.PlatformNamespaces = []string{"other"}
	with := Analyze(build("DaemonSet", "team-x", "gpu-operator").ds(t), cfg)
	if len(with.Hints) != 0 || len(with.Findings) != len(rep.Findings) || with.Incomplete() != rep.Incomplete() {
		t.Errorf("with the option: hints %q, %d findings, without it %d", with.Hints, len(with.Findings), len(rep.Findings))
	}

	// Another owner, none, or records that disagree: no hint.
	for _, owner := range []string{"", "StatefulSet"} {
		if h := run(t, build(owner, "team-x").ds(t)).Hints; len(h) != 0 {
			t.Errorf("owner %q: %q", owner, h)
		}
	}
	mixed := build("DaemonSet", "team-x")
	for i := range mixed.recs {
		if r := &mixed.recs[i]; r.Type == telemetry.TypePod {
			r.OwnerKind = "Job"
			break
		}
	}
	if h := run(t, mixed.ds(t)).Hints; len(h) != 0 {
		t.Errorf("mixed owners: %q", h)
	}

	var many []string
	for i := range maxHintNamespaces + 3 {
		many = append(many, fmt.Sprintf("team-%02d", i))
	}
	if h := run(t, build("DaemonSet", many...).ds(t)).Hints; len(h) != 1 || !strings.Contains(h[0], " and 3 more.") {
		t.Errorf("many: %q", h)
	}
}
