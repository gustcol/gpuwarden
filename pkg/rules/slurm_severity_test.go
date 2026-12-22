// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// slurmFindings returns the findings of a Slurm fixture directory.
func slurmFindings(t *testing.T, dir string) []rules.Finding {
	t.Helper()
	rs, _ := rules.DefaultSlurm()
	res, err := collect.SlurmFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	opts := rules.Options{Platform: rules.PlatformSlurm, NotCollected: res.NotCollected}
	return rules.EvaluateWith(rs, res.Resources, opts)
}

// GPW-103 is medium when GPU devices are still fenced per job, high when they
// are not (or when that cannot be told).
func TestSlurmOversubscribeSeverityFollowsDeviceFencing(t *testing.T) {
	shared := replaceIn("scontrol-show-partition.txt", "OverSubscribe=EXCLUSIVE", "OverSubscribe=NO")
	cases := []struct {
		name string
		edit func(file, text string) string
		want string
	}{
		{"devices fenced", shared, "medium"},
		{"constraindevices off", func(f, text string) string {
			return replaceIn("cgroup.conf", "ConstrainDevices=yes", "ConstrainDevices=no")(f, shared(f, text))
		}, "high"},
		{"no task/cgroup", func(f, text string) string {
			return replaceIn("scontrol-show-config.txt", "task/cgroup,task/affinity", "task/affinity")(f, shared(f, text))
		}, "high"},
		{"cgroup.conf missing, scontrol show config still says yes", func(f, text string) string {
			if f == "cgroup.conf" {
				return ""
			}
			return shared(f, text)
		}, "medium"},
	}
	for _, c := range cases {
		var got string
		for _, f := range slurmFindings(t, copyFixture(t, "good", c.edit)) {
			if f.RuleID == "GPW-103" {
				got = f.Severity
				if c.want == "medium" && !strings.Contains(f.Message, "ConstrainDevices=yes and task/cgroup are in place") {
					t.Errorf("%s: message does not say why: %s", c.name, f.Message)
				}
			}
		}
		if got != c.want {
			t.Errorf("%s: GPW-103 severity = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestSlurm103And112SayDifferentThings(t *testing.T) {
	var m103, m112 string
	for _, f := range slurmFindings(t, slurmFixtures+"bad") {
		switch f.RuleID {
		case "GPW-103":
			m103 = f.Message
		case "GPW-112":
			m112 = f.Message
		}
	}
	if m103 == "" || m112 == "" {
		t.Fatalf("bad fixture: GPW-103 %q, GPW-112 %q", m103, m112)
	}
	if strings.Contains(m103, "AllowAccounts") || strings.Contains(m103, "any account") {
		t.Errorf("GPW-103 talks about access: %s", m103)
	}
	if strings.Contains(m112, "same node at the same time") || strings.Contains(m112, "memory bandwidth") {
		t.Errorf("GPW-112 repeats the GPW-103 point: %s", m112)
	}
}
