// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
)

// An Include line of cgroup.conf can change what is not set after it: the rules
// that read the file then neither report nor pass.
func TestSlurmCgroupInclude(t *testing.T) {
	const inc = "Include /etc/slurm/site.conf\n"
	const on = "ConstrainDevices=yes\nConstrainCores=yes\nConstrainRAMSpace=yes\n"
	const off = "ConstrainDevices=no\nConstrainCores=no\nConstrainRAMSpace=no\n"
	rs, err := DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	rs = slices.DeleteFunc(rs, func(r Rule) bool {
		return r.Check != "slurm-constrain-devices" && r.Check != "slurm-constrain-cores"
	})
	for name, c := range map[string]struct {
		cgroup, running string
		findings, notes int
	}{
		"nothing but the include": {cgroup: inc, notes: 2},
		"off, then include":       {cgroup: off + inc, notes: 2},
		"on, then include":        {cgroup: on + inc, notes: 2},
		"include, then on":        {cgroup: inc + on},
		"include, then off":       {cgroup: inc + off, findings: 2},
		"any case and spacing":    {cgroup: off + "  INCLUDE\tsite.conf\n", notes: 2},
		"one setting after it":    {cgroup: inc + "ConstrainDevices=no\n", findings: 1, notes: 1},
		"commented out":           {cgroup: off + "# " + inc, findings: 2},
		"the running config, on":  {cgroup: inc, running: on},
		"the running config, off": {cgroup: inc, running: off, findings: 2},
		"the file wins":           {cgroup: inc + on, running: off},
	} {
		config := "SLURM_VERSION = 25.11.1\n"
		if c.running != "" {
			config += "\nCgroup Support Configuration:\n" + strings.ReplaceAll(c.running, "=", " = ")
		}
		res := collect.BuildSlurm(map[string][]byte{
			"config": []byte(config),
			"node":   []byte("NodeName=gpu1 Gres=gpu:2\n"),
			"cgroup": []byte(c.cgroup),
		})
		out, err := Run(context.Background(), rs, res.Resources, Options{NotCollected: res.NotCollected, Details: res.Details})
		if err != nil {
			t.Fatal(err)
		}
		notes := SettingNotes(rs, res.Resources, Options{})
		if len(out.Findings) != c.findings || len(notes) != c.notes {
			t.Errorf("%s: findings %v, notes %+v", name, out.Findings, notes)
		}
		for _, n := range notes {
			if !strings.Contains(n.Detail, "Include line of cgroup.conf") || strings.Contains(n.Detail, "site.conf") {
				t.Errorf("%s: %q", name, n.Detail)
			}
		}
	}
}
