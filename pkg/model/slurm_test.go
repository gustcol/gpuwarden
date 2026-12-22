// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"reflect"
	"testing"
)

func TestExpandHostlist(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"gpu[01-04]", []string{"gpu01", "gpu02", "gpu03", "gpu04"}},
		{"gpu[01-02,05]", []string{"gpu01", "gpu02", "gpu05"}},
		{"gpu[09-11]", []string{"gpu09", "gpu10", "gpu11"}},
		{"gpu[01-02],cpu7", []string{"gpu01", "gpu02", "cpu7"}},
		{"rack[1-2]-gpu[1-2]", []string{"rack1-gpu1", "rack1-gpu2", "rack2-gpu1", "rack2-gpu2"}},
		{"node1", []string{"node1"}},
		{"ALL", []string{"ALL"}},
		{"", nil},
		{"bad[x-y]", []string{"bad[x-y]"}},
	}
	for _, c := range cases {
		got := ExpandHostlist(c.in)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: want %v, got %v", c.in, c.want, got)
		}
	}
}

func TestSettingTreatsNullAsUnset(t *testing.T) {
	r := NewSlurm(KindSlurmConfig, "slurm", map[string]any{"epilog": "(null)", "task": " task/cgroup "})
	if r.Setting("epilog") != "" || r.Setting("task") != "task/cgroup" || r.Setting("none") != "" {
		t.Errorf("unexpected settings: %q %q", r.Setting("epilog"), r.Setting("task"))
	}
}

func TestExpandHostlistChecked(t *testing.T) {
	cases := []struct {
		in   string
		want []string
		ok   bool
	}{
		{"gpu[01-02,05],cpu01", []string{"gpu01", "gpu02", "gpu05", "cpu01"}, true},
		{"cpu01,gpu[x-y]", []string{"cpu01"}, false},
		{"gpu[05-01]", nil, false},
		{"gpu[01-04", nil, false},
		{"ALL", []string{"ALL"}, true},
	}
	for _, c := range cases {
		got, ok := ExpandHostlistChecked(c.in)
		if !reflect.DeepEqual(got, c.want) || ok != c.ok {
			t.Errorf("%q: want %v %v, got %v %v", c.in, c.want, c.ok, got, ok)
		}
	}
}
