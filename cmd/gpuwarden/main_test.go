// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestExitCode(t *testing.T) {
	cases := []struct {
		name                     string
		worst, threshold         int
		incomplete, allowSkipped bool
		want                     int
	}{
		{"clean", 0, 3, false, false, 0},
		{"findings fail", 3, 3, false, false, 1},
		{"incomplete is not a pass", 0, 3, true, false, 3},
		{"incomplete but allowed", 0, 3, true, true, 0},
		{"findings win over incomplete", 3, 3, true, false, 1},
	}
	for _, c := range cases {
		if got := exitCode(c.worst, c.threshold, c.incomplete, c.allowSkipped); got != c.want {
			t.Errorf("%s: want %d, got %d", c.name, c.want, got)
		}
	}
}
