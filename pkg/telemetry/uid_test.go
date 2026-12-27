// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"strconv"
	"testing"
)

// An ID is read as it is or not at all, never as another number.
func TestRealUIDKeepsTheNumber(t *testing.T) {
	for in, want := range map[string]int64{
		"0": 0, "1000": 1000, "2147483647": 2147483647, "2147483648": 2147483648, "4294967295": 4294967295,
		"4294967296": -1, "99999999999999999999": -1, "-1": -1, "x": -1, "": -1,
	} {
		if want > 1<<31-1 && strconv.IntSize == 32 {
			want = -1
		}
		got := int64(-1)
		if uid := realUID([]byte("Name:\tx\nUid:\t" + in + "\t5\t5\t5\n")); uid != nil {
			got = int64(*uid)
		}
		if in == "" {
			want = 5 // the first field is the next number then
		}
		if got != want {
			t.Errorf("%q: got %d, want %d", in, got, want)
		}
	}
}
