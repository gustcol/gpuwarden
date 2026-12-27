// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package evaluate

import "testing"

func TestAccountScenarios(t *testing.T) {
	res, err := RunAccounts([]int64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res {
		if r.Got[r.Case.Want] != r.Seeds || r.Other != 0 {
			t.Errorf("%s: want %q on every seed, got %v (%d about others)", r.Case.Name, r.Case.Want, r.Got, r.Other)
		}
	}
}
