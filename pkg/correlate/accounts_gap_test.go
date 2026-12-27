// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"strings"
	"testing"
)

// A layer left out does not forget that logins or jobs are missing.
func TestWithoutKeepsAccountsGap(t *testing.T) {
	ds := NewDataset()
	ds.IncompleteAccounts("run-1", "the source failed")
	for _, r := range Analyze(ds.Without(Network), DefaultConfig()).Rules {
		if r.ID == IDNewSource {
			if !strings.Contains(r.Reason, "the source failed") {
				t.Error(r.Reason)
			}
			return
		}
	}
	t.Error("XLR-007 is not listed")
}
