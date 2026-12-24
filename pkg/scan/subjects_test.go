// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package scan_test

import (
	"testing"

	"github.com/gustcol/gpuwarden/pkg/scan"
)

func TestPlatformSubjectsAreChecked(t *testing.T) {
	for _, s := range []string{"", "User:*", "Group:system:authenticated"} {
		if _, err := scan.Run(t.Context(), scan.Input{}, scan.Options{PlatformSubjects: []string{s}}); err == nil {
			t.Errorf("%q is accepted", s)
		}
	}
}
