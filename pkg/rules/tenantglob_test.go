// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// With TenantNamespaces set, only matching namespaces are tenants.
func TestTenantNamespacesLimitWhoIsATenant(t *testing.T) {
	doc := withConfig(timeSliced)
	if got := run(t, "GPW-035", doc, rules.Options{}); len(got) != 2 {
		t.Fatalf("two tenants by default: %+v", got)
	}
	if got := run(t, "GPW-035", doc, rules.Options{TenantNamespaces: []string{"tenant-a"}}); len(got) != 0 {
		t.Errorf("one tenant is not sharing across tenants: %+v", got)
	}
	if got := run(t, "GPW-035", doc, rules.Options{TenantNamespaces: []string{"tenant-*"}}); len(got) != 2 {
		t.Errorf("glob must match both: %+v", got)
	}
}
