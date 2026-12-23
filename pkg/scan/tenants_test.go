// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package scan_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/scan"
)

func TestTenantMapOption(t *testing.T) {
	in := scan.Input{Dir: badDir}
	plain := mustRun(t, in, scan.Options{})
	if plain.TenantGrouping != nil {
		t.Fatal("grouping without the setting")
	}
	data, err := json.Marshal(plain)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "tenantGrouping") {
		t.Error("the JSON changed without the setting")
	}
	// A map that joins nothing leaves every finding as it was.
	mapped := mustRun(t, in, scan.Options{TenantMap: map[string]string{"nowhere": "x"}})
	if !reflect.DeepEqual(mapped.Findings, plain.Findings) || mapped.TenantGrouping.JoinedNamespaces != 0 {
		t.Errorf("grouping %+v", mapped.TenantGrouping)
	}
	for _, o := range []scan.Options{{TenantLabel: "a b"}, {TenantMap: map[string]string{"a": ""}}} {
		if _, err := scan.Run(t.Context(), in, o); err == nil {
			t.Errorf("%+v was accepted", o)
		}
	}
}
