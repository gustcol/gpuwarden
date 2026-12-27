// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
)

// An index built from decoded objects judges as one built from collected ones.
func TestAddMatchesNewDRAIndex(t *testing.T) {
	const v1, v1beta1 = "resource.k8s.io/v1", "resource.k8s.io/v1beta1"
	selector := `"selectors":[{"cel":{"expression":"device.driver == 'gpu.nvidia.com'"}}]`
	objects := []struct{ kind, apiVersion, body string }{
		{"DeviceClass", v1, `{"metadata":{"name":"gpu.nvidia.com"},"spec":{` + selector + `}}`},
		{"DeviceClass", v1, `{"metadata":{"name":"nic"},"spec":{}}`},
		{"DeviceClass", "example.com/v1", `{"metadata":{"name":"mine"},"spec":{` + selector + `}}`},
		{"ResourceClaim", v1beta1, `{"metadata":{"name":"old","namespace":"t"},"spec":{"devices":{"requests":[{"name":"r","deviceClassName":"nic","count":2}]}}}`},
		{"ResourceClaim", v1, `{"metadata":{"name":"c","namespace":"t","uid":"u","creationTimestamp":"2026-01-02T03:04:05Z"},` +
			`"spec":{"devices":{"requests":[{"name":"r","exactly":{"deviceClassName":"gpu.nvidia.com","allocationMode":"All"}},` +
			`{"name":"f","firstAvailable":[{"deviceClassName":"nic","count":0},{"deviceClassName":"gpu.nvidia.com","count":1.5},{"count":1},{"deviceClassName":"nic","allocationMode":"odd"}]}]}},` +
			`"status":{"allocation":{"devices":{"results":[{"driver":"gpu.nvidia.com","request":"f/a"},{"driver":"nic","request":"r"}]},` +
			`"nodeSelector":{"nodeSelectorTerms":[{"matchFields":[{"key":"metadata.name","operator":"In","values":["n1"]}]}]}}}}`},
		{"ResourceClaim", v1, `{"metadata":{"name":"two","namespace":"t","creationTimestamp":"no"},"spec":{},"status":{"allocation":{"nodeSelector":{"nodeSelectorTerms":[` +
			`{"matchFields":[{"key":"metadata.name","operator":"In","values":["n1"]}]},{"matchFields":[{"key":"metadata.name","operator":"In","values":["n2"]}]}]}}}}`},
		{"ResourceClaimTemplate", v1, `{"metadata":{"name":"tm","namespace":"t"},"spec":{"spec":{"devices":{"requests":[{"name":"r","exactly":{"deviceClassName":"gpu.nvidia.com"}}]}}}}`},
	}
	var all []Resource
	typed := NewDRAIndex(nil)
	for _, o := range objects {
		var r Resource
		var d DRAObject
		if err := json.Unmarshal([]byte(o.body), &r); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(o.body), &d); err != nil {
			t.Fatal(err)
		}
		r["kind"], r["apiVersion"] = o.kind, o.apiVersion
		all = append(all, r)
		typed.Add(&d, o.kind, o.apiVersion)
	}
	want := NewDRAIndex(all)
	for _, m := range []map[string][]string{want.claims, want.templates, typed.claims, typed.templates} {
		for k, v := range m {
			slices.Sort(v)
			m[k] = slices.Compact(v)
			if len(m[k]) == 0 {
				m[k] = nil
			}
		}
	}
	typed.names = nil
	if !reflect.DeepEqual(want, typed) {
		t.Errorf("want %+v\ngot  %+v", want, typed)
	}
}
