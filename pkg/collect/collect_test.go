// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import "testing"

func TestDecodeFlattensLists(t *testing.T) {
	// The shape `oc get pods,namespaces -o json` returns.
	data := []byte(`{"apiVersion":"v1","kind":"List","items":[
	  {"kind":"Pod","metadata":{"name":"a","namespace":"n"}},
	  {"kind":"Namespace","metadata":{"name":"n"}}]}`)
	res, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 2 || res[0].Kind() != "Pod" || res[1].Name() != "n" {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestDecodeMultiDocumentYAML(t *testing.T) {
	res, err := Decode([]byte("kind: Pod\nmetadata: {name: a}\n---\n---\nkind: Pod\nmetadata: {name: b}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 2 {
		t.Fatalf("want 2 resources, got %d", len(res))
	}
}

func TestDecodeRejectsBrokenInput(t *testing.T) {
	if _, err := Decode([]byte("kind: [unclosed")); err == nil {
		t.Fatal("expected an error")
	}
}

func TestFlattenOnlyTreatsDocsWithItemsAsLists(t *testing.T) {
	// A custom resource whose kind ends in "List" but has no items.
	res, err := Decode([]byte(`{"kind":"PodList","metadata":{"name":"x"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 {
		t.Fatalf("want the doc kept as one resource, got %d", len(res))
	}
	res, err = Decode([]byte(`{"kind":"PodList","items":[]}`))
	if err != nil || len(res) != 0 {
		t.Fatalf("empty list should flatten to nothing, got %v %v", res, err)
	}
}

func TestAPIMissing(t *testing.T) {
	yes := `error: the server doesn't have a resource type "securitycontextconstraints"`
	no := `Error from server (Forbidden): securitycontextconstraints is forbidden`
	if !apiMissing(yes) || apiMissing(no) {
		t.Fatal("apiMissing mis-classified an error message")
	}
}
