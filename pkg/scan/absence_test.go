// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package scan_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/scan"
)

// unconfirmed reads the mark from the JSON form.
func unconfirmed(t *testing.T, f scan.Finding) bool {
	t.Helper()
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	b, _ := m["unconfirmed"].(bool)
	return b
}

// Take one object out of a complete scan, as if its file did not parse. A
// finding that only appears because of that is not real, and has to say so.
func TestMissingObjectsNeverMakeCertainFindings(t *testing.T) {
	for _, dir := range []string{badDir, goodDir} {
		all := objects(t, dir)
		for _, platform := range []string{"kubernetes", "openshift"} {
			o := scan.Options{Platform: platform}
			real := map[string]bool{}
			for _, f := range mustRun(t, scan.Input{Objects: all}, o).Findings {
				real[f.Fingerprint] = true
				if unconfirmed(t, f) {
					t.Errorf("%s: unconfirmed in a complete scan: %s", dir, f.Message)
				}
			}
			for i, gone := range all {
				in := text("a: [")
				in.Objects = append(append([]map[string]any{}, all[:i]...), all[i+1:]...)
				r, err := scan.Run(context.Background(), in, o)
				if !errors.Is(err, scan.ErrIncomplete) {
					t.Fatal(err)
				}
				for _, f := range r.Findings {
					if !real[f.Fingerprint] && !unconfirmed(t, f) {
						t.Errorf("%s without %v %v: %s on %s %s/%s is not marked: %s", dir, gone["kind"], gone["metadata"],
							f.RuleID, f.Object.Kind, f.Object.Namespace, f.Object.Name, f.Message)
					}
				}
			}
		}
	}
}

func TestOnlyFindingsAboutAbsenceAreMarked(t *testing.T) {
	in := text("a: [", "apiVersion: v1\nkind: Namespace\nmetadata: {name: a}\n",
		"apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: a}\nspec: {hostIPC: true, containers: [{name: c}]}\n")
	r, _ := scan.Run(context.Background(), in, scan.Options{Platform: "kubernetes", Rules: []string{"GPW-001", "GPW-010"}})
	if r == nil || len(r.Findings) != 2 {
		t.Fatalf("%+v", r)
	}
	for _, f := range r.Findings {
		if got := unconfirmed(t, f); got != (f.RuleID == "GPW-010") {
			t.Errorf("%s: unconfirmed = %v", f.RuleID, got)
		}
	}
}

func TestNotCollectedTakesResourceNames(t *testing.T) {
	ns := text("apiVersion: v1\nkind: Namespace\nmetadata: {name: a}\n")
	o := scan.Options{Platform: "kubernetes", Rules: []string{"GPW-010"}}
	for _, name := range []string{"NetworkPolicy", "networkpolicy", "networkpolicies", "networkpolicies.networking.k8s.io"} {
		in := ns
		in.NotCollected = []string{name}
		r, err := scan.Run(context.Background(), in, o)
		if !errors.Is(err, scan.ErrIncomplete) || len(r.Findings) != 0 {
			t.Errorf("%s: %+v, %v", name, r, err)
		}
	}
	// Any other name may be a kind the rules do read, spelled wrong.
	for _, name := range []string{"NetworkPolcy", "", "Secret"} {
		in := ns
		in.NotCollected = []string{name}
		r, err := scan.Run(context.Background(), in, o)
		if !errors.Is(err, scan.ErrIncomplete) || len(r.Findings) != 1 || !unconfirmed(t, r.Findings[0]) {
			t.Errorf("%q: %+v, %v", name, r, err)
		}
	}
}

// A caller that may list NetworkPolicies in some namespaces only passes those.
// The rule still runs on them, and what it did not find is in doubt.
func TestPartlyReadKind(t *testing.T) {
	in := text("apiVersion: v1\nkind: Namespace\nmetadata: {name: a}\n")
	in.PartlyRead = []string{"networkpolicies"}
	o := scan.Options{Platform: "kubernetes", Rules: []string{"GPW-010"}}
	status := func(r *scan.Result) (scan.RuleStatus, string) {
		for _, rule := range r.Rules {
			if rule.ID == "GPW-010" {
				return rule.Status, rule.Detail
			}
		}
		return "", ""
	}
	r, err := scan.Run(context.Background(), in, o)
	if !errors.Is(err, scan.ErrIncomplete) || r.Complete || len(r.Findings) != 1 || !unconfirmed(t, r.Findings[0]) {
		t.Fatalf("%+v, %v", r, err)
	}
	if s, detail := status(r); s != scan.RulePartial || !strings.Contains(detail, "only part of NetworkPolicy") {
		t.Errorf("GPW-010 is %s: %s", s, detail)
	}
	// Read in part and not read at all: the second one counts.
	in.NotCollected = []string{"NetworkPolicy"}
	if r, _ = scan.Run(context.Background(), in, o); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
	if s, detail := status(r); s != scan.RuleSkipped || strings.Contains(detail, "only part") {
		t.Errorf("GPW-010 is %s: %s", s, detail)
	}
}

// A device plugin config can rename the GPU resource, and a DRA claim can hold
// the GPU. Without them the pod looks as if it asked for none.
func TestGPURequestThatWasNotRead(t *testing.T) {
	const renamed = "{apiVersion: v1, kind: Pod, metadata: {name: p, namespace: a}, spec: {containers: [{name: c, env: [{name: NVIDIA_VISIBLE_DEVICES, value: all}], resources: {limits: {example.com/slice: 1}}}]}}"
	const claimed = "{apiVersion: v1, kind: Pod, metadata: {name: p, namespace: a}, spec: {resourceClaims: [{name: g, resourceClaimName: x}], containers: [{name: c, env: [{name: NVIDIA_VISIBLE_DEVICES, value: all}], resources: {claims: [{name: g}]}}]}}"
	o := scan.Options{Platform: "kubernetes", Rules: []string{"GPW-009"}}
	for _, p := range []string{renamed, claimed} {
		r, err := scan.Run(context.Background(), text(p, "a: ["), o)
		if !errors.Is(err, scan.ErrIncomplete) || len(r.Findings) != 1 || !unconfirmed(t, r.Findings[0]) {
			t.Errorf("%+v, %v", r, err)
		}
	}
}
