// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

const forbidden = "ERR:Error from server (Forbidden): forbidden"

// Every kind the collector asks for, one refused list at a time: the scan must
// be incomplete. A new kind fails here until a rule declares that it reads it.
func TestEveryRefusedKindMakesTheScanIncomplete(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	kinds := append([]kindSpec{{arg: "namespaces", kind: "Namespace"}}, namespacedKinds...)
	for _, k := range kinds {
		f := &fakeCluster{answers: map[string]string{k.arg: forbidden, "openshift": "yes",
			"securitycontextconstraints.security.openshift.io": `{"kind":"List","items":[{"kind":"SecurityContextConstraints","metadata":{"name":"restricted-v2"}}]}`}}
		f.answers[k.arg] = forbidden
		if k.kind == "Namespace" {
			f.answers["projects"] = forbidden
		}
		res, warn, err := live(t, f, "")
		if k.required {
			if err == nil {
				t.Errorf("%s: a required kind must stop the scan", k.kind)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if !res.NotCollected[k.kind] || !strings.Contains(warn, strings.Split(k.arg, ".")[0]) {
			t.Errorf("%s: not marked: %v, warning %q", k.kind, res.NotCollected, warn)
		}
		o := rules.Options{Platform: rules.PlatformOpenShift, NotCollected: res.NotCollected}
		with, err := rules.WithSlurmClusters(rs, o)
		if err != nil {
			t.Fatal(err)
		}
		skips := rules.Skips(with, o)
		if !rules.Incomplete(skips) {
			t.Errorf("%s: a refused list leaves the scan complete", k.kind)
		}
	}
}

// An API the cluster does not have is not a gap.
func TestAbsentOptionalAPIsAreNotAGap(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{}}
	for _, k := range namespacedKinds {
		if k.optionalAPI {
			f.answers[k.arg] = `ERR:error: the server doesn't have a resource type "x"`
		}
	}
	res, warn, err := live(t, f, "")
	if err != nil || warn != "" || len(res.NotCollected) != 0 || res.OpenShiftUnknown {
		t.Fatalf("err=%v warn=%q notCollected=%v unknown=%v", err, warn, res.NotCollected, res.OpenShiftUnknown)
	}
}

// Only a clear "not found" says the cluster is not OpenShift.
func TestFailedOpenShiftDiscoveryIsAGap(t *testing.T) {
	for _, msg := range []string{
		"Unable to connect to the server: net/http: TLS handshake timeout",
		"Error from server (Forbidden): forbidden",
		"Error from server (ServiceUnavailable): the server is currently unable to handle the request",
		"",
	} {
		f := &fakeCluster{answers: map[string]string{"openshift": "ERR:" + msg,
			"securitycontextconstraints.security.openshift.io": forbidden}}
		res, warn, err := live(t, f, "")
		if err != nil {
			t.Fatal(err)
		}
		if !res.OpenShiftUnknown || res.OpenShift || !res.NotCollected[sccKind] || !strings.Contains(warn, "OpenShift") {
			t.Errorf("%q: unknown=%v notCollected=%v warn=%q", msg, res.OpenShiftUnknown, res.NotCollected, warn)
		}
	}
	// SCCs that were read settle the question.
	f := &fakeCluster{answers: map[string]string{"openshift": "ERR:timeout",
		"securitycontextconstraints.security.openshift.io": `{"kind":"List","items":[{"kind":"SecurityContextConstraints","metadata":{"name":"restricted-v2"}}]}`}}
	res, _, err := live(t, f, "")
	if err != nil || res.OpenShiftUnknown || res.NotCollected[sccKind] {
		t.Fatalf("SCCs read: %v %v %v", res.OpenShiftUnknown, res.NotCollected, err)
	}
}
