// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"strings"
	"testing"
)

func TestWebhookNodeAndGPUKindsAreReadOnePerKind(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"namespaces/tenant-a": `{"kind":"Namespace","metadata":{"name":"tenant-a"}}`,
	}}
	if _, _, err := live(t, f, "tenant-a"); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{
		"validatingwebhookconfigurations.admissionregistration.k8s.io",
		"mutatingwebhookconfigurations.admissionregistration.k8s.io",
		"nodes", "clusterpolicies.nvidia.com",
	} {
		var line string
		for _, c := range f.calls {
			if len(c) > 2 && c[1] == "get" && c[2] == kind {
				line = strings.Join(c, " ")
			}
		}
		switch {
		case line == "":
			t.Errorf("no get for %s", kind)
		case strings.Contains(line, " -n ") || strings.Contains(line, "--all-namespaces"):
			t.Errorf("%s is cluster scoped and takes no namespace flag: %s", kind, line)
		}
	}
	if !f.has("get configmaps --all-namespaces") {
		t.Errorf("configmaps must be read from every namespace: %v", f.calls)
	}
}

func TestForbiddenWebhookKindOnlyMarksThatKind(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"mutatingwebhookconfigurations.admissionregistration.k8s.io": `ERR:Error from server (Forbidden): mutatingwebhookconfigurations is forbidden`,
		"nodes": `ERR:Error from server (Forbidden): nodes is forbidden`,
	}}
	res, warn, err := live(t, f, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"MutatingWebhookConfiguration", "Node"} {
		if !res.NotCollected[kind] {
			t.Errorf("%s should be not collected: %v", kind, res.NotCollected)
		}
	}
	if res.NotCollected["ValidatingWebhookConfiguration"] || !strings.Contains(warn, "mutatingwebhookconfigurations") {
		t.Errorf("notCollected=%v warn=%q", res.NotCollected, warn)
	}
}

func TestMissingClusterPolicyAPIIsSilent(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"clusterpolicies.nvidia.com": `ERR:error: the server doesn't have a resource type "clusterpolicies"`,
	}}
	res, warn, err := live(t, f, "")
	if err != nil || warn != "" || res.NotCollected["ClusterPolicy"] {
		t.Fatalf("err=%v warn=%q notCollected=%v", err, warn, res.NotCollected)
	}
	f = &fakeCluster{answers: map[string]string{
		"clusterpolicies.nvidia.com": `ERR:Error from server (Forbidden): clusterpolicies is forbidden`,
	}}
	res, _, err = live(t, f, "")
	if err != nil || !res.NotCollected["ClusterPolicy"] {
		t.Fatalf("a refused ClusterPolicy list must be not collected: err=%v %v", err, res.NotCollected)
	}
}

func TestOnlySharingConfigMapsAreKept(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"configmaps": `{"kind":"List","items":[
 {"kind":"ConfigMap","metadata":{"name":"kube-root-ca.crt","namespace":"t"},"data":{"ca.crt":"-----BEGIN"}},
 {"kind":"ConfigMap","metadata":{"name":"empty","namespace":"t"}},
 {"kind":"ConfigMap","metadata":{"name":"plugin","namespace":"gpu-operator"},"data":{"any":"version: v1\nsharing:\n  timeSlicing: {}\n"}}]}`,
	}}
	res, _, err := live(t, f, "")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range res.Resources {
		if r.Kind() == "ConfigMap" {
			names = append(names, r.Name())
		}
	}
	if strings.Join(names, ",") != "plugin" {
		t.Fatalf("got %v", names)
	}
}

func TestForbiddenConfigMapsAreNotCollected(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"configmaps": `ERR:Error from server (Forbidden): configmaps is forbidden`,
	}}
	res, _, err := live(t, f, "")
	if err != nil || !res.NotCollected["ConfigMap"] {
		t.Fatalf("err=%v notCollected=%v", err, res.NotCollected)
	}
}
