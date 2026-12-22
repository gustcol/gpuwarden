// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"strings"
	"testing"
)

func liveView(t *testing.T, f *fakeCluster, ns string) (*Result, string, error) {
	t.Helper()
	var warn strings.Builder
	res, err := Live(Options{CLI: "kubectl", Namespace: ns, ClusterView: true, Run: f.run, Warn: &warn})
	return res, warn.String(), err
}

func names(res *Result, kind string) string {
	var out []string
	for _, r := range res.Resources {
		if r.Kind() == kind {
			out = append(out, r.Namespace()+"/"+r.Name())
		}
	}
	return strings.Join(out, ",")
}

const (
	podsAt  = `{"kind":"List","items":[{"kind":"Pod","metadata":{"name":"p","namespace":"tenant-a"}}]}`
	podsAll = `{"kind":"List","items":[{"kind":"Pod","metadata":{"name":"p","namespace":"tenant-a"}},
 {"kind":"Pod","metadata":{"name":"q","namespace":"tenant-b"}}]}`
	dsAt  = `{"kind":"List","items":[]}`
	dsAll = `{"kind":"List","items":[{"kind":"DaemonSet","metadata":{"name":"nvidia-device-plugin","namespace":"kube-system"}}]}`
)

// With --namespace the GPU rules still need the pods and DaemonSets of every
// namespace: reading only the requested one silently turned them off.
func TestNamespaceScanReadsPodsAndDaemonSetsClusterWide(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"namespaces/tenant-a": `{"kind":"Namespace","metadata":{"name":"tenant-a"}}`,
		"pods":                podsAt, "pods@all": podsAll,
		"daemonsets": dsAt, "daemonsets@all": dsAll,
	}}
	res, _, err := liveView(t, f, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	if got := names(res, "Pod"); got != "tenant-a/p,tenant-b/q" {
		t.Errorf("pods: %s", got)
	}
	if got := names(res, "DaemonSet"); got != "kube-system/nvidia-device-plugin" {
		t.Errorf("daemonsets: %s", got)
	}
	if len(res.NotCollected) != 0 {
		t.Errorf("notCollected=%v", res.NotCollected)
	}
	// Without ClusterView (no GPU rule in the catalogue) it stays in the namespace.
	f = &fakeCluster{answers: map[string]string{
		"namespaces/tenant-a": `{"kind":"Namespace","metadata":{"name":"tenant-a"}}`,
		"pods":                podsAt, "pods@all": podsAll,
	}}
	res, _, err = live(t, f, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	if got := names(res, "Pod"); got != "tenant-a/p" {
		t.Errorf("pods without ClusterView: %s", got)
	}
}

// A refused cluster-wide read must not turn into "no other tenants": the rules
// that compare tenants are marked not collected, so the scan exits 3.
func TestForbiddenClusterWideReadMarksTheKindNotCollected(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"namespaces/tenant-a": `{"kind":"Namespace","metadata":{"name":"tenant-a"}}`,
		"pods":                podsAt,
		"pods@all":            `ERR:Error from server (Forbidden): pods is forbidden`,
		"daemonsets@all":      `ERR:Error from server (Forbidden): daemonsets is forbidden`,
	}}
	res, warn, err := liveView(t, f, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"Pod", "DaemonSet"} {
		if !res.NotCollected[kind] {
			t.Errorf("%s should be not collected: %v", kind, res.NotCollected)
		}
	}
	if got := names(res, "Pod"); got != "tenant-a/p" {
		t.Errorf("the namespace's own pods are still scanned: %s", got)
	}
	if !strings.Contains(warn, "every namespace") {
		t.Errorf("warn=%q", warn)
	}
	// With no namespace, nothing changes: everything is read anyway.
	f = &fakeCluster{answers: map[string]string{"pods": podsAll}}
	res, _, err = liveView(t, f, "")
	if err != nil || res.NotCollected["Pod"] {
		t.Fatalf("err=%v notCollected=%v", err, res.NotCollected)
	}
}
