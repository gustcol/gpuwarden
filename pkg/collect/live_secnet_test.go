// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// The network CRDs are optional: without them the scan is silent and complete.
// A refused list is not.
func TestSecondaryNetworkCollection(t *testing.T) {
	const nads = "network-attachment-definitions.k8s.cni.cncf.io"
	const mnps = "multi-networkpolicies.k8s.cni.cncf.io"
	f := &fakeCluster{answers: map[string]string{
		nads: `ERR:error: the server doesn't have a resource type "network-attachment-definitions"`,
		mnps: `ERR:error: the server doesn't have a resource type "multi-networkpolicies"`,
	}}
	res, warn, err := live(t, f, "tenant")
	if err != nil || warn != "" {
		t.Fatalf("err=%v warn=%q", err, warn)
	}
	if res.NotCollected["NetworkAttachmentDefinition"] || res.NotCollected["MultiNetworkPolicy"] {
		t.Errorf("absent APIs must not be not-collected: %v", res.NotCollected)
	}
	for _, sub := range []string{"get " + nads + " -n tenant", "get " + mnps + " -n tenant"} {
		if !f.has(sub) {
			t.Errorf("no call matching %q: %v", sub, f.calls)
		}
	}
	f = &fakeCluster{answers: map[string]string{
		nads: `ERR:Error from server (Forbidden): forbidden`,
		mnps: `ERR:Error from server (Forbidden): forbidden`,
	}}
	res, _, err = live(t, f, "")
	if err != nil || !res.NotCollected["NetworkAttachmentDefinition"] || !res.NotCollected["MultiNetworkPolicy"] {
		t.Fatalf("refused lists must be not collected: err=%v %v", err, res.NotCollected)
	}
}

func TestMultusConfigMapIsKept(t *testing.T) {
	cm := func(name, key string) model.Resource {
		return model.Resource{"kind": "ConfigMap", "metadata": map[string]any{"name": name, "namespace": "kube-system"},
			"data": map[string]any{key: `{"namespaceIsolation":true}`}}
	}
	got := OnlyGPUConfigMaps([]model.Resource{
		cm("multus-daemon-config", "daemon-config.json"), cm("other", "daemon-config.json"), cm("multus-daemon-config", "x"),
	})
	if len(got) != 1 || got[0].Name() != "multus-daemon-config" {
		t.Fatalf("kept %v", got)
	}
}

// A refused cluster wide read in a --namespace scan must not name only some of
// the rules that lose their input.
func TestRefusedClusterViewWarning(t *testing.T) {
	const nads = "network-attachment-definitions.k8s.cni.cncf.io"
	f := &fakeCluster{answers: map[string]string{nads: `ERR:Error from server (Forbidden): forbidden`}}
	var warn strings.Builder
	res, err := Live(Options{CLI: "kubectl", Namespace: "tenant", ClusterView: true, Run: f.run, Warn: &warn})
	if err != nil || !res.NotCollected["NetworkAttachmentDefinition"] {
		t.Fatalf("err=%v %v", err, res.NotCollected)
	}
	if !strings.Contains(warn.String(), "rules that compare tenants") || strings.Contains(warn.String(), "GPU sharing and node rules") {
		t.Errorf("warning: %s", warn.String())
	}
}

// Policies of other namespaces are read with --namespace too: without them a
// covered network looks open.
func TestNamespaceScanReadsPoliciesClusterWide(t *testing.T) {
	const mnps = "multi-networkpolicies.k8s.cni.cncf.io"
	f := &fakeCluster{}
	if _, err := Live(Options{CLI: "kubectl", Namespace: "tenant", ClusterView: true, Run: f.run, Warn: &strings.Builder{}}); err != nil {
		t.Fatal(err)
	}
	if !f.has("get "+mnps+" -A") && !f.has("get "+mnps+" --all-namespaces") {
		t.Errorf("calls: %v", f.calls)
	}
}
