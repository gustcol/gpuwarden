// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const mixedConfigMaps = `{"kind":"List","items":[
 {"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"kube-root-ca.crt","namespace":"t"},"data":{"ca.crt":"-----BEGIN"}},
 {"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"empty","namespace":"t"}},
 {"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"plugin","namespace":"gpu-operator"},"data":{"any":"version: v1\nsharing:\n  timeSlicing: {}\n"}},
 {"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"default-mig-parted-config","namespace":"gpu-operator"},"data":{"config.yaml":"version: v1\nmig-configs:\n  all-disabled:\n    - devices: all\n      mig-enabled: false\n"}},
 {"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"custom-mig","namespace":"gpu-operator"},"data":{"layout":"version: v1\nmig-configs:\n  half: []\n"}}]}`

func configMapNames(t *testing.T, res []map[string]any) string {
	t.Helper()
	var names []string
	for _, r := range res {
		names = append(names, r["metadata"].(map[string]any)["name"].(string))
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

// MIG configs are kept next to sharing configs, and the live path and the
// --dir path keep exactly the same ConfigMaps.
func TestLiveAndDirKeepTheSameConfigMaps(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{"configmaps": mixedConfigMaps}}
	live, _, err := live(t, f, "")
	if err != nil {
		t.Fatal(err)
	}
	var liveRes []map[string]any
	for _, r := range live.Resources {
		if r.Kind() == "ConfigMap" {
			liveRes = append(liveRes, r)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cm.json"), []byte(mixedConfigMaps), 0o644); err != nil {
		t.Fatal(err)
	}
	dirAll, err := FromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var dirRes []map[string]any
	for _, r := range dirAll {
		dirRes = append(dirRes, r)
	}
	want := "custom-mig,default-mig-parted-config,plugin"
	if got := configMapNames(t, liveRes); got != want {
		t.Errorf("live kept %s, want %s", got, want)
	}
	if got := configMapNames(t, dirRes); got != want {
		t.Errorf("--dir kept %s, want %s", got, want)
	}
}

func TestDRAKindsAreOptionalAPIs(t *testing.T) {
	// A cluster without DRA answers "doesn't have a resource type": no warning,
	// nothing marked as not collected.
	missing := `ERR:error: the server doesn't have a resource type "deviceclasses"`
	f := &fakeCluster{answers: map[string]string{
		"deviceclasses.resource.k8s.io":          missing,
		"resourceslices.resource.k8s.io":         missing,
		"resourceclaims.resource.k8s.io":         missing,
		"resourceclaimtemplates.resource.k8s.io": missing,
	}}
	res, warn, err := live(t, f, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"DeviceClass", "ResourceSlice", "ResourceClaim", "ResourceClaimTemplate"} {
		if res.NotCollected[k] {
			t.Errorf("%s marked as not collected on a cluster without DRA", k)
		}
	}
	if strings.Contains(warn, "resource.k8s.io") {
		t.Errorf("warning for a missing optional API: %s", warn)
	}
	for _, arg := range []string{"deviceclasses.resource.k8s.io", "resourceslices.resource.k8s.io", "get resourceclaims.resource.k8s.io --all-namespaces", "get resourceclaimtemplates.resource.k8s.io --all-namespaces"} {
		if !f.has(arg) {
			t.Errorf("never asked for %s: %v", arg, f.calls)
		}
	}
}

func TestDRAObjectsAreCollected(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"deviceclasses.resource.k8s.io":  `{"kind":"List","items":[{"kind":"DeviceClass","metadata":{"name":"gpu.nvidia.com"}}]}`,
		"resourceclaims.resource.k8s.io": `{"kind":"List","items":[{"kind":"ResourceClaim","metadata":{"name":"c","namespace":"t"}}]}`,
	}}
	res, _, err := live(t, f, "")
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, r := range res.Resources {
		kinds[r.Kind()] = true
	}
	if !kinds["DeviceClass"] || !kinds["ResourceClaim"] {
		t.Errorf("kinds = %v", kinds)
	}
}
