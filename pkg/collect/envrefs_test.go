// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A ConfigMap a workload takes NVIDIA_VISIBLE_DEVICES from is kept as a note of
// whether it asks for GPUs, never with its content. The order of the files
// must not matter.
func TestVisibleDevicesConfigMapsAreReducedToAVerdict(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("a.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x, namespace: t, annotations: {n: private}}\ndata: {gpus: GPU-secret, off: none, password: hunter2}\n---\n"+
		"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: unused, namespace: t}\ndata: {NVIDIA_VISIBLE_DEVICES: all}\n")
	write("b.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: d, namespace: t}\nspec: {template: {spec: {containers: [{name: c, env: "+
		"[{name: NVIDIA_VISIBLE_DEVICES, valueFrom: {configMapKeyRef: {name: x, key: gpus}}}]}]}}}\n")
	res, err := FromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, r := range res {
		if r.Kind() == "ConfigMap" {
			kept = append(kept, fmt.Sprint(r))
		}
	}
	if len(kept) != 1 || !strings.Contains(kept[0], "gpus:all") {
		t.Fatalf("kept = %v", kept)
	}
	for _, secret := range []string{"hunter2", "GPU-secret", "private", "password"} {
		if strings.Contains(kept[0], secret) {
			t.Errorf("%q was kept: %s", secret, kept[0])
		}
	}
}
