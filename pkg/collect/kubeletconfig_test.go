// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKubeletConfigDir(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{
		"configz.json": `{"kubeletconfig":{"imagePullCredentialsVerificationPolicy":"NeverVerify","featureGates":{"KubeletEnsureSecretPulledImages":false,"Other":true}}}`,
		"file.yaml":    "apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\nimagePullCredentialsVerificationPolicy: AlwaysVerify\n",
		"cut.json":     `{"kubeletconfig":{"imagePullCredentialsVerificationPolicy":"Never`,
		"unknown.json": `{"kubeletconfig":{"imagePullCredentialsVerificationPolicy":"secret-value"}}`,
		"empty.json":   `{"kubeletconfig":{}}`,
		"twice.json":   `{"kubeletconfig":{"port":1}}`,
		"twice.yaml":   "kind: KubeletConfiguration\nport: 1\n",
		"keys.json":    `{"kubeletconfig":{"imagePullCredentialsVerificationPolicy":"NeverVerify","imagePullCredentialsVerificationPolicy":"AlwaysVerify"}}`,
		"two.yaml":     "kind: KubeletConfiguration\n---\nkind: KubeletConfiguration\n",
		"other.json":   `{"kind":"Pod","token":"secret-value"}`,
		"notes.txt":    "secret-value",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := KubeletConfigDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for node, bad := range map[string]bool{"configz": false, "file": false, "cut": true, "unknown": true, "empty": true, "twice": true, "keys": true, "two": true, "other": true} {
		p, ok := got.Nodes[node]
		if !ok || p.Bad != bad {
			t.Errorf("%s: %+v (read %v)", node, p, ok)
		}
	}
	if p := got.Nodes["configz"]; p.Policy != "NeverVerify" || len(p.Gates) != 1 || p.Gates["KubeletEnsureSecretPulledImages"] {
		t.Errorf("configz: %+v", p)
	}
	if got.Nodes["configz"].FromFile || !got.Nodes["file"].FromFile {
		t.Errorf("which is a config.yaml: %+v %+v", got.Nodes["configz"], got.Nodes["file"])
	}
	all := strings.Join(got.Problems, "\n")
	if strings.Contains(all, "secret-value") || !strings.Contains(all, "notes.txt") {
		t.Errorf("problems:\n%s", all)
	}
	if empty, _ := KubeletConfigDir(t.TempDir()); len(empty.Problems) == 0 {
		t.Error("an empty folder has no problem")
	}
}

func FuzzKubeletPull(f *testing.F) {
	f.Add([]byte(`{"kubeletconfig":{"imagePullCredentialsVerificationPolicy":"NeverVerify","featureGates":{"AllBeta":true}}}`))
	f.Add([]byte("kind: KubeletConfiguration\nfeatureGates: {AllAlpha: false}\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := kubeletPull(data)
		if err == nil && len(p.Gates) > len(kubeletPullGates) {
			t.Errorf("%+v", p)
		}
	})
}
