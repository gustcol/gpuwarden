// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// plainTenant is a tenant namespace with nothing to report, one volume on the
// default class and one pod on a runtime class of the operator's own.
const plainTenant = `
apiVersion: v1
kind: Namespace
metadata: {name: team, labels: {pod-security.kubernetes.io/enforce: restricted}}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: default-deny, namespace: team}
spec: {podSelector: {}, policyTypes: [Ingress, Egress]}
---
apiVersion: v1
kind: ResourceQuota
metadata: {name: q, namespace: team}
spec: {hard: {requests.nvidia.com/gpu: "1", limits.cpu: "16", limits.memory: 64Gi}}
---
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata: {name: own}
handler: own-runtime
---
apiVersion: v1
kind: Pod
metadata: {name: app, namespace: team}
spec:
  runtimeClassName: own
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: app
      image: registry.access.redhat.com/ubi9/ubi-minimal
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data, namespace: team}
spec: {}
`

func defaultClass(provisioner string) string {
	return `
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: default, annotations: {storageclass.kubernetes.io/is-default-class: "true"}}
provisioner: ` + provisioner
}

func apiServerPod(flag string) string {
	return `
apiVersion: v1
kind: Pod
metadata: {name: kube-apiserver-cp1, namespace: kube-system, labels: {component: kube-apiserver, tier: control-plane}}
spec: {containers: [{name: kube-apiserver, image: i, command: [kube-apiserver` + flag + `]}]}`
}

func scanManifests(t *testing.T, config string, docs ...string) (int, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "all.yaml"), []byte(strings.Join(docs, "\n---\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	args := []string{"--dir", dir}
	if config != "" {
		file := filepath.Join(t.TempDir(), "gpuwarden.yaml")
		if err := os.WriteFile(file, []byte(config), 0o644); err != nil {
			t.Fatal(err)
		}
		args = append(args, "--config", file)
	}
	code, stdout, stderr := capture(t, func() int { return scan(args) })
	return code, stdout + stderr
}

// What the encryption and confidential rules cannot see on an ordinary cluster
// is noted and does not make the scan incomplete.
func TestCleanClustersExitZero(t *testing.T) {
	for name, docs := range map[string][]string{
		"EKS": {plainTenant, defaultClass("ebs.csi.aws.com")},
		"GKE": {plainTenant, defaultClass("pd.csi.storage.gke.io")},
		"AKS": {plainTenant, defaultClass("disk.csi.azure.com")},
		"kubeadm with Flannel": {plainTenant, defaultClass("rancher.io/local-path"),
			apiServerPod(", --encryption-provider-config=/etc/enc.yaml"),
			"apiVersion: apps/v1\nkind: DaemonSet\nmetadata: {name: kube-flannel-ds, namespace: kube-flannel}\nspec: {template: {spec: {containers: [{name: f, image: i}]}}}"},
		"kubeadm defaults": {plainTenant, defaultClass("rancher.io/local-path"), apiServerPod("")},
		"OpenShift": {plainTenant, defaultClass("vendor.example/disk"),
			"apiVersion: config.openshift.io/v1\nkind: APIServer\nmetadata: {name: cluster}\nspec: {}",
			"apiVersion: operator.openshift.io/v1\nkind: Network\nmetadata: {name: cluster}\nspec: {defaultNetwork: {type: OVNKubernetes}}"},
	} {
		if code, out := scanManifests(t, "", docs...); code != 0 {
			t.Errorf("%s: exit %d\n%s", name, code, out)
		}
	}
}

// A declared namespace that cannot be judged does not pass as clean, and one
// that is in order does.
func TestDeclaredNamespaceExitCode(t *testing.T) {
	config := "confidentialNamespaces: [team]\n"
	if code, out := scanManifests(t, config, plainTenant, defaultClass("ebs.csi.aws.com")); code != 3 ||
		!strings.Contains(out, "own-runtime") {
		t.Errorf("unknown handler in a declared namespace: exit %d\n%s", code, out)
	}
	good := strings.Replace(plainTenant, "handler: own-runtime", "handler: kata-qemu-snp", 1)
	good = strings.Replace(good, "metadata: {name: app, namespace: team}",
		"metadata: {name: app, namespace: team, annotations: {io.katacontainers.config.agent.policy: cA==}}", 1)
	if code, out := scanManifests(t, config, good, defaultClass("ebs.csi.aws.com")); code != 0 {
		t.Errorf("declared namespace in order, broker outside: exit %d\n%s", code, out)
	}
}

// ordinaryHandlers takes exact names of ordinary handlers only, and the scan
// says which ones it was given.
func TestOrdinaryHandlersConfig(t *testing.T) {
	for _, bad := range []string{
		"ordinaryHandlers: ['my-*']",
		"ordinaryHandlers: [kata-qemu-snp]",
		"ordinaryHandlers: [kata-qemu-coco-dev]",
		"ordinaryHandlers: [kata-qemu-tdx-debug]",
		"ordinaryHandlers: [t]\nconfidentialHandlers: [t]",
		"ordinaryHandlers: ['']",
	} {
		if _, err := parseScanConfig([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	code, out := scanManifests(t, "ordinaryHandlers: [own-runtime]\n", plainTenant, defaultClass("ebs.csi.aws.com"))
	if code != 0 || !strings.Contains(out, "own-runtime") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

// Manifests in CI hold no pods and no nodes, which alone does not fail the scan.
func TestConfidentialManifestsExitZero(t *testing.T) {
	manifests := `
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata: {name: kata-qemu-nvidia-gpu-snp}
handler: kata-qemu-nvidia-gpu-snp
---
apiVersion: nvidia.com/v1
kind: ClusterPolicy
metadata: {name: cluster-policy}
spec: {sandboxWorkloads: {enabled: true, mode: kata}, ccManager: {enabled: true, defaultMode: "on"}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: train, namespace: team}
spec:
  template:
    metadata: {annotations: {io.katacontainers.config.agent.policy: cA==}}
    spec:
      runtimeClassName: kata-qemu-nvidia-gpu-snp
      containers: [{name: c, image: i, resources: {limits: {nvidia.com/pgpu: 1}}}]
`
	code, out := scanManifests(t, "", manifests)
	if code == 3 || !strings.Contains(out, "live scan") {
		t.Errorf("exit %d\n%s", code, out)
	}
}
