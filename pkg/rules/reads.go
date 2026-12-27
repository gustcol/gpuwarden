// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import "slices"

// Which checks read which kinds, beyond what scope.go already lists. A kind
// that could not be read leaves every check that reads it partial, so a clean
// result is never taken for granted. A test takes each kind out of the
// fixtures and fails when a check loses findings without declaring it here.

// workloadKinds carry a pod spec.
var workloadKinds = []string{"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet",
	"ReplicationController", "Job", "CronJob", "DeploymentConfig"}

// gpuNameKinds say which other resource names are GPUs, and draKinds which
// claims and nodes hold one.
var (
	gpuNameKinds = []string{"ClusterPolicy", "ConfigMap", "DaemonSet"}
	draKinds     = []string{"DeviceClass", "ResourceSlice", "ResourceClaim", "ResourceClaimTemplate"}
)

var extraReads = []struct {
	checks []string
	kinds  [][]string
}{
	// Checks that judge the pod spec of every workload.
	{[]string{"host-ipc", "host-pid", "host-network", "privileged", "cap-sys-admin", "hostpath", "host-shm",
		"gpu-device-hostpath", "run-as-root", "priv-escalation", "host-port", "proc-mount", "seccomp-unconfined",
		"automount-token", "runtime-socket", "gpu-no-limit", "gpu-shared-env", "kubelet-volumes", "weka-nfs-mount"},
		[][]string{workloadKinds}},
	// GPW-072 also reads the volumes of a node's disk and who claims them.
	{[]string{"kubelet-volumes"}, [][]string{{"PersistentVolume", "PersistentVolumeClaim"}}},
	// The secondary network checks follow every workload to the networks it
	// attaches and read the Multus ConfigMap.
	{[]string{"secnet-cross-namespace", "secnet-shared-segment", "secnet-vf", "secnet-no-policy"},
		[][]string{workloadKinds, {"ConfigMap"}}},
	{[]string{"vgpu-limits-off", "inline-network-volume", "inference-admin-switch", "inference-open-server", "inference-shared-cache", "gpu-metrics-open", "gpu-share-tenants", "gpu-vulnerable-version"},
		[][]string{workloadKinds}},
	{[]string{"gpu-env-bypass"}, [][]string{workloadKinds, gpuNameKinds, draKinds,
		{"Node", "RuntimeClass", "PersistentVolume", "PersistentVolumeClaim"}}},
	{[]string{"gpu-nvidia-runtime"}, [][]string{workloadKinds, gpuNameKinds, draKinds, {"Node"}}},
	{[]string{"mig-capability"}, [][]string{workloadKinds}},
	{[]string{"gpu-queue-bypass"}, [][]string{workloadKinds, gpuNameKinds, {"Namespace"}}},
	{[]string{"gpu-no-quota"}, [][]string{workloadKinds, gpuNameKinds, {"ClusterQueue", "LocalQueue"}}},
	{[]string{"dra-no-quota"}, [][]string{workloadKinds, gpuNameKinds, draKinds}},
	{[]string{"gpu-time-slicing", "gpu-mps", "gpu-share-not-renamed"}, [][]string{workloadKinds, draKinds, {"Node"}}},
	{[]string{"gpu-node-shared", "gpu-node-replicas", "gpu-node-mig-state"}, [][]string{gpuNameKinds, draKinds}},
	// It reads the variable of a worker, the claims of the pods on a node and
	// the DRA devices of the node.
	{[]string{checkTwoSchedulers}, [][]string{gpuNameKinds, draKinds}},
	{[]string{"dra-admin-access"}, [][]string{{"ResourceClaim", "ResourceClaimTemplate"}}},
	// The kube-apiserver pod says whether a feature gate is off.
	{[]string{"dra-write"}, [][]string{{"Pod"}}},
	{[]string{"psa-missing", "psa-privileged", "psa-baseline"}, [][]string{{"Namespace"}}},
}

func init() {
	for _, r := range extraReads {
		for _, check := range r.checks {
			for _, kinds := range r.kinds {
				for _, kind := range kinds {
					// A kind the check cannot run without stays where it is.
					if !slices.Contains(checkNeeds[check], kind) && !slices.Contains(checkPartial[check], kind) {
						checkPartial[check] = append(checkPartial[check], kind)
					}
				}
			}
		}
	}
}
