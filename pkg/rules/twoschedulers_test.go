// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

const twoController = `
apiVersion: slinky.slurm.net/v1beta1
kind: Controller
metadata: {name: c1, namespace: slurm}
---
`

func twoNode(name, taints, allocatable string) string {
	if allocatable == "" {
		allocatable = `{cpu: "8", nvidia.com/gpu: "2"}`
	}
	return `
apiVersion: v1
kind: Node
metadata: {name: ` + name + `}
spec: {taints: [` + taints + `]}
status: {allocatable: ` + allocatable + `}
---
`
}

// twoWorker is a slurmd pod on n1; container is added to the slurmd container.
func twoWorker(container string) string {
	return `
apiVersion: v1
kind: Pod
metadata: {name: gpu-0, namespace: slurm}
spec:
  nodeName: n1
  containers:
    - name: slurmd
      image: ghcr.io/slinkyproject/slurmd:26.05
` + container + `
---
`
}

const (
	privSC     = "      securityContext: {privileged: true}\n"
	holdsAll   = "      resources: {limits: {nvidia.com/gpu: 2}}\n"
	holdsOne   = "      resources: {limits: {nvidia.com/gpu: 1}}\n"
	seesEnv    = "      env: [{name: NVIDIA_VISIBLE_DEVICES, value: all}]\n"
	bridgeKept = `{key: slinky.slurm.net/managed-node, value: slurm-bridge-scheduler, effect: NoExecute}`
	ownTaint   = `{key: example.com/slurm, effect: NoSchedule}`
)

func twoPod(ns, name, scheduler string) string {
	return `
apiVersion: v1
kind: Pod
metadata: {name: ` + name + `, namespace: ` + ns + `}
spec:
  nodeName: n1
  schedulerName: ` + scheduler + `
  containers:
    - name: c
      image: x
      resources: {limits: {nvidia.com/gpu: 1}}
---
`
}

// ownedWorker is twoWorker with the ownerReference of a Slinky NodeSet.
func ownedWorker(container string) string {
	return strings.Replace(strings.Replace(twoWorker(container), "gpu-0", "owned-0", 1), "namespace: slurm}",
		"namespace: slurm, ownerReferences: [{apiVersion: slinky.slurm.net/v1beta1, kind: NodeSet, name: gpu, controller: true}]}", 1)
}

// twoSchedulers runs GPW-081 and returns the messages and the notes.
func twoSchedulers(t *testing.T, manifest string, o rules.Options) (found, notes []string) {
	t.Helper()
	res, err := collect.Decode([]byte(manifest))
	if err != nil {
		t.Fatal(err)
	}
	all, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	var rs []rules.Rule
	for _, r := range all {
		if r.ID == "GPW-081" {
			rs = append(rs, r)
		}
	}
	if len(rs) != 1 {
		t.Fatal("no rule GPW-081")
	}
	o.SlurmClusters = collect.SlurmClusters(res)
	out, err := rules.Run(context.Background(), rs, res, o)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range out.Findings {
		if f.Kind != "Node" || f.Severity != "high" || f.AffectedNamespace != "" {
			t.Errorf("unexpected finding %+v", f)
		}
		found = append(found, f.Name+": "+f.Message)
	}
	for _, s := range out.Skips {
		notes = append(notes, s.Reason+": "+s.Detail)
	}
	return found, notes
}

func TestTwoSchedulers(t *testing.T) {
	live := rules.Options{FromCluster: true, Platform: rules.PlatformKubernetes}
	node := twoNode("n1", "", "")
	open := twoController + node
	cases := []struct {
		name     string
		manifest string
		want     string // part of the one finding, "" for none
		note     string // part of the one note, "" for none
	}{
		{"privileged worker without a request", open + twoWorker(privSC), "2 of 2 nvidia.com/gpu", ""},
		{"privileged worker that holds one of two", open + twoWorker(privSC+holdsOne), "1 of 2 nvidia.com/gpu", ""},
		{"worker holds every GPU", open + twoWorker(privSC+holdsAll), "", ""},
		{"unprivileged worker holds one", open + twoWorker(holdsOne), "", ""},
		{"unprivileged worker sees nothing", open + twoWorker(""), "", ""},
		{"variable without a request", open + twoWorker(seesEnv), "NVIDIA_VISIBLE_DEVICES", ""},
		{"variable next to a request", open + twoWorker(seesEnv+holdsOne), "", "NVIDIA_VISIBLE_DEVICES"},
		{"CDI annotation", open + strings.Replace(twoWorker(""), "namespace: slurm}",
			`namespace: slurm, annotations: {cdi.k8s.io/gpu: "nvidia.com/gpu=all"}}`, 1), "", "CDI annotation"},
		{"variable set to void", open + twoWorker(strings.Replace(seesEnv, "all", "void", 1)), "", ""},
		{"device mount", open + twoWorker("      volumeMounts: [{name: d, mountPath: /dev/nvidia0}]\n  volumes: [{name: d, hostPath: {path: /dev/nvidia0}}]\n"), "", "device cgroup"},
		{"unreadable quantity does not hold", open + twoWorker(privSC+"      resources: {limits: {nvidia.com/gpu: lots}}\n"), "2 of 2", ""},
		{"time-sliced replicas left", twoController + twoNode("n1", "", `{nvidia.com/gpu: "8"}`) + twoWorker(privSC+holdsAll), "6 of 8", ""},
		{"node without GPUs", twoController + twoNode("n1", "", `{cpu: "8"}`) + twoWorker(privSC), "", ""},
		{"device plugin reports none", twoController + twoNode("n1", "", `{nvidia.com/gpu: "0"}`) + twoWorker(privSC), "", ""},
		{"no worker on the node", open + twoPod("team-a", "job", "default-scheduler"), "", ""},
		{"no Slurm cluster", node + twoWorker(privSC), "", ""},
		{"NodeSet owner without a cluster", node + ownedWorker(privSC), "", "may be a Slurm worker"},
		{"forged worker takes no GPU away", open + twoWorker(privSC) +
			strings.Replace(ownedWorker(holdsAll), "namespace: slurm,", "namespace: team-a,", 1), "2 of 2", "may be a Slurm worker"},
		{"Soperator cluster", "apiVersion: slurm.nebius.ai/v1\nkind: SlurmCluster\nmetadata: {name: s, namespace: slurm}\n---\n" + node + twoWorker(privSC), "2 of 2", ""},
		{"taint every GPU pod gets", twoController + twoNode("n1", `{key: nvidia.com/gpu, effect: NoSchedule}`, "") + twoWorker(privSC), "2 of 2", ""},
		{"soft taint", twoController + twoNode("n1", `{key: example.com/slurm, effect: PreferNoSchedule}`, "") + twoWorker(privSC), "2 of 2", ""},
		{"own taint", twoController + twoNode("n1", ownTaint, "") + twoWorker(privSC), "", "example.com/slurm"},
		{"own taint, a tenant got past it", twoController + twoNode("n1", ownTaint, "") + twoWorker(privSC) + twoPod("team-a", "job", "default-scheduler"), "team-a/job", ""},
		{"own taint, platform pod", twoController + twoNode("n1", ownTaint, "") + twoWorker(privSC) + twoPod("kube-system", "probe", "default-scheduler"), "", "example.com/slurm"},
		{"bridge node, pod of another scheduler", twoNode("n1", bridgeKept, "") + twoPod("team-a", "job", "default-scheduler"), "team-a/job", ""},
		{"bridge node, bridge pods only", twoNode("n1", bridgeKept, "") + bridgePod("job"), "", "slurm-jobid label"},
		{"bridge node, no GPU pods", twoNode("n1", bridgeKept, ""), "", ""},
		{"node not read", twoController + twoWorker(privSC), "", "was not read"},
		{"node without allocatable", twoController + "apiVersion: v1\nkind: Node\nmetadata: {name: n1}\n---\n" + twoWorker(privSC), "", "allocatable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			found, notes := twoSchedulers(t, c.manifest, live)
			check := func(what string, got []string, want string) {
				t.Helper()
				if want == "" && len(got) != 0 || want != "" && (len(got) != 1 || !strings.Contains(got[0], want)) {
					t.Errorf("%s = %q, want %q", what, got, want)
				}
			}
			check("findings", found, c.want)
			check("notes", notes, c.note)
		})
	}
}

// A finished pod holds nothing and runs nothing.
func TestTwoSchedulersFinishedPods(t *testing.T) {
	live := rules.Options{FromCluster: true, Platform: rules.PlatformKubernetes}
	done := strings.Replace(twoWorker(privSC), "---", "status: {phase: Failed}\n---", 1)
	if found, _ := twoSchedulers(t, twoController+twoNode("n1", "", "")+done, live); len(found) != 0 {
		t.Errorf("finished worker: %q", found)
	}
}

// One node gives one finding, however many workers and tenants are on it.
func TestTwoSchedulersOneFindingPerNode(t *testing.T) {
	m := twoController + twoNode("n1", "", "") + twoWorker(privSC) +
		strings.Replace(twoWorker(privSC), "gpu-0", "gpu-1", 1) +
		twoPod("team-a", "a", "default-scheduler") + twoPod("team-b", "b", "default-scheduler")
	found, _ := twoSchedulers(t, m, rules.Options{FromCluster: true})
	if len(found) != 1 || !strings.Contains(found[0], "slurm/gpu-0") || !strings.Contains(found[0], "slurm/gpu-1") {
		t.Errorf("findings = %q", found)
	}
}

// A list the API server refused leaves the scan incomplete, never clean.
func TestTwoSchedulersNotCollected(t *testing.T) {
	m := twoController + twoNode("n1", "", "") + twoWorker(privSC)
	for _, kind := range []string{"Node", "Pod", "SlurmCluster", "Controller"} {
		_, notes := twoSchedulers(t, m, rules.Options{FromCluster: true, NotCollected: map[string]bool{kind: true}})
		if len(notes) == 0 || !strings.HasPrefix(notes[0], rules.SkipNotCollected) {
			t.Errorf("%s refused: notes = %q", kind, notes)
		}
	}
}

// With --namespace the custom resources of other namespaces are not read, so
// the rule says what it may have missed.
func TestTwoSchedulersNamespaceScan(t *testing.T) {
	_, notes := twoSchedulers(t, twoNode("n1", "", "")+twoWorker(privSC), rules.Options{FromCluster: true, Namespaces: []string{"team-a"}})
	if len(notes) != 1 || !strings.Contains(notes[0], "may be a Slurm worker") {
		t.Errorf("notes = %q", notes)
	}
}

func TestTwoSchedulersHostileInput(t *testing.T) {
	for _, m := range []string{
		"",
		"apiVersion: v1\nkind: Node\nmetadata: {name: n1}\nspec: {taints: 7}\nstatus: {allocatable: 7}\n",
		twoController + twoNode("n1", `7, {key: 3, effect: []}`, `{nvidia.com/gpu: {a: b}}`) + twoWorker("      securityContext: 7\n      env: 7\n      resources: {limits: 7}\n"),
		twoController + twoNode("n1", "", "") + "apiVersion: v1\nkind: Pod\nmetadata: 7\nspec: {nodeName: n1, containers: [7, null]}\n",
	} {
		twoSchedulers(t, m, rules.Options{FromCluster: true})
	}
}

// bridgePod is a pod as slurm-bridge leaves it once it has placed it.
func bridgePod(name string) string {
	return strings.Replace(twoPod("slurm-bridge", name, "slurm-bridge-scheduler"), "namespace: slurm-bridge}",
		`namespace: slurm-bridge, labels: {scheduler.slinky.slurm.net/slurm-jobid: "7"}}`, 1)
}

// teamCluster is a Slurm custom resource that a tenant made in its namespace,
// and teamWorker a pod of the tenant with a slurmd container.
var teamCluster = strings.Replace(strings.Replace(twoController, "slurm}", "team-a}", 1), "c1", "c2", 1)

func teamWorker(container string) string {
	return strings.Replace(strings.Replace(twoWorker(container), "namespace: slurm", "namespace: team-a", 1), "gpu-0", "t-0", 1)
}

func secondWorker(container string) string {
	return strings.Replace(twoWorker(container), "gpu-0", "gpu-1", 1)
}

type twoCase struct {
	name, manifest string
	opts           rules.Options
	want, note     string
}

func runTwoCases(t *testing.T, cases []twoCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			found, notes := twoSchedulers(t, c.manifest, c.opts)
			if c.want == "" && len(found) != 0 || c.want != "" && (len(found) != 1 || !strings.Contains(found[0], c.want)) {
				t.Errorf("findings = %q, want %q", found, c.want)
			}
			if all := strings.Join(notes, "\n"); c.note == "" && len(notes) != 0 || !strings.Contains(all, c.note) {
				t.Errorf("notes = %q, want %q", notes, c.note)
			}
		})
	}
}

var twoLive = rules.Options{FromCluster: true, Platform: rules.PlatformKubernetes}

// What a tenant adds takes no finding away.
func TestTwoSchedulersNothingHides(t *testing.T) {
	n := twoNode("n1", "", "")
	bn := twoNode("n1", bridgeKept, "")
	taint := twoNode("n1", ownTaint, "")
	tenant := twoPod("team-a", "job", "default-scheduler")
	forged := twoPod("team-a", "job", "slurm-bridge-scheduler")
	runTwoCases(t, []twoCase{
		{"tenant cluster whose worker holds all", twoController + n + twoWorker(privSC) + teamCluster + teamWorker(holdsAll), twoLive, "2 of 2", ""},
		{"second worker holds all", twoController + n + twoWorker(privSC) + secondWorker(holdsAll), twoLive, "slurm/gpu-0 (privileged)", ""},
		{"two privileged workers hold one each", twoController + n + twoWorker(privSC+holdsOne) + secondWorker(privSC+holdsOne), twoLive, "1 of 2", ""},
		{"finished holder", twoController + n + twoWorker(privSC) + strings.Replace(secondWorker(holdsAll), "---", "status: {phase: Succeeded}\n---", 1), twoLive, "2 of 2", ""},
		{"bridge, unprivileged worker", twoController + bn + tenant + twoWorker(""), twoLive, "team-a/job", ""},
		{"bridge, worker holds one", twoController + bn + tenant + twoWorker(holdsOne), twoLive, "team-a/job", ""},
		{"bridge, tenant cluster and empty worker", bn + tenant + teamCluster + teamWorker(""), twoLive, "team-a/job", ""},
		{"bridge, tenant worker holds one", bn + teamCluster + teamWorker(holdsOne), twoLive, "team-a/t-0", ""},
		{"bridge, privileged worker and tenant pod", twoController + bn + tenant + twoWorker(privSC+holdsOne), twoLive, "team-a/job", ""},
		{"bridge scheduler named, no job label", bn + forged, twoLive, "team-a/job", ""},
		{"bridge scheduler named, privileged worker", twoController + bn + forged + twoWorker(privSC), twoLive, "team-a/job", ""},
		{"own taint, tenant worker with its own cluster", twoController + taint + twoWorker(privSC) + teamCluster + teamWorker(holdsOne), twoLive, "team-a/t-0", ""},
	})
}

// Only the operator says which namespaces hold Slurm and no tenant.
func TestTwoSchedulersDeclaredSlurmNamespace(t *testing.T) {
	declared := twoLive
	declared.SlurmNamespaces = []string{"slurm"}
	taint := twoController + twoNode("n1", ownTaint, "") + twoWorker(privSC+holdsOne)
	bridge := twoController + twoNode("n1", bridgeKept, "") + twoWorker(holdsOne)
	runTwoCases(t, []twoCase{
		{"taint, not declared", taint, twoLive, "--slurm-namespaces", ""},
		{"taint, declared", taint, declared, "", "example.com/slurm"},
		{"bridge, not declared", bridge, twoLive, "--slurm-namespaces", ""},
		{"bridge, declared", bridge, declared, "", ""},
	})
}

func TestTwoSchedulersMissingData(t *testing.T) {
	n := twoController + twoNode("n1", "", "")
	bn := twoNode("n1", bridgeKept, "")
	dra := twoController + twoNode("n1", "", `{cpu: "8"}`)
	slice := "apiVersion: resource.k8s.io/v1\nkind: ResourceSlice\nmetadata: {name: s1}\nspec: {driver: gpu.nvidia.com, nodeName: n1, devices: [{name: gpu-0}]}\n---\n"
	claimPod := "apiVersion: v1\nkind: Pod\nmetadata: {name: d, namespace: team-a}\nspec:\n  nodeName: n1\n  resourceClaims: [{name: g, resourceClaimName: gone}]\n  containers: [{name: c, image: x, resources: {claims: [{name: g}]}}]\n---\n"
	secretEnv := "      env: [{name: NVIDIA_VISIBLE_DEVICES, valueFrom: {secretKeyRef: {name: s, key: k}}}]\n"
	cmEnv := "      envFrom: [{configMapRef: {name: missing}}]\n"
	refused := func(kind string) rules.Options {
		o := twoLive
		o.NotCollected = map[string]bool{kind: true}
		return o
	}
	runTwoCases(t, []twoCase{
		{"variable from a Secret", n + twoWorker(secretEnv), twoLive, "", "NVIDIA_VISIBLE_DEVICES"},
		{"missing ConfigMap", n + twoWorker(cmEnv), twoLive, "", "NVIDIA_VISIBLE_DEVICES"},
		{"ConfigMaps refused", n + twoWorker(cmEnv), refused("ConfigMap"), "", "ConfigMap"},
		{"DRA node", dra + slice + twoWorker(privSC), twoLive, "", "DRA"},
		{"ResourceSlices refused", dra + twoWorker(privSC), refused("ResourceSlice"), "", "ResourceSlice"},
		{"claims refused", bn + claimPod, refused("ResourceClaim"), "", "ResourceClaim"},
		{"claim not found", bn + claimPod, twoLive, "", "ResourceClaim"},
		{"unreadable allocatable", twoController + twoNode("n1", "", "{nvidia.com/gpu: lots}") + twoWorker(privSC), twoLive, "", "cannot be read"},
		{"all MIG devices held", twoController + twoNode("n1", "", `{nvidia.com/gpu: "0", nvidia.com/mig-1g.10gb: "7"}`) + twoWorker(privSC+"      resources: {limits: {nvidia.com/mig-1g.10gb: 7}}\n"), twoLive, "", ""},
		{"some MIG devices held", twoController + twoNode("n1", "", `{nvidia.com/gpu: "0", nvidia.com/mig-1g.10gb: "7"}`) + twoWorker(privSC+"      resources: {limits: {nvidia.com/mig-1g.10gb: 3}}\n"), twoLive, "4 of 7", ""},
	})
}

// slurm-bridge registers external nodes itself and starts no slurmd there, so
// the kubelet is the only one that assigns their GPUs. Node labels are the
// cluster operator's.
func TestTwoSchedulersExternalNode(t *testing.T) {
	ext := strings.Replace(twoNode("n1", bridgeKept, ""), "{name: n1}",
		`{name: n1, labels: {scheduler.slinky.slurm.net/external-node: "true"}}`, 1)
	tenant := twoPod("team-a", "job", "default-scheduler")
	runTwoCases(t, []twoCase{
		{"external node", ext + tenant, twoLive, "", ""},
		{"worker and placed bridge pods", twoController + twoNode("n1", bridgeKept, "") + twoWorker(privSC) + bridgePod("job"), twoLive, "", "slinky.slurm.net/managed-node"},
		{"external node with a worker pod all the same", twoController + ext + tenant + twoWorker(privSC), twoLive, "team-a/job", ""},
	})
}

func TestTwoSchedulersGRES(t *testing.T) {
	// A Controller whose ConfigMap is read, with the given files.
	cluster := func(files string) string {
		return twoController + "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c1-config, namespace: slurm}\ndata:\n  slurm.conf: |\n    ClusterName=c1\n" + files + "---\n"
	}
	nodeSet := func(extra string) string {
		return "apiVersion: slinky.slurm.net/v1beta1\nkind: NodeSet\nmetadata: {name: ns1, namespace: slurm}\nspec: {controllerRef: {name: c1}, extraConf: \"" + extra + "\"}\n---\n"
	}
	node := twoNode("n1", "", "")
	const named, unknown = "can both hand out", "is not known"
	runTwoCases(t, []twoCase{
		{"no GRES anywhere", cluster("") + nodeSet("Features=cpu") + node + twoWorker(privSC), twoLive, "", "no GPU GRES"},
		{"gres.conf detects", cluster("  gres.conf: |\n    AutoDetect=nvidia\n") + node + twoWorker(privSC), twoLive, named, ""},
		{"NodeSet names a GPU", cluster("") + nodeSet("Features=x Gres=gpu:2") + node + twoWorker(privSC), twoLive, named, ""},
		{"worker requests one", cluster("") + node + twoWorker(privSC+holdsOne), twoLive, named, ""},
		{"ConfigMap not there", twoController + node + twoWorker(privSC), twoLive, unknown, ""},
		{"Soperator", "apiVersion: slurm.nebius.ai/v1\nkind: SlurmCluster\nmetadata: {name: s, namespace: slurm}\n---\n" +
			"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: s-slurm-configs, namespace: slurm}\ndata: {slurm.conf: \"ClusterName=s\"}\n---\n" + node + twoWorker(privSC), twoLive, unknown, ""},
	})
}

// A tenant can run a DaemonSet with the device plugin's name and a config that
// renames nvidia.com/gpu. Its names count for nothing.
func TestTwoSchedulersTenantSharingConfig(t *testing.T) {
	plugin := "apiVersion: apps/v1\nkind: DaemonSet\nmetadata: {name: nvidia-device-plugin, namespace: team-a, labels: {name: nvidia-device-plugin-ds}}\nspec:\n  template:\n    spec:\n      volumes: [{name: c, configMap: {name: dp}}]\n      containers: [{name: nvidia-device-plugin-ctr, image: nvcr.io/nvidia/k8s-device-plugin:v0.17.0, volumeMounts: [{name: c, mountPath: /config}]}]\n---\n" +
		"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: dp, namespace: team-a}\ndata:\n  config.yaml: |\n    version: v1\n    sharing:\n      timeSlicing:\n        resources:\n        - {name: nvidia.com/gpu, rename: example.com/web, replicas: 4}\n---\n"
	node := twoNode("n1", "", `{example.com/web: "8", nvidia.com/gpu: "2"}`)
	held := twoNode("n1", ownTaint, "")
	web := strings.Replace(twoPod("team-b", "web", "x"), "nvidia.com/gpu", "example.com/web", 1)
	runTwoCases(t, []twoCase{
		{"no false finding", twoController + plugin + node + twoWorker(privSC+holdsAll), twoLive, "", "--platform-namespaces"},
		{"finding stays", twoController + plugin + node + twoWorker("      env: [{name: NVIDIA_VISIBLE_DEVICES, value: all}]\n      resources: {limits: {example.com/web: 1}}\n"), twoLive, "sets NVIDIA_VISIBLE_DEVICES", ""},
		{"a pod with the name holds no GPU", twoController + plugin + held + twoWorker(privSC) + web, twoLive, "", "toleration"},
	})
}

func TestTwoSchedulersIntel(t *testing.T) {
	hold := "      resources: {limits: {gpu.intel.com/i915: 2}}\n"
	node := func(more string) string {
		return twoNode("n1", "", `{gpu.intel.com/i915: "2", `+more+`}`)
	}
	monitor := strings.Replace(twoPod("team-a", "job", "x"), "nvidia.com/gpu", "gpu.intel.com/i915_monitoring", 1)
	runTwoCases(t, []twoCase{
		{"monitoring is no device", twoController + node(`gpu.intel.com/i915_monitoring: "1"`) + twoWorker(privSC+hold), twoLive, "", ""},
		{"memory and millicores are no devices", twoController + node(`gpu.intel.com/millicores: "2000", gpu.intel.com/memory.max: "16G", gpu.intel.com/tiles: "2"`) + twoWorker(privSC+hold), twoLive, "", ""},
		{"a pod with the monitoring resource", twoController + node(`gpu.intel.com/i915_monitoring: "1"`) + twoWorker(privSC+hold) + monitor, twoLive, "", "every Intel GPU"},
	})
}

func TestTwoSchedulersUncounted(t *testing.T) {
	slice := func(where, device string) string {
		return "apiVersion: resource.k8s.io/v1\nkind: ResourceSlice\nmetadata: {name: s1}\nspec: {driver: gpu.nvidia.com, " + where + ", devices: [{name: gpu-0" + device + "}]}\n---\n"
	}
	dra := twoController + twoNode("n1", "", `{cpu: "8"}`)
	runTwoCases(t, []twoCase{
		{"AMD partitions", twoController + twoNode("n1", "", `{amd.com/cpx_nps4: "64"}`) + twoWorker(privSC), twoLive, "", "amd.com/cpx_nps4"},
		{"renamed, config absent", twoController + twoNode("n1", "", `{nvidia.com/gpu: "0", example.com/slice: "8"}`) + twoWorker(privSC), twoLive, "", "example.com/slice"},
		{"slice for all nodes", dra + slice("allNodes: true", "") + twoWorker(privSC), twoLive, "", "without naming one node"},
		{"slice with nodes per device", dra + slice("perDeviceNodeSelection: true", ", nodeName: n1") + twoWorker(privSC), twoLive, "", "without naming one node"},
	})
}

func TestTwoSchedulersUntiedWorker(t *testing.T) {
	files := rules.Options{Platform: rules.PlatformKubernetes}
	nodeSet := "apiVersion: slinky.slurm.net/v1beta1\nkind: NodeSet\nmetadata: {name: gpu, namespace: slurm}\nspec: {controllerRef: {name: c1}, extraConf: \"Gres=gpu:8\"}\n---\n"
	pending := strings.Replace(twoWorker(privSC), "  nodeName: n1\n", "", 1)
	done := strings.Replace(twoWorker(privSC), "---", "status: {phase: Failed}\n---", 1)
	const note = "can be tied to a Node"
	runTwoCases(t, []twoCase{
		{"files without a Node", twoController + nodeSet + pending, files, "", note},
		{"files with no worker", twoController + nodeSet, files, "", note},
		{"files, worker without nodeName", twoController + nodeSet + twoNode("n1", "", "") + pending, files, "", note},
		{"files without Slurm", twoNode("n1", "", ""), files, "", ""},
		{"finished worker on a node not read", twoController + done, twoLive, "", ""},
	})
}

func TestTwoSchedulersOwnerAndVariable(t *testing.T) {
	cm := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c1-config, namespace: slurm}\ndata:\n  slurm.conf: |\n    ClusterName=c1\n---\n"
	n := twoNode("n1", "", "")
	env := func(a, b string) string {
		return "      env: [{name: NVIDIA_VISIBLE_DEVICES, value: " + a + "}, {name: NVIDIA_VISIBLE_DEVICES, value: " + b + "}]\n"
	}
	runTwoCases(t, []twoCase{
		{"owning NodeSet not read", twoController + cm + n + ownedWorker(privSC), twoLive, "is not known", ""},
		{"variable set twice, last off", twoController + n + twoWorker(env("all", "void")), twoLive, "", ""},
		{"variable set twice, last on", twoController + n + twoWorker(env("void", "all")), twoLive, "sets NVIDIA_VISIBLE_DEVICES", ""},
	})
}

// Declaring a namespace changes something only where it holds a Controller or
// a SlurmCluster.
func TestTwoSchedulersHint(t *testing.T) {
	nodeSet := "apiVersion: slinky.slurm.net/v1beta1\nkind: NodeSet\nmetadata: {name: gpu, namespace: slurm}\nspec: {controllerRef: {name: c1}}\n---\n"
	m := nodeSet + twoNode("n1", ownTaint, "") + twoWorker(privSC+holdsOne)
	found, _ := twoSchedulers(t, m, twoLive)
	if len(found) != 1 || strings.Contains(found[0], "--slurm-namespaces") {
		t.Errorf("findings = %q", found)
	}
}

// One finding is not listed as reported and as quieted.
func TestTwoSchedulersQuietedByKey(t *testing.T) {
	res, err := collect.Decode([]byte(twoController + twoNode("n1", bridgeKept, "") + twoWorker(holdsOne) + twoPod("team-a", "job", "default-scheduler")))
	if err != nil {
		t.Fatal(err)
	}
	all, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	all = slices.DeleteFunc(all, func(r rules.Rule) bool { return r.ID != "GPW-081" })
	o := twoLive
	o.SlurmClusters = collect.SlurmClusters(res)
	o.SlurmNamespaces = []string{"slurm"}
	out, err := rules.Run(context.Background(), all, res, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Findings) != 1 || len(out.Quieted) != 0 {
		t.Errorf("findings = %d, quieted = %+v", len(out.Findings), out.Quieted)
	}
}
