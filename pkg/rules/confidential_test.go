// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

type result struct {
	findings []rules.Finding
	skips    []rules.Skip
}

// judge runs the whole catalogue on a manifest the way the scan command does.
func judge(t *testing.T, manifest string, opts rules.Options) result {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.Decode([]byte(manifest))
	if err != nil {
		t.Fatal(err)
	}
	res = collect.FilterConfigMaps(res)
	return result{
		findings: rules.EvaluateWith(rs, res, opts),
		skips:    rules.WithSettingNotes(rules.Skips(rs, opts), rs, res, opts),
	}
}

func (r result) of(id string) []rules.Finding {
	var out []rules.Finding
	for _, f := range r.findings {
		if f.RuleID == id {
			out = append(out, f)
		}
	}
	return out
}

// said returns the details of the skips and notes of one rule with a reason.
func (r result) said(id, reason string) string {
	var out []string
	for _, s := range r.skips {
		if s.RuleID == id && s.Reason == reason {
			out = append(out, s.Detail)
		}
	}
	return strings.Join(out, "\n")
}

var confidentialIDs = []string{"GPW-300", "GPW-301", "GPW-302", "GPW-303", "GPW-304", "GPW-305",
	"GPW-306", "GPW-307", "GPW-308", "GPW-309", "GPW-323"}

var declared = rules.Options{ConfidentialNamespaces: []string{"cc"}}

func docs(d ...string) string { return strings.Join(d, "\n---\n") }

func rc(name, handler string) string {
	return "apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata: {name: " + name + "}\nhandler: " + handler
}

// pod is a pod with a runtime class (none when rc is ""), annotations and a
// node name, all optional.
func pod(ns, name, class, annotations, extra string) string {
	spec := "containers: [{name: c, image: i}]"
	if class != "" {
		spec += ", runtimeClassName: " + class
	}
	if extra != "" {
		spec = extra + ", " + strings.TrimPrefix(spec, "")
	}
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: " + name + ", namespace: " + ns + ", annotations: {" + annotations + "}}\nspec: {" + spec + "}"
}

const gpuReq = "containers: [{name: g, image: i, resources: {limits: {nvidia.com/pgpu: 1}}}]"

func ccGPUPod(ns, class, node string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: g, namespace: " + ns + "}\nspec: {runtimeClassName: " + class +
		", nodeName: " + node + ", " + gpuReq + "}"
}

func node(name, labels, alloc string) string {
	return "apiVersion: v1\nkind: Node\nmetadata: {name: " + name + ", labels: {" + labels + "}}\nstatus: {allocatable: {" + alloc + "}}"
}

const (
	ccOn  = "nvidia.com/cc.mode: 'on', nvidia.com/cc.mode.state: 'on', nvidia.com/cc.ready.state: 'true'"
	ccOff = "nvidia.com/cc.mode: 'off', nvidia.com/cc.mode.state: 'off', nvidia.com/cc.ready.state: 'false'"
)

func ccPolicy(cc string) string {
	return "apiVersion: nvidia.com/v1\nkind: ClusterPolicy\nmetadata: {name: cluster-policy}\nspec: {sandboxWorkloads: {enabled: true, mode: kata}, ccManager: {" + cc + "}}"
}

var (
	snp       = rc("kata-qemu-snp", "kata-qemu-snp")
	gpuSNP    = rc("kata-qemu-nvidia-gpu-snp", "kata-qemu-nvidia-gpu-snp")
	cocoD     = rc("kata-qemu-coco-dev", "kata-qemu-coco-dev")
	policyAnn = "io.katacontainers.config.hypervisor.cc_init_data: abc"
)

// A cluster that claims nothing gets no finding from these rules, they are
// listed as not applicable, and the scan stays complete.
func TestNoClaimSkipsTheConfidentialRules(t *testing.T) {
	manifest := docs(
		rc("kata", "kata"),
		pod("team", "a", "kata", "io.katacontainers.config.hypervisor.kernel: /x", ""),
		pod("team", "b", "", "k8s.v1.cni.cncf.io/networks: rdma-net", ""),
		node("n1", "nvidia.com/cc.mode: 'off', nvidia.com/cc.mode.state: failed, nvidia.com/gpu.replicas: '4'", "nvidia.com/gpu: 4, nvidia.com/pgpu: 1"),
		"apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: kbs, namespace: trustee}\nspec: {template: {spec: {containers: [{name: k, image: ghcr.io/confidential-containers/key-broker-service:v0.22.0}]}}}",
		"apiVersion: nvidia.com/v1\nkind: ClusterPolicy\nmetadata: {name: cluster-policy}\nspec: {sandboxWorkloads: {enabled: false, mode: kata}, ccManager: {enabled: true, defaultMode: devtools}}",
	)
	got := judge(t, manifest, rules.Options{})
	for _, id := range confidentialIDs {
		if f := got.of(id); len(f) > 0 {
			t.Errorf("%s fired without a claim: %s", id, f[0].Message)
		}
		if got.said(id, rules.SkipNoClaim) == "" {
			t.Errorf("%s is not listed as no-claim: %+v", id, got.skips)
		}
	}
	if rules.Incomplete(got.skips) {
		t.Errorf("no claim must not make the scan incomplete: %+v", got.skips)
	}
}

// Things added to an input must not remove a finding, and what cannot be told
// apart is never "no claim".
func TestConfidentialEvasions(t *testing.T) {
	ordinary := docs(rc("g", "kata-qemu-nvidia-gpu"), ccPolicy("enabled: false"), pod("team", "a", "g", "", ""))
	if got := judge(t, ordinary, rules.Options{}); got.said("GPW-306", rules.SkipNoClaim) == "" || len(got.of("GPW-306")) != 0 {
		t.Errorf("ordinary Kata is not a claim: %+v", got.skips)
	}
	for name, manifest := range map[string]string{
		"class not read":  pod("team", "a", "kata-qemu-snp", "", ""),
		"unknown handler": docs(rc("r", "kata-remote"), pod("team", "a", "r", "", "")),
	} {
		got := judge(t, manifest, rules.Options{})
		if got.said("GPW-303", rules.SkipNoClaim) != "" || got.said("GPW-303", rules.SkipNotJudged) == "" {
			t.Errorf("%s: %+v", name, got.skips)
		}
	}
	got := judge(t, pod("team", "a", "", "", ""), rules.Options{Unread: true})
	if got.said("GPW-303", rules.SkipNoClaim) != "" || got.said("GPW-303", rules.SkipNotCollected) == "" {
		t.Errorf("skipped files: %+v", got.skips)
	}
	got = judge(t, docs(cocoD, pod("kube-system", "a", "kata-qemu-coco-dev", "", "")), rules.Options{Namespaces: []string{"kube-system"}})
	if len(got.of("GPW-301")) != 1 {
		t.Errorf("a system namespace named with --namespace is judged: %+v", got.findings)
	}
}

// A node that asks for the mode is a claim, whatever the operator default is.
func TestNodeLabelIsAClaim(t *testing.T) {
	for _, mode := range []string{"on", "ppcie", "devtools"} {
		manifest := docs(ccPolicy("enabled: true, defaultMode: 'off'"), node("n1", "nvidia.com/cc.mode: '"+mode+"'", ""))
		if got := judge(t, manifest, rules.Options{}); len(got.of("GPW-306")) != 1 {
			t.Errorf("%s: %+v", mode, got.skips)
		}
	}
}

// What a claim rule cannot judge makes the scan incomplete, but not what
// merely cannot be told apart where nothing is claimed.
func TestNotJudgedAndCompleteness(t *testing.T) {
	odd := docs(rc("own", "own-runtime"), pod("cc", "a", "own", "", ""))
	if got := judge(t, odd, rules.Options{}); rules.Incomplete(got.skips) {
		t.Errorf("no claim: %+v", got.skips)
	}
	if got := judge(t, odd, declared); !rules.Incomplete(got.skips) {
		t.Errorf("declared: %+v", got.skips)
	}
	got := judge(t, pod("team", "a", "", "", ""), rules.Options{ConfidentialNamespaces: []string{"cc"}, Namespaces: []string{"team"}})
	if rules.Incomplete(got.skips) {
		t.Errorf("a --namespace scan of another namespace: %+v", got.skips)
	}
}

// Ordinary handlers are known, so they do not leave a claim in doubt.
func TestOrdinaryHandlersAreKnown(t *testing.T) {
	for _, h := range []string{"runsc", "gvisor", "nvidia-cdi", "nvidia-legacy", "sysbox-runc", "spin", "wasmtime", "runhcs-wcow-process"} {
		got := judge(t, docs(rc("x", h), pod("team", "a", "x", "", "")), rules.Options{})
		if got.said("GPW-303", rules.SkipNoClaim) == "" {
			t.Errorf("%s: %+v", h, got.skips)
		}
	}
}

// Under a claim made by the operator, GPU nodes that show no state are a gap.
// Manifest files without any Node only get a note: they never hold one.
func TestOperatorClaimNeedsNodeStates(t *testing.T) {
	on := ccPolicy("enabled: true")
	live := rules.Options{FromCluster: true}
	for name, c := range map[string]struct {
		manifest string
		opts     rules.Options
		gap      bool
	}{
		"files without nodes":     {on, rules.Options{}, false},
		"files with another node": {docs(on, node("n1", "", "")), rules.Options{}, true},
		"live without nodes":      {on, live, true},
		"node without a state":    {docs(on, node("n1", "", "nvidia.com/pgpu: 1")), rules.Options{}, true},
		"node with a state":       {docs(on, node("n1", ccOn, "nvidia.com/pgpu: 1")), live, false},
	} {
		got := judge(t, c.manifest, c.opts)
		if (got.said("GPW-304", rules.SkipSetting) != "") != c.gap || rules.Incomplete(got.skips) != c.gap {
			t.Errorf("%s: %+v", name, got.skips)
		}
		if name == "files without nodes" && !strings.Contains(got.said("GPW-304", rules.SkipNotCovered), "live scan") {
			t.Errorf("%s: %+v", name, got.skips)
		}
	}
}

// A confidential GPU workload without pods is a gap in a live scan and a note
// in a scan of files. Only pods it owns count.
func TestTemplatesWithoutPods(t *testing.T) {
	set := func(kind, extra string) string {
		return "apiVersion: apps/v1\nkind: " + kind + "\nmetadata: {name: d, namespace: team, uid: u-set}\nspec: {" + extra +
			"template: {spec: {runtimeClassName: kata-qemu-nvidia-gpu-snp, containers: [{name: c, image: i}]}}}"
	}
	owned := func(name, kind, owner, uid string) string {
		p := ccGPUPod("team", "kata-qemu-nvidia-gpu-snp", "n1")
		return strings.Replace(p, "name: g,", "name: "+name+", ownerReferences: [{apiVersion: apps/v1, kind: "+kind+
			", name: "+owner+", uid: "+uid+", controller: true}],", 1)
	}
	rsOf := "apiVersion: apps/v1\nkind: ReplicaSet\nmetadata: {name: d-1, namespace: team, uid: u-rs, ownerReferences: [{apiVersion: apps/v1, kind: Deployment, name: d, uid: u-set, controller: true}]}\nspec: {replicas: 1}"
	bare := strings.Replace(ccGPUPod("team", "kata-qemu-nvidia-gpu-snp", "n1"), "name: g,", "name: d-x,", 1)
	n := node("n1", ccOn, "nvidia.com/pgpu: 1")
	live := rules.Options{FromCluster: true}
	for name, c := range map[string]struct {
		manifest  string
		opts      rules.Options
		gap, note bool
	}{
		"files, no pods":            {docs(gpuSNP, set("Deployment", "")), rules.Options{}, false, true},
		"live, no pods":             {docs(gpuSNP, set("Deployment", "")), live, true, false},
		"live, scaled to zero":      {docs(gpuSNP, set("Deployment", "replicas: 0, ")), live, false, false},
		"live, through ReplicaSet":  {docs(gpuSNP, set("Deployment", ""), rsOf, owned("d-1-a", "ReplicaSet", "d-1", "u-rs"), n), live, false, false},
		"live, ReplicaSet not read": {docs(gpuSNP, set("Deployment", ""), owned("d-1-a", "ReplicaSet", "d-1", "u-rs"), n), live, false, false},
		"live, StatefulSet pod":     {docs(gpuSNP, set("StatefulSet", ""), owned("d-0", "StatefulSet", "d", "u-set"), n), live, false, false},
		"live, a pod only named so": {docs(gpuSNP, set("Deployment", ""), bare, n), live, true, false},
		"live, another owner":       {docs(gpuSNP, set("StatefulSet", ""), owned("d-0", "StatefulSet", "d", "other"), n), live, true, false},
		"live, other ReplicaSet":    {docs(gpuSNP, set("Deployment", ""), strings.Replace(rsOf, "uid: u-set", "uid: other", 1), owned("d-1-a", "ReplicaSet", "d-1", "u-rs"), n), live, true, false},
		"live, idle DaemonSet":      {docs(gpuSNP, set("DaemonSet", "")+"\nstatus: {desiredNumberScheduled: 0}"), live, false, false},
	} {
		got := judge(t, c.manifest, c.opts)
		gap := strings.Contains(got.said("GPW-305", rules.SkipSetting), "no pods")
		note := strings.Contains(got.said("GPW-305", rules.SkipNotCovered), "live scan")
		if gap != c.gap || note != c.note {
			t.Errorf("%s: gap %v note %v: %+v", name, gap, note, got.skips)
		}
	}
}

func TestOrdinaryHandlersOption(t *testing.T) {
	mine := rc("x", "mine")
	claimPod := docs(snp, pod("team", "claim", "kata-qemu-snp", policyAnn, ""))
	opts := rules.Options{ConfidentialNamespaces: []string{"cc"}, OrdinaryHandlers: []string{"mine"}}
	got := judge(t, docs(mine, claimPod, pod("team", "a", "x", "", "")), opts)
	if s := got.said("GPW-303", rules.SkipSetting); s != "" {
		t.Errorf("an ordinary handler is not a gap: %s", s)
	}
	if got := judge(t, docs(mine, pod("cc", "a", "x", "", "")), opts); len(got.of("GPW-300")) != 1 {
		t.Errorf("a declared namespace still needs a confidential handler: %+v", got.findings)
	}
	// It names handlers, so it says nothing about a class that was not read.
	if got := judge(t, pod("team", "a", "x", "", ""), rules.Options{OrdinaryHandlers: []string{"x"}}); got.said("GPW-303", rules.SkipNoClaim) != "" {
		t.Errorf("unread class: %+v", got.skips)
	}
}

func TestUnknownHandlersOutOfScope(t *testing.T) {
	mine := rc("x", "mine")
	claimPod := docs(snp, pod("team", "claim", "kata-qemu-snp", policyAnn, ""))
	for name, c := range map[string]struct {
		manifest string
		opts     rules.Options
	}{
		"system namespace":  {docs(mine, claimPod, pod("kube-system", "a", "x", "", "")), rules.Options{FromCluster: true}},
		"declared system":   {docs(mine, claimPod, pod("infra", "a", "x", "", "")), rules.Options{SystemNamespaces: []string{"infra"}}},
		"another namespace": {docs(mine, claimPod, pod("other", "a", "x", "", "")), rules.Options{Namespaces: []string{"team"}}},
	} {
		got := judge(t, c.manifest, c.opts)
		if rules.Incomplete(got.skips) {
			t.Errorf("%s: %+v", name, got.skips)
		}
	}
	got := judge(t, pod("team", "a", "", "", ""), rules.Options{ConfidentialNamespaces: []string{"cc"}, Namespaces: []string{"team"}})
	if got.said("GPW-300", rules.SkipNotCovered) == "" || rules.Incomplete(got.skips) {
		t.Errorf("undeclared namespace: %+v", got.skips)
	}
}

func TestBrokerUnderAnyClaim(t *testing.T) {
	broker := "apiVersion: confidentialcontainers.org/v1alpha1\nkind: KbsConfig\nmetadata: {name: k, namespace: trustee}"
	for name, manifest := range map[string]string{
		"node label": docs(broker, node("n1", ccOn, "nvidia.com/pgpu: 1")),
		"operator":   docs(broker, ccPolicy("enabled: true"), node("n1", ccOn, "nvidia.com/pgpu: 1")),
	} {
		if got := judge(t, manifest, rules.Options{}); len(got.of("GPW-308")) != 1 {
			t.Errorf("%s: %+v", name, got.skips)
		}
	}
	got := judge(t, pod("team", "a", "", "", ""), rules.Options{ConfidentialNamespaces: []string{"team"}, Namespaces: []string{"team"}})
	if !strings.Contains(got.said("GPW-308", rules.SkipNotCovered), "other namespaces") {
		t.Errorf("--namespace: %+v", got.skips)
	}
}

// When an input that could hold a claim was not read, the answer is "not
// collected", never "no claim".
func TestUnreadClaimInputIsNotNoClaim(t *testing.T) {
	for _, kind := range []string{"Pod", "Deployment", "RuntimeClass", "ClusterPolicy"} {
		got := judge(t, pod("team", "a", "", "", ""), rules.Options{NotCollected: map[string]bool{kind: true}})
		for _, id := range []string{"GPW-304", "GPW-308"} {
			if got.said(id, rules.SkipNoClaim) != "" || got.said(id, rules.SkipNotCollected) == "" {
				t.Errorf("without %s, %s must say not collected: %+v", kind, id, got.skips)
			}
		}
	}
}

func TestConfidentialRules(t *testing.T) {
	cluster := rules.Options{ConfidentialNamespaces: []string{"c*"}}
	claimPod := docs(snp, pod("team", "claim", "kata-qemu-snp", policyAnn, ""))
	cases := []struct {
		name, id, manifest string
		opts               rules.Options
		want               int
		severity, contains string
		note               string
	}{
		{name: "no runtime class", id: "GPW-300", manifest: pod("cc", "a", "", "", ""), opts: declared, want: 1, severity: "high", contains: "no runtime class"},
		{name: "plain kata", id: "GPW-300", manifest: docs(rc("kata", "kata"), pod("cc", "a", "kata", "", "")), opts: declared, want: 1, severity: "high"},
		{name: "glob", id: "GPW-300", manifest: pod("cc", "a", "", "", ""), opts: cluster, want: 1},
		{name: "workload template", id: "GPW-300", manifest: "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: d, namespace: cc}\nspec: {template: {spec: {containers: [{name: c, image: i}]}}}", opts: declared, want: 1},
		{name: "snp", id: "GPW-300", manifest: docs(snp, pod("cc", "a", "kata-qemu-snp", policyAnn, "")), opts: declared},
		{name: "openshift handler", id: "GPW-300", manifest: docs(rc("kata-cc", "kata-tdx"), pod("cc", "a", "kata-cc", policyAnn, "")), opts: declared},
		{name: "aks handler", id: "GPW-300", manifest: docs(rc("kata-cc-isolation", "kata-cc"), pod("cc", "a", "kata-cc-isolation", "", "")), opts: declared},
		{name: "configured handler", id: "GPW-300", manifest: docs(rc("mine", "my-tee"), pod("cc", "a", "mine", "", "")),
			opts: rules.Options{ConfidentialNamespaces: []string{"cc"}, ConfidentialHandlers: []string{"my-tee"}}},
		{name: "another namespace", id: "GPW-300", manifest: pod("team", "a", "", "", ""), opts: declared},
		{name: "unknown handler", id: "GPW-300", manifest: docs(rc("mine", "my-tee"), pod("cc", "a", "mine", "", "")), opts: declared, note: "my-tee"},
		{name: "peer pods", id: "GPW-300", manifest: docs(rc("kata-remote", "kata-remote"), pod("cc", "a", "kata-remote", "", "")), opts: declared, note: "kata-remote"},
		{name: "runtime class not read", id: "GPW-300", manifest: pod("cc", "a", "kata-qemu-snp", "", ""), opts: declared, note: "no RuntimeClass"},
		{name: "a second definition cannot hide", id: "GPW-300", manifest: docs(rc("x", "runc"), rc("x", "kata-qemu-snp"), pod("cc", "a", "x", "", "")), opts: declared, want: 1},
		{name: "declared system namespace", id: "GPW-300", manifest: pod("kube-system", "a", "", "", ""), opts: rules.Options{ConfidentialNamespaces: []string{"kube-system"}}, want: 1},
		{name: "nothing matches", id: "GPW-300", manifest: pod("team", "a", "", "", ""), opts: declared, note: "confidentialNamespaces"},

		{name: "coco-dev", id: "GPW-301", manifest: docs(cocoD, pod("team", "a", "kata-qemu-coco-dev", "", "")), want: 1, severity: "medium"},
		{name: "coco-dev declared", id: "GPW-301", manifest: docs(cocoD, pod("cc", "a", "kata-qemu-coco-dev", "", "")), opts: declared, want: 1, severity: "high"},
		{name: "debug", id: "GPW-301", manifest: docs(rc("d", "kata-qemu-tdx-debug"), pod("team", "a", "d", "", "")), want: 1},
		{name: "devkit", id: "GPW-301", manifest: docs(rc("d", "kata-qemu-snp-devkit"), pod("team", "a", "d", "", "")), want: 1},
		{name: "release class", id: "GPW-301", manifest: claimPod},
		{name: "debug without a TEE", id: "GPW-301", manifest: docs(claimPod, rc("d", "kata-qemu-debug"), pod("team", "b", "d", "", ""))},

		{name: "kernel override", id: "GPW-302", manifest: docs(snp, pod("team", "a", "kata-qemu-snp", "io.katacontainers.config.hypervisor.kernel: /k", "")), want: 1, severity: "high"},
		{name: "kernel params", id: "GPW-302", manifest: docs(snp, pod("team", "a", "kata-qemu-snp", `io.katacontainers.config.hypervisor.kernel_params: 'agent.log=debug agent.x="a s3cr3t b"'`, "")), want: 1, severity: "medium", contains: "kernel_params"},
		{name: "seccomp off", id: "GPW-302", manifest: docs(snp, pod("team", "a", "kata-qemu-snp", "io.katacontainers.config.runtime.disable_guest_seccomp: 'true'", "")), want: 1},
		{name: "harmless values", id: "GPW-302", manifest: docs(snp, pod("team", "a", "kata-qemu-snp", "io.katacontainers.config.runtime.disable_guest_seccomp: 'false', io.katacontainers.config.hypervisor.shared_fs: none", ""))},
		{name: "not confidential pod", id: "GPW-302", manifest: docs(claimPod, rc("kata", "kata"), pod("team", "b", "kata", "io.katacontainers.config.hypervisor.kernel: /k", ""))},

		{name: "no policy", id: "GPW-303", manifest: docs(snp, pod("team", "a", "kata-qemu-snp", "", "")), want: 1, severity: "medium"},
		{name: "no policy openshift", id: "GPW-303", manifest: docs(snp, pod("team", "a", "kata-qemu-snp", "", "")), opts: rules.Options{Platform: "openshift"}, want: 1, severity: "low"},
		{name: "initdata", id: "GPW-303", manifest: claimPod},
		{name: "agent policy", id: "GPW-303", manifest: docs(snp, pod("team", "a", "kata-qemu-snp", "io.katacontainers.config.agent.policy: cGFja2FnZQ==", ""))},

		{name: "failed", id: "GPW-304", manifest: docs(claimPod, node("n1", "nvidia.com/cc.mode: 'on', nvidia.com/cc.mode.state: failed", "")), want: 1, severity: "medium", contains: "failed"},
		{name: "devtools with confidential pod", id: "GPW-304", manifest: docs(snp, pod("team", "a", "kata-qemu-snp", "", "nodeName: n1"), node("n1", "nvidia.com/cc.mode.state: devtools", "")), want: 1, severity: "high"},
		{name: "mismatch", id: "GPW-304", manifest: docs(claimPod, node("n1", "nvidia.com/cc.mode: 'on', nvidia.com/cc.mode.state: 'off', nvidia.com/cc.ready.state: 'false'", "")), want: 1, contains: "change in progress"},
		{name: "ready while off", id: "GPW-304", manifest: docs(claimPod, node("n1", "nvidia.com/cc.mode.state: 'off', nvidia.com/cc.ready.state: 'true'", "")), want: 1},
		{name: "on", id: "GPW-304", manifest: docs(claimPod, node("n1", ccOn, ""), node("n2", ccOff, ""), node("n3", "", ""))},
		{name: "unknown state", id: "GPW-304", manifest: docs(claimPod, node("n1", "nvidia.com/cc.mode.state: sideways", "")), note: "sideways"},
		{name: "no state yet", id: "GPW-304", manifest: docs(claimPod, node("n1", "nvidia.com/cc.mode: 'on'", "")), note: "no state"},

		{name: "node off", id: "GPW-305", manifest: docs(gpuSNP, ccGPUPod("team", "kata-qemu-nvidia-gpu-snp", "n1"), node("n1", ccOff, "")), want: 1, severity: "high"},
		{name: "node silent", id: "GPW-305", manifest: docs(gpuSNP, ccGPUPod("team", "kata-qemu-nvidia-gpu-snp", "n1"), node("n1", "", "")), want: 1},
		{name: "cpu class with a gpu", id: "GPW-305", manifest: docs(snp, ccGPUPod("team", "kata-qemu-snp", "n1"), node("n1", ccOff, "")), want: 1},
		{name: "node on", id: "GPW-305", manifest: docs(gpuSNP, ccGPUPod("team", "kata-qemu-nvidia-gpu-snp", "n1"), node("n1", ccOn, ""))},
		{name: "node ppcie", id: "GPW-305", manifest: docs(gpuSNP, ccGPUPod("team", "kata-qemu-nvidia-gpu-snp", "n1"), node("n1", "nvidia.com/cc.mode.state: ppcie", ""))},
		{name: "pending", id: "GPW-305", manifest: docs(gpuSNP, ccGPUPod("team", "kata-qemu-nvidia-gpu-snp", "''"), node("n1", ccOff, "")), note: "not scheduled"},
		{name: "node missing", id: "GPW-305", manifest: docs(gpuSNP, ccGPUPod("team", "kata-qemu-nvidia-gpu-snp", "n9")), note: "n9"},

		{name: "off", id: "GPW-306", manifest: ccPolicy("enabled: true, defaultMode: 'off'"), want: 1, severity: "medium", opts: declared},
		{name: "devtools", id: "GPW-306", manifest: ccPolicy("enabled: true, defaultMode: devtools"), want: 1, severity: "high", opts: declared},
		{name: "manager off", id: "GPW-306", manifest: docs(ccPolicy("enabled: false"), node("n1", ccOn+", nvidia.com/gpu.present: 'true'", "")), want: 1, opts: declared},
		{name: "manager absent", id: "GPW-306", manifest: ccPolicy(""), want: 1, opts: declared},
		{name: "on", id: "GPW-306", manifest: ccPolicy("enabled: true, defaultMode: 'on'")},
		{name: "default", id: "GPW-306", manifest: ccPolicy("enabled: true")},
		{name: "off with per node labels", id: "GPW-306", manifest: docs(ccPolicy("enabled: true, defaultMode: 'off'"), node("n1", ccOn+", nvidia.com/gpu.present: 'true'", "")), opts: declared, want: 1, contains: "1 of 1"},
		{name: "off with one node unlabelled", id: "GPW-306", manifest: docs(ccPolicy("enabled: true, defaultMode: 'off'"), node("n1", ccOn+", nvidia.com/gpu.present: 'true'", ""), node("n2", "nvidia.com/gpu.present: 'true'", "")), want: 1, opts: declared, contains: "1 of 2"},
		{name: "unknown mode", id: "GPW-306", manifest: ccPolicy("enabled: true, defaultMode: maybe"), note: "maybe"},

		{name: "mig", id: "GPW-307", manifest: docs(claimPod, node("n1", ccOn+", nvidia.com/mig.config: all-1g.10gb", "")), want: 1, severity: "medium"},
		{name: "replicas", id: "GPW-307", manifest: docs(claimPod, node("n1", ccOn+", nvidia.com/gpu.replicas: '4'", "")), want: 1},
		{name: "whole gpu", id: "GPW-307", manifest: docs(claimPod, node("n1", ccOn+", nvidia.com/mig.config: all-disabled, nvidia.com/gpu.replicas: '1'", ""))},
		{name: "sharing without cc", id: "GPW-307", manifest: docs(claimPod, node("n1", ccOff+", nvidia.com/gpu.replicas: '4'", ""))},

		{name: "kbsconfig", id: "GPW-308", manifest: docs(claimPod, "apiVersion: confidentialcontainers.org/v1alpha1\nkind: KbsConfig\nmetadata: {name: k, namespace: trustee-operator-system}"), want: 1, severity: "medium"},
		{name: "operator in a system namespace", id: "GPW-308", manifest: docs(claimPod, "apiVersion: confidentialcontainers.org/v1alpha1\nkind: TrusteeConfig\nmetadata: {name: k, namespace: openshift-trustee}"), opts: rules.Options{Platform: "openshift"}, want: 1},
		{name: "deployment and config are one finding", id: "GPW-308", manifest: docs(claimPod, "apiVersion: confidentialcontainers.org/v1alpha1\nkind: KbsConfig\nmetadata: {name: k, namespace: trustee}",
			"apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: kbs, namespace: trustee}\nspec: {template: {spec: {containers: [{name: k, image: ghcr.io/confidential-containers/key-broker-service:v0.22.0}]}}}"), want: 1},
		{name: "no broker", id: "GPW-308", manifest: claimPod, note: "outside"},

		{name: "both resources", id: "GPW-309", manifest: docs(claimPod, node("n1", ccOn, "nvidia.com/pgpu: 1, nvidia.com/gpu: 1")), want: 1, severity: "medium"},
		{name: "passthrough only", id: "GPW-309", manifest: docs(claimPod, node("n1", ccOn, "nvidia.com/pgpu: 2, nvidia.com/gpu: '0'"))},
		{name: "not confidential node", id: "GPW-309", manifest: docs(claimPod, node("n1", ccOff, "nvidia.com/pgpu: 1, nvidia.com/gpu: 1"))},

		{name: "rdma", id: "GPW-323", manifest: pod("cc", "a", "", "", "initContainers: [{name: r, image: i, resources: {limits: {rdma/shared: 1}}}]"), opts: declared, want: 1, severity: "low"},
		{name: "secondary network", id: "GPW-323", manifest: docs(snp, pod("team", "a", "kata-qemu-snp", "k8s.v1.cni.cncf.io/networks: 'net-a'", "")), want: 1},
		{name: "neither", id: "GPW-323", manifest: claimPod},
	}
	for _, c := range cases {
		t.Run(c.id+" "+c.name, func(t *testing.T) {
			got := judge(t, c.manifest, c.opts)
			f := got.of(c.id)
			if len(f) != c.want {
				t.Fatalf("%d findings, want %d: %+v", len(f), c.want, f)
			}
			for _, x := range f {
				if c.severity != "" && x.Severity != c.severity {
					t.Errorf("severity %s, want %s", x.Severity, c.severity)
				}
				if c.contains != "" && !strings.Contains(x.Message, c.contains) {
					t.Errorf("message %q lacks %q", x.Message, c.contains)
				}
				if strings.Contains(x.Message, "s3cr3t") {
					t.Errorf("message quotes a kernel parameter value: %q", x.Message)
				}
			}
			if c.note != "" && !strings.Contains(got.said(c.id, rules.SkipSetting)+got.said(c.id, rules.SkipNotCovered), c.note) {
				t.Errorf("want a not judged note with %q, got %+v", c.note, got.skips)
			}
		})
	}
}

// Every finding and note of these rules says its evidence level, and none of
// them claims more than a setting can show.
func TestWordingAndEvidence(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	slurm, err := rules.DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	ids := append(slices.Clone(confidentialIDs), "GPW-320", "GPW-321", "GPW-322", "GPW-130")
	banned := []string{"is encrypted", "are encrypted", "guarantee", "secure", "anonym", "full encryption", "verified", "attest"}
	check := func(where, text string) {
		low := strings.ToLower(text)
		for _, w := range banned {
			// "attestation" may be named only to say it was not done.
			if w == "attest" && strings.Contains(low, "not attestation") {
				continue
			}
			if strings.Contains(low, w) {
				t.Errorf("%s uses %q: %s", where, w, text)
			}
		}
	}
	seen := 0
	for _, r := range append(rs, slurm...) {
		if slices.Contains(ids, r.ID) {
			seen++
			check(r.ID+" remediation", r.Remediation)
			check(r.ID+" title", r.Title)
		}
	}
	if seen != len(ids) {
		t.Errorf("%d of %d rules are in the catalogues", seen, len(ids))
	}
	got := load(t, "../../test/fixtures/bad")
	res, err := collect.SlurmFromDir("../../test/fixtures/slurm/bad")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, rules.EvaluateWith(slurm, res.Resources, rules.Options{Platform: rules.PlatformSlurm})...)
	for _, f := range got {
		if !slices.Contains(ids, f.RuleID) {
			if f.Evidence != "" {
				t.Errorf("%s has an evidence level", f.RuleID)
			}
			continue
		}
		check(f.RuleID, f.Message)
		suffix := map[string]string{rules.EvidenceConfigured: "(evidence: configured)", rules.EvidenceNode: "(evidence: reported by the node)"}[f.Evidence]
		if suffix == "" || !strings.HasSuffix(f.Message, suffix) {
			t.Errorf("%s: evidence %q, message %q", f.RuleID, f.Evidence, f.Message)
		}
	}
}

// Names in messages come from files and can be hostile.
func TestHostileNamesStayOnOneLine(t *testing.T) {
	evil := `"x\n\u001b[31mCRITICAL forged"`
	got := judge(t, docs(
		"apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata: {name: "+evil+"}\nhandler: "+evil,
		"apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: cc, annotations: {k8s.v1.cni.cncf.io/networks: "+evil+", io.katacontainers.config.hypervisor.kernel_params: "+evil+"}}\nspec: {runtimeClassName: "+evil+", containers: [{name: c, image: i}]}",
		"apiVersion: v1\nkind: Node\nmetadata: {name: n, labels: {nvidia.com/cc.mode.state: "+evil+"}}",
		snp, pod("team", "claim", "kata-qemu-snp", "", ""),
		sc("c", "driver.longhorn.io", ""), pvc(evil, "a", "c"),
	), declared)
	var texts []string
	for _, f := range got.findings {
		if slices.Contains(confidentialIDs, f.RuleID) || f.RuleID == "GPW-321" {
			texts = append(texts, f.Message)
		}
	}
	for _, s := range got.skips {
		if slices.Contains(confidentialIDs, s.RuleID) {
			texts = append(texts, s.Detail)
		}
	}
	if len(texts) == 0 {
		t.Fatal("nothing to check")
	}
	for _, s := range texts {
		if strings.ContainsAny(s, "\n\r\x1b") {
			t.Errorf("control characters in %q", s)
		}
	}
}

// Nothing added to a scanned folder may turn a confidential rule or its gap off.
func TestConfidentialRulesAndForgedFiles(t *testing.T) {
	declared := rules.Options{ConfidentialNamespaces: []string{"cc"}}

	// A custom kind named RuntimeClass does not define the class of a pod.
	fake := "apiVersion: example.com/v1\nkind: RuntimeClass\nmetadata: {name: x}\nhandler: kata-qemu-snp"
	got := judge(t, docs(fake, pod("cc", "a", "x", "", "")), declared)
	if got.said("GPW-300", rules.SkipSetting) == "" {
		t.Errorf("forged RuntimeClass closed the gap: %+v", got.skips)
	}

	// A Namespace object or any other object does not stand for the workloads.
	added := docs("apiVersion: v1\nkind: Namespace\nmetadata: {name: cc}",
		"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c, namespace: cc}")
	got = judge(t, added, declared)
	if got.said("GPW-300", rules.SkipSetting) == "" {
		t.Errorf("an empty declared namespace closed the gap: %+v", got.skips)
	}
	live := declared
	live.FromCluster = true
	if got = judge(t, added, live); rules.Incomplete(got.skips) {
		t.Errorf("a live namespace without workloads is not a gap: %+v", got.skips)
	}

	// Files do not choose the system namespaces.
	got = judge(t, pod("kube-system", "a", "kata-qemu-coco-dev", "", ""), rules.Options{})
	if len(got.of("GPW-301")) != 0 {
		t.Errorf("unread class: %+v", got.findings)
	}
	got = judge(t, docs(cocoD, pod("kube-system", "a", "kata-qemu-coco-dev", "", "")), rules.Options{})
	if len(got.of("GPW-301")) != 1 {
		t.Errorf("kube-system in files is checked: %+v", got.findings)
	}
}

// GPW-302 reports every Kata configuration annotation but the harmless ones.
func TestKataAnnotationAllowlist(t *testing.T) {
	const cfg = "io.katacontainers.config."
	run := func(annotations string) []rules.Finding {
		return judge(t, docs(snp, pod("team", "a", "kata-qemu-snp", annotations, "")), rules.Options{}).of("GPW-302")
	}
	for _, key := range []string{"path", "kernel", "image", "initrd", "firmware", "firmware_volume", "jailer_path",
		"virtio_fs_daemon", "guest_hook_path"} {
		f := run(cfg + "hypervisor." + key + ": /opt/s3cr3t")
		if len(f) != 1 || f[0].Severity != "high" || !strings.Contains(f[0].Message, key) || strings.Contains(f[0].Message, "s3cr3t") {
			t.Errorf("%s: %+v", key, f)
		}
	}
	for _, key := range []string{"hypervisor.kernel_params", "hypervisor.virtio_fs_extra_args", "hypervisor.machine_type",
		"hypervisor.entropy_source", "agent.kernel_modules", "runtime.disable_new_netns", "hypervisor.added_later"} {
		f := run(cfg + key + ": s3cr3t")
		name := strings.TrimPrefix(strings.TrimPrefix(key, "hypervisor."), "runtime.")
		if len(f) != 1 || f[0].Severity != "medium" || !strings.Contains(f[0].Message, name) || strings.Contains(f[0].Message, "s3cr3t") {
			t.Errorf("%s: %+v", key, f)
		}
	}
	// What the Confidential Containers docs show for initdata, plus sizing.
	quiet := cfg + "hypervisor.cc_init_data: H4sIAAAA, " + cfg + "agent.policy: cGFja2FnZQ==, " +
		cfg + "hypervisor.default_vcpus: '4', " + cfg + "hypervisor.default_max_vcpus: '8', " +
		cfg + "hypervisor.default_memory: '8192', " + cfg + "hypervisor.memory_slots: '4', " +
		cfg + "hypervisor.default_gpus: '1', " + cfg + "hypervisor.default_gpu_model: h100, " +
		"io.katacontainers.pkg.oci.container_type: pod_sandbox"
	if f := run(quiet); len(f) != 0 {
		t.Errorf("harmless annotations: %+v", f)
	}
	// The key is written by whoever writes the pod.
	f := run(`"io.katacontainers.config.x\n##[error]": v`)
	if len(f) != 1 || strings.Contains(f[0].Message, "\n") {
		t.Errorf("hostile name: %+v", f)
	}
}

// Filler annotations must not push a high one out of the message, and a value
// Kata would refuse is not the harmless one.
func TestKataAnnotationOrderAndOddValues(t *testing.T) {
	var filler []string
	for _, k := range []string{"a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8"} {
		filler = append(filler, "io.katacontainers.config.agent."+k+": v")
	}
	ann := strings.Join(filler, ", ") + ", io.katacontainers.config.hypervisor.kernel: /k"
	f := judge(t, docs(snp, pod("team", "a", "kata-qemu-snp", ann, "")), rules.Options{}).of("GPW-302")
	if len(f) != 1 || f[0].Severity != "high" || !strings.Contains(f[0].Message, "annotation: kernel,") {
		t.Errorf("kernel is not named first: %+v", f)
	}
	f = judge(t, docs(snp, pod("team", "a", "kata-qemu-snp", "io.katacontainers.config.runtime.disable_guest_seccomp: 'yes'", "")), rules.Options{}).of("GPW-302")
	if len(f) != 1 {
		t.Errorf("odd value: %+v", f)
	}
}
