// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// ref is a controller ownerReference.
func ref(kind, name, uid string) string {
	return fmt.Sprintf("[{kind: %s, name: %s, uid: %s, controller: true}]", kind, name, uid)
}

// object is a workload or pod that uses the host PID namespace (GPW-002).
func object(kind, name, uid, owners string) string {
	meta := fmt.Sprintf("{name: %s, namespace: t, uid: %s", name, uid)
	if owners != "" {
		meta += ", ownerReferences: " + owners
	}
	spec := "{hostPID: true, containers: [{name: c}]}"
	if kind != "Pod" {
		spec = "{template: {spec: " + spec + "}}"
	}
	return fmt.Sprintf("---\nkind: %s\nmetadata: %s}\nspec: %s\n", kind, meta, spec)
}

func mergedNames(t *testing.T, docs ...string) []string {
	t.Helper()
	got := names(decode(t, strings.Join(docs, "")))
	slices.Sort(got)
	return got
}

// Operators own their DaemonSets and Deployments. The scan may not read the
// custom resource on top, or may read it, and either way the pods repeat the
// workload.
func TestPodsMergeIntoAWorkloadThatSomethingElseOwns(t *testing.T) {
	top := ref("IstioCNI", "top", "uid-top")
	policy := "---\napiVersion: nvidia.com/v1\nkind: ClusterPolicy\nmetadata: {name: top, uid: uid-top}\n"
	pod := func(n, kind, name, uid string) string { return object("Pod", n, "uid-"+n, ref(kind, name, uid)) }
	for name, c := range map[string]struct {
		docs []string
		want []string
	}{
		"DaemonSet, owner not read": {[]string{object("DaemonSet", "ds", "d", top), pod("p1", "DaemonSet", "ds", "d"), pod("p2", "DaemonSet", "ds", "d")},
			[]string{"DaemonSet/ds"}},
		"DaemonSet, owner read": {[]string{object("DaemonSet", "ds", "d", ref("ClusterPolicy", "top", "uid-top")), pod("p1", "DaemonSet", "ds", "d")},
			[]string{"DaemonSet/ds"}},
		"Deployment through its ReplicaSet": {[]string{object("Deployment", "dep", "d", top), object("ReplicaSet", "rs", "r", ref("Deployment", "dep", "d")), pod("p1", "ReplicaSet", "rs", "r")},
			[]string{"Deployment/dep"}},
		"StatefulSet": {[]string{object("StatefulSet", "s", "d", top), pod("p1", "StatefulSet", "s", "d")}, []string{"StatefulSet/s"}},
		"two controllers above the workload": {[]string{object("DaemonSet", "ds", "d", "[{kind: A, name: a, uid: a, controller: true}, {kind: B, name: b, uid: b, controller: true}]"), pod("p1", "DaemonSet", "ds", "d")},
			[]string{"DaemonSet/ds"}},
		"duplicate uid above the workload": {[]string{object("DaemonSet", "ds", "d", top), policy, policy, pod("p1", "DaemonSet", "ds", "d")},
			[]string{"DaemonSet/ds"}},
	} {
		if got := mergedNames(t, c.docs...); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// A pod may not hide behind an owner it only claims.
func TestForgedOwnersDoNotMergeUnderAnOwnedWorkload(t *testing.T) {
	ds := object("DaemonSet", "ds", "d", ref("Custom", "top", "uid-top"))
	other := strings.Replace(ds, "namespace: t", "namespace: u", 1)
	for name, c := range map[string]struct {
		docs []string
		kept int
	}{
		"wrong uid":       {[]string{ds, object("Pod", "p", "p", ref("DaemonSet", "ds", "forged"))}, 2},
		"wrong name":      {[]string{ds, object("Pod", "p", "p", ref("DaemonSet", "x", "d"))}, 2},
		"wrong kind":      {[]string{ds, object("Pod", "p", "p", ref("Deployment", "ds", "d"))}, 2},
		"other namespace": {[]string{other, object("Pod", "p", "p", ref("DaemonSet", "ds", "d"))}, 2},
		"shared uid":      {[]string{ds, object("DaemonSet", "ds2", "d", ""), object("Pod", "p", "p", ref("DaemonSet", "ds", "d"))}, 3},
		"two controllers": {[]string{ds, object("Pod", "p", "p", "[{kind: DaemonSet, name: ds, uid: d, controller: true}, {kind: B, name: b, uid: b, controller: true}]")}, 2},
		// A custom resource that the tenant made cannot speak for the pod.
		"a custom resource": {[]string{ds, "---\napiVersion: evil/v1\nkind: Custom\nmetadata: {name: mine, namespace: t, uid: m}\nspec: {hostPID: true}\n",
			object("Pod", "p", "p", ref("Custom", "mine", "m"))}, 2},
		"a custom resource that was not read": {[]string{ds, object("Pod", "p", "p", ref("Custom", "mine", "m"))}, 2},
	} {
		if got := mergedNames(t, c.docs...); len(got) != c.kept {
			t.Errorf("%s: %v, want %d findings", name, got, c.kept)
		}
	}
}

// What a webhook or the pod's author added to the pod is not in the template,
// so the pod keeps that finding, and with a container added, all of them.
func TestPodThatDiffersFromAnOwnedWorkloadKeepsItsFinding(t *testing.T) {
	pod := strings.Replace(object("Pod", "p", "p", ref("DaemonSet", "ds", "d")), "[{name: c}]", "[{name: c}, {name: injected, securityContext: {privileged: true}}]", 1)
	got := mergedNames(t, object("DaemonSet", "ds", "d", ref("Custom", "top", "uid-top")), pod)
	if !slices.Equal(got, []string{"DaemonSet/ds", "Pod/p", "Pod/p"}) {
		t.Errorf("%v", got)
	}
}

// Loops are forged. Whatever their length, nothing in or under one is dropped,
// or no finding would be left.
func TestOwnerLoopsKeepEveryFinding(t *testing.T) {
	for _, n := range []int{1, 2, 3, 7, 8, 9, 10, 20} {
		var docs []string
		for i := range n {
			next := (i + 1) % n
			docs = append(docs, object("Deployment", fmt.Sprint("d", i), fmt.Sprint("u", i), ref("Deployment", fmt.Sprint("d", next), fmt.Sprint("u", next))))
		}
		docs = append(docs, object("Pod", "p", "p", ref("Deployment", "d0", "u0")))
		if got := mergedNames(t, docs...); len(got) != n+1 {
			t.Errorf("loop of %d: %d findings, want %d", n, len(got), n+1)
		}
	}
}

// Whatever the owner graph, a dropped finding is still reported by an object
// that the dropped one's chain names.
func TestEveryMergedFindingSurvivesOnAnOwner(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for round := range 2000 {
		n := 2 + r.IntN(12)
		owner := make([]int, n)
		var docs []string
		for i := range n {
			owner[i] = r.IntN(n+4) - 4 // below 0: none, or not read
			refs := ""
			switch {
			case owner[i] >= 0:
				refs = ref("Deployment", fmt.Sprint("d", owner[i]), fmt.Sprint("u", owner[i]))
			case owner[i] < -2:
				refs = ref("Custom", "gone", "gone")
			}
			docs = append(docs, object("Deployment", fmt.Sprint("d", i), fmt.Sprint("u", i), refs))
		}
		kept := map[string]bool{}
		for _, name := range mergedNames(t, docs...) {
			kept[name] = true
		}
		for i := range n {
			j := i
			for step := 0; step <= n && j >= 0 && !kept[fmt.Sprint("Deployment/d", j)]; step++ {
				j = owner[j]
			}
			if j < 0 || !kept[fmt.Sprint("Deployment/d", j)] {
				t.Fatalf("round %d: the finding of d%d is gone: owners %v, kept %v", round, i, owner, kept)
			}
		}
	}
}

// with replaces the containers of a manifest made by object.
func with(manifest, spec string) string {
	return strings.Replace(manifest, "containers: [{name: c}]", spec, 1)
}

// A pod that runs something the workload's template does not have is not one of
// its replicas, whatever it claims and however alike the findings are.
func TestPodWithAContainerTheTemplateLacksIsNotMerged(t *testing.T) {
	const template = "initContainers: [{name: i, image: init:1}], containers: [{name: c, image: app:1}]"
	pod := with(object("Pod", "p", "p", ref("DaemonSet", "ds", "d")), template)
	for name, owners := range map[string]string{"owned by something": ref("Custom", "top", "uid-top"), "no owner": ""} {
		ds := with(object("DaemonSet", "ds", "d", owners), template)
		if got := mergedNames(t, ds, pod); !slices.Equal(got, []string{"DaemonSet/ds"}) {
			t.Errorf("%s, a replica: %v", name, got)
		}
		for what, change := range map[string][2]string{
			"other image":      {"app:1", "evil/miner:1"},
			"same repo, tag":   {"app:1", "app:2"},
			"other name":       {"name: c,", "name: d,"},
			"other init image": {"init:1", "evil/miner:1"},
			"swapped lists":    {"initContainers: [{name: i, image: init:1}], containers: [{name: c, image: app:1}]", "initContainers: [{name: c, image: app:1}], containers: [{name: i, image: init:1}]"},
		} {
			if got := mergedNames(t, ds, strings.Replace(pod, change[0], change[1], 1)); !slices.Equal(got, []string{"DaemonSet/ds", "Pod/p"}) {
				t.Errorf("%s, %s: %v", name, what, got)
			}
		}
	}
}

// A ReplicaSet or Job is compared like a pod: one that claims a Deployment or
// CronJob and runs something else keeps its findings, and its own pods merge
// into it, so what it runs stays in the report.
func TestOwnedWorkloadThatRunsSomethingElseKeepsItsFinding(t *testing.T) {
	const good, evil = "containers: [{name: c, image: app:1}]", "containers: [{name: c, image: evil/miner:1}]"
	for _, c := range []struct{ top, middle string }{{"Deployment", "ReplicaSet"}, {"CronJob", "Job"}} {
		top := object(c.top, "top", "t", "")
		if c.top == "CronJob" {
			top = strings.Replace(top, "{template: {spec: {hostPID: true, containers: [{name: c}]}}}", "{jobTemplate: {spec: {template: {spec: {hostPID: true, containers: [{name: c}]}}}}}", 1)
		}
		top = with(top, good)
		middle := object(c.middle, "mid", "m", ref(c.top, "top", "t"))
		pod := object("Pod", "p", "p", ref(c.middle, "mid", "m"))
		if got := mergedNames(t, top, with(middle, good), with(pod, good)); !slices.Equal(got, []string{c.top + "/top"}) {
			t.Errorf("%s, as the template says: %v", c.middle, got)
		}
		// Forged, or a rollout that still has replicas of the older image.
		if got := mergedNames(t, top, with(middle, evil), with(pod, evil)); !slices.Equal(got, []string{c.top + "/top", c.middle + "/mid"}) {
			t.Errorf("%s, other image: %v", c.middle, got)
		}
		if got := mergedNames(t, top, with(middle, good), with(pod, evil)); !slices.Equal(got, []string{c.top + "/top", "Pod/p"}) {
			t.Errorf("pod of %s, other image: %v", c.middle, got)
		}
	}
}

// The same image under another command, environment or hook runs something
// else.
func TestOtherCodeInTheSameImageIsNotMerged(t *testing.T) {
	const same = `image: app:1, command: [serve], args: [a], workingDir: /w, env: [{name: A, value: "1"}], envFrom: [{configMapRef: {name: m}}], lifecycle: {postStart: {exec: {command: [x]}}}, livenessProbe: {exec: {command: [l]}}, readinessProbe: {exec: {command: [r]}}, startupProbe: {exec: {command: [s]}}`
	spec := func(container string) string { return "containers: [{name: c, " + container + "}]" }
	for _, kind := range []string{"Pod", "ReplicaSet"} {
		dep := with(object("Deployment", "dep", "d", ""), spec(same))
		owned := object(kind, "x", "x", ref("Deployment", "dep", "d"))
		for what, change := range map[string][2]string{
			"command":        {"command: [serve]", "command: [sh]"},
			"args":           {"args: [a]", "args: [b]"},
			"no args":        {"args: [a], ", ""},
			"workingDir":     {"workingDir: /w", "workingDir: /tmp"},
			"env value":      {`value: "1"`, `value: "2"`},
			"env added":      {`value: "1"}]`, `value: "1"}, {name: LD_PRELOAD, value: /x.so}]`},
			"envFrom":        {"name: m}", "name: n}"},
			"lifecycle":      {"command: [x]", "command: [y]"},
			"liveness exec":  {"command: [l]", "command: [y]"},
			"readiness exec": {"command: [r]", "command: [y]"},
			"startup exec":   {"command: [s]", "command: [y]"},
		} {
			got := mergedNames(t, dep, with(owned, spec(strings.Replace(same, change[0], change[1], 1))))
			if want := []string{"Deployment/dep", kind + "/x"}; !slices.Equal(got, want) {
				t.Errorf("%s, %s: %v", kind, what, got)
			}
		}
	}
}

// The API server fills in defaults, and a live template and pod or a file and a
// cluster may not spell them alike. What runs no code may differ.
func TestSpellingsOfTheSameCodeStillMerge(t *testing.T) {
	template := "containers: [{name: c, image: app:1, env: [{name: A, valueFrom: {fieldRef: {fieldPath: metadata.name}}}, {name: B, valueFrom: {resourceFieldRef: {resource: limits.cpu}}}, {name: E}], lifecycle: {preStop: {httpGet: {port: 80}}}, readinessProbe: {httpGet: {port: 80}}}]"
	pod := `containers: [{name: c, image: app:1, args: [], command: null, workingDir: "", env: [{name: A, valueFrom: {fieldRef: {apiVersion: v1, fieldPath: metadata.name}}}, {name: B, valueFrom: {resourceFieldRef: {resource: limits.cpu, divisor: "0"}}}, {name: E, value: ""}], envFrom: [], lifecycle: {preStop: {httpGet: {port: 80, scheme: HTTP}}}, readinessProbe: {httpGet: {port: 80, scheme: HTTP}, periodSeconds: 10}, terminationMessagePath: /dev/termination-log, imagePullPolicy: IfNotPresent, resources: {}}]`
	got := mergedNames(t, with(object("DaemonSet", "ds", "d", ""), template), with(object("Pod", "p", "p", ref("DaemonSet", "ds", "d")), pod))
	if !slices.Equal(got, []string{"DaemonSet/ds"}) {
		t.Errorf("%v", got)
	}
}

// The template finding can be unconfirmed where the pod's is not: with the SCCs
// unread, nobody knows whether the template runs as root, but the pod does.
func TestConfirmedPodFindingIsNotMergedIntoAnUnconfirmedOne(t *testing.T) {
	doc := object("Deployment", "web", "d", "") + object("Pod", "p", "p", ref("Deployment", "web", "d"))
	for unread, want := range map[string]int{"": 1, "SecurityContextConstraints": 2} {
		got := evalRule(t, "GPW-012", doc, rules.Options{FromCluster: true, Platform: "openshift", NotCollected: map[string]bool{unread: true}})
		if len(got) != want {
			t.Errorf("unread %q: %v, want %d findings", unread, names(got), want)
		}
	}
}

// A uid that two objects share says nothing, on the pod or on its owner. The
// copy comes first, so that the lookup by uid finds the real owner.
func TestSharedUIDsMergeNothing(t *testing.T) {
	pod := object("Pod", "p", "p", ref("Deployment", "web", "d"))
	web := object("Deployment", "web", "d", "")
	if got := mergedNames(t, object("Deployment", "copy", "d", ""), web, pod); len(got) != 3 {
		t.Errorf("owner: %v", got)
	}
	if got := mergedNames(t, web, pod, object("Pod", "q", "p", "")); len(got) != 3 {
		t.Errorf("pod: %v", got)
	}
}

// A chain is followed over seven owners. A longer one has no end in sight, so
// its pod keeps its findings.
func TestOwnerChainDepth(t *testing.T) {
	for n, want := range map[int]int{7: 1, 8: 2} {
		var docs []string
		for i := range n {
			above := ""
			if i+1 < n {
				above = ref("Deployment", fmt.Sprint("d", i+1), fmt.Sprint("u", i+1))
			}
			docs = append(docs, object("Deployment", fmt.Sprint("d", i), fmt.Sprint("u", i), above))
		}
		docs = append(docs, object("Pod", "p", "p", ref("Deployment", "d0", "u0")))
		if got := mergedNames(t, docs...); len(got) != want {
			t.Errorf("%d owners: %v, want %d findings", n, got, want)
		}
	}
}

// The same with pods that differ, under any owner graph: a dropped finding is
// kept by a verified owner, a pod that runs something else drops none, and a
// pod that differs in any other way is named where its finding went.
func TestEveryDroppedFindingIsOnAnOwnerThatNamesThePod(t *testing.T) {
	variants := []struct {
		spec                   string // after hostPID
		differs, code, unknown bool
	}{
		{"containers: [{name: c, image: a:1}]", false, false, false},
		{"nodeSelector: {a: b}, containers: [{name: c, image: a:1}]", true, false, false},
		{"containers: [{name: c, image: a:1, env: [{name: Z}]}]", true, true, false},
		{"containers: [{name: c, image: a:1}, {name: proxy, image: p:1}]", true, true, false},
		{"containers: [{name: c, image: a:1}], initContainers: [{name: proxy, image: p:1, securityContext: {privileged: true}}]", true, true, false},
		{"containers: [{name: c, image: a:1}], ephemeralContainers: [{name: proxy, image: p:1}]", true, true, false},
		{"containers: [{name: c, image: evil:1}]", true, true, false},
		{"containers: [{name: c, image: a:1, env: [{name: LD_PRELOAD}]}]", true, true, false},
		{"containers: [{name: c, image: a:1}]", true, false, true},
	}
	// alone holds what a pod of each variant reports with no owner.
	alone := map[int][]string{}
	for i, v := range variants {
		for _, f := range decode(t, with(object("Pod", "x", "x", ""), v.spec)) {
			alone[i] = append(alone[i], f.RuleID+" "+f.Message)
		}
	}
	r := rand.New(rand.NewPCG(3, 4))
	merges, noted := 0, 0
	for round := range 2000 {
		n, pods := 1+r.IntN(8), 1+r.IntN(5)
		owner := make([]int, n)
		spec := make([]int, n) // a variant; only 0, 1 and 6, for a workload
		var docs []string
		claim := func(i int) string {
			switch {
			case i >= 0:
				return ref("Deployment", fmt.Sprint("d", i), fmt.Sprint("u", i))
			case i < -2:
				return ref("Custom", "gone", "gone")
			}
			return ""
		}
		for i := range n {
			owner[i] = r.IntN(n+4) - 4
			spec[i] = []int{0, 0, 0, 1, 6}[r.IntN(5)]
			docs = append(docs, with(object("Deployment", fmt.Sprint("d", i), fmt.Sprint("u", i), claim(owner[i])), variants[spec[i]].spec))
		}
		podOwner, podSpec := make([]int, pods), make([]int, pods)
		for p := range pods {
			podOwner[p], podSpec[p] = r.IntN(n+2)-2, r.IntN(len(variants))
			pod := with(object("Pod", fmt.Sprint("p", p), fmt.Sprint("pod", p), claim(podOwner[p])), variants[podSpec[p]].spec)
			if variants[podSpec[p]].unknown {
				pod = strings.Replace(pod, "namespace: t,", "namespace: t, annotations: {example.com/x: y},", 1)
			}
			docs = append(docs, pod)
		}
		kept := map[string]rules.Finding{}
		onPod := map[string]map[string]bool{}
		found := decode(t, strings.Join(docs, ""))
		for _, f := range found {
			if f.Kind == "Pod" {
				if onPod[f.Name] == nil {
					onPod[f.Name] = map[string]bool{}
				}
				onPod[f.Name][f.RuleID+" "+f.Message] = true
			}
		}
		for _, f := range found {
			if f.RuleID == "GPW-002" {
				kept[f.Name] = f
			}
		}
		// ancestors is the chain above a workload, nil for a loop.
		ancestors := func(i int) []int {
			var out []int
			seen := map[int]bool{}
			for ; i >= 0; i = owner[i] {
				if seen[i] {
					return nil
				}
				seen[i] = true
				out = append(out, i)
			}
			return out
		}
		// A pod that runs something else keeps all it would report with no
		// owner, unless a verified owner runs the same thing.
		for p := range pods {
			if v := variants[podSpec[p]]; !v.code {
				continue
			}
			same := slices.ContainsFunc(spec[:], func(s int) bool { return s == podSpec[p] })
			for _, f := range alone[podSpec[p]] {
				if !same && !onPod[fmt.Sprint("p", p)][f] {
					t.Fatalf("round %d: p%d lost %s: %s", round, p, f, strings.Join(docs, ""))
				}
			}
		}
		for p := range pods {
			name := fmt.Sprint("p", p)
			if _, ok := kept[name]; ok {
				continue
			}
			merges++
			v := variants[podSpec[p]]
			found := false
			for _, a := range ancestors(podOwner[p]) {
				f, ok := kept[fmt.Sprint("d", a)]
				if !ok {
					continue
				}
				// A pod with an unknown annotation is never taken for the same.
				same := spec[a] == podSpec[p] && !v.unknown
				isNamed := f.Differing != nil && slices.ContainsFunc(f.Differing.Pods, func(d rules.DifferingPod) bool { return d.Name == name })
				if same && !isNamed || isNamed && !v.code && !variants[spec[a]].code {
					found = true
					if isNamed {
						noted++
					}
				}
			}
			if !found {
				t.Fatalf("round %d: the finding of %s is gone: %s", round, name, strings.Join(docs, ""))
			}
		}
		for i := range n {
			j := i
			chain := ancestors(i)
			if _, ok := kept[fmt.Sprint("d", i)]; ok {
				continue
			}
			if !slices.ContainsFunc(chain, func(a int) bool {
				_, ok := kept[fmt.Sprint("d", a)]
				return a != j && ok && spec[a] == spec[i]
			}) {
				t.Fatalf("round %d: the finding of d%d is gone: %s", round, i, strings.Join(docs, ""))
			}
		}
	}
	if merges < 500 || noted < 100 {
		t.Fatalf("the graphs test too little: %d merges, %d noted", merges, noted)
	}
}
