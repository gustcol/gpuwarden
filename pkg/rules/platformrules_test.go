// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// skipFor returns the skip entry of a rule, or nil when the rule runs in full.
func skipFor(t *testing.T, id string, notCollected ...string) *rules.Skip {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	nc := map[string]bool{}
	for _, k := range notCollected {
		nc[k] = true
	}
	for _, s := range rules.Skips(rs, rules.Options{NotCollected: nc}) {
		if s.RuleID == id {
			return &s
		}
	}
	return nil
}

func wantNotCollected(t *testing.T, id, manifest, kind string) {
	t.Helper()
	s := skipFor(t, id, kind)
	if s == nil || s.Reason != rules.SkipNotCollected || s.Partial || !strings.Contains(s.Detail, kind) {
		t.Fatalf("%s without %s: skip = %+v", id, kind, s)
	}
	if got := run(t, id, manifest, rules.Options{NotCollected: map[string]bool{kind: true}}); len(got) != 0 {
		t.Errorf("%s ran without %s: %+v", id, kind, got)
	}
}

// ---- GPW-053 ----

// ray builds a RayCluster. spec is added to spec, env to the Ray container of
// the head and of the one worker group.
func ray(ns, image, spec, env string) string {
	c := "{name: ray, image: '" + image + "', env: [" + env + "]}"
	return "apiVersion: ray.io/v1\nkind: RayCluster\nmetadata: {name: rc, namespace: " + ns + "}\nspec:\n" +
		spec +
		"  workerGroupSpecs: [{groupName: w, template: {spec: {containers: [" + c + "]}}}]\n" +
		"  headGroupSpec:\n    template: {spec: {containers: [" + c + "]}}\n"
}

func rayPod(env string) string {
	return "---\napiVersion: v1\nkind: Pod\nmetadata: {name: rc-head, namespace: tenant-a, labels: {ray.io/cluster: rc}}\n" +
		"spec: {containers: [{name: ray, image: 'rayproject/ray:2.61.0', env: [" + env + "]}]}\n"
}

const (
	ray261  = "rayproject/ray:2.61.0-py311-gpu"
	ray252  = "docker.io/rayproject/ray-ml:2.52.0"
	envOff  = "{name: RAY_AUTH_MODE, value: disabled}"
	envOn   = "{name: RAY_AUTH_MODE, value: token}"
	authOn  = "  authOptions: {mode: token}\n"
	authOff = "  authOptions: {mode: disabled}\n"
)

func TestRayAuthFires(t *testing.T) {
	cases := map[string]struct{ manifest, severity, say string }{
		"env disabled":            {ray("tenant-a", ray261, "", envOff), "high", "RAY_AUTH_MODE=disabled"},
		"env beats authOptions":   {ray("tenant-a", ray261, authOn, envOff), "high", "RAY_AUTH_MODE=disabled"},
		"authOptions disabled":    {ray("tenant-a", ray261, authOff, ""), "high", "authOptions.mode is disabled"},
		"old Ray, nothing set":    {ray("tenant-a", ray252, "", ""), "high", "Ray 2.52.0 (from the image tag) leaves it off"},
		"version from rayVersion": {ray("tenant-a", "reg.example.com/train:v1", "  rayVersion: '2.40.0'\n", ""), "high", "from spec.rayVersion"},
		"Ray without the feature": {ray("tenant-a", "rayproject/ray:2.40.0", authOn, ""), "high", "has no token authentication"},
		"operator disabled it":    {ray("tenant-a", ray261, "", "") + rayPod(envOff), "high", "running pods"},
		"2.61, operator unknown":  {ray("tenant-a", ray261, "", ""), "medium", "KubeRay"},
		"version unknown":         {ray("tenant-a", "reg.example.com/train:v1", "", ""), "medium", "Ray version cannot be told"},
		"token, version unknown":  {ray("tenant-a", "reg.example.com/train:v1", authOn, ""), "medium", "Ray before 2.52 ignores it"},
		"env token, no version":   {ray("tenant-a", "reg.example.com/train:v1", "", envOn), "medium", "Ray before 2.52 ignores it"},
		"env from a reference":    {ray("tenant-a", ray261, "", "{name: RAY_AUTH_MODE, valueFrom: {configMapKeyRef: {name: c, key: k}}}"), "medium", "does not read"},
		"mode missing is not on":  {ray("tenant-a", ray252, "  authOptions: {}\n", ""), "high", "leaves it off"},
	}
	for name, c := range cases {
		got := run(t, "GPW-053", c.manifest, rules.Options{})
		if len(got) != 1 || got[0].Severity != c.severity || got[0].AffectedNamespace != "tenant-a" || !strings.Contains(got[0].Message, c.say) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestRayAuthExposedHeadRaisesSeverity(t *testing.T) {
	for name, head := range map[string]string{
		"serviceType NodePort":     "serviceType: NodePort",
		"serviceType LoadBalancer": "serviceType: LoadBalancer",
		"headService spec":         "headService: {spec: {type: LoadBalancer}}",
	} {
		for image, sev := range map[string]string{ray252: "critical", ray261: "high"} {
			m := strings.Replace(ray("tenant-a", image, "", ""), "  headGroupSpec:\n", "  headGroupSpec:\n    "+head+"\n", 1)
			got := run(t, "GPW-053", m, rules.Options{})
			if len(got) != 1 || got[0].Severity != sev || !strings.Contains(got[0].Message, "head Service") {
				t.Errorf("%s %s: %+v", name, image, got)
			}
		}
	}
}

func TestRayAuthClean(t *testing.T) {
	cases := map[string]string{
		"authOptions token":   ray("tenant-a", ray252, authOn, ""),
		"env token":           ray("tenant-a", ray252, "", envOn),
		"token, own image":    ray("tenant-a", "reg.example.com/train:v1", authOn+"  rayVersion: '2.52.0'\n", ""),
		"env token beats off": ray("tenant-a", ray261, authOff, envOn),
		"platform namespace":  ray("kube-system", ray252, "", envOff),
		"no namespace":        ray("''", ray252, "", envOff),
		"another ray.io":      strings.Replace(ray("tenant-a", ray252, "", envOff), "ray.io/v1", "example.com/v1", 1),
	}
	for name, m := range cases {
		if got := run(t, "GPW-053", m, rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	declared := rules.Options{PlatformNamespaces: []string{"tenant-a"}}
	if got := run(t, "GPW-053", ray("tenant-a", ray252, "", envOff), declared); len(got) != 0 {
		t.Errorf("declared platform namespace: %+v", got)
	}
}

// Tenants write pod labels, so a pod can add a finding and never remove one.
func TestRayAuthPodsDoNotClear(t *testing.T) {
	for _, env := range []string{"", envOn} {
		if got := run(t, "GPW-053", ray("tenant-a", ray261, "", "")+rayPod(env), rules.Options{}); len(got) != 1 || got[0].Severity != "medium" {
			t.Errorf("env %q: %+v", env, got)
		}
	}
	// An explicit setting on the RayCluster clears it.
	if got := run(t, "GPW-053", ray("tenant-a", ray261, authOn, "")+rayPod(envOn), rules.Options{}); len(got) != 0 {
		t.Errorf("authOptions token: %+v", got)
	}
}

func TestRayAuthNotCollected(t *testing.T) {
	wantNotCollected(t, "GPW-053", ray("tenant-a", ray252, "", envOff), "RayCluster")
}

func TestRayAuthMalformed(t *testing.T) {
	head := "apiVersion: ray.io/v1\nkind: RayCluster\nmetadata: {name: rc, namespace: tenant-a}\n"
	for name, spec := range map[string]string{
		"spec a string":        "spec: nonsense\n",
		"no spec":              "",
		"authOptions a string": "spec: {authOptions: token}\n",
		"mode a number":        "spec: {authOptions: {mode: 7}}\n",
		"groups a string":      "spec: {workerGroupSpecs: x, headGroupSpec: {template: {spec: {containers: y}}}}\n",
		"env entries broken":   "spec: {headGroupSpec: {template: {spec: {containers: [{image: 5, env: [1, {name: RAY_AUTH_MODE, value: 3}]}]}}}}\n",
	} {
		// Unreadable settings never pass as authenticated.
		if got := run(t, "GPW-053", head+spec, rules.Options{}); len(got) != 1 || got[0].Severity != "medium" {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// ---- GPW-054 and GPW-055 ----

// draGrant binds appSA cluster wide to one DRA rule and returns what GPW-054
// says on a cluster of the given version.
func draGrant(t *testing.T, version, rule, kind, ns, subject string) []rules.Finding {
	t.Helper()
	return run(t, "GPW-054", crole("r", rule)+bind(kind, ns, "r", subject), rules.Options{ServerVersion: version})
}

func crole(name, rule string) string {
	return "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: " + name + "}\nrules: [" + rule + "]\n---\n"
}

func bind(kind, ns, role, subject string) string {
	meta := "{name: b}"
	if ns != "" {
		meta = "{name: b, namespace: " + ns + "}"
	}
	return "apiVersion: rbac.authorization.k8s.io/v1\nkind: " + kind + "\nmetadata: " + meta +
		"\nroleRef: {kind: ClusterRole, name: " + role + "}\nsubjects: [" + subject + "]\n---\n"
}

const (
	appSA    = "{kind: ServiceAccount, name: app, namespace: tenant-a}"
	allUsers = "{kind: Group, name: 'system:authenticated'}"
	driverSA = "{kind: ServiceAccount, name: drv, namespace: kube-system}"
)

func draRule(resources, verbs, extra string) string {
	return "{apiGroups: [resource.k8s.io], resources: [" + resources + "], verbs: [" + verbs + "]" + extra + "}"
}

func TestDRAWriteFires(t *testing.T) {
	cases := map[string]struct{ rule, kind, ns, say string }{
		"driver without names":    {draRule("resourceclaims/driver", "'associated-node:patch'", ""), "ClusterRoleBinding", "", "every DRA driver"},
		"driver plain patch":      {draRule("resourceclaims/driver", "patch", ""), "ClusterRoleBinding", "", "every DRA driver"},
		"any driver subresource":  {draRule("'*/driver'", "patch", ""), "ClusterRoleBinding", "", "every DRA driver"},
		"any, associated node":    {draRule("'*/driver'", "'associated-node:patch'", ""), "ClusterRoleBinding", "", "every DRA driver"},
		"any, arbitrary node":     {draRule("'*/driver'", "'arbitrary-node:patch'", ", resourceNames: [gpu.nvidia.com]"), "ClusterRoleBinding", "", "from any node"},
		"arbitrary node":          {draRule("resourceclaims/driver", "'arbitrary-node:update'", ", resourceNames: [gpu.nvidia.com]"), "ClusterRoleBinding", "", "from any node"},
		"driver in own namespace": {draRule("resourceclaims/driver", "'associated-node:update'", ""), "RoleBinding", "tenant-a", "in namespace tenant-a"},
		"slices":                  {draRule("resourceslices", "create", ""), "ClusterRoleBinding", "", "ResourceSlices"},
		"slices by name":          {draRule("resourceslices", "patch", ", resourceNames: [s1]"), "ClusterRoleBinding", "", "ResourceSlices"},
		"named device class":      {draRule("deviceclasses", "update", ", resourceNames: [gpu.nvidia.com]"), "ClusterRoleBinding", "", "DeviceClasses"},
		"slices next to classes":  {draRule("deviceclasses, resourceslices", "delete", ""), "ClusterRoleBinding", "", "ResourceSlices"},
	}
	for name, c := range cases {
		m := crole("r", c.rule) + bind(c.kind, c.ns, "r", appSA)
		got := run(t, "GPW-054", m, rules.Options{})
		if len(got) != 1 || got[0].Severity != "high" || got[0].AffectedNamespace != "tenant-a" || !strings.Contains(got[0].Message, c.say) {
			t.Errorf("%s: %+v", name, got)
		}
		if strings.Contains(name, "classes") && len(got) == 1 && strings.Contains(got[0].Message, "DeviceClasses") {
			t.Errorf("%s: repeats GPW-042: %s", name, got[0].Message)
		}
	}
	got := run(t, "GPW-054", crole("r", draRule("resourceslices", "update", ""))+bind("ClusterRoleBinding", "", "r", allUsers), rules.Options{})
	if len(got) != 1 || got[0].AffectedNamespace != "" {
		t.Errorf("broad group: %+v", got)
	}
}

func TestDRAWriteClean(t *testing.T) {
	crb := func(rule, subject string) string {
		return crole("r", rule) + bind("ClusterRoleBinding", "", "r", subject)
	}
	cases := map[string]string{
		"scoped driver":       crb(draRule("resourceclaims/driver", "'associated-node:patch', 'associated-node:update'", ", resourceNames: [dra.example.com]"), appSA),
		"read only":           crb(draRule("resourceslices, deviceclasses", "get, list, watch", ""), appSA),
		"status only":         crb(draRule("resourceclaims/status", "patch", ""), appSA),
		"any status":          crb(draRule("'*/status'", "patch", ""), appSA),
		"platform driver":     crb(draRule("resourceslices", "create", ""), driverSA),
		"other API group":     crb("{apiGroups: [example.com], resources: [resourceslices], verbs: [create]}", appSA),
		"role not bound":      crole("r", draRule("resourceslices", "create", "")),
		"slices in a binding": crole("r", draRule("resourceslices", "create", "")) + bind("RoleBinding", "tenant-a", "r", appSA),
		"cluster-admin":       bind("ClusterRoleBinding", "", "cluster-admin", appSA),
		"role unreadable":     bind("ClusterRoleBinding", "", "gone", appSA),
	}
	for name, m := range cases {
		if got := run(t, "GPW-054", m, rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// Kubernetes 1.36 split the writes on claim status. What a grant is worth
// follows the version of the API server.
func TestDRAStatusByVersion(t *testing.T) {
	const (
		split, old, unknown = "v1.36.0", "v1.35.4+k3s1", ""
		crb, rb             = "ClusterRoleBinding", "RoleBinding"
	)
	binding := draRule("resourceclaims/binding", "patch", "")
	status := draRule("resourceclaims/status", "update", "")
	named := ", resourceNames: [gpu.nvidia.com]"
	node := draRule("resourceclaims/driver", "'associated-node:patch'", named)
	cases := map[string]struct{ version, rule, kind, ns, subject, say string }{
		"binding":                  {split, binding, crb, "", appSA, "allocation"},
		"binding, version unread":  {unknown, binding, crb, "", appSA, "allocation"},
		"binding before the split": {old, binding, crb, "", appSA, ""},
		"binding in a RoleBinding": {split, binding, rb, "tenant-a", appSA, ""},
		"binding by name":          {split, draRule("resourceclaims/binding", "patch", ", resourceNames: [c]"), crb, "", appSA, ""},
		// The API server asks about binding with an empty name.
		"binding by the empty name": {split, draRule("resourceclaims/binding", "patch", ", resourceNames: ['']"), crb, "", appSA, "allocation"},
		"binding read":              {split, draRule("resourceclaims/binding", "get", ""), crb, "", appSA, ""},
		"binding create":            {split, draRule("resourceclaims/binding", "create", ""), crb, "", appSA, ""},
		"any binding subresource":   {split, draRule("'*/binding'", "update", ""), crb, "", appSA, "allocation"},
		"status before the split":   {old, status, crb, "", appSA, "older than 1.36"},
		"status at home, old":       {old, status, rb, "tenant-a", appSA, "older than 1.36"},
		"status by name, old":       {old, draRule("resourceclaims/status", "patch", ", resourceNames: [c]"), rb, "tenant-a", appSA, "resourceNames c"},
		"status after the split":    {split, status, crb, "", appSA, ""},
		"status, version unread":    {unknown, status, crb, "", appSA, ""},
		"status, odd version":       {"banana", status, crb, "", appSA, ""},
		"plain driver patch, split": {split, draRule("resourceclaims/driver", "patch", ""), crb, "", appSA, ""},
		"plain driver patch, old":   {old, draRule("resourceclaims/driver", "patch", ""), crb, "", appSA, ""},
		"driver verbs, old":         {old, draRule("resourceclaims/driver", "'arbitrary-node:patch'", ""), crb, "", appSA, ""},
		"driver wildcard verb":      {split, draRule("resourceclaims/driver", "'*'", named), rb, "tenant-a", appSA, "from any node"},
		"arbitrary node, split":     {split, draRule("resourceclaims/driver", "'arbitrary-node:patch'", named), crb, "", appSA, "from any node"},
		"node driver account":       {split, node, crb, "", appSA, ""},
		"node verbs for everyone":   {split, node, crb, "", allUsers, "associated-node"},
		"node verbs for a group":    {unknown, node, crb, "", "{kind: Group, name: 'system:serviceaccounts:tenant-a'}", "associated-node"},
		"node verbs, old":           {old, node, crb, "", allUsers, ""},
		"status, platform account":  {old, status, crb, "", driverSA, ""},
	}
	for name, c := range cases {
		got := draGrant(t, c.version, c.rule, c.kind, c.ns, c.subject)
		switch {
		case c.say == "" && len(got) != 0:
			t.Errorf("%s: %+v", name, got)
		case c.say != "" && (len(got) != 1 || !strings.Contains(got[0].Message, c.say)):
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// The fingerprints that 0.2.0 gave these grants, on every version that still
// has something to report. Accepted findings must not come back.
func TestDRAWriteKeepsFingerprints(t *testing.T) {
	const crb, rb = "ClusterRoleBinding", "RoleBinding"
	named := ", resourceNames: [gpu.nvidia.com]"
	plain := draRule("resourceclaims/driver", "patch", "")
	slices := draRule("resourceslices", "create", "")
	// Versions on which the grant gives nothing are not listed.
	all, newer := []string{"", "v1.35.0", "v1.36.0"}, []string{"", "v1.36.0"}
	cases := map[string]struct {
		rule, kind, ns, want string
		versions, quiet      []string
	}{
		"plain":            {plain, crb, "", "v1:d77cf5acafdccf3e0fc34563f146a64ae6ea852b338c8b05ec844d5755565284", []string{""}, []string{"v1.35.0", "v1.36.0"}},
		"plain and slices": {plain + ", " + slices, crb, "", "v1:0c4042e6fecbee4a9b799569baf508e5aa5cbf55d28617d8335c40f109845d0c", all, nil},
		"associated and slices": {draRule("resourceclaims/driver", "'associated-node:patch'", "") + ", " + slices, crb, "",
			"v1:0c4042e6fecbee4a9b799569baf508e5aa5cbf55d28617d8335c40f109845d0c", all, nil},
		"arbitrary": {draRule("resourceclaims/driver", "'arbitrary-node:patch'", ""), crb, "",
			"v1:82c3b2bf4b8678ac29904fb2447510766694a6600219ff4bc0a3edc88c28aa5d", newer, []string{"v1.35.0"}},
		"plain and arbitrary": {plain + ", " + draRule("resourceclaims/driver", "'arbitrary-node:patch'", named), crb, "",
			"v1:02f05b847cd7b4e78e378c3a382eaf04aceec8aafabebf3ca0742dc22d2b3694", newer, []string{"v1.35.0"}},
		"own namespace": {draRule("resourceclaims/driver", "'*'", ""), rb, "tenant-a",
			"v1:53443c05d9c5e89a46b3bb10cd85aa95e82e8d98dee9bf582212843a8195fd10", newer, []string{"v1.35.0"}},
	}
	for name, c := range cases {
		for _, version := range c.versions {
			got := draGrant(t, version, c.rule, c.kind, c.ns, appSA)
			if len(got) != 1 || report.Fingerprint(got[0]) != c.want {
				t.Errorf("%s on %q: %+v", name, version, got)
			}
		}
		for _, version := range c.quiet {
			if got := draGrant(t, version, c.rule, c.kind, c.ns, appSA); len(got) != 0 {
				t.Errorf("%s on %q: %+v", name, version, got)
			}
		}
	}
}

func apiServerPod(flags string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: kube-apiserver-a, namespace: kube-system, labels: {component: kube-apiserver}}\nspec: {containers: [{name: kube-apiserver, command: [kube-apiserver" + flags + "]}]}\n---\n"
}

// With the feature gate off, resourceclaims/status is enough again. The flag
// of kube-apiserver says so.
func TestDRAStatusFeatureGate(t *testing.T) {
	const gate = "DRAResourceClaimGranularStatusAuthorization"
	grant := crole("r", draRule("resourceclaims/status", "patch", "")) + bind("ClusterRoleBinding", "", "r", appSA)
	cases := map[string]struct {
		version, pods   string
		findings, notes int
	}{
		"off":                 {"v1.36.0", apiServerPod(", '--feature-gates=A=true," + gate + "=false'"), 1, 0},
		"off, two words":      {"v1.36.0", apiServerPod(", --feature-gates, " + gate + "=false"), 1, 0},
		"all beta off":        {"v1.36.0", apiServerPod(", '--feature-gates=AllBeta=false'"), 1, 0},
		"all beta off, on":    {"v1.36.0", apiServerPod(", '--feature-gates=AllBeta=false," + gate + "=true'"), 0, 0},
		"off, then on":        {"v1.36.0", apiServerPod(", '--feature-gates=" + gate + "=false', '--feature-gates=" + gate + "=true'"), 0, 0},
		"default":             {"v1.36.0", apiServerPod(""), 0, 0},
		"no pod to read":      {"v1.36.0", "", 0, 1},
		"off, version unread": {"", apiServerPod(", '--feature-gates=" + gate + "=false'"), 1, 0},
		"before 1.36":         {"v1.35.0", "", 1, 0},
	}
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range cases {
		opts := rules.Options{ServerVersion: c.version}
		got := run(t, "GPW-054", c.pods+grant, opts)
		res, err := collect.Decode([]byte(c.pods + grant))
		if err != nil {
			t.Fatal(err)
		}
		notes := 0
		for _, s := range rules.VersionNotes(rs, res, opts) {
			if s.RuleID == "GPW-054" {
				notes++
			}
		}
		if len(got) != c.findings || notes != c.notes {
			t.Errorf("%s: %d notes, %+v", name, notes, got)
		}
	}
}

// The new grants are findings of their own: what was reported before keeps its
// message, and so its fingerprint.
func TestDRAStatusKeepsOldMessages(t *testing.T) {
	slices := draRule("resourceslices", "create", "")
	before := draGrant(t, "", slices, "ClusterRoleBinding", "", appSA)
	after := draGrant(t, "v1.36.0", slices+", "+draRule("resourceclaims/binding", "patch", ""), "ClusterRoleBinding", "", appSA)
	if len(before) != 1 || len(after) != 2 || (after[0].Message != before[0].Message && after[1].Message != before[0].Message) {
		t.Errorf("before %+v\nafter %+v", before, after)
	}
}

// A status grant that cannot be judged is said, not passed over.
func TestDRAStatusNotJudgedIsSaid(t *testing.T) {
	m := crole("r", draRule("resourceclaims/status", "patch", "")) + bind("ClusterRoleBinding", "", "r", appSA)
	for version, want := range map[string]int{"": 1, "v1.36.0": 1, "v1.34.0": 0} {
		rs, err := rules.Default()
		if err != nil {
			t.Fatal(err)
		}
		res, err := collect.Decode([]byte(m))
		if err != nil {
			t.Fatal(err)
		}
		notes := rules.VersionNotes(rs, res, rules.Options{ServerVersion: version})
		n := 0
		for _, s := range notes {
			if s.RuleID == "GPW-054" && s.Partial {
				n++
			}
		}
		if n != want {
			t.Errorf("version %q: %+v", version, notes)
		}
	}
}

// What GPW-042 reports, GPW-054 does not say again.
func TestDRAWriteDoesNotRepeatGPW042(t *testing.T) {
	for name, rule := range map[string]string{
		"device classes":       draRule("deviceclasses", "create", ""),
		"wildcard resource":    draRule("'*'", "create", ""),
		"all verbs on slices":  draRule("resourceslices", "'*'", ""),
		"all verbs on drivers": draRule("resourceclaims/driver", "'*'", ""),
	} {
		m := crole("r", rule) + bind("ClusterRoleBinding", "", "r", appSA)
		if got := run(t, "GPW-042", m, rules.Options{}); len(got) != 1 {
			t.Errorf("%s: GPW-042 %+v", name, got)
		}
		if got := run(t, "GPW-054", m, rules.Options{}); len(got) != 0 {
			t.Errorf("%s: GPW-054 %+v", name, got)
		}
	}
}

func TestDRAWriteNotCollectedAndMalformed(t *testing.T) {
	m := crole("r", draRule("resourceslices", "create", "")) + bind("ClusterRoleBinding", "", "r", appSA)
	for _, k := range []string{"ClusterRoleBinding", "ClusterRole", "RoleBinding", "Role"} {
		wantNotCollected(t, "GPW-054", m, k)
	}
	for name, doc := range map[string]string{
		"rules a string":    "kind: ClusterRole\nmetadata: {name: r}\nrules: x\n---\n",
		"verbs a string":    crole("r", "{apiGroups: [resource.k8s.io], resources: [resourceslices], verbs: create}"),
		"resources numbers": crole("r", "{apiGroups: [resource.k8s.io], resources: [1], verbs: [create]}"),
	} {
		m := doc + bind("ClusterRoleBinding", "", "r", appSA) + "kind: ClusterRoleBinding\nmetadata: {name: c}\nsubjects: x\nroleRef: y\n"
		if got := run(t, "GPW-054", m, rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

const rayJobs = "{apiGroups: [ray.io], resources: [rayjobs, rayclusters], verbs: [get, create]}"

func TestBatchRoleForEveryoneFires(t *testing.T) {
	for name, c := range map[string]struct{ rule, say string }{
		"ray":            {rayJobs, "rayjobs"},
		"kubeflow":       {"{apiGroups: [kubeflow.org], resources: [pytorchjobs], verbs: [create]}", "pytorchjobs"},
		"kueue":          {"{apiGroups: [kueue.x-k8s.io], resources: [workloads], verbs: [patch]}", "workloads"},
		"volcano":        {"{apiGroups: [batch.volcano.sh], resources: [jobs], verbs: [delete]}", "jobs.batch.volcano.sh"},
		"any API group":  {"{apiGroups: ['*'], resources: [trainjobs], verbs: [create]}", "trainjobs"},
		"named resource": {"{apiGroups: [jobset.x-k8s.io], resources: [jobsets], verbs: [update], resourceNames: [a]}", "resourceNames a"},
	} {
		m := crole("batch-user", c.rule) + bind("ClusterRoleBinding", "", "batch-user", allUsers)
		got := run(t, "GPW-055", m, rules.Options{})
		if len(got) != 1 || got[0].Severity != "high" || !strings.Contains(got[0].Message, c.say) || !strings.Contains(got[0].Message, "system:authenticated") {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestBatchRoleClean(t *testing.T) {
	crb := func(rule, subject string) string {
		return crole("r", rule) + bind("ClusterRoleBinding", "", "r", subject)
	}
	cases := map[string]string{
		"named group":       crb(rayJobs, "{kind: Group, name: team-a}"),
		"one tenant SA":     crb(rayJobs, appSA),
		"SA group of a ns":  crb(rayJobs, "{kind: Group, name: 'system:serviceaccounts:tenant-a'}"),
		"read only":         crb("{apiGroups: [ray.io], resources: [rayjobs], verbs: [get, list, watch]}", allUsers),
		"status only":       crb("{apiGroups: [ray.io], resources: [rayjobs/status], verbs: [patch]}", allUsers),
		"create by name":    crb("{apiGroups: [ray.io], resources: [rayjobs], verbs: [create], resourceNames: [a]}", allUsers),
		"unrelated API":     crb("{apiGroups: [example.com], resources: [rayjobs], verbs: [create]}", allUsers),
		"role binding only": crole("r", rayJobs) + bind("RoleBinding", "tenant-a", "r", allUsers),
		"role unreadable":   bind("ClusterRoleBinding", "", "gone", allUsers),
		"GPW-021 subject":   bind("ClusterRoleBinding", "", "edit", allUsers) + crole("edit", rayJobs),
	}
	for name, m := range cases {
		if got := run(t, "GPW-055", m, rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// The Kueue batch user role also writes batch/jobs, which is a GPW-042 power.
// One finding, from GPW-042.
func TestBatchRoleDoesNotRepeatGPW042(t *testing.T) {
	m := crole("kueue-batch-user-role", rayJobs+", {apiGroups: [batch], resources: [jobs], verbs: [create]}") +
		bind("ClusterRoleBinding", "", "kueue-batch-user-role", allUsers)
	if got := run(t, "GPW-042", m, rules.Options{}); len(got) != 1 {
		t.Errorf("GPW-042: %+v", got)
	}
	if got := run(t, "GPW-055", m, rules.Options{}); len(got) != 0 {
		t.Errorf("GPW-055: %+v", got)
	}
}

func TestBatchRoleNotCollectedAndMalformed(t *testing.T) {
	m := crole("r", rayJobs) + bind("ClusterRoleBinding", "", "r", allUsers)
	for _, k := range []string{"ClusterRoleBinding", "ClusterRole"} {
		wantNotCollected(t, "GPW-055", m, k)
	}
	for name, doc := range map[string]string{
		"rules a string":   "kind: ClusterRole\nmetadata: {name: r}\nrules: x\n---\n" + bind("ClusterRoleBinding", "", "r", allUsers),
		"subjects strings": crole("r", rayJobs) + "kind: ClusterRoleBinding\nmetadata: {name: c}\nroleRef: {kind: ClusterRole, name: r}\nsubjects: [a, b]\n",
		"roleRef a string": crole("r", rayJobs) + "kind: ClusterRoleBinding\nmetadata: {name: c}\nroleRef: r\nsubjects: [" + allUsers + "]\n",
	} {
		if got := run(t, "GPW-055", doc, rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// ---- GPW-057 ----

func migNode(labels, allocatable string) string {
	return "apiVersion: v1\nkind: Node\nmetadata: {name: n1, labels: {" + labels + "}}\nstatus: {allocatable: {" + allocatable + "}}\n---\n"
}

func migPod(ns, container, volumes string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: " + ns + "}\nspec: {nodeName: n1, containers: [{name: c" + container + "}], volumes: [" + volumes + "]}\n"
}

const (
	privileged = ", securityContext: {privileged: true}"
	sysAdmin   = ", securityContext: {capabilities: {add: [CAP_SYS_ADMIN]}}"
	migEnv     = ", env: [{name: NVIDIA_MIG_CONFIG_DEVICES, value: all}]"
	procVol    = "{name: v, hostPath: {path: /proc}}"
)

var migOn = migNode("nvidia.com/mig.config: all-1g.5gb", "")

func TestMIGCapabilityFires(t *testing.T) {
	cases := map[string]struct{ manifest, say string }{
		"privileged":           {migOn + migPod("tenant-a", privileged, ""), "privileged"},
		"MIG allocatable":      {migNode("", `nvidia.com/mig-1g.5gb: "7"`) + migPod("tenant-a", privileged, ""), "privileged"},
		"MIG product label":    {migNode("nvidia.com/gpu.product: A100-SXM4-40GB-MIG-1g.5gb", "") + migPod("tenant-a", privileged, ""), "privileged"},
		"proc":                 {migOn + migPod("tenant-a", "", procVol), "/proc"},
		"proc driver":          {migOn + migPod("tenant-a", "", "{name: v, hostPath: {path: /proc/driver/}}"), "/proc/driver"},
		"host root by proc":    {migOn + migPod("tenant-a", "", "{name: v, hostPath: {path: /proc/1/root}}"), "/proc/1/root"},
		"process directory":    {migOn + migPod("tenant-a", "", "{name: v, hostPath: {path: /proc/1}}"), "/proc/1"},
		"process cwd":          {migOn + migPod("tenant-a", "", "{name: v, hostPath: {path: /proc/1/cwd}}"), "/proc/1/cwd"},
		"threads":              {migOn + migPod("tenant-a", "", "{name: v, hostPath: {path: /proc/1/task}}"), "/proc/1/task"},
		"root by thread":       {migOn + migPod("tenant-a", "", "{name: v, hostPath: {path: /proc/1/task/1/root/proc}}"), "/proc/1/task/1/root"},
		"config env":           {migOn + migPod("tenant-a", sysAdmin+migEnv, ""), "NVIDIA_MIG_CONFIG_DEVICES"},
		"request without Node": {migPod("tenant-a", privileged+", resources: {limits: {nvidia.com/mig-1g.5gb: 1}}", ""), "privileged"},
	}
	for name, c := range cases {
		got := run(t, "GPW-057", c.manifest, rules.Options{})
		if len(got) != 1 || got[0].Severity != "high" || got[0].AffectedNamespace != "tenant-a" || !strings.Contains(got[0].Message, c.say) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestMIGCapabilityClean(t *testing.T) {
	cases := map[string]string{
		"plain pod":              migOn + migPod("tenant-a", "", ""),
		"no MIG":                 migNode("nvidia.com/mig.config: all-disabled", `nvidia.com/gpu: "8"`) + migPod("tenant-a", privileged, procVol),
		"SYS_ADMIN is GPW-005's": migOn + migPod("tenant-a", sysAdmin, ""),
		"caps path is GPW-008's": migOn + migPod("tenant-a", "", "{name: v, hostPath: {path: /dev/nvidia-caps}}, {name: w, hostPath: {path: /proc/driver/nvidia/capabilities}}"),
		"env without SYS_ADMIN":  migOn + migPod("tenant-a", migEnv, ""),
		"other proc file":        migOn + migPod("tenant-a", "", "{name: v, hostPath: {path: /proc/meminfo}}"),
		"process file":           migOn + migPod("tenant-a", "", "{name: v, hostPath: {path: /proc/1/status}}"),
		"platform namespace":     migOn + migPod("kube-system", privileged, procVol),
	}
	for name, m := range cases {
		if got := run(t, "GPW-057", m, rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// Without nodes the rule still judges pods that ask for a MIG device, and the
// scan is marked incomplete.
func TestMIGCapabilityNodesNotCollected(t *testing.T) {
	s := skipFor(t, "GPW-057", "Node")
	if s == nil || s.Reason != rules.SkipNotCollected || !s.Partial {
		t.Fatalf("skip = %+v", s)
	}
	opts := rules.Options{NotCollected: map[string]bool{"Node": true}}
	if got := run(t, "GPW-057", migPod("tenant-a", privileged, ""), opts); len(got) != 0 {
		t.Errorf("unknown node: %+v", got)
	}
	if got := run(t, "GPW-057", migPod("tenant-a", privileged+", resources: {requests: {nvidia.com/mig-1g.5gb: 1}}", ""), opts); len(got) != 1 {
		t.Errorf("MIG request: %+v", got)
	}
}

func TestMIGCapabilityMalformed(t *testing.T) {
	for name, m := range map[string]string{
		"node labels a string": "kind: Node\nmetadata: {name: n1, labels: x}\nstatus: y\n---\n" + migPod("tenant-a", privileged, procVol),
		"volumes a string":     migOn + "kind: Pod\nmetadata: {name: p, namespace: tenant-a}\nspec: {nodeName: n1, volumes: x, containers: [{name: c, env: y, securityContext: z}]}\n",
		"allocatable odd":      migNode("", "nvidia.com/mig-1g.5gb: [a]") + migPod("tenant-a", "", ""),
	} {
		if got := run(t, "GPW-057", m, rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
