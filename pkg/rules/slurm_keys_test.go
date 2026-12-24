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

const keysCluster = `
apiVersion: v1
kind: Namespace
metadata: {name: slurm}
---
apiVersion: v1
kind: Namespace
metadata: {name: team}
---
apiVersion: slinky.slurm.net/v1beta1
kind: Controller
metadata: {name: c1, namespace: slurm}
spec:
  slurmKeyRef: {name: c1-slurm-key, key: slurm.key}
  jwtKeyRef: {name: c1-jwt-key, key: jwt.key}
  accountingRef: {name: a1}
---
apiVersion: slinky.slurm.net/v1beta1
kind: Accounting
metadata: {name: a1, namespace: slurm}
spec:
  slurmKeyRef: {name: c1-slurm-key, key: slurm.key}
  jwtKeyRef: {name: c1-jwt-key, key: jwt.key}
---
apiVersion: slinky.slurm.net/v1beta1
kind: RestApi
metadata: {name: r1, namespace: slurm}
spec:
  controllerRef: {name: c1}
`

// closedPolicy lets only the pods of the namespace in.
const closedPolicy = `
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: same-namespace, namespace: slurm}
spec:
  podSelector: {}
  ingress:
    - from: [{podSelector: {}}]
`

func keyRole(kind, name, rule string) string {
	ns := ""
	if kind == "Role" {
		ns = ", namespace: slurm"
	}
	return "\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: " + kind + "\nmetadata: {name: " + name + ns + "}\nrules:\n  - " + rule + "\n"
}

func keyBinding(kind, name, roleKind, roleName, subject string) string {
	ns := ""
	if kind == "RoleBinding" {
		ns = ", namespace: slurm"
	}
	return "\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: " + kind + "\nmetadata: {name: " + name + ns + "}\n" +
		"roleRef: {apiGroup: rbac.authorization.k8s.io, kind: " + roleKind + ", name: " + roleName + "}\nsubjects:\n  - " + subject + "\n"
}

const teamSA = "{kind: ServiceAccount, name: ci, namespace: team}"

func keysScan(t *testing.T, manifest string, edit func(*rules.Options)) rules.Outcome {
	t.Helper()
	res, err := collect.Decode([]byte(manifest))
	if err != nil {
		t.Fatal(err)
	}
	o := rules.Options{FromCluster: true, Platform: rules.PlatformKubernetes, SlurmNamespaces: []string{"slurm"}}
	if edit != nil {
		edit(&o)
	}
	return clusterScan(t, res, o)
}

func messages(out rules.Outcome, id string) string {
	var l []string
	for _, f := range out.Findings {
		if f.RuleID == id {
			l = append(l, f.Severity+" "+f.AffectedNamespace+": "+f.Message)
		}
	}
	slices.Sort(l)
	return strings.Join(l, "\n")
}

func wantText(t *testing.T, got string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("no %q in %q", w, got)
		}
	}
}

func TestSlurmKeysClosedSetupIsQuiet(t *testing.T) {
	admin := keyRole("Role", "admin-like", `{apiGroups: [""], resources: [secrets, pods, pods/exec], verbs: ["*"]}`)
	manifest := keysCluster + closedPolicy + admin +
		// The accounts of Slurm itself, and a person named cluster wide.
		keyBinding("RoleBinding", "own", "Role", "admin-like", "{kind: ServiceAccount, name: slurm}") +
		keyBinding("RoleBinding", "own-group", "Role", "admin-like", "{kind: Group, name: 'system:serviceaccounts:slurm'}") +
		keyBinding("ClusterRoleBinding", "ops", "ClusterRole", "cluster-admin", "{kind: User, name: ops}") +
		keyRole("Role", "other-secret", `{apiGroups: [""], resources: [secrets], resourceNames: [something-else], verbs: [get]}`) +
		keyBinding("RoleBinding", "other", "Role", "other-secret", teamSA) +
		keyRole("Role", "harmless", `{apiGroups: [""], resources: [pods, configmaps], verbs: [get, list, delete]}`) +
		keyBinding("RoleBinding", "harmless", "Role", "harmless", teamSA)
	out := keysScan(t, manifest, nil)
	for _, id := range []string{"GPW-078", "GPW-079", "GPW-080"} {
		if got := messages(out, id); got != "" {
			t.Errorf("%s: %s", id, got)
		}
		if got := notJudged(out, id); got != "" {
			t.Errorf("%s not judged: %s", id, got)
		}
	}
}

func TestSlurmKeyReaders(t *testing.T) {
	manifest := keysCluster + closedPolicy +
		keyRole("Role", "one-key", `{apiGroups: [""], resources: [secrets], resourceNames: [c1-jwt-key], verbs: [get]}`) +
		keyBinding("RoleBinding", "from-team", "Role", "one-key", teamSA) +
		keyBinding("RoleBinding", "person", "Role", "one-key", "{kind: User, name: alice}") +
		keyRole("ClusterRole", "lister", `{apiGroups: ["*"], resources: ["*"], verbs: [list]}`) +
		keyBinding("ClusterRoleBinding", "everyone", "ClusterRole", "lister", "{kind: Group, name: 'system:authenticated'}")
	// Declared namespaces are checked too.
	got := messages(keysScan(t, manifest, nil), "GPW-078")
	wantText(t, got,
		"high team: ServiceAccount team/ci can read Secret slurm/c1-jwt-key (JWT key)",
		"through ClusterRoleBinding everyone",
		"User alice can read Secret slurm/c1-jwt-key",
		"critical : Group system:authenticated can read Secret slurm/c1-jwt-key (JWT key), Secret slurm/c1-slurm-key (Slurm auth key)")
	if strings.Contains(got, "team/ci can read Secret slurm/c1-jwt-key (JWT key), Secret") {
		t.Errorf("a rule that names one secret reads the other: %s", got)
	}
}

func TestSlurmPodAccess(t *testing.T) {
	for name, c := range map[string]struct{ rule, want string }{
		"exec":        {`{apiGroups: [""], resources: [pods/exec], verbs: [create]}`, "exec into pods"},
		"subresource": {`{apiGroups: [""], resources: ["*/attach"], verbs: [get]}`, "attach to pods"},
		"debug":       {`{apiGroups: [""], resources: [pods/ephemeralcontainers], verbs: [patch]}`, "add debug containers to pods"},
		"create":      {`{apiGroups: [""], resources: [pods], verbs: [create]}`, "create pods"},
		"workload":    {`{apiGroups: [apps], resources: [statefulsets], verbs: [patch]}`, "create or change workloads"},
		"named exec":  {`{apiGroups: [""], resources: [pods/exec], resourceNames: [c1-controller-0], verbs: [create]}`, "exec into pods"},
	} {
		t.Run(name, func(t *testing.T) {
			out := keysScan(t, keysCluster+closedPolicy+keyRole("Role", "r", c.rule)+keyBinding("RoleBinding", "b", "Role", "r", teamSA), nil)
			wantText(t, messages(out, "GPW-079"), "ServiceAccount team/ci can "+c.want)
		})
	}
	for name, rule := range map[string]string{
		// RBAC cannot limit create to a name.
		"named create": `{apiGroups: [""], resources: [pods], resourceNames: [x], verbs: [create]}`,
		"other group":  `{apiGroups: [example.com], resources: [pods, pods/exec], verbs: [create]}`,
	} {
		t.Run(name, func(t *testing.T) {
			out := keysScan(t, keysCluster+closedPolicy+keyRole("Role", "r", rule)+keyBinding("RoleBinding", "b", "Role", "r", teamSA), nil)
			if got := messages(out, "GPW-079"); got != "" {
				t.Error(got)
			}
		})
	}
	out := keysScan(t, keysCluster+closedPolicy+keyRole("Role", "r", `{apiGroups: [""], resources: [pods/exec], resourceNames: [some-login-abc], verbs: [create]}`)+
		keyBinding("RoleBinding", "b", "Role", "r", teamSA), nil)
	wantText(t, notJudged(out, "GPW-079"), "some-login-abc")
}

func TestSlurmKeysUnreadRoleAndReferences(t *testing.T) {
	out := keysScan(t, keysCluster+closedPolicy+keyBinding("RoleBinding", "b", "Role", "gone", teamSA), nil)
	wantText(t, notJudged(out, "GPW-078"), "RoleBinding slurm/b")
	wantText(t, notJudged(out, "GPW-079"), "RoleBinding slurm/b")

	// cluster-admin needs no role in the input.
	out = keysScan(t, keysCluster+closedPolicy+keyBinding("RoleBinding", "b", "ClusterRole", "cluster-admin", teamSA), nil)
	wantText(t, messages(out, "GPW-078"), "team/ci")
	wantText(t, messages(out, "GPW-079"), "team/ci")

	manifest := strings.Replace(keysCluster, "  slurmKeyRef: {name: c1-slurm-key, key: slurm.key}\n  jwtKeyRef: {name: c1-jwt-key, key: jwt.key}\n  accountingRef: {name: a1}",
		"  accountingRef: {name: missing}", 1)
	out = keysScan(t, manifest+closedPolicy, nil)
	wantText(t, notJudged(out, "GPW-078"), "names no Secret", "Accounting missing")
	wantText(t, notJudged(out, "GPW-080"), "Accounting missing")

	out = keysScan(t, keysCluster+closedPolicy, func(o *rules.Options) {
		o.NotCollected = map[string]bool{"RoleBinding": true, "NetworkPolicy": true}
	})
	for _, id := range []string{"GPW-078", "GPW-079", "GPW-080"} {
		wantText(t, notJudged(out, id), "could not read")
		if got := messages(out, id); got != "" {
			t.Errorf("%s: %s", id, got)
		}
	}
}

func TestSlurmPorts(t *testing.T) {
	got := messages(keysScan(t, keysCluster, nil), "GPW-080")
	wantText(t, got, "medium : slurmctld", "6817", "slurmdbd", "6819", "slurmrestd", "6820", "no NetworkPolicy")

	open := func(from string) string {
		return messages(keysScan(t, keysCluster+closedPolicy+`
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: open, namespace: slurm}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/name: slurmctld}}
  ingress:
    - `+from+"\n", nil), "GPW-080")
	}
	for _, from := range []string{"{from: [{namespaceSelector: {}}]}", "{ports: [{port: 6817}]}", "{ports: [{port: slurmctld}]}"} {
		got := open(from)
		wantText(t, got, "slurmctld", "NetworkPolicy open")
		if strings.Contains(got, "6819") || strings.Contains(got, "6820") {
			t.Errorf("%s opens only slurmctld: %s", from, got)
		}
	}
	// A named namespace, such as that of the operator, is not everyone.
	if got := open("{from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: slinky}}}]}"); got != "" {
		t.Error(got)
	}
}

func TestSoperatorKeys(t *testing.T) {
	manifest := `
apiVersion: v1
kind: Namespace
metadata: {name: slurm}
---
apiVersion: slurm.nebius.ai/v1
kind: SlurmCluster
metadata: {name: sc, namespace: slurm}
spec:
  slurmNodes:
    accounting: {enabled: true}
    rest: {enabled: false}
` + keyRole("Role", "k", `{apiGroups: [""], resources: [secrets], resourceNames: [sc-munge, sc-rest-jwt-key], verbs: [get]}`) +
		keyBinding("RoleBinding", "b", "Role", "k", teamSA)
	out := keysScan(t, manifest, nil)
	wantText(t, messages(out, "GPW-078"), "Secret slurm/sc-munge (Slurm auth key)", "Secret slurm/sc-rest-jwt-key (JWT key)")
	got := messages(out, "GPW-080")
	wantText(t, got, "slurmctld", "slurmdbd")
	if strings.Contains(got, "slurmrestd") {
		t.Errorf("slurmrestd is off: %s", got)
	}
}

// Values of the wrong type leave a note or nothing, never a panic or a clean
// answer about the keys.
func TestSlurmKeysHostileInput(t *testing.T) {
	manifest := strings.ReplaceAll(keysCluster, "{name: c1-slurm-key, key: slurm.key}", "3") +
		closedPolicy + keyRole("Role", "junk", `{apiGroups: 1, resources: {a: b}, verbs: [3], resourceNames: x}`) +
		keyBinding("RoleBinding", "b", "Role", "junk", teamSA) +
		"\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: junk2, namespace: slurm}\nroleRef: 4\nsubjects: nobody\n"
	out := keysScan(t, manifest, nil)
	wantText(t, notJudged(out, "GPW-078"), "names no Secret for the Slurm auth key")
	if got := messages(out, "GPW-078"); got != "" {
		t.Error(got)
	}
	empty := keysScan(t, "apiVersion: v1\nkind: Namespace\nmetadata: {name: slurm}\n", nil)
	for _, id := range []string{"GPW-078", "GPW-079", "GPW-080"} {
		if got := messages(empty, id) + notJudged(empty, id); got != "" {
			t.Errorf("no cluster: %s", got)
		}
	}
}
