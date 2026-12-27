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
		got := notJudged(out, id)
		// The person is left out on trust, and named.
		if trusted := id != "GPW-080"; trusted != strings.Contains(got, "on trust: User ops.") || (!trusted && got != "") {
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

// The manifests of test/fixtures: one cluster that is open and one that is
// closed.
func TestSlurmKeyFixtures(t *testing.T) {
	for dir, want := range map[string][]string{"bad": {"GPW-078", "GPW-079", "GPW-080"}, "good": nil} {
		res, err := collect.FromDir("../../test/fixtures/" + dir)
		if err != nil {
			t.Fatal(err)
		}
		out := clusterScan(t, res, rules.Options{})
		var got []string
		for _, f := range out.Findings {
			if f.RuleID >= "GPW-078" && f.RuleID <= "GPW-080" {
				got = append(got, f.RuleID)
			}
			if f.Namespace == "slurm-closed" || f.Kind == "Namespace" && f.Name == "slurm-closed" {
				t.Errorf("%s: finding on the closed cluster: %s %s/%s: %s", dir, f.RuleID, f.Kind, f.Name, f.Message)
			}
		}
		slices.Sort(got)
		if got = slices.Compact(got); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", dir, got, want)
		}
	}
}

// access is what GPW-079 says when a tenant account holds one rule.
func access(t *testing.T, rule, extra string) rules.Outcome {
	t.Helper()
	return keysScan(t, keysCluster+closedPolicy+extra+keyRole("Role", "r", rule)+keyBinding("RoleBinding", "b", "Role", "r", teamSA), nil)
}

func slurmPod(name, labels, spec string) string {
	return "\n---\napiVersion: v1\nkind: Pod\nmetadata: {name: " + name + ", namespace: slurm, labels: {" + labels + "}}\nspec:\n" + spec + "\n"
}

// Every pod that mounts a key holds it, not only the control pods.
func TestSlurmEveryKeyHolder(t *testing.T) {
	exec := func(name string) string {
		return `{apiGroups: [""], resources: [pods/exec], resourceNames: [` + name + `], verbs: [create]}`
	}
	nodeSet := "\n---\napiVersion: slinky.slurm.net/v1beta1\nkind: NodeSet\nmetadata: {name: w, namespace: slurm}\nspec: {controllerRef: {name: c1}}\n"
	app := "  containers: [{name: c}]"
	for name, c := range map[string]struct{ pod, extra string }{
		"a worker of a NodeSet that is not running": {"w-0", nodeSet},
		"a worker by its labels":                    {"gpu-1", slurmPod("gpu-1", "app.kubernetes.io/name: slurmd", app)},
		"slurmrestd by its labels":                  {"rest-abc", slurmPod("rest-abc", "app.kubernetes.io/name: slurmrestd", app)},
		"a mounted Secret":                          {"x", slurmPod("x", "", app+"\n  volumes: [{name: k, secret: {secretName: c1-slurm-key}}]")},
		"a projected Secret":                        {"x", slurmPod("x", "", app+"\n  volumes: [{name: k, projected: {sources: [{secret: {name: c1-jwt-key}}]}}]")},
		"a variable":                                {"x", slurmPod("x", "", "  containers: [{name: c, env: [{name: K, valueFrom: {secretKeyRef: {name: c1-jwt-key, key: k}}}]}]")},
		"all variables":                             {"x", slurmPod("x", "", "  initContainers: [{name: c, envFrom: [{secretRef: {name: c1-jwt-key}}]}]\n  containers: [{name: d}]")},
		"the second controller":                     {"c1-controller-1", ""},
	} {
		t.Run(name, func(t *testing.T) {
			extra := c.extra
			manifest := keysCluster
			if name == "the second controller" {
				manifest = strings.Replace(manifest, "  accountingRef: {name: a1}\n", "  accountingRef: {name: a1}\n  ha: {enabled: true}\n", 1)
			}
			out := keysScan(t, manifest+closedPolicy+extra+keyRole("Role", "r", exec(c.pod))+keyBinding("RoleBinding", "b", "Role", "r", teamSA), nil)
			wantText(t, messages(out, "GPW-079"), "team/ci can exec into pods")
		})
	}
	// A pod of the input that holds no key is no finding and no doubt.
	out := access(t, exec("web"), slurmPod("web", "app: web", app))
	if got := messages(out, "GPW-079") + notJudged(out, "GPW-079"); got != "" {
		t.Error(got)
	}
	// A name that no pod has is a doubt, also where other Slurm pods are known.
	out = access(t, exec("later"), slurmPod("gpu-1", "app.kubernetes.io/name: slurmd", app))
	wantText(t, notJudged(out, "GPW-079"), "later")
}

// delete answers with the Secret when the caller asks to orphan its
// dependents, and deletecollection lists what it deletes.
func TestSlurmKeysReadByDeleting(t *testing.T) {
	for _, verb := range []string{"delete", "deletecollection", "patch"} {
		out := keysScan(t, keysCluster+closedPolicy+keyRole("Role", "r", `{apiGroups: [""], resources: [secrets], verbs: [`+verb+`]}`)+
			keyBinding("RoleBinding", "b", "Role", "r", teamSA), nil)
		wantText(t, messages(out, "GPW-078"), "team/ci can read Secret slurm/c1-jwt-key")
	}
}

func TestSlurmChangesToPods(t *testing.T) {
	for _, verb := range []string{"patch", "update"} {
		out := access(t, `{apiGroups: [""], resources: [pods], verbs: [`+verb+`]}`, "")
		wantText(t, messages(out, "GPW-079"), "team/ci can change the images of pods")
	}
	// Each workload is in one API group.
	for _, rule := range []string{
		`{apiGroups: [""], resources: [deployments], verbs: [patch]}`,
		`{apiGroups: [apps], resources: [jobs, replicationcontrollers], verbs: [patch]}`,
	} {
		if got := messages(access(t, rule, ""), "GPW-079"); got != "" {
			t.Errorf("%s grants nothing: %s", rule, got)
		}
	}
	for _, rule := range []string{
		`{apiGroups: [batch], resources: [cronjobs], verbs: [create]}`,
		`{apiGroups: [""], resources: [replicationcontrollers], verbs: [update]}`,
	} {
		wantText(t, messages(access(t, rule, ""), "GPW-079"), "create or change workloads")
	}
}

// nodes/proxy reaches the kubelet, and so exec in every pod of the node. Only
// a ClusterRoleBinding grants it.
func TestSlurmNodesProxy(t *testing.T) {
	role := keyRole("ClusterRole", "n", `{apiGroups: [""], resources: [nodes/proxy], verbs: [get]}`)
	out := keysScan(t, keysCluster+closedPolicy+role+keyBinding("ClusterRoleBinding", "b", "ClusterRole", "n", teamSA), nil)
	wantText(t, messages(out, "GPW-079"), "reach the kubelet through nodes/proxy")
	wantText(t, messages(out, "GPW-042"), "nodes/proxy")
	out = keysScan(t, keysCluster+closedPolicy+role+keyBinding("RoleBinding", "b", "ClusterRole", "n", teamSA), nil)
	if got := messages(out, "GPW-079"); got != "" {
		t.Error(got)
	}
}

func TestSoperatorPortsAndWorkers(t *testing.T) {
	manifest := func(port string) string {
		return `
apiVersion: v1
kind: Namespace
metadata: {name: slurm}
---
apiVersion: slurm.nebius.ai/v1
kind: SlurmCluster
metadata: {name: sc, namespace: slurm}
spec:
  slurmNodes:
    controller: {slurmctld: {port: ` + port + `}}
    accounting: {enabled: true, slurmdbd: {port: 7001}}
    rest: {enabled: true, rest: {port: 7002}}
` + closedPolicy + `
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: open, namespace: slurm}
spec:
  podSelector: {}
  ingress: [{ports: [{port: 7000}, {port: 7001}, {port: 7002}]}]
`
	}
	got := messages(keysScan(t, manifest("7000"), nil), "GPW-080")
	wantText(t, got, "slurmctld of sc (TCP 7000)", "slurmdbd of sc (TCP 7001)", "slurmrestd of sc (TCP 7002)")
	for _, bad := range []string{`"7000"`, "0", "70000", "1.5"} {
		out := keysScan(t, manifest(bad), nil)
		wantText(t, notJudged(out, "GPW-080"), "port of slurmctld")
		if got := messages(out, "GPW-080"); strings.Contains(got, "slurmctld") {
			t.Errorf("port %s: %s", bad, got)
		}
	}
	worker := slurmPod("sc-gpu-0", "app.kubernetes.io/name: slurmcluster, app.kubernetes.io/instance: sc, app.kubernetes.io/component: nodeset", "  containers: [{name: c}]")
	out := keysScan(t, manifest("7000")+worker+keyRole("Role", "r", `{apiGroups: [""], resources: [pods/exec], resourceNames: [sc-gpu-0], verbs: [create]}`)+
		keyBinding("RoleBinding", "b", "Role", "r", teamSA), nil)
	wantText(t, messages(out, "GPW-079"), "team/ci can exec into pods")
}

func TestSlurmPortsBesideAdminPolicies(t *testing.T) {
	for _, kind := range []string{"AdminNetworkPolicy", "BaselineAdminNetworkPolicy", "ClusterNetworkPolicy"} {
		out := keysScan(t, keysCluster+closedPolicy, func(o *rules.Options) { o.NotCollected = map[string]bool{kind: true} })
		wantText(t, notJudged(out, "GPW-080"), "could not read "+kind)
	}
}

// Subjects that are left out on trust are named where their role would match.
func TestSlurmTrustedSubjectsAreNamed(t *testing.T) {
	role := keyRole("ClusterRole", "all", `{apiGroups: [""], resources: [secrets, pods/exec], verbs: ["*"]}`)
	own := keyBinding("RoleBinding", "own", "ClusterRole", "all", "{kind: ServiceAccount, name: jupyter, namespace: slurm}")
	people := keyBinding("ClusterRoleBinding", "people", "ClusterRole", "all", "{kind: Group, name: 'oidc:researchers'}")
	undeclared := func(o *rules.Options) { o.SlurmNamespaces = nil }
	out := keysScan(t, keysCluster+closedPolicy+role+own+people, undeclared)
	for _, id := range []string{"GPW-078", "GPW-079"} {
		wantText(t, notJudged(out, id), "ServiceAccount slurm/jupyter", "Group oidc:researchers")
		if n := strings.Count(notJudged(out, id), "on trust"); n != 1 {
			t.Errorf("%s: %d notes: %s", id, n, notJudged(out, id))
		}
	}
	out = keysScan(t, keysCluster+closedPolicy+role+own, nil)
	if got := notJudged(out, "GPW-078"); got != "" {
		t.Error("declared namespace:", got)
	}
	none := keyRole("ClusterRole", "all", `{apiGroups: [""], resources: [services], verbs: [get]}`)
	out = keysScan(t, keysCluster+closedPolicy+none+own+people, undeclared)
	if got := notJudged(out, "GPW-078") + notJudged(out, "GPW-079"); got != "" {
		t.Error("a role that gives nothing:", got)
	}
}

// Slinky projects these ConfigMaps into /etc/slurm, where Slurm runs scripts.
func TestSlurmConfigMapWrites(t *testing.T) {
	for field, ref := range map[string]string{"configFileRefs": "files", "prologScriptRefs": "prolog", "epilogScriptRefs": "epilog",
		"prologSlurmctldScriptRefs": "cprolog", "epilogSlurmctldScriptRefs": "cepilog"} {
		manifest := strings.Replace(keysCluster, "  accountingRef: {name: a1}\n", "  accountingRef: {name: a1}\n  "+field+": [{name: "+ref+"}]\n", 1) + closedPolicy
		bound := func(rule string) string {
			return messages(keysScan(t, manifest+keyRole("Role", "r", rule)+keyBinding("RoleBinding", "b", "Role", "r", teamSA), nil), "GPW-079")
		}
		for _, verb := range []string{"patch", "update"} {
			wantText(t, bound(`{apiGroups: [""], resources: [configmaps], verbs: [`+verb+`]}`), "team/ci can change ConfigMap "+ref+" in /etc/slurm")
		}
		wantText(t, bound(`{apiGroups: [""], resources: [configmaps], resourceNames: [`+ref+`], verbs: [patch]}`), "ConfigMap "+ref)
		for _, rule := range []string{
			`{apiGroups: [""], resources: [configmaps], resourceNames: [other], verbs: [patch]}`,
			`{apiGroups: [""], resources: [configmaps], verbs: [get, list]}`,
		} {
			if got := bound(rule); got != "" {
				t.Errorf("%s: %s", rule, got)
			}
		}
	}
}

// A policy that lets chosen tenant namespaces in is no finding, and is named.
func TestSlurmPortsAdmittingTenants(t *testing.T) {
	lab := strings.Replace(keysCluster, "metadata: {name: team}", "metadata: {name: team, labels: {tenant: 'yes'}}", 1) + closedPolicy
	policy := func(peer, ports string) string {
		return "\n---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: letin, namespace: slurm}\nspec: {podSelector: {}, ingress: [{from: [" + peer + "]" + ports + "}]}\n"
	}
	for _, peer := range []string{
		"{namespaceSelector: {matchLabels: {tenant: 'yes'}}}",
		"{namespaceSelector: {matchExpressions: [{key: tenant, operator: Exists}]}}",
		"{namespaceSelector: {matchExpressions: [{key: kubernetes.io/metadata.name, operator: In, values: [team]}]}}",
		"{namespaceSelector: {matchLabels: {tenant: 'yes'}}, podSelector: {matchLabels: {a: b}}}",
	} {
		out := keysScan(t, lab+policy(peer, ""), nil)
		if got := messages(out, "GPW-080"); got != "" {
			t.Error(peer, got)
		}
		wantText(t, notJudged(out, "GPW-080"), "letin", "slurmctld", "namespace team")
	}
	for _, c := range [][2]string{
		{"{namespaceSelector: {matchLabels: {tenant: 'no'}}}", ""},
		{"{namespaceSelector: {matchLabels: {tenant: 'yes'}}}", ", ports: [{port: 9999}]"},
		{"{podSelector: {}}", ""},
	} {
		if got := notJudged(keysScan(t, lab+policy(c[0], c[1]), nil), "GPW-080"); got != "" {
			t.Error(c, got)
		}
	}
}

// With --namespace, and in files, the other Namespace objects are not read. A
// selector by name still says who it lets in, and one by label gets a note.
func TestSlurmPortsAdmittingUnreadNamespaces(t *testing.T) {
	lab := strings.Replace(keysCluster, "metadata: {name: team}", "metadata: {name: other}", 1) + closedPolicy
	policy := func(sel string) string {
		return "\n---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: letin, namespace: slurm}\n" +
			"spec: {podSelector: {}, ingress: [{from: [{namespaceSelector: " + sel + "}]}]}\n"
	}
	byName := "{matchExpressions: [{key: kubernetes.io/metadata.name, operator: In, values: [team-b]}]}"
	const byLabel, note = "{matchLabels: {tenant: 'yes'}}", "selects the namespaces that may reach"
	narrowed := func(o *rules.Options) { o.Namespaces = []string{"slurm"} }
	files := func(o *rules.Options) { o.FromCluster = false }
	for name, set := range map[string]func(*rules.Options){"--namespace": narrowed, "files": files} {
		out := keysScan(t, lab+policy(byName), set)
		if got := notJudged(out, "GPW-080"); !strings.Contains(got, "namespace team-b") || strings.Contains(got, note) {
			t.Errorf("%s, by name: %s", name, got)
		}
		out = keysScan(t, lab+policy("{matchLabels: {kubernetes.io/metadata.name: team-c}}"), set)
		if got := notJudged(out, "GPW-080"); !strings.Contains(got, "namespace team-c") || strings.Contains(got, note) {
			t.Errorf("%s, by one name: %s", name, got)
		}
		out = keysScan(t, lab+policy(byLabel), set)
		if got := notJudged(out, "GPW-080"); !strings.Contains(got, note) || messages(out, "GPW-080") != "" {
			t.Errorf("%s, by label: %s", name, got)
		}
	}
	if got := notJudged(keysScan(t, lab+policy(byLabel), nil), "GPW-080"); got != "" {
		t.Error("a whole cluster scan reads every Namespace:", got)
	}
}

// RBAC has no name to hold a deletecollection against.
func TestSlurmNamedDeleteCollection(t *testing.T) {
	out := access(t, `{apiGroups: [""], resources: [secrets], resourceNames: [c1-jwt-key], verbs: [deletecollection]}`, "")
	if got := messages(out, "GPW-078"); got != "" {
		t.Error(got)
	}
}

func TestSlurmAggregatedRoleInFiles(t *testing.T) {
	role := "\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: agg}\naggregationRule: {clusterRoleSelectors: [{matchLabels: {a: b}}]}\nrules: [{apiGroups: [\"\"], resources: [services], verbs: [get]}]\n"
	manifest := keysCluster + closedPolicy + role + keyBinding("RoleBinding", "x", "ClusterRole", "agg", teamSA)
	out := keysScan(t, manifest, func(o *rules.Options) { o.FromCluster = false })
	for _, id := range []string{"GPW-078", "GPW-079"} {
		wantText(t, notJudged(out, id), "ClusterRole agg aggregates")
	}
	if got := notJudged(keysScan(t, manifest, nil), "GPW-078"); got != "" {
		t.Error("a cluster fills the rules in:", got)
	}
}

func TestSlurmClusterInSystemNamespace(t *testing.T) {
	out := keysScan(t, keysCluster, func(o *rules.Options) { o.SystemNamespaces = []string{"slurm"} })
	for _, id := range []string{"GPW-078", "GPW-079", "GPW-080"} {
		wantText(t, notJudged(out, id), "slurm/c1 was left out")
		if got := messages(out, id); got != "" {
			t.Error(got)
		}
	}
}
