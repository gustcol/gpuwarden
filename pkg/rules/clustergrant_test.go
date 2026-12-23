// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

func podWithHostPath(p string) string {
	return fmt.Sprintf(`
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: tenant-a}
spec:
  containers: [{name: c}]
  volumes: [{name: v, hostPath: {path: %q}}]
`, p)
}

// Host paths are cleaned before they are compared.
func TestHostPathsAreCleaned(t *testing.T) {
	for _, c := range []struct{ path, rule string }{
		{"/dev/shm", "GPW-007"},
		{"/dev//shm", "GPW-007"},
		{"/dev/./shm/x", "GPW-007"},
		{"/dev/", "GPW-008"},
		{"/dev/./nvidia0", "GPW-008"},
		{"/dev//nvidiactl", "GPW-008"},
		{"/dev/dri/renderD128", "GPW-008"},
		{"/var/lib/kubelet/device-plugins", "GPW-008"},
		{"/var/lib/kubelet/device-plugins/kubelet.sock", "GPW-008"},
		{"/var/lib/kubelet//pod-resources/", "GPW-008"},
		{"/run/nvidia", "GPW-008"},
		{"/run/nvidia/driver/usr", "GPW-008"},
		{"/var/run/nvidia-container-devices", "GPW-008"},
		{"/proc/driver/nvidia/params", "GPW-008"},
		{"/var/run/nvidia", "GPW-008"},
		{"/var/run/nvidia/driver", "GPW-008"},
		{"/run/nvidia-container-devices", "GPW-008"},
		{"/var/run/nvidia-container-devices/x", "GPW-008"},
		{"/var/lib/kubelet", "GPW-008"},
		{"/var/lib/kubelet/", "GPW-008"},
		{"/var/lib", "GPW-008"},
		{"/var", "GPW-008"},
		{"/run", "GPW-008"},
		{"/var/run", "GPW-008"},
		{"/var//run/", "GPW-008"},
		{"/", "GPW-008"},
	} {
		if got := run(t, c.rule, podWithHostPath(c.path), rules.Options{}); len(got) != 1 {
			t.Errorf("hostPath %q: want 1 %s finding, got %d", c.path, c.rule, len(got))
		}
	}
	for _, p := range []string{"/data", "/dev/shmem", "/run/nvidiax", "/var/lib/kubelet/pods", "/proc/driver/nvidiafoo", "/var/runner", "/runx", "/var/log", "/proc/1", "/proc/sys", "/proc", "/proc/driver"} {
		for _, rule := range []string{"GPW-007", "GPW-008"} {
			if got := run(t, rule, podWithHostPath(p), rules.Options{}); len(got) != 0 {
				t.Errorf("hostPath %q: unexpected %s finding", p, rule)
			}
		}
	}
}

func podWithCaps(caps string) string {
	return fmt.Sprintf(`
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: tenant-a}
spec:
  containers: [{name: c, securityContext: {capabilities: {add: %s}}}]
`, caps)
}

func TestCapabilityClasses(t *testing.T) {
	for _, c := range []struct {
		caps string
		sev  map[string]bool // severities expected, one finding each
	}{
		{"[SYS_ADMIN]", map[string]bool{"high": true}},
		{"[CAP_SYS_ADMIN]", map[string]bool{"high": true}},
		{"[cap_all]", map[string]bool{"high": true}},
		{"[all]", map[string]bool{"high": true}},
		{"[CAP_SYS_PTRACE]", map[string]bool{"medium": true}},
		{"[sys_module, SYS_RAWIO, net_admin, DAC_READ_SEARCH, BPF, PERFMON]", map[string]bool{"medium": true}},
		{"[SYS_ADMIN, NET_ADMIN]", map[string]bool{"high": true, "medium": true}},
		{"[NET_BIND_SERVICE, CHOWN]", nil},
	} {
		got := run(t, "GPW-005", podWithCaps(c.caps), rules.Options{})
		seen := map[string]bool{}
		for _, f := range got {
			seen[f.Severity] = true
			if f.Severity == "medium" && !strings.Contains(f.Message, "powerful") {
				t.Errorf("%s: medium message %q should say powerful", c.caps, f.Message)
			}
		}
		for sev := range c.sev {
			if !seen[sev] {
				t.Errorf("%s: want a %s finding, got %+v", c.caps, sev, got)
			}
		}
		if len(seen) != len(c.sev) {
			t.Errorf("%s: severities %v, want %v", c.caps, seen, c.sev)
		}
	}
}

const secretReaderRole = `
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: r}
rules:
  - {apiGroups: [""], resources: [secrets], verbs: [get]}
`

func crb(role string, subjects string) string {
	return fmt.Sprintf(`
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: b}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: %s}
subjects: %s
`, role, subjects)
}

func clusterRole(rule string) string {
	return fmt.Sprintf(`
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: r}
rules: [%s]
`, rule)
}

const tenantSA = `[{kind: ServiceAccount, name: build, namespace: tenant-a}]`

func TestTenantClusterGrantPowers(t *testing.T) {
	for _, c := range []struct {
		name, rule, sev string // sev "" means no finding
	}{
		{"wildcard verbs on one resource", `{apiGroups: [""], resources: [pods], verbs: ["*"]}`, "high"},
		{"wildcard everything", `{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}`, "critical"},
		{"wildcard groups and resources, write", `{apiGroups: ["*"], resources: ["*"], verbs: [create]}`, "critical"},
		{"core group wildcard resources, write", `{apiGroups: [""], resources: ["*"], verbs: [patch]}`, "critical"},
		{"core group wildcard resources, read (secrets)", `{apiGroups: [""], resources: ["*"], verbs: [get]}`, "high"},
		{"all groups wildcard resources, read (secrets)", `{apiGroups: ["*"], resources: ["*"], verbs: [get, list]}`, "high"},
		{"one group wildcard resources, read", `{apiGroups: [kubeflow.org], resources: ["*"], verbs: [get, list, watch]}`, ""},
		{"one group wildcard resources, write", `{apiGroups: [kubeflow.org], resources: ["*"], verbs: [create, update]}`, "high"},
		{"one group wildcard resources, wildcard verbs", `{apiGroups: [kubeflow.org], resources: ["*"], verbs: ["*"]}`, "high"},
		{"networkpolicies delete", `{apiGroups: [networking.k8s.io], resources: [networkpolicies], verbs: [delete]}`, "high"},
		{"networkpolicies create", `{apiGroups: [networking.k8s.io], resources: [networkpolicies], verbs: [create]}`, "high"},
		{"networkpolicies read", `{apiGroups: [networking.k8s.io], resources: [networkpolicies], verbs: [get, list]}`, ""},
		{"namespaces patch", `{apiGroups: [""], resources: [namespaces], verbs: [patch]}`, "high"},
		{"namespaces update", `{apiGroups: [""], resources: [namespaces], verbs: [update]}`, "high"},
		{"namespaces get", `{apiGroups: [""], resources: [namespaces], verbs: [get, list]}`, ""},
		{"resourcequotas delete", `{apiGroups: [""], resources: [resourcequotas], verbs: [delete]}`, "high"},
		{"limitranges update", `{apiGroups: [""], resources: [limitranges], verbs: [update]}`, "high"},
		{"resourcequotas read", `{apiGroups: [""], resources: [resourcequotas], verbs: [get]}`, ""},
		{"ephemeralcontainers patch", `{apiGroups: [""], resources: [pods/ephemeralcontainers], verbs: [patch]}`, "high"},
		{"ephemeralcontainers update", `{apiGroups: [""], resources: [pods/ephemeralcontainers], verbs: [update]}`, "high"},
		{"validatingadmissionpolicies write", `{apiGroups: [admissionregistration.k8s.io], resources: [validatingadmissionpolicies], verbs: [update]}`, "high"},
		{"validatingadmissionpolicybindings write", `{apiGroups: [admissionregistration.k8s.io], resources: [validatingadmissionpolicybindings], verbs: [create]}`, "high"},
		{"mutatingadmissionpolicies write", `{apiGroups: [admissionregistration.k8s.io], resources: [mutatingadmissionpolicies], verbs: [patch]}`, "high"},
		{"validatingadmissionpolicies read", `{apiGroups: [admissionregistration.k8s.io], resources: [validatingadmissionpolicies], verbs: [get, list]}`, ""},
		{"secrets get", `{apiGroups: [""], resources: [secrets], verbs: [get]}`, "high"},
		{"secrets list", `{apiGroups: [""], resources: [secrets], verbs: [list]}`, "high"},
		{"secrets watch", `{apiGroups: [""], resources: [secrets], verbs: [watch]}`, "high"},
		{"secrets create only", `{apiGroups: [""], resources: [secrets], verbs: [create]}`, ""},
		{"secrets with resourceNames", `{apiGroups: [""], resources: [secrets], resourceNames: [one], verbs: [get]}`, "high"},
		{"nodes write with resourceNames", `{apiGroups: [""], resources: [nodes], resourceNames: [n1], verbs: [patch]}`, ""},
		{"webhooks write with resourceNames", `{apiGroups: [admissionregistration.k8s.io], resources: [validatingwebhookconfigurations], resourceNames: [w], verbs: [update]}`, ""},
		{"bind with resourceNames", `{apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], resourceNames: [view], verbs: [bind]}`, "high"},
		{"bind cluster-admin by name", `{apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], resourceNames: [cluster-admin], verbs: [bind]}`, "critical"},
		{"escalate admin by name", `{apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], resourceNames: [admin], verbs: [escalate]}`, "critical"},
		{"impersonate with resourceNames", `{apiGroups: [""], resources: [users], resourceNames: [bob], verbs: [impersonate]}`, "high"},
		{"impersonate system:masters", `{apiGroups: [""], resources: [groups], resourceNames: ["system:masters"], verbs: [impersonate]}`, "critical"},
		{"wildcard verbs with resourceNames stays limited", `{apiGroups: [""], resources: [configmaps], resourceNames: [x], verbs: ["*"]}`, ""},
		{"deployments create", `{apiGroups: [apps], resources: [deployments], verbs: [create]}`, "high"},
		{"daemonsets patch", `{apiGroups: [apps], resources: [daemonsets], verbs: [patch]}`, "high"},
		{"statefulsets update", `{apiGroups: [apps], resources: [statefulsets], verbs: [update]}`, "high"},
		{"replicasets create", `{apiGroups: [apps], resources: [replicasets], verbs: [create]}`, "high"},
		{"jobs create", `{apiGroups: [batch], resources: [jobs], verbs: [create]}`, "high"},
		{"cronjobs patch", `{apiGroups: [batch], resources: [cronjobs], verbs: [patch]}`, "high"},
		{"replicationcontrollers create", `{apiGroups: [""], resources: [replicationcontrollers], verbs: [create]}`, "high"},
		{"deployments read", `{apiGroups: [apps], resources: [deployments], verbs: [get, list]}`, ""},
		{"service account token", `{apiGroups: [""], resources: [serviceaccounts/token], verbs: [create]}`, "high"},
		{"service accounts get", `{apiGroups: [""], resources: [serviceaccounts], verbs: [get]}`, ""},
		{"pods attach", `{apiGroups: [""], resources: [pods/attach], verbs: [create]}`, "high"},
		{"pods portforward", `{apiGroups: [""], resources: [pods/portforward], verbs: [create]}`, "high"},
		{"pods exec by get", `{apiGroups: [""], resources: [pods/exec], verbs: [get]}`, "high"},
		{"pods log", `{apiGroups: [""], resources: [pods/log], verbs: [get]}`, ""},
		{"persistentvolumes create", `{apiGroups: [""], resources: [persistentvolumes], verbs: [create]}`, "high"},
		{"persistentvolumes get", `{apiGroups: [""], resources: [persistentvolumes], verbs: [get, list]}`, ""},
		{"csr approval", `{apiGroups: [certificates.k8s.io], resources: [certificatesigningrequests/approval], verbs: [update]}`, "high"},
		{"csr create only", `{apiGroups: [certificates.k8s.io], resources: [certificatesigningrequests], verbs: [create]}`, ""},
		{"signers approve", `{apiGroups: [certificates.k8s.io], resources: [signers], resourceNames: ["kubernetes.io/kube-apiserver-client"], verbs: [approve]}`, "high"},
		{"nodes patch", `{apiGroups: [""], resources: [nodes], verbs: [patch]}`, "high"},
		{"nodes update", `{apiGroups: [""], resources: [nodes], verbs: [update]}`, "high"},
		{"nodes delete", `{apiGroups: [""], resources: [nodes], verbs: [delete]}`, "high"},
		{"nodes status patch", `{apiGroups: [""], resources: [nodes/status], verbs: [patch]}`, "high"},
		{"pods create", `{apiGroups: [""], resources: [pods], verbs: [create]}`, "high"},
		{"pods get", `{apiGroups: [""], resources: [pods], verbs: [get, list]}`, ""},
		{"pods exec", `{apiGroups: [""], resources: [pods/exec], verbs: [create]}`, "high"},
		{"pods subresource wildcard", `{apiGroups: [""], resources: ["pods/*"], verbs: [create]}`, "high"},
		{"nodes proxy", `{apiGroups: [""], resources: [nodes/proxy], verbs: [get]}`, "high"},
		{"nodes get", `{apiGroups: [""], resources: [nodes], verbs: [get, list]}`, ""},
		{"escalate", `{apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], verbs: [escalate]}`, "high"},
		{"bind", `{apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], verbs: [bind]}`, "high"},
		{"impersonate", `{apiGroups: [""], resources: [users], verbs: [impersonate]}`, "high"},
		{"validating webhooks write", `{apiGroups: [admissionregistration.k8s.io], resources: [validatingwebhookconfigurations], verbs: [update]}`, "high"},
		{"mutating webhooks write", `{apiGroups: [admissionregistration.k8s.io], resources: [mutatingwebhookconfigurations], verbs: [create]}`, "high"},
		{"webhooks read", `{apiGroups: [admissionregistration.k8s.io], resources: [validatingwebhookconfigurations], verbs: [get, list]}`, ""},
		{"cluster policy write", `{apiGroups: [nvidia.com], resources: [clusterpolicies], verbs: [patch]}`, "high"},
		{"device class write", `{apiGroups: [resource.k8s.io], resources: [deviceclasses], verbs: [delete]}`, "high"},
		{"nothing special", `{apiGroups: [""], resources: [configmaps], verbs: [get, list]}`, ""},
		{"non resource urls only", `{nonResourceURLs: ["/healthz"], verbs: ["*"]}`, ""},
	} {
		got := run(t, "GPW-042", crb("r", tenantSA)+clusterRole(c.rule), rules.Options{})
		switch {
		case c.sev == "" && len(got) != 0:
			t.Errorf("%s: unexpected findings %+v", c.name, got)
		case c.sev != "" && (len(got) != 1 || got[0].Severity != c.sev):
			t.Errorf("%s: want one %s finding, got %+v", c.name, c.sev, got)
		}
	}
}

func TestTenantClusterGrantSubjects(t *testing.T) {
	for _, c := range []struct {
		name, subjects string
		want           int
	}{
		{"tenant service account", tenantSA, 1},
		{"default service account", `[{kind: ServiceAccount, name: default, namespace: tenant-a}]`, 1},
		{"tenant sa group", `[{kind: Group, name: "system:serviceaccounts:tenant-a"}]`, 1},
		{"tenant sa user form", `[{kind: User, name: "system:serviceaccount:tenant-a:build"}]`, 1},
		{"broad group", `[{kind: Group, name: "system:authenticated"}]`, 1},
		{"platform service account", `[{kind: ServiceAccount, name: ctl, namespace: kube-system}]`, 0},
		{"platform sa group", `[{kind: Group, name: "system:serviceaccounts:kube-system"}]`, 0},
		{"named user", `[{kind: User, name: alice}]`, 0},
		{"service account without namespace", `[{kind: ServiceAccount, name: build}]`, 0},
	} {
		got := run(t, "GPW-042", crb("r", c.subjects)+secretReaderRole, rules.Options{})
		if len(got) < c.want || (c.want == 0 && len(got) != 0) {
			t.Errorf("%s: want %d findings, got %+v", c.name, c.want, got)
		}
	}
}

func TestTenantClusterGrantUnreadableRole(t *testing.T) {
	got := run(t, "GPW-042", crb("not-collected", tenantSA), rules.Options{})
	if len(got) != 1 || got[0].Severity != "high" || !strings.Contains(got[0].Message, "unreadable") {
		t.Fatalf("want one high unreadable finding, got %+v", got)
	}
	// An aggregated role without filled-in rules cannot be read either.
	agg := `
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: r}
aggregationRule: {clusterRoleSelectors: [{matchLabels: {x: y}}]}
`
	got = run(t, "GPW-042", crb("r", tenantSA)+agg, rules.Options{})
	if len(got) != 1 || !strings.Contains(got[0].Message, "unreadable") {
		t.Fatalf("aggregated role: want an unreadable finding, got %+v", got)
	}
	// cluster-admin is known by name, so it is critical even when not collected.
	got = run(t, "GPW-042", crb("cluster-admin", tenantSA), rules.Options{})
	if len(got) != 1 || got[0].Severity != "critical" {
		t.Fatalf("cluster-admin: want one critical finding, got %+v", got)
	}
}

// GPW-021 and GPW-042 never report the same subject of a binding.
func TestTenantClusterGrantDoesNotRepeatBroadAdmin(t *testing.T) {
	for _, c := range []struct {
		name, role, subjects string
		in021, in042         int
	}{
		{"cluster-admin to everyone", "cluster-admin", `[{kind: Group, name: "system:authenticated"}]`, 1, 0},
		{"edit to everyone", "edit", `[{kind: Group, name: "system:serviceaccounts"}]`, 1, 0},
		{"cluster-admin to tenant sa group", "cluster-admin", `[{kind: Group, name: "system:serviceaccounts:tenant-a"}]`, 1, 0},
		{"cluster-admin to tenant sa", "cluster-admin", tenantSA, 0, 1},
		{"cluster-admin to both", "cluster-admin",
			`[{kind: Group, name: "system:authenticated"}, {kind: ServiceAccount, name: build, namespace: tenant-a}]`, 1, 1},
	} {
		m := crb(c.role, c.subjects)
		if got := run(t, "GPW-021", m, rules.Options{}); len(got) != c.in021 {
			t.Errorf("%s: GPW-021 findings = %d, want %d", c.name, len(got), c.in021)
		}
		if got := run(t, "GPW-042", m, rules.Options{}); len(got) != c.in042 {
			t.Errorf("%s: GPW-042 findings = %d, want %d: %+v", c.name, len(got), c.in042, got)
		}
	}
}

// RoleBindings in the subject's own namespace are the tenant's own power.
func TestTenantClusterGrantIgnoresOwnNamespaceRoleBindings(t *testing.T) {
	m := `
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: b, namespace: tenant-a}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: ` + tenantSA
	if got := run(t, "GPW-042", m, rules.Options{}); len(got) != 0 {
		t.Errorf("unexpected findings %+v", got)
	}
}

func roleBinding(ns, kind, role, subjects string) string {
	return fmt.Sprintf(`
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: b, namespace: %s}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: %s, name: %s}
subjects: %s
`, ns, kind, role, subjects)
}

const nsRole = `
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: r, namespace: %s}
rules: [{apiGroups: [""], resources: [secrets], verbs: [get]}]
`

// A RoleBinding that gives a broad group, or another tenant's service
// accounts, a powerful Role is reported in any namespace.
func TestTenantClusterGrantRoleBindingBroadGroups(t *testing.T) {
	for _, c := range []struct {
		name, ns, role, subjects string
		sev                      string // "" means no GPW-042 finding
		in021                    int
	}{
		{"system:serviceaccounts in tenant ns", "team-a", "r", `[{kind: Group, name: "system:serviceaccounts"}]`, "high", 0},
		{"system:authenticated in tenant ns", "team-a", "r", `[{kind: Group, name: "system:authenticated"}]`, "high", 0},
		{"anonymous in tenant ns", "team-a", "r", `[{kind: User, name: "system:anonymous"}]`, "high", 0},
		{"other tenant group in tenant ns", "team-a", "r", `[{kind: Group, name: "system:serviceaccounts:team-b"}]`, "high", 0},
		{"own tenant group in tenant ns", "team-a", "r", `[{kind: Group, name: "system:serviceaccounts:team-a"}]`, "", 0},
		{"broad group in kube-system", "kube-system", "r", `[{kind: Group, name: "system:authenticated"}]`, "critical", 0},
		{"broad group in openshift ns", "openshift-config", "r", `[{kind: Group, name: "system:serviceaccounts"}]`, "critical", 0},
		{"cluster-admin to broad group stays with GPW-021", "team-a", "cluster-admin", `[{kind: Group, name: "system:authenticated"}]`, "", 1},
	} {
		kind := "Role"
		if c.role == "cluster-admin" {
			kind = "ClusterRole"
		}
		m := roleBinding(c.ns, kind, c.role, c.subjects) + fmt.Sprintf(nsRole, c.ns)
		got := run(t, "GPW-042", m, rules.Options{})
		switch {
		case c.sev == "" && len(got) != 0:
			t.Errorf("%s: unexpected GPW-042 findings %+v", c.name, got)
		case c.sev != "" && (len(got) != 1 || got[0].Severity != c.sev):
			t.Errorf("%s: want one %s GPW-042 finding, got %+v", c.name, c.sev, got)
		}
		if got := run(t, "GPW-021", m, rules.Options{}); len(got) != c.in021 {
			t.Errorf("%s: GPW-021 findings = %d, want %d: %+v", c.name, len(got), c.in021, got)
		}
	}
}

const flannelPod = `
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: kube-flannel}
spec: {hostNetwork: true, containers: [{name: c}]}
`

const flannelDS = `
---
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: kube-flannel-ds, namespace: kube-flannel}
spec:
  template:
    spec: {hostNetwork: true, containers: [{name: kube-flannel}]}
`

// kube-flannel is a platform namespace only when it runs flannel.
func TestFlannelNamespaceNeedsEvidence(t *testing.T) {
	if got := run(t, "GPW-003", flannelPod, rules.Options{FromCluster: true}); len(got) != 1 {
		t.Errorf("kube-flannel without a flannel DaemonSet is an ordinary namespace: want 1 finding, got %+v", got)
	}
	if got := run(t, "GPW-003", flannelPod+flannelDS, rules.Options{FromCluster: true}); len(got) != 0 {
		t.Errorf("kube-flannel with a flannel DaemonSet is a platform namespace: got %+v", got)
	}
	if got := run(t, "GPW-003", flannelPod+flannelDS, rules.Options{FromCluster: true, IncludeSystem: true}); len(got) == 0 {
		t.Error("--include-system should report the flannel namespace")
	}
}

// A service account in a declared platform namespace is not a tenant, so its
// cluster role is not GPW-042's business. Found live on k3s, where kargo,
// kyverno and cert-manager controllers were reported.
func TestTenantClusterGrantSkipsDeclaredPlatformSubjects(t *testing.T) {
	role := clusterRole(`{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}`)
	subjects := []string{
		`[{kind: ServiceAccount, name: ctl, namespace: kargo}]`,
		`[{kind: Group, name: "system:serviceaccounts:kargo"}]`,
		`[{kind: User, name: "system:serviceaccount:kargo:ctl"}]`,
	}
	for _, sub := range subjects {
		doc := role + crb("r", sub)
		if got := run(t, "GPW-042", doc, rules.Options{PlatformNamespaces: []string{"kargo"}}); len(got) != 0 {
			t.Errorf("%s: declared platform subject reported: %+v", sub, got)
		}
		if got := run(t, "GPW-042", doc, rules.Options{}); len(got) != 1 {
			t.Errorf("%s: undeclared namespace should still be reported, got %d", sub, len(got))
		}
	}
}
