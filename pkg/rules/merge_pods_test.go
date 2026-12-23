// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// The pods below are written as the controller, the admission plugins and the
// scheduler leave them, not as copies of the template.

const tokenVolume = `
  - name: kube-api-access-x7k2p
    projected:
      defaultMode: 420
      sources:
      - serviceAccountToken: {expirationSeconds: 3607, path: token}
      - configMap: {name: kube-root-ca.crt, items: [{key: ca.crt, path: ca.crt}]}
      - downwardAPI: {items: [{path: namespace, fieldRef: {apiVersion: v1, fieldPath: metadata.namespace}}]}`

const serviceCA = `
      - configMap: {name: openshift-service-ca.crt, items: [{key: service-ca.crt, path: service-ca.crt}]}`

// templateSpec is a template as the API server returns it, at the indentation
// of a workload.
const templateSpec = `
      hostPID: true
      dnsPolicy: ClusterFirst
      restartPolicy: RESTART
      schedulerName: default-scheduler
      securityContext: {}
      terminationGracePeriodSeconds: 30
      serviceAccountName: run
      containers:
      - name: c
        image: reg.example/app:1
        command: [serve]
        imagePullPolicy: IfNotPresent
        resources: {limits: {cpu: "1"}}
        terminationMessagePath: /dev/termination-log
        terminationMessagePolicy: File
        volumeMounts: [{name: cfg, mountPath: /etc/app, subPath: app}]
      volumes:
      - {name: cfg, configMap: {name: app, defaultMode: 420}}`

const (
	mountToken = `
    - {name: kube-api-access-x7k2p, mountPath: /var/run/secrets/kubernetes.io/serviceaccount, readOnly: true}`
	notReady = `
  - {key: node.kubernetes.io/not-ready, operator: Exists, effect: NoExecute, tolerationSeconds: 300}
  - {key: node.kubernetes.io/unreachable, operator: Exists, effect: NoExecute, tolerationSeconds: 300}`
	daemonTolerations = `
  - {key: node.kubernetes.io/not-ready, operator: Exists, effect: NoExecute}
  - {key: node.kubernetes.io/unreachable, operator: Exists, effect: NoExecute}
  - {key: node.kubernetes.io/disk-pressure, operator: Exists, effect: NoSchedule}
  - {key: node.kubernetes.io/memory-pressure, operator: Exists, effect: NoSchedule}
  - {key: node.kubernetes.io/pid-pressure, operator: Exists, effect: NoSchedule}
  - {key: node.kubernetes.io/unschedulable, operator: Exists, effect: NoSchedule}`
)

// livePod is the pod of a controller: more is added to the spec, mount to the
// container and volume to the volumes.
func livePod(name, ownerKind, ownerName, restart, more, volume string, openshift bool) string {
	container, scc := "", ""
	security := "{}"
	if openshift {
		security = "{fsGroup: 1000650000, seLinuxOptions: {level: 's0:c26,c5'}, seccompProfile: {type: RuntimeDefault}}"
		container = `
    securityContext: {runAsUser: 1000650000, runAsNonRoot: true, allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}`
		scc = serviceCA
	}
	return `---
apiVersion: v1
kind: Pod
metadata:
  name: ` + name + `
  namespace: t
  uid: uid-` + name + `
  ownerReferences: [{kind: ` + ownerKind + `, name: ` + ownerName + `, uid: uid-` + ownerName + `, controller: true}]
spec:
  hostPID: true
  dnsPolicy: ClusterFirst
  restartPolicy: ` + restart + `
  schedulerName: default-scheduler
  securityContext: ` + security + `
  terminationGracePeriodSeconds: 30
  serviceAccountName: run
  serviceAccount: run
  enableServiceLinks: true
  nodeName: node-1
  priority: 0
  preemptionPolicy: PreemptLowerPriority
  imagePullSecrets: [{name: run-dockercfg-abcde}]` + more + `
  containers:
  - name: c
    image: reg.example/app:1
    command: [serve]
    imagePullPolicy: IfNotPresent
    resources: {limits: {cpu: "1"}, requests: {cpu: "1"}}
    terminationMessagePath: /dev/termination-log
    terminationMessagePolicy: File` + container + `
    volumeMounts:
    - {name: cfg, mountPath: /etc/app, subPath: app}` + mountToken + `
  volumes:` + volume + `
  - {name: cfg, configMap: {name: app, defaultMode: 420}}` + tokenVolume + scc + `
`
}

func ownedWorkload(kind, name, restart, owners, more string) string {
	template := strings.Replace(templateSpec, "RESTART", restart, 1)
	body := "spec:\n  template:\n    spec:" + template + "\n"
	if kind == "CronJob" {
		body = "spec:\n  jobTemplate:\n    spec:\n      template:\n        spec:" + strings.ReplaceAll(template, "\n", "\n    ") + "\n"
	}
	meta := "metadata:\n  name: " + name + "\n  namespace: t\n  uid: uid-" + name + "\n"
	if owners != "" {
		meta += "  ownerReferences: " + owners + "\n"
	}
	return "---\nkind: " + kind + "\n" + meta + body + more
}

type cluster struct {
	docs []string // the workloads, then the pod
	top  string
}

func clusters(openshift bool) map[string]cluster {
	affinity := `
  affinity:
    nodeAffinity:
      requiredDuringSchedulingIgnoredDuringExecution:
        nodeSelectorTerms:
        - matchFields: [{key: metadata.name, operator: In, values: [node-1]}]
  tolerations:` + daemonTolerations
	ordinary := "\n  tolerations:" + notReady
	out := map[string]cluster{
		"DaemonSet": {[]string{ownedWorkload("DaemonSet", "ds", "Always", "", ""),
			livePod("ds-abcde", "DaemonSet", "ds", "Always", affinity, "", openshift)}, "DaemonSet/ds"},
		"Deployment": {[]string{ownedWorkload("Deployment", "dep", "Always", "", ""), ownedWorkload("ReplicaSet", "dep-5f6", "Always", ref("Deployment", "dep", "uid-dep"), ""),
			livePod("dep-5f6-abcde", "ReplicaSet", "dep-5f6", "Always", ordinary, "", openshift)}, "Deployment/dep"},
		"StatefulSet": {[]string{ownedWorkload("StatefulSet", "db", "Always", "", "  serviceName: db-headless\n  volumeClaimTemplates: [{metadata: {name: data}}]\n"),
			livePod("db-0", "StatefulSet", "db", "Always", "\n  hostname: db-0\n  subdomain: db-headless"+ordinary,
				"\n  - {name: data, persistentVolumeClaim: {claimName: data-db-0}}", openshift)}, "StatefulSet/db"},
		"CronJob": {[]string{ownedWorkload("CronJob", "nightly", "Never", "", ""), ownedWorkload("Job", "nightly-29", "Never", ref("CronJob", "nightly", "uid-nightly"), ""),
			livePod("nightly-29-abcde", "Job", "nightly-29", "Never", ordinary, "", openshift)}, "CronJob/nightly"},
	}
	// A live scan reads the account of the pods too.
	for _, c := range out {
		c.docs[0] += readAccount
		if openshift {
			c.docs[0] += namespaceWithSCC("t")
		}
	}
	return out
}

func onPlatform(t *testing.T, platform string, docs []string) []string {
	t.Helper()
	got := names(evalOpts(t, strings.Join(docs, ""), rules.Options{FromCluster: true, Platform: platform}))
	slices.Sort(got)
	return slices.DeleteFunc(slices.Compact(got), isNamespace)
}

func TestControllerPodsMerge(t *testing.T) {
	for platform, openshift := range map[string]bool{"kubernetes": false, "openshift": true} {
		for name, c := range clusters(openshift) {
			if got := onPlatform(t, platform, c.docs); !slices.Equal(got, []string{c.top}) {
				t.Errorf("%s %s: %v", platform, name, got)
			}
		}
	}
}

// Whatever is not on the list of additions is a difference.
func TestPodsThatDifferInAnyFieldKeepFindings(t *testing.T) {
	const mount = "- {name: cfg, mountPath: /etc/app, subPath: app}"
	type change struct{ old, new string }
	for what, c := range map[string]change{
		"added mount":          {mount, mount + "\n    - {name: cfg, mountPath: /usr/bin/serve}"},
		"mountPath":            {"mountPath: /etc/app,", "mountPath: /opt/app,"},
		"subPath":              {"subPath: app}", "subPath: other}"},
		"subPathExpr":          {"subPath: app}", "subPath: app, subPathExpr: x}"},
		"another source":       {"configMap: {name: app,", "configMap: {name: evil,"},
		"another mode":         {"name: app, defaultMode: 420", "name: app, defaultMode: 511"},
		"another volume":       {"  volumes:", "  volumes:\n  - {name: x, emptyDir: {}}"},
		"unknown pod field":    {"  nodeName: node-1", "  nodeName: node-1\n  newThing: true"},
		"unknown empty field":  {"  nodeName: node-1", "  nodeName: node-1\n  newThing: {}"},
		"unknown field":        {"    command: [serve]", "    command: [serve]\n    newThing: {a: 1}"},
		"runtimeClassName":     {"  nodeName: node-1", "  nodeName: node-1\n  runtimeClassName: other"},
		"unknown empty string": {"  nodeName: node-1", "  nodeName: node-1\n  newThing: ''"},
		"token elsewhere":      {"/var/run/secrets/kubernetes.io/serviceaccount", "/usr/local/bin"},
		"token with a source":  {"{path: namespace,", "{path: serve,"},
		"token of a secret":    {"name: kube-root-ca.crt", "name: evil"},
		"account":              {"serviceAccountName: run\n  serviceAccount: run", "serviceAccountName: admin\n  serviceAccount: admin"},
		"privileged":           {"    command: [serve]", "    command: [serve]\n    stdin: true"},
	} {
		for platform, openshift := range map[string]bool{"kubernetes": false, "openshift": true} {
			for name, cl := range clusters(openshift) {
				docs := slices.Clone(cl.docs)
				pod := docs[len(docs)-1]
				if !strings.Contains(pod, c.old) {
					t.Fatalf("%s: %q is not in the %s pod", what, c.old, name)
				}
				docs[len(docs)-1] = strings.Replace(pod, c.old, c.new, 1)
				if got := onPlatform(t, platform, docs); !slices.ContainsFunc(got, func(n string) bool { return strings.HasPrefix(n, "Pod/") }) {
					t.Errorf("%s %s, %s: %v", platform, name, what, got)
				}
			}
		}
	}
}

// What SCC admission fills in is ignored only on OpenShift, only where the
// template is silent and only where it takes rights away.
func TestSCCFieldsThatGiveRightsKeepFindings(t *testing.T) {
	keeps := func(platform, what, old, replacement string, template ...string) {
		t.Helper()
		c := clusters(true)["DaemonSet"]
		docs := slices.Clone(c.docs)
		if len(template) == 2 {
			docs[0] = strings.Replace(docs[0], template[0], template[1], 1)
		}
		if !strings.Contains(docs[1], old) {
			t.Fatalf("%s: %q is not in the pod", what, old)
		}
		docs[1] = strings.Replace(docs[1], old, replacement, 1)
		if got := onPlatform(t, platform, docs); !slices.Contains(got, "Pod/ds-abcde") {
			t.Errorf("%s: %v", what, got)
		}
	}
	keeps("kubernetes", "not OpenShift", "nodeName: node-1", "nodeName: node-1")
	keeps("openshift", "uid 0", "runAsUser: 1000650000", "runAsUser: 0")
	keeps("openshift", "group 0", "fsGroup: 1000650000", "fsGroup: 0")
	keeps("openshift", "SELinux type", "{level: 's0:c26,c5'}", "{type: spc_t}")
	keeps("openshift", "unconfined", "{type: RuntimeDefault}", "{type: Unconfined}")
	keeps("openshift", "escalation", "allowPrivilegeEscalation: false", "allowPrivilegeEscalation: true")
	keeps("openshift", "added capability", "{drop: [ALL]}", "{drop: [ALL], add: [NET_ADMIN]}")
	keeps("openshift", "privileged", "runAsNonRoot: true", "runAsNonRoot: true, privileged: true")
	keeps("openshift", "template sets the uid of the pod", "runAsUser: 1000650000", "runAsUser: 1000650000", "securityContext: {}", "securityContext: {runAsUser: 5}")
	keeps("openshift", "template drops less", "runAsUser: 1000650000", "runAsUser: 1000650000",
		"        command: [serve]", "        command: [serve]\n        securityContext: {capabilities: {drop: [KILL]}}")
}

// An empty string is a value under a key that the user chose.
func TestEmptyValueUnderAUserKeyIsCompared(t *testing.T) {
	ds := with(object("DaemonSet", "ds", "d", ""), "nodeSelector: {}, containers: [{name: c}]")
	pod := with(object("Pod", "p", "p", ref("DaemonSet", "ds", "d")), "nodeSelector: {role: ''}, containers: [{name: c}]")
	if got, note := merged(t, "", "DaemonSet/ds", ds, pod); note != "1: p spec.nodeSelector" {
		t.Errorf("%v, note %q", got, note)
	}
}

// A DaemonSet on the host network gets one toleration more.
func TestHostNetworkDaemonPodMerges(t *testing.T) {
	c := clusters(false)["DaemonSet"]
	docs := []string{
		strings.Replace(c.docs[0], "hostPID: true", "hostPID: true\n      hostNetwork: true", 1),
		strings.Replace(strings.Replace(c.docs[1], "hostPID: true", "hostPID: true\n  hostNetwork: true", 1),
			"  containers:", "  - {key: node.kubernetes.io/network-unavailable, operator: Exists, effect: NoSchedule}\n  containers:", 1),
	}
	if got := onPlatform(t, "kubernetes", docs); !slices.Equal(got, []string{c.top}) {
		t.Errorf("%v", got)
	}
}

// Without SCC admission nothing fills a security context, so a pod that has one
// got it from somewhere else.
func TestSCCFieldsCountOffOpenShift(t *testing.T) {
	c := clusters(false)["DaemonSet"]
	docs := []string{c.docs[0], strings.Replace(c.docs[1], "securityContext: {}", "securityContext: {fsGroup: 1000650000}", 1)}
	if got := onPlatform(t, "kubernetes", docs); !slices.Contains(got, "Pod/ds-abcde") {
		t.Errorf("%v", got)
	}
}

// Admission names the default service account where the template names none.
func TestDefaultServiceAccountMerges(t *testing.T) {
	c := clusters(false)["DaemonSet"]
	docs := []string{
		strings.Replace(c.docs[0], "      serviceAccountName: run\n", "", 1),
		strings.Replace(c.docs[1], "serviceAccountName: run\n  serviceAccount: run", "serviceAccountName: default\n  serviceAccount: default", 1),
	}
	if got := onPlatform(t, "kubernetes", docs); !slices.Equal(got, []string{c.top}) {
		t.Errorf("%v", got)
	}
}
