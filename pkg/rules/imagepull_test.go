// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

func pullNode(name, kubelet string) string {
	return "apiVersion: v1\nkind: Node\nmetadata: {name: " + name + "}\nstatus: {nodeInfo: {kubeletVersion: \"" + kubelet + "\"}}\n---\n"
}

func pullPod(ns, name, extra, image string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: " + name + ", namespace: " + ns + "}\nspec: {" + extra +
		"containers: [{name: c, image: \"" + image + "\"}]}\n---\n"
}

const (
	pullSecret = "imagePullSecrets: [{name: regcred}], "
	privateRef = "registry.example.com:5000/a/model:v1"
)

func pullBase(kubelet string) string {
	return pullPod("tenant-a", "owner", pullSecret, privateRef) + pullPod("tenant-b", "other", "", "busybox") + pullNode("n1", kubelet)
}

// pullRun returns the GPW-091 findings and the notes of the rule by reason.
func pullRun(t *testing.T, o rules.Options, docs string) ([]rules.Finding, map[string]string) {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	resources, err := collect.Decode([]byte(docs))
	if err != nil {
		t.Fatal(err)
	}
	out, err := rules.Run(context.Background(), rs, resources, o)
	if err != nil {
		t.Fatal(err)
	}
	var found []rules.Finding
	for _, f := range out.Findings {
		if f.RuleID == "GPW-091" {
			found = append(found, f)
		}
	}
	notes := map[string]string{}
	for _, s := range out.Skips {
		if s.RuleID == "GPW-091" {
			notes[s.Reason] += s.Detail + "\n"
		}
	}
	return found, notes
}

func saved(node string, p model.KubeletPull) rules.Options {
	return rules.Options{KubeletConfigs: &model.KubeletConfigs{Nodes: map[string]model.KubeletPull{node: p}}}
}

func TestImageReuse(t *testing.T) {
	api := func(flags ...string) string {
		out := ""
		for i, f := range flags {
			out += "apiVersion: v1\nkind: Pod\nmetadata: {name: api" + string(rune('a'+i)) + ", namespace: kube-system, labels: {component: kube-apiserver}}\n" +
				"spec: {containers: [{name: k, command: [kube-apiserver" + f + "]}]}\n---\n"
		}
		return out
	}
	openShift := rules.Options{Platform: rules.PlatformOpenShift}
	controlPlane := func(name string) string {
		return strings.Replace(pullNode(name, "v1.34.0"), "name: "+name, "name: "+name+", labels: {node-role.kubernetes.io/control-plane: \"\"}", 1)
	}
	onFlag := `, "--enable-admission-plugins=NodeRestriction,AlwaysPullImages"`
	gate := func(v bool) map[string]bool { return map[string]bool{"KubeletEnsureSecretPulledImages": v} }
	for name, c := range map[string]struct {
		o        rules.Options
		docs     string
		findings int
		// in is text of the message, or of a note.
		in string
	}{
		"old kubelet":                   {docs: pullBase("v1.34.0"), findings: 1, in: "n1 (kubelet v1.34.0); whether AlwaysPullImages is on could not be seen"},
		"new kubelet":                   {docs: pullBase("v1.35.0"), in: "settings were not read"},
		"AlwaysPullImages":              {docs: pullBase("v1.34.0") + api(onFlag)},
		"on one of two servers":         {docs: pullBase("v1.34.0") + api(onFlag, ""), findings: 1, in: "only 1 of 2 API servers"},
		"enabled and disabled":          {docs: pullBase("v1.34.0") + api(onFlag+`, --disable-admission-plugins=AlwaysPullImages`), findings: 1, in: "is not on"},
		"owner pulls Always":            {docs: strings.Replace(pullBase("v1.34.0"), "image: \""+privateRef+"\"", "image: \""+privateRef+"\", imagePullPolicy: Always", 1), findings: 1},
		"no pull secret":                {docs: strings.Replace(pullBase("v1.34.0"), pullSecret, "", 1)},
		"one tenant":                    {docs: pullPod("tenant-a", "owner", pullSecret, privateRef) + pullNode("n1", "v1.34.0")},
		"one tenant by the map":         {o: rules.Options{TenantMap: map[string]string{"tenant-a": "x", "tenant-b": "x"}}, docs: pullBase("v1.34.0")},
		"platform namespace":            {o: rules.Options{PlatformNamespaces: []string{"tenant-a"}}, docs: pullBase("v1.34.0")},
		"NeverVerify":                   {o: saved("n1", model.KubeletPull{Policy: "NeverVerify"}), docs: pullBase("v1.35.0"), findings: 1, in: "(NeverVerify)"},
		"gate off":                      {o: saved("n1", model.KubeletPull{Gates: gate(false)}), docs: pullBase("v1.35.0"), findings: 1, in: "feature gate off"},
		"1.35 default read":             {o: saved("n1", model.KubeletPull{}), docs: pullBase("v1.35.0"), in: "were on a node before"},
		"preloaded policy":              {o: saved("n1", model.KubeletPull{Policy: "NeverVerifyPreloadedImages"}), docs: pullBase("v1.35.0"), in: "were on a node before"},
		"AlwaysVerify":                  {o: saved("n1", model.KubeletPull{Policy: "AlwaysVerify"}), docs: pullBase("v1.35.0")},
		"closed config.yaml":            {o: saved("n1", model.KubeletPull{Policy: "AlwaysVerify", FromFile: true}), docs: pullBase("v1.35.0"), in: "config.yaml"},
		"open config.yaml":              {o: saved("n1", model.KubeletPull{Policy: "NeverVerify", FromFile: true}), docs: pullBase("v1.35.0"), findings: 1},
		"bad file, 1.32":                {o: saved("n1", model.KubeletPull{Bad: true}), docs: pullBase("v1.32.0"), findings: 1},
		"1.34 with the gate":            {o: saved("n1", model.KubeletPull{Gates: gate(true)}), docs: pullBase("v1.34.0"), in: "were on a node before"},
		"1.34 config without gate":      {o: saved("n1", model.KubeletPull{}), docs: pullBase("v1.34.0"), findings: 1, in: "without the feature gate"},
		"1.32 cannot verify":            {o: saved("n1", model.KubeletPull{Gates: gate(true), Policy: "AlwaysVerify"}), docs: pullBase("v1.32.3"), findings: 1},
		"allow list":                    {o: saved("n1", model.KubeletPull{Policy: "NeverVerifyAllowlistedImages"}), docs: pullBase("v1.35.0"), in: "Allowlist"},
		"bad file, old node":            {o: saved("n1", model.KubeletPull{Bad: true}), docs: pullBase("v1.34.0"), in: "were not judged"},
		"file of another node":          {o: saved("n2", model.KubeletPull{Policy: "NeverVerify"}), docs: pullBase("v1.35.0"), in: "no node has that name"},
		"no version":                    {docs: pullBase("?"), in: "were not judged"},
		"no nodes":                      {docs: strings.Replace(pullBase("v1.34.0"), "kind: Node", "kind: Other", 1), in: "no Node objects"},
		"one old node of two":           {docs: pullBase("v1.35.0") + pullNode("n2", "v1.31.0"), findings: 1, in: "on 1 of 2 nodes"},
		"secret of the account":         {docs: strings.Replace(pullBase("v1.34.0"), pullSecret, "", 1) + "apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: default, namespace: tenant-a}\nimagePullSecrets: [{name: regcred}]\n", findings: 1},
		"live pod without the secret":   {o: rules.Options{FromCluster: true}, docs: strings.Replace(pullBase("v1.34.0"), pullSecret, "", 1) + "apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: default, namespace: tenant-a}\nimagePullSecrets: [{name: regcred}]\n"},
		"flag given twice":              {docs: pullBase("v1.34.0") + api(onFlag+`, "--enable-admission-plugins=NodeRestriction"`)},
		"disabled twice":                {docs: pullBase("v1.34.0") + api(onFlag+`, "--disable-admission-plugins=AlwaysPullImages", "--disable-admission-plugins=PodSecurity"`), findings: 1},
		"fewer API servers than planes": {docs: pullBase("v1.34.0") + api(onFlag) + controlPlane("c1") + controlPlane("c2"), in: "control-plane nodes"},
		"old account field": {docs: strings.Replace(pullBase("v1.34.0"), pullSecret, "serviceAccount: puller, ", 1) +
			"apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: puller, namespace: tenant-a}\nimagePullSecrets: [{name: regcred}]\n", findings: 1},
		"image volume": {docs: strings.Replace(pullBase("v1.34.0"), pullSecret, pullSecret+"volumes: [{name: w, image: {reference: \"reg.example.com/a/weights:v1\"}}], ", 1),
			findings: 1, in: "reg.example.com/a/weights"},
		"OpenShift, only the generated secret": {o: openShift, docs: strings.Replace(pullBase("v1.34.0"), "regcred", "default-dockercfg-x7k2p", 1)},
		"OpenShift, internal registry": {o: openShift, findings: 1, docs: strings.Replace(strings.Replace(pullBase("v1.34.0"), "regcred", "default-dockercfg-x7k2p", 1),
			privateRef, "image-registry.openshift-image-registry.svc:5000/tenant-a/model:v1", 1)},
		"OpenShift, a secret of its own": {o: openShift, findings: 1, docs: pullBase("v1.34.0")},
	} {
		found, notes := pullRun(t, c.o, c.docs)
		text := ""
		for _, f := range found {
			text += f.Message
		}
		for _, n := range notes {
			text += n
		}
		if len(found) != c.findings || !strings.Contains(text, c.in) {
			t.Errorf("%s: %d findings, want %d with %q:\n%s", name, len(found), c.findings, c.in, text)
		}
	}
}

// The fingerprint follows the repositories, not their tags, and changes with a
// new one.
func TestImageReuseKey(t *testing.T) {
	key := func(docs string) string {
		found, _ := pullRun(t, rules.Options{}, docs)
		if len(found) != 1 || found[0].AffectedNamespace != "tenant-a" {
			t.Fatalf("%+v", found)
		}
		return found[0].Key
	}
	base := pullBase("v1.34.0")
	first := key(base)
	if got := key(strings.Replace(base, "model:v1", "model:v2@sha256:"+strings.Repeat("0", 64), 1)); got != first {
		t.Errorf("a new tag changes the key: %q, %q", first, got)
	}
	if got := key(base + pullPod("tenant-a", "second", pullSecret, "registry.example.com/a/other")); got == first {
		t.Error("a new repository keeps the key")
	}
	if got := key(base + pullNode("n2", "v1.30.0")); got != first {
		t.Errorf("another node changes the key: %q", got)
	}
}
