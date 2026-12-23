// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

func apiServer(typ string) string {
	return "apiVersion: config.openshift.io/v1\nkind: APIServer\nmetadata: {name: cluster}\nspec: {encryption: {type: '" + typ + "'}}"
}

func kubeAPIServer(name, ns, flag string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: " + name + ", namespace: " + ns + ", labels: {component: kube-apiserver, tier: control-plane}}\n" +
		"spec: {containers: [{name: kube-apiserver, image: i, command: [kube-apiserver, '--v=2'" + flag + "]}]}"
}

func sc(name, provisioner, params string) string {
	return "apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: " + name + "}\nprovisioner: " + provisioner + "\nparameters: {" + params + "}"
}

func pvc(ns, name, class string) string {
	spec := ""
	if class != "-" {
		spec = "storageClassName: " + class
	}
	return "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: " + name + ", namespace: " + ns + "}\nspec: {" + spec + "}"
}

func cilium(ns, data string) string {
	return "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: cilium-config, namespace: " + ns + "}\ndata: {" + data + "}"
}

func felix(spec string) string {
	return "apiVersion: crd.projectcalico.org/v1\nkind: FelixConfiguration\nmetadata: {name: default}\nspec: {" + spec + "}"
}

func ovn(ipsec string) string {
	return "apiVersion: operator.openshift.io/v1\nkind: Network\nmetadata: {name: cluster}\nspec: {defaultNetwork: {type: OVNKubernetes, ovnKubernetesConfig: {" + ipsec + "}}}"
}

func TestEncryptionRules(t *testing.T) {
	local := sc("local", "rancher.io/local-path", "")
	cases := []struct {
		name, id, manifest string
		opts               rules.Options
		want               int
		severity, contains string
		note               string
	}{
		{name: "openshift off", id: "GPW-320", manifest: apiServer(""), want: 1, severity: "low"},
		{name: "openshift identity declared", id: "GPW-320", manifest: apiServer("identity"), opts: declared, want: 1, severity: "medium"},
		{name: "openshift on", id: "GPW-320", manifest: apiServer("aescbc")},
		{name: "openshift kms", id: "GPW-320", manifest: apiServer("KMS")},
		{name: "openshift unknown", id: "GPW-320", manifest: apiServer("rot13"), note: "rot13"},
		{name: "an APIServer object cannot hide a missing flag", id: "GPW-320", manifest: docs(apiServer("aescbc"), kubeAPIServer("a", "kube-system", "")), want: 1},
		{name: "nor can the platform", id: "GPW-320", manifest: kubeAPIServer("a", "kube-system", ""), opts: rules.Options{Platform: "openshift"}, want: 1},
		{name: "openshift not in the input", id: "GPW-320", manifest: local, opts: rules.Options{Platform: "openshift"}, note: "APIServer"},
		{name: "no flag", id: "GPW-320", manifest: docs(kubeAPIServer("a", "kube-system", ""), kubeAPIServer("b", "kube-system", "")), want: 1, severity: "low", contains: "2"},
		{name: "flag", id: "GPW-320", manifest: kubeAPIServer("a", "kube-system", ", '--encryption-provider-config=/etc/enc.yaml'"), note: "not read"},
		{name: "one of two without the flag", id: "GPW-320", manifest: docs(kubeAPIServer("a", "kube-system", ", '--encryption-provider-config=/e'"), kubeAPIServer("b", "kube-system", "")), want: 1, contains: "may be stored"},
		{name: "not visible", id: "GPW-320", manifest: local, note: "not visible"},
		{name: "a tenant pod is not the API server", id: "GPW-320", manifest: kubeAPIServer("a", "team", ""), note: "not visible"},

		{name: "statefulset template", id: "GPW-321", manifest: docs(local, "apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: s, namespace: team}\nspec: {volumeClaimTemplates: [{spec: {storageClassName: local}}]}"), want: 1},
		{name: "template with its claims read", id: "GPW-321", manifest: docs("apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: now, annotations: {storageclass.kubernetes.io/is-default-class: 'true'}}\nprovisioner: rancher.io/local-path", sc("c", "rbd.csi.ceph.com", "encrypted: 'true'"), "apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: s, namespace: team}\nspec: {replicas: 2, volumeClaimTemplates: [{metadata: {name: d}, spec: {}}]}", pvc("team", "d-s-0", "c"), pvc("team", "d-s-1", "c")), opts: rules.Options{FromCluster: true}},
		{name: "in files the template still counts", id: "GPW-321", manifest: docs("apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: now, annotations: {storageclass.kubernetes.io/is-default-class: 'true'}}\nprovisioner: rancher.io/local-path", sc("c", "rbd.csi.ceph.com", "encrypted: 'true'"), "apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: s, namespace: team}\nspec: {replicas: 2, volumeClaimTemplates: [{metadata: {name: d}, spec: {}}]}", pvc("team", "d-s-0", "c"), pvc("team", "d-s-1", "c")), want: 1},
		{name: "template with one claim missing", id: "GPW-321", manifest: docs("apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: now, annotations: {storageclass.kubernetes.io/is-default-class: 'true'}}\nprovisioner: rancher.io/local-path", sc("c", "rbd.csi.ceph.com", "encrypted: 'true'"), "apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: s, namespace: team}\nspec: {replicas: 2, volumeClaimTemplates: [{metadata: {name: d}, spec: {}}]}", pvc("team", "d-s-0", "c")), want: 1, opts: rules.Options{FromCluster: true}},
		{name: "ephemeral volume", id: "GPW-321", manifest: docs(local, pod("team", "a", "", "", "volumes: [{name: v, ephemeral: {volumeClaimTemplate: {spec: {storageClassName: local}}}}]")), want: 1},
		{name: "no default class", id: "GPW-321", manifest: pvc("team", "a", "-"), note: "no default"},
		{name: "local path", id: "GPW-321", manifest: docs(local, pvc("team", "a", "local"), pvc("other", "b", "local")), want: 1, severity: "low", contains: "other, team"},
		{name: "ceph off", id: "GPW-321", manifest: docs(sc("c", "rook-ceph.rbd.csi.ceph.com", "pool: p"), pvc("team", "a", "c")), want: 1},
		{name: "cephfs false", id: "GPW-321", manifest: docs(sc("c", "cephfs.csi.ceph.com", "encrypted: 'false'"), pvc("team", "a", "c")), want: 1},
		{name: "longhorn declared", id: "GPW-321", manifest: docs(sc("c", "driver.longhorn.io", ""), pvc("cc", "a", "c")), opts: declared, want: 1, severity: "medium"},
		{name: "declared and not", id: "GPW-321", manifest: docs(sc("c", "driver.longhorn.io", ""), pvc("cc", "a", "c"), pvc("team", "b", "c")), opts: declared, want: 2},
		{name: "default class", id: "GPW-321", manifest: docs("apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: d, annotations: {storageclass.kubernetes.io/is-default-class: 'true'}}\nprovisioner: rancher.io/local-path", pvc("team", "a", "-")), want: 1},
		{name: "ceph on", id: "GPW-321", manifest: docs(sc("c", "rbd.csi.ceph.com", "encrypted: 'true'"), pvc("team", "a", "c"))},
		{name: "a second definition cannot hide", id: "GPW-321", manifest: docs(sc("c", "driver.longhorn.io", ""), sc("c", "driver.longhorn.io", "encrypted: 'true'"), pvc("team", "a", "c")), want: 1},
		{name: "unused", id: "GPW-321", manifest: local},
		{name: "system claim", id: "GPW-321", manifest: docs(local, pvc("kube-system", "a", "local")), opts: rules.Options{FromCluster: true}},
		{name: "in files kube-system counts", id: "GPW-321", manifest: docs(local, pvc("kube-system", "a", "local")), want: 1},
		{name: "declared system namespace", id: "GPW-321", manifest: docs(local, pvc("infra", "a", "local")), opts: rules.Options{SystemNamespaces: []string{"inf*"}}},
		{name: "cloud disk", id: "GPW-321", manifest: docs(sc("c", "ebs.csi.aws.com", ""), pvc("team", "a", "c")), note: "ebs.csi.aws.com"},
		{name: "cloud disk set", id: "GPW-321", manifest: docs(sc("c", "ebs.csi.aws.com", "encrypted: 'true'"), pvc("team", "a", "c"))},
		{name: "unknown provisioner", id: "GPW-321", manifest: docs(sc("c", "vendor.example/disk", ""), pvc("team", "a", "c")), note: "vendor.example/disk"},
		{name: "class not read", id: "GPW-321", manifest: pvc("team", "a", "gone"), note: "gone"},

		{name: "cilium off", id: "GPW-322", manifest: cilium("kube-system", "enable-ipv4: 'true'"), want: 1, severity: "low"},
		{name: "cilium off declared", id: "GPW-322", manifest: cilium("kube-system", "enable-wireguard: 'false'"), opts: declared, want: 1, severity: "medium"},
		{name: "cilium wireguard", id: "GPW-322", manifest: cilium("kube-system", "enable-wireguard: 'true'"), note: "RDMA"},
		{name: "cilium ipsec", id: "GPW-322", manifest: cilium("cilium", "enable-ipsec: 'true'"), note: "RDMA"},
		{name: "cilium ztunnel", id: "GPW-322", manifest: cilium("kube-system", "enable-ztunnel: 'true'"), note: "ztunnel"},
		{name: "a tenant ConfigMap is not Cilium", id: "GPW-322", manifest: cilium("team", "enable-ipv4: 'true'"), note: "not recognized"},
		{name: "calico off", id: "GPW-322", manifest: felix("logSeverityScreen: Info"), want: 1},
		{name: "calico on", id: "GPW-322", manifest: felix("wireguardEnabled: true, wireguardEnabledV6: true"), note: "RDMA"},
		{name: "calico v4", id: "GPW-322", manifest: felix("wireguardEnabled: true"), note: "IPv6 is not covered"},
		{name: "calico v6 only", id: "GPW-322", manifest: felix("wireguardEnabledV6: true"), note: "IPv6 only"},
		{name: "ovn default", id: "GPW-322", manifest: ovn(""), want: 1},
		{name: "ovn disabled", id: "GPW-322", manifest: ovn("ipsecConfig: {mode: Disabled}"), want: 1},
		{name: "ovn full", id: "GPW-322", manifest: ovn("ipsecConfig: {mode: Full}"), note: "RDMA"},
		{name: "ovn external", id: "GPW-322", manifest: ovn("ipsecConfig: {mode: External}"), note: "External"},
		{name: "ovn old empty", id: "GPW-322", manifest: ovn("ipsecConfig: {}"), note: "no mode"},
		{name: "unknown plugin", id: "GPW-322", manifest: local, note: "not recognized"},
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
			}
			if c.note != "" && !strings.Contains(got.said(c.id, rules.SkipNotJudged)+got.said(c.id, rules.SkipNotCovered), c.note) {
				t.Errorf("want a note with %q, got %+v", c.note, got.skips)
			}
		})
	}
}

// An ordinary cluster gets nothing above low from these rules.
func TestEncryptionRulesStayLowWithoutAClaim(t *testing.T) {
	got := judge(t, docs(apiServer(""), ovn(""), sc("c", "driver.longhorn.io", ""), pvc("team", "a", "c"),
		pod("team", "p", "", "", "")), rules.Options{})
	for _, id := range []string{"GPW-320", "GPW-321", "GPW-322"} {
		f := got.of(id)
		if len(f) != 1 || f[0].Severity != "low" {
			t.Errorf("%s: %+v", id, f)
		}
	}
}

func TestSlurmTLS(t *testing.T) {
	rs, err := rules.DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		config, note string
		want         int
	}{
		"none":        {config: "SLURM_VERSION = 25.05.0\nTLSType = tls/none", want: 1},
		"s2n":         {config: "SLURM_VERSION = 25.11.2\nTLSType = tls/s2n"},
		"old":         {config: "SLURM_VERSION = 24.11.5\nTLSType = tls/none", note: "25.05"},
		"no key":      {config: "SLURM_VERSION = 25.11.2", note: "no TLSType"},
		"no version":  {config: "TLSType = tls/none", note: "SLURM_VERSION", want: 1},
		"other value": {config: "SLURM_VERSION = 25.11.2\nTLSType = tls/other", note: "tls/other"},
	} {
		t.Run(name, func(t *testing.T) {
			res := collect.BuildSlurm(map[string][]byte{"config": []byte(c.config)}).Resources
			var f []rules.Finding
			opts := rules.Options{Platform: rules.PlatformSlurm}
			for _, x := range rules.EvaluateWith(rs, res, opts) {
				if x.RuleID == "GPW-130" {
					f = append(f, x)
				}
			}
			if len(f) != c.want {
				t.Fatalf("%d findings, want %d: %+v", len(f), c.want, f)
			}
			if c.want == 1 && f[0].Severity != "low" {
				t.Errorf("severity %s", f[0].Severity)
			}
			said := ""
			for _, s := range append(rules.VersionNotes(rs, res, opts), rules.SettingNotes(rs, res, opts)...) {
				if s.RuleID == "GPW-130" {
					said += s.Detail
				}
			}
			if !strings.Contains(said, c.note) {
				t.Errorf("notes %q lack %q", said, c.note)
			}
		})
	}
}

// Only the named Cilium keys are kept, and a GPU config is never trimmed away
// because of its name.
func TestFilterConfigMaps(t *testing.T) {
	res, err := collect.Decode([]byte(docs(
		cilium("kube-system", "enable-wireguard: 'true', cluster-name: secretive"),
		"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: cilium-config, namespace: team}\ndata: {c: 'sharing: {timeSlicing: {}}'}",
		"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: other, namespace: kube-system}\ndata: {a: b}",
	)))
	if err != nil {
		t.Fatal(err)
	}
	got := collect.FilterConfigMaps(res)
	if len(got) != 2 {
		t.Fatalf("kept %d: %v", len(got), got)
	}
	if d := model.Map(got[0], "data"); len(d) != 1 || d["enable-wireguard"] != "true" {
		t.Errorf("data %v", d)
	}
	if model.Str(got[1], "data", "c") == "" {
		t.Error("the GPU config lost its body")
	}
}

// A claim's class is resolved as Kubernetes resolves it: the beta annotation,
// then spec.storageClassName, then every default class.
func TestVolumeClassResolution(t *testing.T) {
	plain := sc("plain", "driver.longhorn.io", "")
	sealed := sc("sealed", "driver.longhorn.io", "encrypted: 'true'")
	def := func(name, key, params string) string {
		return "apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: " + name + ", annotations: {" + key +
			": 'true'}}\nprovisioner: driver.longhorn.io\nparameters: {" + params + "}"
	}
	const ga, beta = "storageclass.kubernetes.io/is-default-class", "storageclass.beta.kubernetes.io/is-default-class"
	claim := func(meta, spec string) string {
		return "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: c, namespace: team" + meta + "}\nspec: {" + spec + "}"
	}
	ann := func(class string) string {
		return ", annotations: {volume.beta.kubernetes.io/storage-class: '" + class + "'}"
	}
	set := func(meta string) string {
		return "apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: s, namespace: team}\n" +
			"spec: {volumeClaimTemplates: [{metadata: {name: d" + meta + "}, spec: {storageClassName: sealed}}]}"
	}
	for name, c := range map[string]struct {
		manifest string
		opts     rules.Options
		want     int
	}{
		"annotation wins over the field":          {docs(plain, sealed, claim(ann("plain"), "storageClassName: sealed")), rules.Options{}, 1},
		"both are judged when they differ":        {docs(plain, sealed, claim(ann("sealed"), "storageClassName: plain")), rules.Options{}, 1},
		"also on a cluster":                       {docs(plain, sealed, claim(ann("sealed"), "storageClassName: plain")), rules.Options{FromCluster: true}, 1},
		"an empty annotation hides nothing":       {docs(plain, claim(ann(""), "storageClassName: plain")), rules.Options{}, 1},
		"nor on a cluster":                        {docs(plain, claim(ann(""), "storageClassName: plain")), rules.Options{FromCluster: true}, 1},
		"empty annotation, no field":              {docs(def("d", ga, ""), claim(ann(""), "")), rules.Options{}, 1},
		"empty annotation on a template":          {docs(plain, strings.Replace(set(ann("")), "sealed", "plain", 1)), rules.Options{}, 1},
		"empty annotation on an ephemeral volume": {docs(plain, pod("team", "a", "", "", "volumes: [{name: v, ephemeral: {volumeClaimTemplate: {metadata: {annotations: {volume.beta.kubernetes.io/storage-class: ''}}, spec: {storageClassName: plain}}}}]")), rules.Options{}, 1},
		"template annotation":                     {docs(plain, sealed, set(ann("plain"))), rules.Options{}, 1},
		"beta default annotation":                 {docs(def("d", beta, ""), claim("", "")), rules.Options{}, 1},
		"all default classes are judged":          {docs(def("a", ga, "encrypted: 'true'"), def("b", beta, ""), claim("", "")), rules.Options{}, 1},
		"live template with named class":          {docs(plain, sealed, set(ann("plain")), pvc("team", "d-s-0", "sealed")), rules.Options{FromCluster: true}, 1},
	} {
		if f := judge(t, c.manifest, c.opts).of("GPW-321"); len(f) != c.want {
			t.Errorf("%s: %d findings, want %d: %+v", name, len(f), c.want, f)
		}
	}
}

// A claim that asks for no class is said, not passed over.
func TestVolumeClaimWithoutClass(t *testing.T) {
	const want = "asks for no StorageClass"
	for name, manifest := range map[string]string{
		"empty field":            pvc("team", "a", "''"),
		"bound by volume name":   "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: c, namespace: team}\nspec: {storageClassName: '', volumeName: pv}",
		"empty annotation alone": "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: c, namespace: team, annotations: {volume.beta.kubernetes.io/storage-class: ''}}\nspec: {}",
		"ephemeral volume":       pod("team", "a", "", "", "volumes: [{name: v, ephemeral: {volumeClaimTemplate: {spec: {storageClassName: ''}}}}]"),
		"statefulset template":   "apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: s, namespace: team}\nspec: {volumeClaimTemplates: [{spec: {storageClassName: ''}}]}",
	} {
		got := judge(t, manifest, rules.Options{})
		if !strings.Contains(got.said("GPW-321", rules.SkipNotJudged), want) {
			t.Errorf("%s: %+v", name, got.skips)
		}
	}
}

// An encryption flag without a file is no encryption.
func TestEmptyEncryptionFlag(t *testing.T) {
	const f = "--encryption-provider-config"
	for name, c := range map[string]struct {
		flags string
		want  int
	}{
		"empty value":        {", '" + f + "='", 1},
		"last one wins":      {", '" + f + "=/etc/e', '" + f + "='", 1},
		"nothing follows":    {", '" + f + "'", 1},
		"a flag follows":     {", '" + f + "', '--v=4'", 1},
		"value as next word": {", '" + f + "', /etc/e", 0},
		"set after empty":    {", '" + f + "=', '" + f + "=/etc/e'", 0},
	} {
		if got := judge(t, kubeAPIServer("a", "kube-system", c.flags), rules.Options{}).of("GPW-320"); len(got) != c.want {
			t.Errorf("%s: %d findings, want %d", name, len(got), c.want)
		}
	}
}

// The API server drops a null, so it is the same as no field: the claim gets
// the default class. An empty name asks for no class.
func TestVolumeClassNull(t *testing.T) {
	def := "apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: d, annotations: {storageclass.kubernetes.io/is-default-class: 'true'}}\nprovisioner: rancher.io/local-path"
	claim := func(spec string) string {
		return "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: c, namespace: team}\nspec:\n  " + spec
	}
	set := func(spec string) string {
		return "apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: s, namespace: team}\nspec:\n  volumeClaimTemplates:\n  - metadata: {name: d}\n    spec:\n      " + spec
	}
	eph := func(spec string) string {
		return pod("team", "a", "", "", "volumes: [{name: v, ephemeral: {volumeClaimTemplate: {spec: {"+spec+"}}}}]")
	}
	for shape, make := range map[string]func(string) string{"claim": claim, "template": set, "ephemeral": eph} {
		for _, field := range []string{"storageClassName: null", "storageClassName: "} {
			got := judge(t, docs(def, make(field)), rules.Options{})
			if len(got.of("GPW-321")) != 1 {
				t.Errorf("%s %q: %+v %+v", shape, field, got.findings, got.said("GPW-321", rules.SkipNotJudged))
			}
		}
		got := judge(t, docs(def, make("storageClassName: ''")), rules.Options{})
		if len(got.of("GPW-321")) != 0 || !strings.Contains(got.said("GPW-321", rules.SkipNotJudged), "asks for no StorageClass") {
			t.Errorf("%s empty: %+v", shape, got.findings)
		}
	}
	null := "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: c, namespace: team, annotations: {volume.beta.kubernetes.io/storage-class: null}}\nspec: {}"
	if got := judge(t, docs(def, null), rules.Options{}); len(got.of("GPW-321")) != 1 ||
		strings.Contains(got.said("GPW-321", rules.SkipNotJudged), "asks for no") {
		t.Errorf("null annotation: %+v", got.findings)
	}
}

// A value of the wrong type ends in a finding or makes the scan incomplete: a
// note alone would let a pull request close an alert.
func TestWrongTypesAreSaid(t *testing.T) {
	sealed := "apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: d, annotations: {storageclass.kubernetes.io/is-default-class: 'true'}}\nprovisioner: driver.longhorn.io\nparameters: {encrypted: 'true'}"
	claim := func(meta, spec string) string {
		return "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: c, namespace: team" + meta + "}\nspec: " + spec
	}
	ovnOdd := "apiVersion: operator.openshift.io/v1\nkind: Network\nmetadata: {name: cluster}\nspec: "
	on := cilium("kube-system", "enable-wireguard: 'true'")
	for name, c := range map[string]struct{ id, manifest, want string }{
		"class name is a number":     {"GPW-321", docs(sealed, claim("", "{storageClassName: 5}")), "not a string"},
		"class name is a list":       {"GPW-321", docs(sealed, claim("", "{storageClassName: [a]}")), "not a string"},
		"annotation is a number":     {"GPW-321", docs(sealed, claim(", annotations: {volume.beta.kubernetes.io/storage-class: 5}", "{}")), "not a string"},
		"claim spec is a list":       {"GPW-321", docs(sealed, claim("", "[a]")), "not a map"},
		"ephemeral template":         {"GPW-321", pod("team", "a", "", "", "volumes: [{name: v, ephemeral: {volumeClaimTemplate: 5}}]"), "not a map"},
		"ephemeral":                  {"GPW-321", pod("team", "a", "", "", "volumes: [{name: v, ephemeral: [a]}]"), "not a map"},
		"default annotation is bool": {"GPW-321", docs(strings.Replace(sealed, "'true'}}", "true}}", 1), claim("", "{}")), "not a string"},
		"network type is a number":   {"GPW-322", docs(on, ovnOdd+"{defaultNetwork: {type: 5}}"), "not a string"},
		"default network is a list":  {"GPW-322", docs(on, ovnOdd+"{defaultNetwork: [a]}"), "not a string"},
		"template is a number":       {"GPW-321", docs(sealed, "apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: s, namespace: team}\nspec: {volumeClaimTemplates: [5]}"), "not a map"},
		"template metadata":          {"GPW-321", docs(sealed, "apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: s, namespace: team}\nspec: {volumeClaimTemplates: [{metadata: [a], spec: {}}]}"), "not a map"},
		"template annotations":       {"GPW-321", docs(sealed, "apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: s, namespace: team}\nspec: {volumeClaimTemplates: [{metadata: {annotations: [a]}, spec: {}}]}"), "not a map"},
		"provisioner is a number":    {"GPW-321", docs(sc("c", "5", ""), pvc("team", "a", "c")), "wrong type"},
		"EBS encrypted is a bool":    {"GPW-321", docs(sc("c", "ebs.csi.aws.com", "encrypted: true"), pvc("team", "a", "c")), "wrong type"},
		"EBS parameters are a list":  {"GPW-321", docs(strings.Replace(sc("c", "ebs.csi.aws.com", ""), "{}", "[a]", 1), pvc("team", "a", "c")), "wrong type"},
		"API server label":           {"GPW-320", strings.Replace(kubeAPIServer("a", "kube-system", ""), "component: kube-apiserver", "component: 5", 1), "not a string"},
		"Calico v4 is a string":      {"GPW-322", felix("wireguardEnabled: 'false', wireguardEnabledV6: true"), "not true or false"},
		"Calico v6 is a string":      {"GPW-322", felix("wireguardEnabled: true, wireguardEnabledV6: 'true'"), "not true or false"},
		"IPsec mode is a number":     {"GPW-322", ovn("ipsecConfig: {mode: 5}"), "not a string"},
		"Cilium beside ztunnel":      {"GPW-322", cilium("kube-system", "enable-ztunnel: 'true', enable-wireguard: true"), "not a string"},
	} {
		got := judge(t, c.manifest, rules.Options{})
		if s := got.said(c.id, rules.SkipSetting); !strings.Contains(s, c.want) || !rules.Incomplete(got.skips) {
			t.Errorf("%s: %q %+v %+v", name, s, got.findings, got.skips)
		}
	}
	for name, c := range map[string]struct{ id, manifest string }{
		"parameters are a list":       {"GPW-321", docs("apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: c}\nprovisioner: driver.longhorn.io\nparameters: [a]", pvc("team", "a", "c"))},
		"encrypted is a number":       {"GPW-321", docs(sc("c", "driver.longhorn.io", "encrypted: 1"), pvc("team", "a", "c"))},
		"cilium value is a list":      {"GPW-322", cilium("kube-system", "enable-wireguard: [a]")},
		"flag command is a number":    {"GPW-320", strings.Replace(kubeAPIServer("a", "kube-system", ""), "[kube-apiserver, '--v=2']", "5", 1)},
		"rdma quantity is a list":     {"GPW-323", docs(snp, strings.Replace(pod("team", "a", "kata-qemu-snp", "", ""), "image: i", "image: i, resources: {limits: {rdma/x: [1]}}", 1))},
		"networks annotation is list": {"GPW-323", docs(snp, pod("team", "a", "kata-qemu-snp", "k8s.v1.cni.cncf.io/networks: [a]", ""))},
	} {
		if got := judge(t, c.manifest, rules.Options{}); len(got.of(c.id)) != 1 {
			t.Errorf("%s: %+v %+v", name, got.findings, got.skips)
		}
	}
}

// A value that can be read and is not known stays a note.
func TestUnknownValuesDoNotMakeTheScanIncomplete(t *testing.T) {
	for name, manifest := range map[string]string{
		"encryption type": apiServer("rot13"),
		"provisioner":     docs(sc("c", "vendor.example/disk", ""), pvc("team", "a", "c")),
		"class":           pvc("team", "a", "gone"),
		"IPsec mode":      ovn("ipsecConfig: {mode: Sometimes}"),
	} {
		if got := judge(t, manifest, rules.Options{}); rules.Incomplete(got.skips) {
			t.Errorf("%s: %+v", name, got.skips)
		}
	}
}
