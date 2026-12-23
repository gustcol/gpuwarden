// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// pv is a PersistentVolume claimed by a namespace; ns "" leaves claimRef out.
func pv(name, ns, spec string) string {
	if ns != "" {
		spec = "claimRef: {namespace: " + ns + ", name: c}, " + spec
	}
	return "apiVersion: v1\nkind: PersistentVolume\nmetadata: {name: " + name + "}\nspec: {" + spec + "}"
}

func nfsPV(name, ns, server, dir string) string {
	return pv(name, ns, fmt.Sprintf("nfs: {server: %q, path: %q}", server, dir))
}

func csiPV(name, ns, driver, handle, attributes string) string {
	return pv(name, ns, fmt.Sprintf("csi: {driver: %s, volumeHandle: %q, volumeAttributes: {%s}}", driver, handle, attributes))
}

func nfsCSI(name, ns, share, subdir string) string {
	a := "server: filer, share: " + share
	if subdir != "" {
		a += ", subdir: '" + subdir + "'"
	}
	return csiPV(name, ns, "nfs.csi.k8s.io", "h-"+name, a)
}

func nodeSel(host string) string {
	return "nodeAffinity: {required: {nodeSelectorTerms: [{matchExpressions: [{key: kubernetes.io/hostname, operator: In, values: [" + host + "]}]}]}}"
}

func TestSharedVolumeDirectory(t *testing.T) {
	const ceph, weka, vast = "rook-ceph.cephfs.csi.ceph.com", "csi.weka.io", "csi.vastdata.com"
	cephDyn := func(name, ns, path string) string {
		return csiPV(name, ns, ceph, "0001-x-"+name, "clusterID: c1, fsName: fs, subvolumePath: "+path)
	}
	scale := func(name, ns, dir string) string {
		return csiPV(name, ns, "spectrumscale.csi.ibm.com", "1;1;123;AB:CD;;fs-"+name+";"+dir, "")
	}
	cases := []struct {
		name, manifest string
		opts           rules.Options
		want           int
		affected       string // comma separated, in order
		note           string
	}{
		{name: "nfs same directory", manifest: docs(nfsPV("a", "team-a", "filer", "/x/data"), nfsPV("b", "team-b", "FILER.", "/x//data/")), want: 2, affected: "team-a,team-b"},
		{name: "nfs parent", manifest: docs(nfsPV("a", "team-a", "filer", "/x"), nfsPV("b", "team-b", "filer", "/x/b")), want: 1, affected: "team-b"},
		{name: "dot dot", manifest: docs(nfsPV("a", "team-a", "filer", "/x/b/../c"), nfsPV("b", "team-b", "filer", "/x/c")), want: 2},
		{name: "root", manifest: docs(nfsPV("a", "team-a", "filer", "/"), nfsPV("b", "team-b", "filer", "/x/b")), want: 1, affected: "team-b"},
		{name: "name prefix is not a parent", manifest: docs(nfsPV("a", "team-a", "filer", "/x/a"), nfsPV("b", "team-b", "filer", "/x/ab"))},
		{name: "a name and an address are not one server", manifest: docs(nfsPV("a", "team-a", "filer", "/x"), nfsPV("b", "team-b", "10.0.0.1", "/x"))},
		{name: "one address written two ways", manifest: docs(nfsPV("a", "team-a", "[fd00:0::1]", "/x"), nfsPV("b", "team-b", "fd00::1", "/x")), want: 2},
		{name: "same tenant", manifest: docs(nfsPV("a", "team-a", "filer", "/x"), nfsPV("b", "team-a", "filer", "/x"))},
		{name: "system namespace in a cluster", manifest: docs(nfsPV("a", "kube-system", "filer", "/x"), nfsPV("b", "team-b", "filer", "/x/b")), opts: rules.Options{FromCluster: true}},
		{name: "declared platform namespace", manifest: docs(nfsPV("a", "backup", "filer", "/x"), nfsPV("b", "team-b", "filer", "/x/b")), opts: rules.Options{PlatformNamespaces: []string{"backup"}}},
		{name: "not claimed", manifest: docs(nfsPV("a", "", "filer", "/x"), nfsPV("b", "team-b", "filer", "/x"))},
		{name: "joined through the claim", manifest: docs(nfsPV("a", "", "filer", "/x"), nfsPV("b", "team-b", "filer", "/x"),
			"apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: c, namespace: team-a}\nspec: {volumeName: a}"), want: 2},
		{name: "a claim cannot take over a bound volume", manifest: docs(nfsPV("a", "team-a", "filer", "/x"),
			"apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: c, namespace: team-b}\nspec: {volumeName: a}")},
		{name: "released in a cluster", manifest: docs(nfsPV("a", "team-a", "filer", "/x"), nfsPV("b", "team-b", "filer", "/x")+"\nstatus: {phase: Released}"), opts: rules.Options{FromCluster: true}},
		{name: "released says nothing in a file", manifest: docs(nfsPV("a", "team-a", "filer", "/x"), nfsPV("b", "team-b", "filer", "/x")+"\nstatus: {phase: Released}"), want: 2},
		{name: "nfs volume and nfs csi", manifest: docs(nfsPV("a", "team-a", "filer", "/x"), nfsCSI("b", "team-b", "/x", "b")), want: 1, affected: "team-b"},
		{name: "nfs csi dynamic volumes stay quiet", manifest: docs(nfsCSI("a", "team-a", "/x", "pvc-1"), nfsCSI("b", "team-b", "/x", "pvc-2"), nfsCSI("c", "team-c", "/x", "team-c/data"))},
		{name: "nfs csi without subdir", manifest: docs(nfsCSI("a", "team-a", "/x", ""), nfsCSI("b", "team-b", "/x", "pvc-2")), want: 1, affected: "team-b"},
		{name: "nfs without a path", manifest: docs(nfsPV("a", "team-a", "filer", ""), nfsPV("b", "team-b", "filer", "/x")), note: "(PersistentVolume a)"},

		{name: "host path", manifest: docs(pv("a", "team-a", "hostPath: {path: /data}"), pv("b", "team-b", "hostPath: {path: /data/b}")), want: 1, affected: "team-b"},
		{name: "host path on two nodes", manifest: docs(pv("a", "team-a", "hostPath: {path: /d}, "+nodeSel("n1")), pv("b", "team-b", "hostPath: {path: /d}, "+nodeSel("n2")))},
		{name: "local on one node", manifest: docs(pv("a", "team-a", "local: {path: /d}, "+nodeSel("n1")), pv("b", "team-b", "local: {path: /d}, "+nodeSel("n1"))), want: 2},
		{name: "local folders of one disk stay quiet", manifest: docs(pv("a", "team-a", "local: {path: /d/1}, "+nodeSel("n1")), pv("b", "team-b", "local: {path: /d/2}, "+nodeSel("n1")))},
		{name: "local without a node", manifest: docs(pv("a", "team-a", "local: {path: /d}"), pv("b", "team-b", "local: {path: /d}")), note: "node"},
		{name: "cephfs in tree", manifest: docs(pv("a", "team-a", "cephfs: {monitors: ['10.0.0.1:6789', '10.0.0.2:6789']}"), pv("b", "team-b", "cephfs: {monitors: ['10.0.0.2:6789'], path: /v}")), want: 1, affected: "team-b"},

		{name: "cephfs dynamic volumes stay quiet", manifest: docs(cephDyn("a", "team-a", "/volumes/csi/1/u"), cephDyn("b", "team-b", "/volumes/csi/2/u"))},
		{name: "cephfs static parent", manifest: docs(csiPV("a", "team-a", ceph, "mine", "clusterID: c1, fsName: fs, staticVolume: 'true', rootPath: /volumes/csi"), cephDyn("b", "team-b", "/volumes/csi/2/u")), want: 1, affected: "team-b"},
		{name: "cephfs other file system", manifest: docs(csiPV("a", "team-a", ceph, "mine", "clusterID: c1, fsName: other, staticVolume: 'true', rootPath: /"), cephDyn("b", "team-b", "/volumes/csi/2/u"))},

		{name: "weka dynamic volumes stay quiet", manifest: docs(csiPV("a", "team-a", weka, "dir/v1/fs/csi-volumes/a-1", ""), csiPV("b", "team-b", weka, "dir/v1/fs/csi-volumes/b-2", ""))},
		{name: "weka whole file system", manifest: docs(csiPV("a", "team-a", weka, "weka/v2/fs", ""), csiPV("b", "team-b", weka, "dir/v1/fs/csi-volumes/b-2", "")), want: 1, affected: "team-b"},
		{name: "weka other file system", manifest: docs(csiPV("a", "team-a", weka, "weka/v2/fs1", ""), csiPV("b", "team-b", weka, "dir/v1/fs2/x", ""))},
		{name: "weka unknown handle", manifest: csiPV("a", "team-a", weka, "something", ""), note: "(PersistentVolume a)"},

		{name: "vast dynamic volumes stay quiet", manifest: docs(csiPV("a", "team-a", vast, "pvc-1", "root_export: /k8s, vip_pool_name: p"), csiPV("b", "team-b", vast, "pvc-2", "root_export: /k8s, vip_pool_name: p"))},
		{name: "vast another named cluster", manifest: docs(csiPV("a", "team-a", vast, "/k8s/", "vip_pool_name: p"), csiPV("b", "team-b", vast, "pvc-2@one", "root_export: /k8s, vip_pool_name: p"))},
		{name: "vast static parent", manifest: docs(csiPV("a", "team-a", vast, "/k8s/", "vip_pool_name: p"), csiPV("b", "team-b", vast, "pvc-2", "root_export: /k8s, vip_pool_name: p")), want: 1, affected: "team-b"},

		{name: "fsx same file system", manifest: docs(csiPV("a", "team-a", "fsx.csi.aws.com", "fs-1", "dnsname: fs-1.example, mountname: abc"), csiPV("b", "team-b", "fsx.csi.aws.com", "fs-1", "dnsname: fs-1.example, mountname: abc")), want: 2},
		{name: "fsx two file systems", manifest: docs(csiPV("a", "team-a", "fsx.csi.aws.com", "fs-1", "dnsname: fs-1.example, mountname: abc"), csiPV("b", "team-b", "fsx.csi.aws.com", "fs-2", "dnsname: fs-2.example, mountname: abc"))},

		{name: "scale filesets stay quiet", manifest: docs(scale("a", "team-a", "/fs/a/a-data"), scale("b", "team-b", "/fs/b/b-data"))},
		{name: "scale static parent", manifest: docs(csiPV("a", "team-a", "spectrumscale.csi.ibm.com", "123;AB:CD;path=/fs/", ""), scale("b", "team-b", "/fs/b/b-data")), want: 1, affected: "team-b"},

		{name: "beegfs", manifest: docs(csiPV("a", "team-a", "beegfs.csi.netapp.com", "beegfs://mgmt/k8s", ""), csiPV("b", "team-b", "beegfs.csi.netapp.com", "beegfs://MGMT/k8s/pvc-2", "")), want: 1, affected: "team-b"},
		{name: "beegfs dynamic volumes stay quiet", manifest: docs(csiPV("a", "team-a", "beegfs.csi.netapp.com", "beegfs://mgmt/k8s/pvc-1", ""), csiPV("b", "team-b", "beegfs.csi.netapp.com", "beegfs://mgmt/k8s/pvc-2", ""))},

		{name: "unknown driver", manifest: docs(csiPV("a", "team-a", "exa.csi.ddn.com", "x", ""), csiPV("b", "team-b", "exa.csi.ddn.com", "x", "")), note: "exa.csi.ddn.com"},
		{name: "other volume type", manifest: pv("a", "team-a", "iscsi: {targetPortal: t, iqn: q, lun: 0}"), note: "iscsi"},
		{name: "hostile types", manifest: docs(pv("a", "team-a", "nfs: 7"), pv("b", "team-b", "csi: {driver: nfs.csi.k8s.io, volumeHandle: [1], volumeAttributes: {server: 1, share: [2]}}"),
			"apiVersion: v1\nkind: PersistentVolume\nmetadata: {name: c}\nspec: [1]", "apiVersion: v1\nkind: PersistentVolume\nmetadata: {name: d}"), note: "PersistentVolume"},
		{name: "empty input", manifest: "apiVersion: v1\nkind: PersistentVolume\nmetadata: {name: a}\nspec: {}"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := judge(t, c.manifest, c.opts)
			var affected []string
			for _, f := range got.of("GPW-068") {
				affected = append(affected, f.AffectedNamespace)
			}
			if len(affected) != c.want {
				t.Fatalf("%d findings, want %d: %+v", len(affected), c.want, got.of("GPW-068"))
			}
			if c.affected != "" && strings.Join(affected, ",") != c.affected {
				t.Errorf("affected %v, want %s", affected, c.affected)
			}
			if c.note != "" && !strings.Contains(got.said("GPW-068", rules.SkipNotJudged)+got.said("GPW-068", rules.SkipSetting), c.note) {
				t.Errorf("want a note with %q, got %+v", c.note, got.skips)
			}
		})
	}
}

func TestSharedVolumeDirectoryFinding(t *testing.T) {
	manifest := docs(nfsPV("a", "team-a", "filer", "/secret-token/x"), nfsPV("b", "team-b", "filer", "/secret-token/x/b"),
		nfsPV("c", "team-c", "filer", "/secret-token/x/b"))
	f := judge(t, manifest, rules.Options{}).of("GPW-068")
	if len(f) != 2 {
		t.Fatalf("%+v", f)
	}
	for _, x := range f {
		if x.Severity != "high" || x.Kind != "PersistentVolume" || x.Key == "" {
			t.Errorf("%+v", x)
		}
		if strings.Contains(x.Message, "secret-token") || strings.Contains(x.Message, "filer") {
			t.Errorf("message prints a volume value: %s", x.Message)
		}
		if !strings.Contains(x.Message, "a of namespace team-a") {
			t.Errorf("message does not name the other volume: %s", x.Message)
		}
	}
	// A --namespace scan of the tenant that reaches keeps what it reaches.
	if f := judge(t, manifest, rules.Options{Namespaces: []string{"team-a"}}).of("GPW-068"); len(f) != 2 {
		t.Errorf("--namespace of the reaching tenant: %+v", f)
	}
	// Read only on every side is a shared dataset more than a way in.
	ro := docs(pv("a", "team-a", "nfs: {server: s, path: /d, readOnly: true}"), pv("b", "team-b", "nfs: {server: s, path: /d, readOnly: true}"))
	for _, x := range judge(t, ro, rules.Options{}).of("GPW-068") {
		if x.Severity != "medium" {
			t.Errorf("read only: %s", x.Severity)
		}
	}
}

func TestSharedVolumeDirectoryMany(t *testing.T) {
	var all []string
	for i := range 3000 {
		all = append(all, nfsPV(fmt.Sprintf("p%d", i), fmt.Sprintf("team-%d", i%5), "filer", "/x"))
	}
	if f := judge(t, docs(all...), rules.Options{}).of("GPW-068"); len(f) != 3000 {
		t.Fatalf("%d findings, want one per volume", len(f))
	}
}

func TestSharedVolumeNotesAreGrouped(t *testing.T) {
	got := judge(t, docs(csiPV("a", "team-a", "ebs.csi.aws.com", "v1", ""), csiPV("b", "team-b", "ebs.csi.aws.com", "v2", "")), rules.Options{})
	note := got.said("GPW-068", rules.SkipNotJudged)
	if strings.Count(note, "ebs.csi.aws.com") != 1 || !strings.Contains(note, "a, b") {
		t.Errorf("note %q", note)
	}
}

func csiDriver(name, modes string) string {
	return "apiVersion: storage.k8s.io/v1\nkind: CSIDriver\nmetadata: {name: " + name + "}\nspec: {volumeLifecycleModes: " + modes + "}"
}

func wekaPlugin(args string) string {
	return "apiVersion: apps/v1\nkind: DaemonSet\nmetadata: {name: node, namespace: csi-wekafs}\nspec: {template: {spec: {containers: [{name: wekafs, image: quay.io/weka.io/csi-wekafs:v2.9.7, args: [" + args + "]}]}}}"
}

func scaleConfig(data string) string {
	return "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: spectrum-scale-config, namespace: ibm-spectrum-scale-csi}\ndata: {spectrum-scale-config.json: '" + data + "'}"
}

func TestStorageDriverSettings(t *testing.T) {
	cases := []struct {
		name, id, manifest string
		opts               rules.Options
		want               int
		severity, note     string
	}{
		{name: "inline nfs", id: "GPW-069", manifest: csiDriver("nfs.csi.k8s.io", "[Persistent, Ephemeral]"), want: 1, severity: "medium"},
		{name: "inline rook cephfs", id: "GPW-069", manifest: csiDriver("rook-ceph.cephfs.csi.ceph.com", "[Ephemeral]"), want: 1},
		{name: "persistent only", id: "GPW-069", manifest: csiDriver("csi.vastdata.com", "[Persistent]")},
		{name: "no modes", id: "GPW-069", manifest: "apiVersion: storage.k8s.io/v1\nkind: CSIDriver\nmetadata: {name: csi.weka.io}\nspec: {}"},
		{name: "not a file system driver", id: "GPW-069", manifest: csiDriver("secrets-store.csi.k8s.io", "[Ephemeral]")},
		{name: "openshift keeps it to privileged namespaces", id: "GPW-069", manifest: csiDriver("csi.vastdata.com", "[Ephemeral]"), opts: rules.Options{Platform: "openshift"}, want: 1, severity: "low"},
		{name: "openshift opened", id: "GPW-069", manifest: "apiVersion: storage.k8s.io/v1\nkind: CSIDriver\nmetadata: {name: csi.vastdata.com, labels: {security.openshift.io/csi-ephemeral-volume-profile: restricted}}\nspec: {volumeLifecycleModes: [Ephemeral]}", opts: rules.Options{Platform: "openshift"}, want: 1, severity: "medium"},
		{name: "wrong type", id: "GPW-069", manifest: csiDriver("csi.weka.io", "Ephemeral"), note: "csi.weka.io"},

		{name: "weka native", id: "GPW-070", manifest: wekaPlugin("'--drivername=csi.weka.io'")},
		{name: "weka nfs", id: "GPW-070", manifest: wekaPlugin("--usenfs"), want: 1, severity: "high"},
		{name: "weka failback", id: "GPW-070", manifest: wekaPlugin("'--allownfsfailback=true'"), want: 1, severity: "medium"},
		{name: "weka off", id: "GPW-070", manifest: wekaPlugin("'--usenfs=false', '--allownfsfailback', '--allownfsfailback=false'")},
		{name: "another program", id: "GPW-070", manifest: "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: team}\nspec: {containers: [{name: c, image: i, args: [--usenfs]}]}"},

		{name: "scale without verification", id: "GPW-071", manifest: scaleConfig(`{"clusters":[{"id":"1","secureSslMode":false},{"id":"2","secureSslMode":true}]}`), want: 1, severity: "medium"},
		{name: "scale verified", id: "GPW-071", manifest: scaleConfig(`{"clusters":[{"id":"1","secureSslMode":true}]}`)},
		{name: "scale operator object", id: "GPW-071", manifest: "apiVersion: csi.ibm.com/v1\nkind: CSIScaleOperator\nmetadata: {name: o, namespace: scale}\nspec: {clusters: [{id: '1'}]}", want: 1},
		{name: "scale broken", id: "GPW-071", manifest: scaleConfig(`{"clusters":`), note: "spectrum-scale-config"},
		{name: "scale wrong type", id: "GPW-071", manifest: scaleConfig(`{"clusters":[{"id":"1","secureSslMode":"yes"}]}`), want: 0, note: "spectrum-scale-config"},
	}
	for _, c := range cases {
		t.Run(c.id+" "+c.name, func(t *testing.T) {
			got := judge(t, c.manifest, c.opts)
			f := got.of(c.id)
			if len(f) != c.want {
				t.Fatalf("%d findings, want %d: %+v", len(f), c.want, f)
			}
			if c.severity != "" && f[0].Severity != c.severity {
				t.Errorf("severity %s, want %s", f[0].Severity, c.severity)
			}
			if c.note != "" && !strings.Contains(got.said(c.id, rules.SkipNotJudged)+got.said(c.id, rules.SkipSetting), c.note) {
				t.Errorf("want a note with %q, got %+v", c.note, got.skips)
			}
		})
	}
}

func TestKubeletVolumeHostPath(t *testing.T) {
	for path, want := range map[string]int{
		"/var/lib/kubelet/pods": 1, "/var/lib/kubelet/pods/x/volumes": 1, "/var/lib/kubelet/plugins/kubernetes.io/csi": 1,
		"/var/lib/kubelet": 1, "/var/lib": 1, "/var": 1, "/": 1, "/var//lib/x/../kubelet/pods/": 1, "/var/lib/csi-wekafs-data": 1,
		"/var/lib/kubelet/podsx": 0, "/var/lib/kubelet/pod-resources": 0, "/var/log": 0, "/data": 0, "": 0,
	} {
		m := "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: team}\nspec: {containers: [{name: c, image: i}], volumes: [{name: v, hostPath: {path: '" + path + "'}}]}"
		f := judge(t, m, rules.Options{}).of("GPW-072")
		if len(f) != want {
			t.Errorf("%q: %d findings, want %d", path, len(f), want)
		}
		if len(f) == 1 && f[0].Severity != "critical" {
			t.Errorf("%q: %s", path, f[0].Severity)
		}
		// GPW-006 stays as it was.
		if g := judge(t, m, rules.Options{}).of("GPW-006"); path != "" && (len(g) != 1 || g[0].Severity != "medium") {
			t.Errorf("%q GPW-006: %+v", path, g)
		}
	}
	m := "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: csi}\nspec: {containers: [{name: c, image: i}], volumes: [{name: v, hostPath: {path: /var/lib/kubelet/pods}}]}"
	if f := judge(t, m, rules.Options{PlatformNamespaces: []string{"csi"}}).of("GPW-072"); len(f) != 0 {
		t.Errorf("declared platform namespace: %+v", f)
	}
}

func TestSharedStorageRefused(t *testing.T) {
	rs, _ := rules.Default()
	for kind, id := range map[string]string{"PersistentVolume": "GPW-068", "CSIDriver": "GPW-069"} {
		skips := rules.Skips(rs, rules.Options{FromCluster: true, NotCollected: map[string]bool{kind: true}})
		ok := false
		for _, s := range skips {
			ok = ok || s.RuleID == id && s.Reason == rules.SkipNotCollected && !s.Partial && strings.Contains(s.Detail, kind)
		}
		if !ok || !rules.Incomplete(skips) {
			t.Errorf("%s: %+v", kind, skips)
		}
	}
}
