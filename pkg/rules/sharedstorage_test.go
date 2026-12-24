// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/internal/costtest"
	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/model"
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
	const bucket = "bucket_name: shared, export_path: /b/shared, root_export: /, vip_pool_name: p"
	const snapshot = "root_export: /k8s, vip_pool_name: p, snapshot_base_path: pvc-9/.snapshot/x"
	var hosts []string
	for i := range 65 {
		hosts = append(hosts, fmt.Sprintf("n%d", i))
	}
	manyNodes := strings.Join(hosts, ", ")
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

		{name: "v4 mapped address", manifest: docs(nfsPV("a", "team-a", "::ffff:10.0.0.1", "/x"), nfsPV("b", "team-b", "10.0.0.1", "/x")), want: 2},
		{name: "vast two volumes on one bucket", manifest: docs(csiPV("a", "team-a", vast, "pvc-1", bucket), csiPV("b", "team-b", vast, "pvc-2", bucket)), want: 2},
		{name: "vast bucket and its directory", manifest: docs(csiPV("a", "team-a", vast, "b1", bucket), csiPV("b", "team-b", vast, "/b/shared", "vip_pool_name: p")), want: 2},
		{name: "vast two volumes on one snapshot", manifest: docs(csiPV("a", "team-a", vast, "pvc-1", snapshot), csiPV("b", "team-b", vast, "pvc-2", snapshot)), want: 2},
		{name: "vast snapshot of another volume", manifest: docs(csiPV("a", "team-a", vast, "s1", snapshot), csiPV("b", "team-b", vast, "pvc-9", "root_export: /k8s, vip_pool_name: p")), want: 1, affected: "team-a"},
		{name: "vast schema 2", manifest: docs(csiPV("a", "team-a", vast, "pvc-1", "schema: '2', export_path: /k8s/x, vip_pool_name: p"), csiPV("b", "team-b", vast, "/k8s/x", "vip_pool_name: p")), want: 2},
		{name: "vast schema 2 beats the handle", manifest: docs(csiPV("a", "team-a", vast, "/elsewhere", "schema: '2', export_path: /k8s/x, vip_pool_name: p"), csiPV("b", "team-b", vast, "/k8s/x", "vip_pool_name: p")), want: 2},
		{name: "vast static handle with a cluster", manifest: docs(csiPV("a", "team-a", vast, "/k8s@one", "vip_pool_name: p"), csiPV("b", "team-b", vast, "pvc-2@one", "root_export: /k8s, vip_pool_name: p")), want: 1, affected: "team-b"},
		{name: "vast bucket without a path", manifest: csiPV("a", "team-a", vast, "pvc-1", "bucket_name: b, root_export: /k8s"), note: "(PersistentVolume a)"},
		{name: "vast inline attribute", manifest: csiPV("a", "team-a", vast, "pvc-1", "csi.storage.k8s.io/ephemeral: 'true', root_export: /k8s"), note: "(PersistentVolume a)"},
		{name: "vast another cluster is noted", manifest: docs(csiPV("a", "team-a", vast, "/k8s", "vip_pool_name: p"), csiPV("b", "team-b", vast, "pvc-2@one", "root_export: /k8s, vip_pool_name: p")), note: "was not judged"},
		{name: "vast two pools are noted", manifest: docs(csiPV("a", "team-a", vast, "/k8s", "vip_pool_name: p"), csiPV("b", "team-b", vast, "/k8s", "vip_pool_name: q")), note: "was not judged"},
		{name: "cephfs two cluster ids are noted", manifest: docs(csiPV("a", "team-a", ceph, "m", "clusterID: rook-ceph, fsName: fs, staticVolume: 'true', rootPath: /"), cephDyn("b", "team-b", "/volumes/g/s/u")), note: "was not judged"},

		{name: "fsx default mount name", manifest: docs(csiPV("a", "team-a", "fsx.csi.aws.com", "fs-1", "dnsname: fs-1.example"), csiPV("b", "team-b", "fsx.csi.aws.com", "fs-1", "dnsname: fs-1.example, mountname: fsx")), want: 2},
		{name: "weka snapshot is not the live directory", manifest: docs(csiPV("a", "team-a", weka, "dir/v1/fs:s1/x", ""), csiPV("b", "team-b", weka, "dir/v1/fs/x", ""))},
		{name: "weka one snapshot", manifest: docs(csiPV("a", "team-a", weka, "weka/v2/fs:s1", ""), csiPV("b", "team-b", weka, "dir/v1/fs:s1/x", "")), want: 1, affected: "team-b"},
		{name: "weka whole file system holds snapshots", manifest: docs(csiPV("a", "team-a", weka, "weka/v2/fs", ""), csiPV("b", "team-b", weka, "weka/v2/fs:s1", "")), want: 1, affected: "team-b"},
		{name: "nfs csi placeholders", manifest: docs(
			csiPV("a", "team-a", "nfs.csi.k8s.io", "h1", "server: f, share: /x, subdir: '${pvc.metadata.namespace}/${pvc.metadata.name}/${pv.metadata.name}', csi.storage.k8s.io/pvc/namespace: ns1, csi.storage.k8s.io/pvc/name: c, csi.storage.k8s.io/pv/name: v"),
			nfsPV("b", "team-b", "f", "/x/ns1/c/v")), want: 2},
		{name: "scale four part id", manifest: docs(csiPV("a", "team-a", "spectrumscale.csi.ibm.com", "1;AB:CD;filesetId=4;path=/fs/x", ""), scale("b", "team-b", "/fs/x")), want: 2},
		{name: "failed in a cluster", manifest: docs(nfsPV("a", "team-a", "filer", "/x"), nfsPV("b", "team-b", "filer", "/x")+"\nstatus: {phase: Failed}"), opts: rules.Options{FromCluster: true}},
		{name: "more nodes than are followed", manifest: docs(pv("a", "team-a", "hostPath: {path: /d}, "+nodeSel(manyNodes)), pv("b", "team-b", "hostPath: {path: /d}, "+nodeSel("other"))), want: 2},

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

func TestSharedVolumeSeverity(t *testing.T) {
	csi := func(name, ns, extra string) string {
		return pv(name, ns, "csi: {driver: nfs.csi.k8s.io, volumeHandle: h, volumeAttributes: {server: s, share: /d}"+extra+"}")
	}
	rox := func(name, ns, options string) string {
		return pv(name, ns, "accessModes: [ReadOnlyMany], mountOptions: ["+options+"], nfs: {server: s, path: /d}")
	}
	hostRO := func(name, ns string) string {
		return pv(name, ns, "accessModes: [ReadOnlyMany], mountOptions: [ro], hostPath: {path: /d}")
	}
	for name, c := range map[string]struct {
		manifest string
		want     []string
	}{
		"csi read only":        {docs(csi("a", "team-a", ", readOnly: true"), csi("b", "team-b", ", readOnly: true")), []string{"medium", "medium"}},
		"read only many":       {docs(rox("a", "team-a", "ro"), rox("b", "team-b", "vers=4, ro")), []string{"medium", "medium"}},
		"ro undone":            {docs(rox("a", "team-a", "ro, rw"), rox("b", "team-b", "ro, rw")), []string{"high", "high"}},
		"host path ignores":    {docs(hostRO("a", "team-a"), hostRO("b", "team-b")), []string{"high", "high"}},
		"one writer is enough": {docs(csi("a", "team-a", ""), csi("b", "team-b", ", readOnly: true"), csi("c", "team-c", ", readOnly: true")), []string{"high", "high", "high"}},
	} {
		var got []string
		for _, f := range judge(t, c.manifest, rules.Options{}).of("GPW-068") {
			got = append(got, f.Severity)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// A tenant can cause many volumes, so the work and the messages stay small.
func TestSharedVolumeDirectoryManyTenants(t *testing.T) {
	var all []string
	for i := range 20000 {
		all = append(all, nfsPV(fmt.Sprintf("p%05d", i), fmt.Sprintf("team-%d", i), "filer", "/x"))
	}
	res, err := collect.Decode([]byte(docs(all...)))
	if err != nil {
		t.Fatal(err)
	}
	rs, _ := rules.Default()
	rs = slices.DeleteFunc(rs, func(r rules.Rule) bool { return r.ID != "GPW-068" })
	var f []rules.Finding
	costtest.Within(t, "evaluate", time.Minute, func() { f = rules.EvaluateWith(rs, res, rules.Options{}) })
	if len(f) != 20000 {
		t.Fatalf("%d findings", len(f))
	}
	for _, x := range f {
		if len(x.Message) > 600 || !strings.HasSuffix(x.Message, "and others; 19999 other namespaces in all") {
			t.Fatalf("message: %s", x.Message)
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

		{name: "inline azure file", id: "GPW-069", manifest: csiDriver("file.csi.azure.com", "[Persistent, Ephemeral]"), want: 1, severity: "medium"},
		{name: "inline gcs fuse", id: "GPW-069", manifest: csiDriver("gcsfuse.csi.storage.gke.io", "[Ephemeral]"), want: 1},
		{name: "unknown driver with inline volumes", id: "GPW-069", manifest: csiDriver("corp.nfs.example", "[Ephemeral]"), note: "corp.nfs.example"},

		{name: "weka by driver name", id: "GPW-070", manifest: "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: storage}\nspec: {containers: [{name: c, image: mirror/w, args: ['--drivername=csi.weka.io', --usenfs]}]}", want: 1},

		{name: "scale no clusters", id: "GPW-071", manifest: scaleConfig(`{"other":1}`), note: "spectrum-scale-config"},
		{name: "scale null", id: "GPW-071", manifest: scaleConfig(`null`), note: "spectrum-scale-config"},
		{name: "scale operator object without clusters", id: "GPW-071", manifest: "apiVersion: csi.ibm.com/v1\nkind: CSIScaleOperator\nmetadata: {name: o, namespace: scale}\nspec: {}", note: "CSIScaleOperator o"},
		{name: "weka native", id: "GPW-070", manifest: wekaPlugin("'--drivername=csi.weka.io'")},
		{name: "weka nfs", id: "GPW-070", manifest: wekaPlugin("--usenfs"), want: 1, severity: "high"},
		{name: "weka failback", id: "GPW-070", manifest: wekaPlugin("'--allownfsfailback=true'"), want: 1, severity: "medium"},
		{name: "weka off", id: "GPW-070", manifest: wekaPlugin("'--usenfs=false', '--allownfsfailback', '--allownfsfailback=false'")},
		{name: "another program", id: "GPW-070", manifest: "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: team}\nspec: {containers: [{name: c, image: i, args: [--usenfs]}]}"},

		{name: "scale without verification", id: "GPW-071", manifest: scaleConfig(`{"clusters":[{"id":"1","secureSslMode":false},{"id":"2","secureSslMode":true}]}`), want: 1, severity: "medium"},
		{name: "scale verified", id: "GPW-071", manifest: scaleConfig(`{"clusters":[{"id":"1","secureSslMode":true}]}`)},
		{name: "scale operator object", id: "GPW-071", manifest: "apiVersion: csi.ibm.com/v1\nkind: CSIScaleOperator\nmetadata: {name: o, namespace: scale}\nspec: {clusters: [{id: '1'}]}", want: 1},
		{name: "scale broken", id: "GPW-071", manifest: scaleConfig(`{"clusters":`), note: "spectrum-scale-config"},
		{name: "scale in a declared namespace", id: "GPW-071", manifest: strings.Replace(scaleConfig(`{"clusters":[{"id":"1"}]}`), "ibm-spectrum-scale-csi", "storage", 1), opts: rules.Options{PlatformNamespaces: []string{"storage"}}, want: 1},
		{name: "scale in the sample namespace", id: "GPW-071", manifest: strings.Replace(scaleConfig(`{"clusters":[{"id":"1"}]}`), "ibm-spectrum-scale-csi", "ibm-spectrum-scale-csi-driver", 1), want: 1},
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

// Anybody can name a ConfigMap. Junk in one outside the driver's namespace is
// noted and does not make the scan incomplete.
func TestScaleConfigOfATenant(t *testing.T) {
	got := judge(t, strings.Replace(scaleConfig("junk"), "ibm-spectrum-scale-csi", "team-a", 1), rules.Options{FromCluster: true})
	if len(got.of("GPW-071")) != 0 || got.said("GPW-071", rules.SkipSetting) != "" || !strings.Contains(got.said("GPW-071", rules.SkipNotJudged), "team-a") {
		t.Errorf("%+v %+v", got.of("GPW-071"), got.skips)
	}
}

func TestKubeletVolumeHostPath(t *testing.T) {
	// "" is no finding. Where GPW-008 is already critical on the same path,
	// this rule is high.
	for path, want := range map[string]string{
		"/var/lib/kubelet/pods": "critical", "/var/lib/kubelet/pods/x/volumes": "critical",
		"/var/lib/kubelet/plugins/kubernetes.io/csi": "critical", "/var/lib/kubelet/plugins": "critical",
		"/var//lib/x/../kubelet/pods/":      "critical",
		"/proc/1/root/var/lib/kubelet/pods": "critical",
		"/var/lib/kubelet":                  "high", "/var/lib": "high", "/var": "high", "/": "high",
		"/proc/1/root": "critical", "/proc/1": "critical", "/proc/self/cwd": "critical", "/proc/1/task/1/root/var": "critical",
		"/var/lib/kubelet/plugins/csi-nfsplugin": "", "/var/lib/kubelet/plugins_registry": "", "/proc": "",
		"/proc/1/root/etc": "",
		"/proc/1/root/proc/1/root/var/lib/kubelet/pods": "critical", "/proc/1/root/proc/self/root": "critical",
		"/proc/1/root/proc/thread-self/root/var/lib/kubelet/pods/x": "critical", "/proc/7/task/9/root/proc/22/root/var": "critical",
		"/proc/self/root/proc/1/cwd": "critical", "/proc/1/root/proc/1/root/etc": "", "/proc/1/root/proc": "", "/proc/1/status": "", "/var/lib/csi-wekafs-data": "",
		"/var/lib/kubelet/podsx": "", "/var/lib/kubelet/pod-resources": "", "/var/log": "", "/data": "", "": "",
	} {
		m := "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: team}\nspec: {containers: [{name: c, image: i}], volumes: [{name: v, hostPath: {path: '" + path + "'}}]}"
		got := ""
		for _, f := range judge(t, m, rules.Options{}).of("GPW-072") {
			got += f.Severity
		}
		if got != want {
			t.Errorf("%q: %q, want %q", path, got, want)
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

// An upgrade without the new role says what to do.
func TestSharedStorageRefusedHint(t *testing.T) {
	rs, _ := rules.Default()
	for kind, id := range map[string]string{"PersistentVolume": "GPW-068", "CSIDriver": "GPW-069"} {
		said := ""
		for _, s := range rules.Skips(rs, rules.Options{FromCluster: true, NotCollected: map[string]bool{kind: true}}) {
			if s.RuleID == id {
				said = s.Detail
			}
		}
		if !strings.Contains(said, "apply the current deploy/scanner-rbac.yaml again") {
			t.Errorf("%s: %q", kind, said)
		}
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

// A volume of a node's own disk can hand a tenant the kubelet directories too.
func TestKubeletVolumePersistentVolume(t *testing.T) {
	pvc := "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: c, namespace: team-b}\nspec: {volumeName: a}"
	for name, c := range map[string]struct {
		manifest string
		opts     rules.Options
		want     string
	}{
		"host path":   {manifest: pv("a", "team-a", "hostPath: {path: /var/lib/kubelet/pods}"), want: "critical team-a"},
		"local":       {manifest: pv("a", "team-a", "local: {path: /var/lib}"), want: "critical team-a"},
		"claim only":  {manifest: docs(pv("a", "", "hostPath: {path: /var/lib/kubelet}"), pvc), want: "critical team-b"},
		"unclaimed":   {manifest: pv("a", "", "hostPath: {path: /var/lib/kubelet/pods}")},
		"platform":    {manifest: pv("a", "kube-system", "hostPath: {path: /var/lib/kubelet/pods}")},
		"released":    {manifest: pv("a", "team-a", "hostPath: {path: /var/lib/kubelet/pods}") + "\nstatus: {phase: Released}", opts: rules.Options{FromCluster: true}},
		"local disks": {manifest: docs(pv("a", "team-a", "local: {path: /mnt/disks/a}"), pv("b", "team-b", "hostPath: {path: /var/lib/rancher/k3s/storage/b}"))},
		"nfs":         {manifest: nfsPV("a", "team-a", "s", "/var/lib/kubelet/pods")},
	} {
		got := ""
		for _, f := range judge(t, c.manifest, c.opts).of("GPW-072") {
			got += f.Severity + " " + f.AffectedNamespace
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// Two ways to name what may be one storage system are noted, only where the
// directories of two tenants overlap.
func TestSharedVolumeLooseNames(t *testing.T) {
	mon := func(name, ns, monitors, dir string) string {
		return pv(name, ns, "cephfs: {monitors: ["+monitors+"], path: "+dir+"}")
	}
	ceph := func(name, ns, fs, dir string) string {
		return csiPV(name, ns, "cephfs.csi.ceph.com", "x", "clusterID: c, fsName: "+fs+", subvolumePath: "+dir)
	}
	for name, c := range map[string]struct {
		manifest string
		findings int
		noted    bool
	}{
		"cephfs monitor root and csi": {manifest: docs(mon("a", "team-a", "m1", "/"), ceph("b", "team-b", "fs", "/volumes/u")), noted: true},
		"csi root and cephfs monitor": {manifest: docs(ceph("a", "team-a", "fs", "/"), mon("b", "team-b", "m1", "/x")), noted: true},
		"other monitors":              {manifest: docs(mon("a", "team-a", "m1", "/x"), mon("b", "team-b", "m2", "/x")), noted: true},
		"one monitor in common":       {manifest: docs(mon("a", "team-a", "m1, m2", "/x"), mon("b", "team-b", "m3, m2", "/x")), findings: 2},
		"nfs name and address":        {manifest: docs(nfsPV("a", "team-a", "filer", "/x"), nfsPV("b", "team-b", "10.0.0.1", "/x")), noted: true},
		"two servers, other folders":  {manifest: docs(nfsPV("a", "team-a", "filer", "/x/a"), nfsPV("b", "team-b", "10.0.0.1", "/x/b"))},
		"two servers, one tenant":     {manifest: docs(nfsPV("a", "team-a", "filer", "/x"), nfsPV("b", "team-a", "10.0.0.1", "/x"))},
		"two cephfs file systems":     {manifest: docs(ceph("a", "team-a", "one", "/"), ceph("b", "team-b", "two", "/"))},
		"other folders, both kinds":   {manifest: docs(mon("a", "team-a", "m1", "/x"), ceph("b", "team-b", "fs", "/volumes/u"))},
		"nfs and cephfs are not one":  {manifest: docs(nfsPV("a", "team-a", "s", "/x"), mon("b", "team-b", "m1", "/x"))},
	} {
		got := judge(t, c.manifest, rules.Options{})
		said := got.said("GPW-068", rules.SkipNotJudged)
		if len(got.of("GPW-068")) != c.findings || strings.Contains(said, "was not judged") != c.noted {
			t.Errorf("%s: %d findings, note %q", name, len(got.of("GPW-068")), said)
		}
	}
}

func TestSharedVolumeCountInMessage(t *testing.T) {
	var all []string
	for i := range 9 {
		all = append(all, nfsPV(fmt.Sprintf("c%d", i), fmt.Sprintf("team-%d", i), "s", "/x"))
	}
	message := func(manifest, ns string) string {
		for _, f := range judge(t, manifest, rules.Options{}).of("GPW-068") {
			if f.AffectedNamespace == ns {
				return f.Message
			}
		}
		return ""
	}
	if m := message(docs(all...), "team-0"); !strings.HasSuffix(m, "and others; 8 other namespaces in all") {
		t.Error(m)
	}
	// Holders on two levels are not added up, since one can be on both.
	all = append(all, nfsPV("root", "team-root", "s", "/"))
	if m := message(docs(all...), "team-0"); !strings.HasSuffix(m, "and others; at least 8 other namespaces in all") {
		t.Error(m)
	}
}

func TestScaleDriverWithoutSettings(t *testing.T) {
	driver := csiDriver("spectrumscale.csi.ibm.com", "[Persistent]")
	const note = "no settings of the driver"
	if said := judge(t, driver, rules.Options{}).said("GPW-071", rules.SkipNotJudged); !strings.Contains(said, note) {
		t.Errorf("driver only: %q", said)
	}
	with := docs(driver, scaleConfig(`{"clusters":[{"id":"1","secureSslMode":true}]}`))
	if said := judge(t, with, rules.Options{}).said("GPW-071", rules.SkipNotJudged); strings.Contains(said, note) {
		t.Errorf("with settings: %q", said)
	}
}

// A tenant writes the path, so following it through /proc must not copy it at
// every step. The bytes allocated are counted, which a busy machine does not
// change the way it changes the time.
func TestKubeletVolumeLongPath(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	rs = slices.DeleteFunc(rs, func(r rules.Rule) bool { return r.ID != "GPW-072" })
	for end, want := range map[string]int{"/etc": 0, "/var/lib/kubelet/pods": 1} {
		p := strings.Repeat("/proc/1/root", 20000) + end
		res, err := collect.Decode([]byte("apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: team}\nspec: {containers: [{name: c, image: i}], volumes: [{name: v, hostPath: {path: '" + p + "'}}]}"))
		if err != nil {
			t.Fatal(err)
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		found := rules.EvaluateWith(rs, res, rules.Options{})
		runtime.ReadMemStats(&after)
		if len(found) != want {
			t.Errorf("%s: %d findings, want %d", end, len(found), want)
		}
		if used := after.TotalAlloc - before.TotalAlloc; used > uint64(1000*len(p)) {
			t.Errorf("%s: %d bytes allocated for a path of %d", end, used, len(p))
		}
	}
}

// With a tenant label or a tenant map, volumes are compared between tenants,
// not between namespaces.
func TestSharedVolumeDirectoryGrouped(t *testing.T) {
	volume := func(ns, server string) string { return "---\n" + nfsPV("pv-"+ns, ns, server, "/data") + "\n" }
	two := volume("red-1", "filer") + volume("red-2", "filer")
	three := two + volume("blue", "filer")
	labelled := labelled("red-1", "red") + labelled("red-2", "red") + adminRBAC
	for name, c := range map[string]struct {
		objects string
		opts    rules.Options
	}{
		"map":   {"", mapped()},
		"label": {labelled, byLabel()},
	} {
		pods := nodeCluster("", "red-1", "red-2")
		if got := run(t, "GPW-068", pods+c.objects+two, rules.Options{FromCluster: true}); len(got) != 2 {
			t.Fatalf("%s: without grouping: %s", name, describe(got))
		}
		if got := run(t, "GPW-068", pods+c.objects+two, c.opts); len(got) != 0 {
			t.Errorf("%s: one team in two namespaces: %s", name, describe(got))
		}
		all := pods + c.objects + three + teamPod("blue", "")
		got := run(t, "GPW-068", all, c.opts)
		before := run(t, "GPW-068", all, rules.Options{FromCluster: true})
		if len(got) != 3 {
			t.Fatalf("%s: a third team must still be reported: %s", name, describe(got))
		}
		for i, f := range got {
			// Grouping leaves fingerprints as they were.
			if b := before[i]; f.Name != b.Name || f.AffectedNamespace != b.AffectedNamespace || f.Key != b.Key || f.Severity != b.Severity {
				t.Errorf("%s: %+v was %+v", name, f, b)
			}
			// A volume of the same team is not another tenant's.
			own := strings.HasPrefix(f.AffectedNamespace, "red")
			if own != strings.HasSuffix(f.Message, "pv-blue of namespace blue") || own == strings.Contains(f.Message, "pv-red-") {
				t.Errorf("%s: %s", name, f.Message)
			}
		}
	}
	// A namespace that is kept apart is compared by itself.
	apart := rules.Options{FromCluster: true, TenantMap: map[string]string{"red-1": "red"}}
	if got := run(t, "GPW-068", nodeCluster("", "red-1", "red-2")+two, apart); len(got) != 2 {
		t.Errorf("kept apart: %s", describe(got))
	}
	// Two names for one server within one tenant are nothing to note.
	m := nodeCluster("", "red-1", "red-2") + volume("red-1", "filer") + volume("red-2", "10.0.0.1")
	if said := judge(t, m, mapped()).said("GPW-068", rules.SkipNotJudged); strings.Contains(said, "was not judged") {
		t.Errorf("one team, two server names: %q", said)
	}
	// The count in a capped message counts tenants.
	many := nodeCluster("", "red-1", "red-2") + two
	for i := range 9 {
		ns := fmt.Sprintf("team-%d", i)
		many += teamPod(ns, "") + volume(ns, "filer")
	}
	for _, f := range run(t, "GPW-068", many, mapped()) {
		if f.AffectedNamespace == "team-0" && !strings.HasSuffix(f.Message, "and others; 9 other tenants in all") {
			t.Error(f.Message)
		}
	}
}

// Shared storage is as real in a namespace declared to hold Slurm, so the
// storage rules judge it as any other.
func TestSharedStorageInSlurmNamespace(t *testing.T) {
	m := docs(nfsPV("a", "slurm", "filer", "/x"), nfsPV("b", "team-b", "filer", "/x"),
		"apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: slurm}\nspec: {containers: [{name: c, image: i}], volumes: [{name: v, hostPath: {path: /var/lib/kubelet/pods}}]}")
	o := rules.Options{SlurmNamespaces: []string{"slurm"},
		SlurmClusters: []model.SlurmCluster{{Object: model.Resource{"apiVersion": "slinky.slurm.net/v1beta1", "kind": "Controller",
			"metadata": map[string]any{"name": "c", "namespace": "slurm"}}}}}
	if len(o.SlurmNamespacesWithoutCluster()) != 0 {
		t.Fatal("the namespace holds no cluster, so the test shows nothing")
	}
	got := judge(t, m, o)
	if n := len(got.of("GPW-068")); n != 2 {
		t.Errorf("GPW-068: %d findings", n)
	}
	if n := len(got.of("GPW-072")); n != 1 {
		t.Errorf("GPW-072: %d findings", n)
	}
}
