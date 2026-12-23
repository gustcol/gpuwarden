// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"encoding/json"
	"maps"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// The shared storage checks (GPW-068 to GPW-071) read Kubernetes objects only.
// They see which directory a volume names, not what the storage system allows:
// export rules, client lists and symlinks are not visible to them.

const (
	// scaleConfigMap holds the settings of the Storage Scale CSI driver.
	scaleConfigMap       = "spectrum-scale-config"
	kindPersistentVolume = "PersistentVolume"
	kindCSIDriver        = "CSIDriver"
)

func init() {
	for check, c := range map[string]struct {
		run          func(*scanInput) []hit
		needs, reads []string
	}{
		"shared-volume-dir":  {checkSharedDirectory, []string{kindPersistentVolume}, []string{"PersistentVolumeClaim"}},
		"inline-fs-driver":   {checkInlineDriver, []string{kindCSIDriver}, nil},
		"weka-nfs-mount":     {checkWekaNFS, []string{"Pod"}, []string{"DaemonSet"}},
		"scale-gui-unverify": {checkScaleTLS, []string{"ConfigMap"}, nil},
	} {
		scanChecks[check] = scanCheck{run: c.run}
		checkNeeds[check] = c.needs
		checkPartial[check] = c.reads
	}
}

// volumeDir is a directory on a storage system, as a volume names it.
type volumeDir struct {
	// kind and ids tell storage systems apart. Two volumes are on one system
	// when they have the kind and one of the ids. Names are compared as
	// written: two names for one server are never taken to be one.
	kind string
	ids  []string
	// path is absolute and clean.
	path string
	// nodes are the only nodes a directory of a node's own disk is used on,
	// nil for any node.
	nodes []string
}

// maxDirLength bounds the walk up the parents of a directory.
const maxDirLength = 4096

// maxPinnedNodes: a volume allowed on more nodes counts as allowed on any.
const maxPinnedNodes = 64

func cleanDir(p string) string { return path.Clean("/" + p) }

// serverName writes one server one way: DNS names have no case and no meaning
// in a trailing dot, and an address has many spellings.
func serverName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String()
	}
	return strings.TrimSuffix(s, ".")
}

// texts returns the string values of a map, with the keys in lower case. ok is
// false when a value is not a string.
func texts(v any) (out map[string]string, ok bool) {
	out = map[string]string{}
	if v == nil {
		return out, true
	}
	m, ok := v.(map[string]any)
	if !ok {
		return out, false
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		s, isText := m[k].(string)
		if !isText {
			return out, false
		}
		out[strings.ToLower(k)] = s
	}
	return out, true
}

// pinnedNodes are the host names the node affinity of a volume allows. pinned
// is false when there is no affinity at all, and known is false when there is
// one that does not come down to host names.
func pinnedNodes(spec map[string]any) (nodes []string, pinned, known bool) {
	if spec["nodeAffinity"] == nil {
		return nil, false, true
	}
	terms := model.Slice(spec, "nodeAffinity", "required", "nodeSelectorTerms")
	for _, t := range terms {
		var hosts []string
		for _, e := range model.Slice(t, "matchExpressions") {
			if model.Str(e, "key") == "kubernetes.io/hostname" && model.Str(e, "operator") == "In" {
				hosts = model.Strings(e, "values")
			}
		}
		if len(hosts) == 0 {
			return nil, true, false
		}
		nodes = append(nodes, hosts...)
	}
	sort.Strings(nodes)
	nodes = slices.Compact(nodes)
	if len(nodes) > maxPinnedNodes {
		nodes = nil
	}
	return nodes, true, len(terms) > 0
}

// volumeSources are the fields of a PersistentVolume that name where it is.
var volumeSources = []string{"awsElasticBlockStore", "azureDisk", "azureFile", "cephfs", "cinder", "csi", "fc",
	"flexVolume", "flocker", "gcePersistentDisk", "glusterfs", "hostPath", "iscsi", "local", "nfs", "photonPersistentDisk",
	"portworxVolume", "quobyte", "rbd", "scaleIO", "storageos", "vsphereVolume"}

// directoryOf says which directory a PersistentVolume names. When it cannot,
// why says so without repeating any value of the volume: a handle or an
// attribute can hold a credential.
func directoryOf(spec map[string]any) (d volumeDir, why string) {
	source := ""
	for _, s := range volumeSources {
		if spec[s] != nil {
			source = s
			break
		}
	}
	if source == "" {
		return d, ""
	}
	m := model.Map(spec, source)
	if m == nil {
		return d, "its " + source + " source is not a map"
	}
	const unread = "its directory could not be read from the "
	switch source {
	case "nfs":
		server, dir := model.Str(m, "server"), model.Str(m, "path")
		if server == "" || dir == "" {
			return d, unread + "nfs source"
		}
		d = volumeDir{kind: "nfs", ids: []string{serverName(server)}, path: cleanDir(dir)}
	case "cephfs":
		var ids []string
		for _, mon := range model.Strings(m, "monitors") {
			ids = append(ids, serverName(mon))
		}
		if len(ids) == 0 {
			return d, unread + "cephfs source"
		}
		d = volumeDir{kind: "cephfs monitor", ids: ids, path: cleanDir(model.Str(m, "path"))}
	case "hostPath", "local":
		dir := model.Str(m, "path")
		if dir == "" {
			return d, unread + source + " source"
		}
		nodes, pinned, known := pinnedNodes(spec)
		if !known || source == "local" && !pinned {
			return d, "the node it is on could not be read from its node affinity"
		}
		d = volumeDir{kind: "node path", ids: []string{""}, path: cleanDir(normalizeHostPath(dir)), nodes: nodes}
	case "csi":
		return csiDirectory(m)
	default:
		return d, "volume type " + source + " is not judged"
	}
	return d, ""
}

// csiDirectory reads the handle and the attributes of the drivers whose node
// plugin shows how it turns them into a directory.
func csiDirectory(csi map[string]any) (d volumeDir, why string) {
	driver, handle := model.Str(csi, "driver"), model.Str(csi, "volumeHandle")
	a, ok := texts(csi["volumeAttributes"])
	unread := "its directory could not be read (CSI driver " + printable(driver) + ")"
	if !ok || driver == "" {
		return d, unread
	}
	dir := func(kind, id, p string) (volumeDir, string) {
		if p == "" {
			return volumeDir{}, unread
		}
		return volumeDir{kind: kind, ids: []string{id}, path: cleanDir(p)}, ""
	}
	switch {
	case driver == "nfs.csi.k8s.io":
		// https://github.com/kubernetes-csi/csi-driver-nfs/blob/v4.13.6/pkg/nfs/nodeserver.go
		sub := a["subdir"]
		for placeholder, key := range map[string]string{"${pvc.metadata.name}": "csi.storage.k8s.io/pvc/name",
			"${pvc.metadata.namespace}": "csi.storage.k8s.io/pvc/namespace", "${pv.metadata.name}": "csi.storage.k8s.io/pv/name"} {
			if v, ok := a[key]; ok {
				sub = strings.ReplaceAll(sub, placeholder, v)
			}
		}
		if a["server"] == "" || a["share"] == "" {
			return d, unread
		}
		return dir("nfs", serverName(a["server"]), a["share"]+"/"+sub)
	case driver == "csi.weka.io":
		return wekaDirectory(handle, unread)
	case driver == "csi.vastdata.com":
		return vastDirectory(handle, a, unread)
	case driver == "cephfs.csi.ceph.com" || strings.HasSuffix(driver, ".cephfs.csi.ceph.com"):
		// https://github.com/ceph/ceph-csi/tree/v3.18.2/internal/cephfs
		p := a["subvolumepath"]
		if static, _ := strconv.ParseBool(a["staticvolume"]); static {
			p = a["rootpath"]
		}
		if a["clusterid"] == "" || a["fsname"] == "" {
			return d, unread
		}
		return dir("cephfs", a["clusterid"]+"/"+a["fsname"], p)
	case driver == "fsx.csi.aws.com":
		// https://github.com/kubernetes-sigs/aws-fsx-csi-driver/blob/v1.12.0/pkg/driver/node.go
		if a["dnsname"] == "" {
			return d, unread
		}
		name := a["mountname"]
		if name == "" {
			name = "fsx"
		}
		return dir("FSx for Lustre", serverName(a["dnsname"]), name)
	case driver == "spectrumscale.csi.ibm.com":
		return scaleDirectory(handle, unread)
	case driver == "beegfs.csi.netapp.com":
		// https://github.com/ThinkParQ/beegfs-csi-driver/blob/v1.8.0/pkg/beegfs/beegfs_util.go
		u, err := url.Parse(handle)
		if err != nil || u.Scheme != "beegfs" || u.Host == "" {
			return d, unread
		}
		return dir("BeeGFS", serverName(u.Host), "/"+u.Path)
	}
	return d, "CSI driver " + printable(driver) + " is not judged"
}

// wekaDirectory reads dir/v1/<fs>[:<snapshot>]/<path> and
// weka/v2/<fs>[:<snapshot>][/<path>]:
// https://github.com/weka/csi-wekafs/blob/v2.9.7/pkg/wekafs/utilities.go
// The cluster is named in a Secret, which is not read.
func wekaDirectory(handle, unread string) (volumeDir, string) {
	parts := strings.Split(handle, "/")
	if len(parts) < 3 || !(parts[0] == "dir" && parts[1] == "v1" && len(parts) > 3 || parts[0] == "weka" && parts[1] == "v2") {
		return volumeDir{}, unread
	}
	fs, snapshot, _ := strings.Cut(parts[2], ":")
	if fs == "" {
		return volumeDir{}, unread
	}
	p := strings.Join(parts[3:], "/")
	if snapshot != "" {
		p = ".snapshots/" + snapshot + "/" + p
	}
	return volumeDir{kind: "WEKA file system name", ids: []string{fs}, path: cleanDir(p)}, ""
}

// vastDirectory follows ControllerPublishVolume: a handle that starts with a
// slash is the directory, any other one is a folder under root_export.
// https://github.com/vast-data/vast-csi/blob/helm-vastcsi-2.7.5/vast_csi/plugins/nfs.py
func vastDirectory(handle string, a map[string]string, unread string) (volumeDir, string) {
	system := "pool " + a["vip_pool_name"] + " " + serverName(a["vip_pool_fqdn"])
	p := ""
	switch name, cluster, _ := strings.Cut(handle, "@"); {
	case strings.HasPrefix(handle, "/"):
		p = handle
	case name == "":
	case a["schema"] == "2":
		p, system = a["export_path"], system+" "+cluster
	case a["root_export"] != "":
		p, system = a["root_export"]+"/"+name, system+" "+cluster
	}
	if p == "" {
		return volumeDir{}, unread
	}
	return volumeDir{kind: "VAST", ids: []string{strings.TrimSpace(system)}, path: cleanDir(p)}, ""
}

// scaleDirectory reads the three forms of a volume ID, all of which end in the
// path on the file system:
// https://github.com/IBM/ibm-spectrum-scale-csi/blob/v3.2.0/driver/csiplugin/gpfs_util.go
func scaleDirectory(handle, unread string) (volumeDir, string) {
	parts := strings.Split(handle, ";")
	var fs, p string
	switch len(parts) {
	case 3, 4:
		fs = parts[1]
		_, p, _ = strings.Cut(parts[len(parts)-1], "=")
	case 7:
		fs, p = parts[3], parts[6]
	}
	if fs == "" || !strings.HasPrefix(p, "/") {
		return volumeDir{}, unread
	}
	return volumeDir{kind: "Storage Scale", ids: []string{fs}, path: cleanDir(p)}, ""
}

type tenantVolume struct {
	res model.Resource
	// nss are the tenant namespaces that hold the volume.
	nss      []string
	dir      volumeDir
	readOnly bool
}

// holder is one namespace at a directory: up to two of its volumes, so that
// there is one left when the volume being judged is skipped.
type holder struct {
	volumes []int
	writes  bool
}

// dirKey is a directory on one system. node is "*" for every volume there, ""
// for those that can be on any node, else one node.
type dirKey struct{ kind, id, path, node string }

// claimants are the namespaces that claims bind to each volume by name.
func claimants(c *scanInput) map[string][]string {
	out := map[string][]string{}
	for _, pvc := range c.sc.ofKind(c.all, "PersistentVolumeClaim") {
		if name := model.Str(pvc, "spec", "volumeName"); name != "" {
			out[name] = append(out[name], pvc.Namespace())
		}
	}
	return out
}

func tenantVolumes(c *scanInput) []tenantVolume {
	claims := claimants(c)
	var out []tenantVolume
	unjudged := map[string][]string{} // why -> volumes
	for _, r := range c.sc.ofKind(c.all, kindPersistentVolume) {
		spec := model.Map(r, "spec")
		if spec == nil {
			if r["spec"] != nil {
				c.sc.wrongType("the spec of PersistentVolume %s is not a map, so it was not judged", printable(r.Name()))
			}
			continue
		}
		// A bound volume belongs to the claim it names, whatever other claims
		// ask for. In a file the status says nothing.
		if phase := model.Str(r, "status", "phase"); c.sc.fromCluster && (phase == "Released" || phase == "Failed") {
			continue
		}
		var nss []string
		if ns := model.Str(spec, "claimRef", "namespace"); ns != "" {
			nss = []string{ns}
		} else {
			nss = slices.Clone(claims[r.Name()])
		}
		nss = slices.DeleteFunc(nss, func(ns string) bool { return !c.sc.workload(ns) })
		if len(nss) == 0 {
			continue
		}
		sort.Strings(nss)
		d, why := directoryOf(spec)
		if why != "" {
			unjudged[why] = append(unjudged[why], printable(r.Name()))
		}
		if d.kind == "" || len(d.path) > maxDirLength {
			continue
		}
		out = append(out, tenantVolume{res: r, nss: slices.Compact(nss), dir: d,
			readOnly: model.Bool(spec, "nfs", "readOnly") || model.Bool(spec, "csi", "readOnly") || model.Bool(spec, "cephfs", "readOnly")})
	}
	// One note per reason, however many volumes share it.
	for _, why := range slices.Sorted(maps.Keys(unjudged)) {
		c.sc.unknown("%s (PersistentVolume %s)", why, shortList(unjudged[why]))
	}
	return out
}

// GPW-068. A volume is reported once for each tenant that holds it, when
// another tenant holds a volume on the same directory or on a parent of it.
func checkSharedDirectory(c *scanInput) []hit {
	volumes := tenantVolumes(c)
	at := map[dirKey]map[string]*holder{}
	for i, v := range volumes {
		nodes := []string{""}
		if v.dir.nodes != nil {
			nodes = v.dir.nodes
		}
		for _, id := range v.dir.ids {
			for _, node := range append([]string{"*"}, nodes...) {
				k := dirKey{v.dir.kind, id, v.dir.path, node}
				if at[k] == nil {
					at[k] = map[string]*holder{}
				}
				for _, ns := range v.nss {
					h := at[k][ns]
					if h == nil {
						h = &holder{}
						at[k][ns] = h
					}
					if len(h.volumes) < 2 {
						h.volumes = append(h.volumes, i)
					}
					h.writes = h.writes || !v.readOnly
				}
			}
		}
	}
	var out []hit
	for i, v := range volumes {
		if c.sc.stopped() {
			return nil
		}
		nodes := []string{"*"}
		if v.dir.nodes != nil {
			nodes = append([]string{""}, v.dir.nodes...)
		}
		found := map[string]*holder{} // namespace -> one volume that reaches v
		for p := v.dir.path; ; p = path.Dir(p) {
			for _, id := range v.dir.ids {
				for _, node := range nodes {
					for ns, h := range at[dirKey{v.dir.kind, id, p, node}] {
						j := slices.IndexFunc(h.volumes, func(j int) bool { return j != i })
						if j < 0 {
							continue
						}
						f := found[ns]
						if f == nil {
							f = &holder{volumes: []int{h.volumes[j]}}
							found[ns] = f
						}
						f.volumes[0] = min(f.volumes[0], h.volumes[j])
						f.writes = f.writes || h.writes
					}
				}
			}
			if p == "/" {
				break
			}
		}
		for _, victim := range v.nss {
			var others []string
			writes, named := !v.readOnly, false
			for ns, f := range found {
				if ns == victim {
					continue
				}
				writes = writes || f.writes
				named = named || slices.Contains(c.sc.namespaces, ns)
				others = append(others, printable(volumes[f.volumes[0]].res.Name())+" of namespace "+printable(ns))
			}
			if len(others) == 0 {
				continue
			}
			severity := ""
			if !writes {
				severity = "medium"
			}
			// named keeps the finding in a --namespace scan of the tenant
			// that reaches, not only of the one that is reached.
			out = append(out, hit{res: v.res, affected: victim, severity: severity, clusterWide: named, key: "shared directory",
				message: "the volume of namespace " + printable(victim) + " is on a directory of " + v.dir.kind +
					" storage that another tenant's volume names too, itself or a parent of it: " + shortList(others)})
		}
	}
	return out
}

// sharedFileDrivers are the CSI drivers of shared file systems.
var sharedFileDrivers = []string{"nfs.csi.k8s.io", "smb.csi.k8s.io", "csi.weka.io", "csi.vastdata.com", "exa.csi.ddn.com",
	"fsx.csi.aws.com", "azurelustre.csi.azure.com", "spectrumscale.csi.ibm.com", "beegfs.csi.netapp.com", "cephfs.csi.ceph.com"}

// OpenShift admits an inline volume only in a namespace whose pod security
// level is at least the one on the CSIDriver, privileged when there is none:
// https://github.com/openshift/microshift/tree/main/deps/github.com/openshift/kubernetes/openshift-kube-apiserver/admission/storage/csiinlinevolumesecurity
const inlineProfileLabel = "security.openshift.io/csi-ephemeral-volume-profile"

// GPW-069.
func checkInlineDriver(c *scanInput) []hit {
	var out []hit
	for _, r := range c.sc.ofKind(c.all, kindCSIDriver) {
		name := r.Name()
		if !slices.Contains(sharedFileDrivers, name) && !strings.HasSuffix(name, ".cephfs.csi.ceph.com") {
			continue
		}
		v := model.Map(r, "spec")["volumeLifecycleModes"]
		modes := model.Strings(r, "spec", "volumeLifecycleModes")
		if list, ok := v.([]any); v != nil && (!ok || len(list) != len(modes)) {
			c.sc.wrongType("volumeLifecycleModes of CSIDriver %s is not a list of strings, so it was not judged", printable(name))
		}
		if !slices.Contains(modes, "Ephemeral") {
			continue
		}
		h := hit{res: r, key: "Ephemeral", message: "CSIDriver " + printable(name) + " of a shared file system allows inline volumes, " +
			"so whoever writes a pod can set the volume attributes, past the PersistentVolume where the platform decides who mounts what"}
		if l := model.Str(r, "metadata", "labels", inlineProfileLabel); c.sc.platform == PlatformOpenShift && l != "restricted" && l != "baseline" {
			h.severity = "low"
			h.message += "; OpenShift admits them only in namespaces that enforce the privileged pod security level"
		}
		out = append(out, h)
	}
	return out
}

// flagOn reads a boolean flag of a command line. As in Go programs, one dash
// does as well as two and the last one counts.
func flagOn(words []string, name string) bool {
	on := false
	for _, w := range words {
		flag, value, has := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(w, "-"), "-"), "=")
		if !strings.HasPrefix(w, "-") || flag != name {
			continue
		}
		b, err := strconv.ParseBool(value)
		on = !has || err == nil && b
	}
	return on
}

// GPW-070. In NFS mode the WEKA plugin exports the root of a file system, read
// and write, without squashing, to the addresses of the nodes:
// https://github.com/weka/csi-wekafs/blob/v2.9.7/pkg/wekafs/apiclient/nfs.go
func checkWekaNFS(c *scanInput) []hit {
	var out []hit
	for _, r := range c.all {
		spec, ok := model.PodSpec(r)
		if !ok {
			continue
		}
		for _, ctr := range model.Containers(spec) {
			words := append(model.Strings(ctr, "command"), model.Strings(ctr, "args")...)
			if !strings.Contains(model.Str(ctr, "image"), "csi-wekafs") && !slices.Contains(words, "--drivername=csi.weka.io") {
				continue
			}
			h := hit{res: r, key: "nfs mode " + model.Str(ctr, "name")}
			how := ""
			switch {
			case flagOn(words, "usenfs"):
				how = "mounts over NFS (--usenfs)"
			case flagOn(words, "allownfsfailback"):
				how, h.severity = "falls back to NFS when the WEKA client cannot mount (--allownfsfailback)", "medium"
			default:
				continue
			}
			h.message = "container " + printable(model.Str(ctr, "name")) + " of the WEKA CSI plugin " + how +
				"; for this it exports the root of a file system to the node addresses, read and write, with no root squash, " +
				"unless --manage-nfs-permissions is false and the permissions were made by hand"
			out = append(out, h)
		}
	}
	return out
}

// GPW-071. The Storage Scale CSI driver does not check the certificate of the
// management API unless secureSslMode is true, and false is the default:
// https://github.com/IBM/ibm-spectrum-scale-csi/blob/v3.2.0/driver/csiplugin/connectors/rest_v2.go
func checkScaleTLS(c *scanInput) []hit {
	var out []hit
	judge := func(r model.Resource, clusters any) {
		list, ok := clusters.([]any)
		if !ok && clusters != nil {
			c.sc.wrongType("the clusters of %s %s are not a list, so secureSslMode was not judged", r.Kind(), printable(r.Name()))
		}
		for _, v := range list {
			m, ok := v.(map[string]any)
			mode, isBool := m["secureSslMode"].(bool)
			if !ok || m["secureSslMode"] != nil && !isBool {
				c.sc.wrongType("a cluster in %s %s is not readable, so its secureSslMode was not judged", r.Kind(), printable(r.Name()))
				continue
			}
			if mode {
				continue
			}
			id, _ := m["id"].(string)
			out = append(out, hit{res: r, key: "secureSslMode " + id, message: "the Storage Scale CSI driver does not verify the certificate " +
				"of the management API of cluster " + printable(id) + " (secureSslMode is not true), where it sends its credentials"})
		}
	}
	for _, r := range c.all {
		switch {
		case r.Kind() == "CSIScaleOperator" && strings.HasPrefix(r.APIVersion(), "csi.ibm.com/"):
			judge(r, model.Map(r, "spec")["clusters"])
		case r.Kind() == "ConfigMap" && r.Name() == scaleConfigMap:
			// Written by the operator, read by the driver.
			var cfg struct {
				Clusters []any `json:"clusters"`
			}
			if json.Unmarshal([]byte(model.Str(r, "data", scaleConfigMap+".json")), &cfg) != nil {
				c.sc.wrongType("ConfigMap %s does not hold readable settings, so secureSslMode was not judged", scaleConfigMap)
				continue
			}
			judge(r, cfg.Clusters)
		}
	}
	return out
}
