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
		"scale-gui-unverify": {checkScaleTLS, []string{"ConfigMap"}, []string{"CSIDriver"}},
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
	// Two names that are not known to be one system are noted, not judged: a
	// volume is filed under joins and looks for others under looks.
	joins, looks []string
	// nodes are the only nodes a directory of a node's own disk is used on,
	// nil for any node.
	nodes []string
}

// The names under which volumes of one storage system may be written in two
// ways.
const (
	cephMonitors = "cephfs monitors"
	cephDrivers  = "cephfs drivers"
	// maxMonitorLists bounds the lists of monitors compared at one directory.
	// More than that is noted without comparing.
	maxMonitorLists = 64
)

var (
	nfsNames  = []string{"nfs"}
	vastNames = []string{"VAST"}
)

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
		return a.Unmap().String()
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
		d = volumeDir{kind: "nfs", ids: []string{serverName(server)}, path: cleanDir(dir), joins: nfsNames, looks: nfsNames}
	case "cephfs":
		var ids []string
		for _, mon := range model.Strings(m, "monitors") {
			ids = append(ids, serverName(mon))
		}
		if len(ids) == 0 {
			return d, unread + "cephfs source"
		}
		d = volumeDir{kind: "cephfs monitor", ids: ids, path: cleanDir(model.Str(m, "path")),
			joins: []string{cephMonitors}, looks: []string{cephDrivers}}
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
		d, why := dir("nfs", serverName(a["server"]), a["share"]+"/"+sub)
		d.joins, d.looks = nfsNames, nfsNames
		return d, why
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
		d, why := dir("cephfs", a["clusterid"]+"/"+a["fsname"], p)
		// The monitors of a cephfs volume do not say which file system.
		system := cephDrivers + " " + a["fsname"]
		d.joins, d.looks = []string{cephDrivers, system}, []string{cephMonitors, system}
		return d, why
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

// vastDirectory follows ControllerPublishVolume and NodePublishVolume. With
// schema 2 the node mounts export_path. Else a handle that starts with a slash
// is the directory, a volume on a bucket mounts export_path, a read-only
// volume from a snapshot mounts a path under root_export, and any other volume
// is a folder of root_export. The part of a handle after "@" names the cluster.
// https://github.com/vast-data/vast-csi/blob/helm-vastcsi-2.7.5/vast_csi/plugins/nfs.py
// https://github.com/vast-data/vast-csi/blob/helm-vastcsi-2.7.5/vast_csi/builders/base.py
func vastDirectory(handle string, a map[string]string, unread string) (volumeDir, string) {
	name, cluster, _ := strings.Cut(handle, "@")
	// An inline volume is created when it is mounted: nothing to read here.
	if inline, _ := strconv.ParseBool(a["csi.storage.k8s.io/ephemeral"]); inline || name == "" {
		return volumeDir{}, unread
	}
	under := func(p string) string {
		if a["root_export"] == "" || p == "" {
			return ""
		}
		return a["root_export"] + "/" + p
	}
	p := ""
	switch {
	case a["schema"] == "2":
		p = a["export_path"]
	case strings.HasPrefix(name, "/"):
		p = name
	case a["bucket_name"] != "":
		p = a["export_path"]
	case a["snapshot_base_path"] != "":
		p = under(a["snapshot_base_path"])
	default:
		p = under(name)
	}
	if p == "" {
		return volumeDir{}, unread
	}
	system := "pool " + a["vip_pool_name"] + " " + serverName(a["vip_pool_fqdn"]) + " " + cluster
	// Two volumes that name one path under two pools or clusters may be on
	// one system.
	return volumeDir{kind: "VAST", ids: []string{system}, path: cleanDir(p), joins: vastNames, looks: vastNames}, ""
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

// holder is a volume and the namespace of it that holds the volume.
type holder struct {
	volume    int
	namespace string
}

// holders is what is kept about the volumes at one directory. They are filed
// by tenant, which is the namespace unless the operator grouped some.
type holders struct {
	// volumes are up to two volumes of a tenant, so that there is one left
	// when the volume being judged is skipped.
	volumes map[string][]holder
	// tenants are the keys of volumes, in the order they were seen.
	tenants []string
	// writers and named are up to two tenants that write here, and that have
	// a namespace in --namespace: enough to say whether another one does.
	writers, named []string
}

// tenantsOf are the tenants of the namespaces, each once.
func (s *scope) tenantsOf(namespaces []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, ns := range namespaces {
		if t := s.tenantOf(ns); !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

// upToTwo adds s to a list that never holds more than two.
func upToTwo(list []string, s string) []string {
	if len(list) < 2 && !slices.Contains(list, s) {
		list = append(list, s)
	}
	return list
}

func otherThan(list []string, s string) bool {
	return slices.ContainsFunc(list, func(v string) bool { return v != s })
}

// dirKey is a directory on one system. node is "*" for every volume there, ""
// for those that can be on any node, else one node.
type dirKey struct{ kind, id, path, node string }

// parent is path.Dir for a clean absolute path, without the work.
func parent(p string) string { return p[:max(strings.LastIndexByte(p, '/'), 1)] }

// readOnlyVolume reports whether a volume is mounted read only for everyone:
// its source says so, or it is ReadOnlyMany and mounted with ro.
func readOnlyVolume(spec map[string]any) bool {
	for _, source := range []string{"nfs", "csi", "cephfs"} {
		if model.Bool(spec, source, "readOnly") {
			return true
		}
	}
	// A directory of a node is not mounted with options.
	if spec["hostPath"] != nil || spec["local"] != nil {
		return false
	}
	modes := model.Strings(spec, "accessModes")
	if len(modes) == 0 || slices.ContainsFunc(modes, func(m string) bool { return m != "ReadOnlyMany" }) {
		return false
	}
	ro := false
	for _, o := range model.Strings(spec, "mountOptions") {
		for _, word := range strings.Split(o, ",") {
			switch strings.TrimSpace(word) {
			case "ro":
				ro = true
			case "rw":
				ro = false
			}
		}
	}
	return ro
}

// holdersOf are the tenant namespaces that hold a PersistentVolume, sorted: the
// one of its claimRef, or without one those of the claims that name it.
func (s *scope) holdersOf(all []model.Resource, pv model.Resource) []string {
	var nss []string
	if ns := model.Str(pv, "spec", "claimRef", "namespace"); ns != "" {
		nss = []string{ns}
	} else {
		if s.claimedBy == nil {
			s.claimedBy = map[string][]string{}
			for _, pvc := range s.ofKind(all, "PersistentVolumeClaim") {
				if name := model.Str(pvc, "spec", "volumeName"); name != "" {
					s.claimedBy[name] = append(s.claimedBy[name], pvc.Namespace())
				}
			}
		}
		nss = slices.Clone(s.claimedBy[pv.Name()])
	}
	nss = slices.DeleteFunc(nss, func(ns string) bool { return !s.workload(ns) })
	sort.Strings(nss)
	return slices.Compact(nss)
}

// released reports whether a volume has no claim any more. In a file the
// status says nothing.
func (s *scope) released(pv model.Resource) bool {
	phase := model.Str(pv, "status", "phase")
	return s.fromCluster && (phase == "Released" || phase == "Failed")
}

func tenantVolumes(c *scanInput) []tenantVolume {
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
		// ask for.
		if c.sc.released(r) {
			continue
		}
		nss := c.sc.holdersOf(c.all, r)
		if len(nss) == 0 {
			continue
		}
		d, why := directoryOf(spec)
		if why != "" {
			unjudged[why] = append(unjudged[why], printable(r.Name()))
		}
		if d.kind == "" || len(d.path) > maxDirLength {
			continue
		}
		out = append(out, tenantVolume{res: r, nss: nss, dir: d,
			readOnly: readOnlyVolume(spec)})
	}
	// One note per reason, however many volumes share it.
	for _, why := range slices.Sorted(maps.Keys(unjudged)) {
		c.sc.unknown("%s (PersistentVolume %s)", why, shortList(unjudged[why]))
	}
	return out
}

// heldAt is a directory that reaches the volume being judged. ownOnly is how
// many of its tenants hold nothing there but that volume.
type heldAt struct {
	*holders
	ownOnly int
}

// countOthers says how many tenants other than victim reach volume i.
// Tenants at two directories are not added up, since one can be at both.
func countOthers(held []heldAt, i int, victim string, listed int) string {
	most, places := listed, 0
	for _, h := range held {
		n := len(h.tenants) - h.ownOnly
		if slices.ContainsFunc(h.volumes[victim], func(x holder) bool { return x.volume != i }) {
			n--
		}
		if n > 0 {
			places++
			most = max(most, n)
		}
	}
	if places > 1 {
		return "at least " + strconv.Itoa(most)
	}
	return strconv.Itoa(most)
}

// GPW-068. A volume is reported once for each namespace that holds it, when
// another tenant holds a volume on the same directory or on a parent of it.
// A tenant can cause many volumes, so the work for one volume does not grow
// with their number.
func checkSharedDirectory(c *scanInput) []hit {
	volumes := tenantVolumes(c)
	asked := map[string]bool{}
	for _, ns := range c.sc.namespaces {
		asked[ns] = true
	}
	at := map[dirKey]*holders{}
	for i, v := range volumes {
		nodes := []string{""}
		if v.dir.nodes != nil {
			nodes = v.dir.nodes
		}
		for _, id := range v.dir.ids {
			for _, node := range append([]string{"*"}, nodes...) {
				k := dirKey{v.dir.kind, id, v.dir.path, node}
				h := at[k]
				if h == nil {
					h = &holders{volumes: map[string][]holder{}}
					at[k] = h
				}
				for _, ns := range v.nss {
					t := c.sc.tenantOf(ns)
					held := h.volumes[t]
					if held == nil {
						h.tenants = append(h.tenants, t)
					}
					if len(held) < 2 && !slices.ContainsFunc(held, func(x holder) bool { return x.volume == i }) {
						h.volumes[t] = append(held, holder{i, ns})
					}
					if !v.readOnly {
						h.writers = upToTwo(h.writers, t)
					}
					if asked[ns] {
						h.named = upToTwo(h.named, t)
					}
				}
			}
		}
	}
	noteLooseNames(c, volumes)
	var out []hit
	for i, v := range volumes {
		if c.sc.stopped() {
			return nil
		}
		nodes := []string{"*"}
		if v.dir.nodes != nil {
			nodes = append([]string{""}, v.dir.nodes...)
		}
		// found is a few of the tenants whose volumes reach v, one more than a
		// message names besides the tenant it is about.
		found := map[string]holder{}
		own := c.sc.tenantsOf(v.nss)
		var held []heldAt
		var writers, named []string
		for p := v.dir.path; ; p = parent(p) {
			for _, id := range v.dir.ids {
				for _, node := range nodes {
					h := at[dirKey{v.dir.kind, id, p, node}]
					if h == nil {
						continue
					}
					at := heldAt{holders: h}
					for _, t := range own {
						if only := h.volumes[t]; len(only) == 1 && only[0].volume == i {
							at.ownOnly++
						}
					}
					held = append(held, at)
					taken := 0
					for _, t := range h.tenants {
						if taken > maxPlaces+1 {
							break
						}
						j := slices.IndexFunc(h.volumes[t], func(x holder) bool { return x.volume != i })
						if j < 0 {
							continue
						}
						taken++
						if _, ok := found[t]; !ok && len(found) <= 4*maxPlaces {
							found[t] = h.volumes[t][j]
						}
					}
					for _, t := range h.writers {
						writers = upToTwo(writers, t)
					}
					for _, t := range h.named {
						named = upToTwo(named, t)
					}
				}
			}
			if p == "/" {
				break
			}
		}
		if len(found) == 0 {
			continue
		}
		type reaching struct{ tenant, text string }
		reach := make([]reaching, 0, len(found))
		for t, x := range found {
			reach = append(reach, reaching{t, printable(volumes[x.volume].res.Name()) + " of namespace " + printable(x.namespace)})
		}
		sort.Slice(reach, func(i, j int) bool { return reach[i].text < reach[j].text })
		for _, victim := range v.nss {
			var others []string
			tenant := c.sc.tenantOf(victim)
			for _, o := range reach {
				if o.tenant != tenant {
					others = append(others, o.text)
				}
			}
			if len(others) == 0 {
				continue
			}
			list := strings.Join(others, ", ")
			if len(others) > maxPlaces {
				count := countOthers(held, i, tenant, len(others))
				// With a grouping, what was counted is tenants.
				what := "namespaces"
				if len(c.sc.grouped) > 0 {
					what = "tenants"
				}
				list = strings.Join(others[:maxPlaces], ", ") + " and others; " + count + " other " + what + " in all"
			}
			severity := ""
			if v.readOnly && !otherThan(writers, tenant) {
				severity = "medium"
			}
			// named keeps the finding in a --namespace scan of the tenant
			// that reaches, not only of the one that is reached.
			out = append(out, hit{res: v.res, affected: victim, severity: severity, clusterWide: otherThan(named, tenant), key: "shared directory",
				message: "the volume of namespace " + printable(victim) + " is on a directory of " + v.dir.kind +
					" storage that another tenant's volume names too, itself or a parent of it: " + list})
		}
	}
	return out
}

// looseAt counts the pairs of system and tenant filed at a directory, so
// that whether another tenant is there under another system takes no walk.
type looseAt struct {
	pairs          map[[2]string]bool
	bySystem, byNS map[string]int
}

func (l *looseAt) add(system, ns string) {
	if !l.pairs[[2]string{system, ns}] {
		l.pairs[[2]string{system, ns}] = true
		l.bySystem[system]++
		l.byNS[ns]++
	}
}

func (l *looseAt) otherThan(system string, nss []string) bool {
	if l == nil {
		return false
	}
	n := len(l.pairs) - l.bySystem[system]
	for _, ns := range nss {
		n -= l.byNS[ns]
		if l.pairs[[2]string{system, ns}] {
			n++
		}
	}
	return n > 0
}

// monitorList is one list of cephfs monitors at a directory.
type monitorList struct {
	ids     []string
	tenants map[string]bool
}

// noteLooseNames records the volumes that would share a directory if two
// server, monitor, cluster or pool names meant one system, which is not
// guessed. Volumes that do share a name are judged and left out here.
func noteLooseNames(c *scanInput, volumes []tenantVolume) {
	type place struct{ name, path string }
	at := map[place]*looseAt{}
	monitors := map[string]map[string]*monitorList{} // path -> list -> it
	system := func(d volumeDir) string { return d.kind + " " + strings.Join(d.ids, ",") }
	systems := map[string]map[string]bool{} // name -> the systems filed under it
	for _, v := range volumes {
		for _, name := range v.dir.joins {
			if systems[name] == nil {
				systems[name] = map[string]bool{}
			}
			systems[name][system(v.dir)] = true
			k := place{name, v.dir.path}
			if at[k] == nil {
				at[k] = &looseAt{map[[2]string]bool{}, map[string]int{}, map[string]int{}}
			}
			for _, t := range c.sc.tenantsOf(v.nss) {
				at[k].add(system(v.dir), t)
			}
		}
		if v.dir.kind == "cephfs monitor" {
			lists := monitors[v.dir.path]
			if lists == nil {
				lists = map[string]*monitorList{}
				monitors[v.dir.path] = lists
			}
			l := lists[system(v.dir)]
			if l == nil {
				l = &monitorList{v.dir.ids, map[string]bool{}}
				lists[system(v.dir)] = l
			}
			for _, t := range c.sc.tenantsOf(v.nss) {
				l.tenants[t] = true
			}
		}
	}
	// otherMonitors reports whether another tenant is at a directory under a
	// list with no monitor of v.
	otherMonitors := func(v tenantVolume, own []string, p string) bool {
		lists := monitors[p]
		if len(lists) > maxMonitorLists {
			return true
		}
		for _, l := range lists {
			if slices.ContainsFunc(l.ids, func(id string) bool { return slices.Contains(v.dir.ids, id) }) {
				continue
			}
			for t := range l.tenants {
				if !slices.Contains(own, t) {
					return true
				}
			}
		}
		return false
	}
	var names []string
	for _, v := range volumes {
		if v.dir.looks == nil {
			continue
		}
		own, tenants := system(v.dir), c.sc.tenantsOf(v.nss)
		// Where every volume names one system there is nothing to walk up for.
		if !slices.ContainsFunc(v.dir.looks, func(name string) bool {
			return len(systems[name]) > 1 || len(systems[name]) == 1 && !systems[name][own]
		}) &&
			!(v.dir.kind == "cephfs monitor" && len(systems[cephMonitors]) > 1) {
			continue
		}
		for p := v.dir.path; ; p = parent(p) {
			if slices.ContainsFunc(v.dir.looks, func(name string) bool { return at[place{name, p}].otherThan(own, tenants) }) ||
				v.dir.kind == "cephfs monitor" && otherMonitors(v, tenants, p) {
				names = append(names, printable(v.res.Name()))
				break
			}
			if p == "/" {
				break
			}
		}
	}
	if len(names) > 0 {
		c.sc.unknown("a volume of another tenant names the same directory or a parent of it under another server, monitor, cluster or pool name; "+
			"whether both names are one storage system was not judged (PersistentVolume %s)", shortList(names))
	}
}

// sharedFileDrivers are the CSI drivers of shared file systems that GPW-063
// does not list as network storage, which count here too.
var sharedFileDrivers = []string{"csi.weka.io", "csi.vastdata.com", "exa.csi.ddn.com", "fsx.csi.aws.com",
	"azurelustre.csi.azure.com", "spectrumscale.csi.ibm.com", "beegfs.csi.netapp.com", "cephfs.csi.ceph.com"}

// OpenShift admits an inline volume only in a namespace whose pod security
// level is at least the one on the CSIDriver, privileged when there is none:
// https://github.com/openshift/microshift/tree/main/deps/github.com/openshift/kubernetes/openshift-kube-apiserver/admission/storage/csiinlinevolumesecurity
const inlineProfileLabel = "security.openshift.io/csi-ephemeral-volume-profile"

// GPW-069.
func checkInlineDriver(c *scanInput) []hit {
	var out []hit
	var unknown []string
	for _, r := range c.sc.ofKind(c.all, kindCSIDriver) {
		name := r.Name()
		shared := slices.Contains(sharedFileDrivers, name) || csiNetworkDrivers[name] != "" || strings.HasSuffix(name, ".cephfs.csi.ceph.com")
		if !shared && slices.Contains(localCSIDrivers, name) {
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
		if !shared {
			unknown = append(unknown, printable(name))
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
	if len(unknown) > 0 {
		c.sc.unknown("what these drivers mount is not known here, so their inline volumes were not judged (CSIDriver %s)", shortList(unknown))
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

// scaleNamespaces are where the documentation and the samples of the operator
// install the driver:
// https://github.com/IBM/ibm-spectrum-scale-csi/blob/v3.2.0/operator/config/samples/csiscaleoperators.csi.ibm.com_cr.yaml
var scaleNamespaces = []string{"ibm-spectrum-scale-csi", "ibm-spectrum-scale-csi-driver"}

// GPW-071. The Storage Scale CSI driver does not check the certificate of the
// management API unless secureSslMode is true, and false is the default:
// https://github.com/IBM/ibm-spectrum-scale-csi/blob/v3.2.0/driver/csiplugin/connectors/rest_v2.go
func checkScaleTLS(c *scanInput) []hit {
	var out []hit
	judge := func(r model.Resource, clusters any) {
		list, ok := clusters.([]any)
		if clusters == nil {
			c.sc.unknown("%s %s names no clusters, so secureSslMode was not judged", r.Kind(), printable(r.Name()))
		} else if !ok {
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
	isOperator := func(r model.Resource) bool {
		return r.Kind() == "CSIScaleOperator" && strings.HasPrefix(r.APIVersion(), "csi.ibm.com/")
	}
	operated := map[string]bool{}
	for _, r := range c.all {
		if isOperator(r) {
			operated[r.Namespace()] = true
		}
	}
	settings := false // whether any settings of the driver were seen
	for _, r := range c.all {
		switch {
		case isOperator(r):
			settings = true
			judge(r, model.Map(r, "spec")["clusters"])
		case r.Kind() == "ConfigMap" && r.Name() == scaleConfigMap:
			// Written by the operator, read by the driver.
			// Anybody can name a ConfigMap. Only the one of the driver is read.
			if ns := r.Namespace(); !operated[ns] && !slices.Contains(scaleNamespaces, ns) && !c.sc.declared[ns] && !c.sc.system(ns) {
				c.sc.unknown("ConfigMap %s of namespace %s was not read as settings of the driver; "+
					"if the driver runs there, name it with --platform-namespaces", scaleConfigMap, printable(ns))
				continue
			}
			settings = true
			var cfg struct {
				Clusters any `json:"clusters"`
			}
			if json.Unmarshal([]byte(model.Str(r, "data", scaleConfigMap+".json")), &cfg) != nil {
				c.sc.wrongType("ConfigMap %s does not hold readable settings, so secureSslMode was not judged", scaleConfigMap)
				continue
			}
			judge(r, cfg.Clusters)
		}
	}
	installed := slices.ContainsFunc(c.sc.ofKind(c.all, kindCSIDriver), func(r model.Resource) bool { return r.Name() == "spectrumscale.csi.ibm.com" })
	if installed && !settings {
		c.sc.unknown("CSIDriver spectrumscale.csi.ibm.com is installed, but no settings of the driver are in the scan, so secureSslMode was not judged")
	}
	return out
}
