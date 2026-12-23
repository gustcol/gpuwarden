// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"slices"
	"sort"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// networkVolumes are the pod volume types that name remote storage directly,
// with no PersistentVolumeClaim between the pod and the storage. The baseline
// Pod Security Standard allows them; only restricted rejects them.
// https://kubernetes.io/docs/concepts/security/pod-security-standards/
var networkVolumes = []string{"nfs", "cephfs", "rbd", "iscsi", "glusterfs", "fc", "quobyte", "scaleIO", "storageos",
	"azureFile", "azureDisk", "awsElasticBlockStore", "gcePersistentDisk", "cinder", "vsphereVolume", "portworxVolume"}

// csiNetworkDrivers are the CSI drivers for network storage that take inline
// volumes, with the severity of one. Their published CSIDriver objects list the
// Ephemeral mode (csi-driver-nfs only with its enableInlineVolume chart value).
// https://github.com/kubernetes-csi/csi-driver-nfs
// https://github.com/kubernetes-csi/csi-driver-smb
// https://github.com/kubernetes-sigs/azurefile-csi-driver
// https://github.com/kubernetes-sigs/blob-csi-driver
// https://github.com/GoogleCloudPlatform/gcs-fuse-csi-driver
var csiNetworkDrivers = map[string]string{
	"nfs.csi.k8s.io":             "high",
	"smb.csi.k8s.io":             "medium",
	"file.csi.azure.com":         "medium",
	"blob.csi.azure.com":         "medium",
	"gcsfuse.csi.storage.gke.io": "medium",
}

// flexNetworkDrivers mount SMB shares. https://github.com/fstab/cifs and
// https://github.com/Azure/kubernetes-volume-drivers
var flexNetworkDrivers = map[string]string{"fstab/cifs": "medium", "microsoft.com/smb": "medium"}

// localCSIDrivers mount certificates and secrets on the node, not storage.
// https://github.com/cert-manager/csi-driver and
// https://github.com/kubernetes-sigs/secrets-store-csi-driver
var localCSIDrivers = []string{"csi.cert-manager.io", "secrets-store.csi.k8s.io"}

// driverVolumes are the two volume types that name a driver.
var driverVolumes = []struct {
	field, kind string
	network     map[string]string
}{
	{"csi", "CSI", csiNetworkDrivers},
	{"flexVolume", "flexVolume", flexNetworkDrivers},
}

const skipsClaim = "written straight into the pod, past the PersistentVolume and claim where the platform decides who mounts what"

// checkInlineNetworkVolume (GPW-063). NFS keeps the rule's severity: it takes
// no credential, and with its default sec=sys the server believes the user ID
// the client sends. The others are medium, since most need a secret, an
// identity or an attach the storage side controls.
func checkInlineNetworkVolume(res model.Resource, _ []model.Resource, sc *scope) []string {
	spec, ok := model.PodSpec(res)
	ns := res.Namespace()
	if !ok || !sc.workload(ns) {
		return nil
	}
	var out []string
	// The key is the volume and what it mounts, not the wording.
	add := func(key, severity, format string, args ...any) {
		out = append(out, sc.affects(sc.severity(sc.key(fmt.Sprintf(format, args...), "volume "+key), severity), ns))
	}
	for _, v := range model.Slice(spec, "volumes") {
		name := model.Str(v, "name")
		for _, kind := range networkVolumes {
			switch {
			case model.Map(v, kind) == nil:
			case kind == "nfs":
				add(name+" nfs "+model.Str(v, "nfs", "server")+":"+model.Str(v, "nfs", "path"), "high", "volume %s mounts nfs %s:%s, %s. The export's own settings are not visible to the scan",
					name, model.Str(v, "nfs", "server"), model.Str(v, "nfs", "path"), skipsClaim)
			default:
				add(name+" "+kind, "medium", "volume %s is a %s volume %s", name, kind, skipsClaim)
			}
		}
		for _, d := range driverVolumes {
			driver := model.Str(v, d.field, "driver")
			if severity := d.network[driver]; severity != "" {
				add(name+" "+d.kind+" "+driver, severity, "volume %s is an inline volume of %s driver %s, %s", name, d.kind, driver, skipsClaim)
			}
		}
	}
	return out
}

// VolumeNotes lists the inline volumes GPW-063 could not judge, one entry per
// driver. The rule still ran, so the entries are Partial.
func VolumeNotes(rs []Rule, resources []model.Resource, o Options) []Skip {
	id := o.noteRule(rs, "inline-network-volume")
	if id == "" {
		return nil
	}
	places := map[string][]string{} // "CSI driver x" -> places
	o.tenantPods(resources, func(_ model.Resource, spec map[string]any, place string) {
		for _, v := range model.Slice(spec, "volumes") {
			for _, d := range driverVolumes {
				if driver := model.Str(v, d.field, "driver"); driver != "" && d.network[driver] == "" && !slices.Contains(localCSIDrivers, driver) {
					key := d.kind + " driver " + driver
					places[key] = append(places[key], place)
				}
			}
		}
	})
	var out []Skip
	for driver, where := range places {
		sort.Strings(where)
		out = append(out, Skip{RuleID: id, Reason: SkipNotJudged, Partial: true,
			Detail: fmt.Sprintf("%s not judged (%s): whether it reaches network storage is not known", driver, shortList(slices.Compact(where)))})
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Detail < out[b].Detail })
	return out
}

// noteRule returns the id of the rule with this check, or "" when it does not
// run, so that no note is written for it.
func (o Options) noteRule(rs []Rule, check string) string {
	i := slices.IndexFunc(rs, func(r Rule) bool { return r.Check == check })
	if i < 0 {
		return ""
	}
	if s, skipped := o.skip(rs[i]); skipped && !s.Partial {
		return ""
	}
	return rs[i].ID
}

// tenantPods calls f for each pod or pod template the tenant rules judge,
// for the notes about what they could not judge.
func (o Options) tenantPods(resources []model.Resource, f func(res model.Resource, spec map[string]any, place string)) {
	sc := newScope(resources, o)
	for _, res := range resources {
		spec, ok := model.PodSpec(res)
		ns := res.Namespace()
		if ok && sc.workload(ns) && (len(o.Namespaces) == 0 || slices.Contains(o.Namespaces, ns)) {
			f(res, spec, ns+"/"+res.Kind()+"/"+res.Name())
		}
	}
}
