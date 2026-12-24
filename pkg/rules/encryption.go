// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/advisory"
	"github.com/gustcol/gpuwarden/pkg/model"
)

// The encryption setting checks (GPW-320 to GPW-322 and GPW-130) report a
// setting that is off. A setting that is on proves nothing about the data:
// these checks never say that something is protected.

func init() {
	scanChecks["enc-secrets"] = scanCheck{run: checkSecretsAtRest}
	checkPartial["enc-secrets"] = append([]string{"APIServer"}, claimKinds...)
	scanChecks["enc-volumes"] = scanCheck{run: checkVolumeClasses}
	checkNeeds["enc-volumes"] = []string{"StorageClass", "PersistentVolumeClaim"}
	checkPartial["enc-volumes"] = workloadKinds
	scanChecks["enc-pod-network"] = scanCheck{run: checkPodNetwork}
	checkPartial["enc-pod-network"] = []string{"ConfigMap", "FelixConfiguration", "Network", "Pod"}
}

const encryptionFlag = "--encryption-provider-config"

// GPW-320. On OpenShift the APIServer object holds the setting
// (https://github.com/openshift/api/blob/master/config/v1/types_apiserver.go),
// elsewhere the flag of kube-apiserver
// (https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/). The
// file the flag names is not read.
func checkSecretsAtRest(c *scanInput) []hit {
	severity := ""
	if c.sc.claims(c.all).any() {
		severity = "medium"
	}
	var out []hit
	configs := slices.DeleteFunc(slices.Clone(c.sc.ofKind(c.all, "APIServer")), func(r model.Resource) bool {
		return !strings.HasPrefix(r.APIVersion(), "config.openshift.io/") || r.Name() != "cluster"
	})
	for _, a := range configs {
		switch typ := model.Str(a, "spec", "encryption", "type"); typ {
		case "", "identity":
			out = append(out, hit{res: a, severity: severity, clusterWide: true, key: "spec.encryption.type",
				message: "the cluster stores Secrets in etcd without encryption (spec.encryption.type is not set or identity)"})
		case "aescbc", "aesgcm", "KMS":
		default:
			c.sc.unknown("spec.encryption.type %q is not a known type", typ)
		}
	}
	var servers, without []model.Resource
	for _, p := range c.sc.ofKindIn(c.all, "Pod", "kube-system") {
		if v := model.Map(p, "metadata", "labels")["component"]; v != nil && !isString(v) {
			c.sc.wrongType("the component label of a pod in kube-system is not a string, so it is not known whether that is the API server")
		}
		if model.Str(p, "metadata", "labels", "component") != "kube-apiserver" {
			continue
		}
		servers = append(servers, p)
		if !hasFlag(p, encryptionFlag) {
			without = append(without, p)
		}
	}
	// Both sources are always judged: an APIServer object in a file must not
	// hide a kube-apiserver that starts without the flag.
	switch {
	case len(servers) == 0 && len(configs) > 0:
	case len(servers) == 0 && c.sc.platform == PlatformOpenShift:
		c.sc.unknown("the APIServer configuration was not read")
	case len(servers) == 0:
		c.sc.unknown("the API server is not visible as a pod (a managed control plane, k3s, or a --namespace scan), so encryption of Secrets was not judged")
	case len(without) == 0:
		c.sc.unknown("kube-apiserver has %s; the file it names was not read, so which resources and provider it sets is not known", encryptionFlag)
	default:
		sort.SliceStable(without, func(i, j int) bool { return without[i].Name() < without[j].Name() })
		// With some servers on it, what a Secret is stored as depends on the
		// server that wrote it.
		stored := "are stored"
		if len(without) < len(servers) {
			stored = "may be stored"
		}
		out = append(out, hit{res: without[0], severity: severity, clusterWide: true, noObject: true,
			key: "kube-apiserver without " + encryptionFlag, message: fmt.Sprintf(
				"%d of %d kube-apiserver pods start without %s, so Secrets %s in etcd without encryption", len(without), len(servers), encryptionFlag, stored)})
	}
	return out
}

// hasFlag reports whether a container of the pod is started with flag and a
// value for it. As in kube-apiserver, the last occurrence counts.
func hasFlag(pod model.Resource, flag string) bool {
	for _, ctr := range model.Containers(model.Map(pod, "spec")) {
		words := append(model.Strings(ctr, "command"), model.Strings(ctr, "args")...)
		value := ""
		for i, a := range words {
			if v, ok := strings.CutPrefix(a, flag+"="); ok {
				value = v
			} else if a == flag {
				value = ""
				if i+1 < len(words) && !strings.HasPrefix(words[i+1], "-") {
					value = words[i+1]
				}
			}
		}
		if value != "" {
			return true
		}
	}
	return false
}

// printable quotes a name that could break the line it is printed on. Names in
// files are not checked by any API server.
func printable(name string) string {
	q := strconv.Quote(name)
	if q != `"`+name+`"` || strings.ContainsAny(name, " ,;") {
		return q
	}
	return name
}

type volumeVerdict int

const (
	volumeOK volumeVerdict = iota
	volumeNotJudged
	volumeOff
)

// judgeClass says whether a StorageClass turns volume encryption on. Sources:
// Ceph CSI (encrypted: "true", https://github.com/ceph/ceph-csi/tree/devel/examples),
// Longhorn (https://longhorn.io/docs/1.10.0/advanced-resources/security/volume-encryption/),
// AWS EBS (https://github.com/kubernetes-sigs/aws-ebs-csi-driver/blob/master/docs/parameters.md).
func judgeClass(sc model.Resource) volumeVerdict {
	prov := model.Str(sc, "provisioner")
	on := strings.EqualFold(model.Str(sc, "parameters", "encrypted"), "true")
	// Rook puts its namespace in front of the Ceph driver names.
	ceph := func(driver string) bool { return prov == driver || strings.HasSuffix(prov, "."+driver) }
	switch {
	case ceph("rbd.csi.ceph.com"), ceph("cephfs.csi.ceph.com"), prov == "driver.longhorn.io":
		if on {
			return volumeOK
		}
		return volumeOff
	case prov == "rancher.io/local-path":
		return volumeOff
	case prov == "ebs.csi.aws.com" && on:
		return volumeOK
	}
	return volumeNotJudged
}

// classWrong reports a value of a type the API server would refuse.
func classWrong(sc model.Resource) bool {
	provisioner, parameters, encrypted := sc["provisioner"], sc["parameters"], model.Map(sc, "parameters")["encrypted"]
	return provisioner != nil && !isString(provisioner) || parameters != nil && !isMap(parameters) ||
		encrypted != nil && !isString(encrypted)
}

// The annotations Kubernetes reads next to the fields:
// https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/volume/util/storageclass.go
var defaultClassAnnotations = []string{"storageclass.kubernetes.io/is-default-class",
	"storageclass.beta.kubernetes.io/is-default-class"}

const claimClassAnnotation = "volume.beta.kubernetes.io/storage-class"

// claimClasses are the classes a claim or a claim template asks for. Kubernetes
// takes the beta annotation before the field:
// https://github.com/kubernetes/component-helpers/blob/v0.34.0/storage/volume/helpers.go
// An annotation can be added to a claim that is already bound, so it never
// hides the field: when both name a class, both are judged, and an empty
// annotation is ignored. A null is the same as no field, since the API server
// drops it. named is false when the claim gets the default class. unnamed
// is set when it asks for no class at all, and wrong says which value is of
// another type.
func claimClasses(claim map[string]any) (names []string, named, unnamed bool, wrong string) {
	if v := claim["spec"]; v != nil && !isMap(v) {
		return nil, false, false, "the spec of a volume claim is not a map, so its StorageClass was not judged"
	}
	if v := claim["metadata"]; v != nil && !isMap(v) || model.Map(claim, "metadata")["annotations"] != nil && !isMap(model.Map(claim, "metadata")["annotations"]) {
		wrong = "the metadata or annotations of a volume claim are not a map, so its StorageClass was not judged"
	}
	annotation := model.Map(claim, "metadata", "annotations")[claimClassAnnotation]
	field := model.Map(claim, "spec")["storageClassName"]
	fromAnnotation, annotationText := annotation.(string)
	fromField, fieldText := field.(string)
	if fromAnnotation != "" {
		names = append(names, fromAnnotation)
	}
	if fromField != "" && fromField != fromAnnotation {
		names = append(names, fromField)
	}
	switch {
	case annotation != nil && !annotationText || field != nil && !fieldText:
		wrong = "a volume claim names a StorageClass with a value that is not a string, which was not judged"
	case field != nil && fromField == "" || field == nil && annotation != nil && fromAnnotation == "":
		unnamed = true
	}
	return names, field != nil || fromAnnotation != "", unnamed, wrong
}

func isMap(v any) bool { _, ok := v.(map[string]any); return ok }

func isString(v any) bool { _, ok := v.(string); return ok }

type volumeClaim struct {
	namespace string
	// claim is a PersistentVolumeClaim or a template of one.
	claim map[string]any
}

// volumeClaims are the claims of tenant namespaces: PersistentVolumeClaims, and
// the templates of StatefulSets and of generic ephemeral volumes, which a
// directory of manifests holds without the claims made from them.
func (c *scanInput) volumeClaims() []volumeClaim {
	var out []volumeClaim
	for _, r := range c.all {
		if c.sc.stopped() {
			return nil
		}
		ns := r.Namespace()
		if c.sc.leftOut(ns) {
			continue
		}
		add := func(claim map[string]any) { out = append(out, volumeClaim{ns, claim}) }
		if r.Kind() == "PersistentVolumeClaim" {
			add(r)
		}
		if r.Kind() == "StatefulSet" {
			templates := model.Slice(r, "spec", "volumeClaimTemplates")
			if list, _ := model.Map(r, "spec")["volumeClaimTemplates"].([]any); len(list) != len(templates) {
				c.sc.wrongType("a volume claim template is not a map, so its StorageClass was not judged")
			}
			for _, t := range templates {
				if !c.claimsRead(r, t) {
					add(t)
				}
			}
		}
		if spec, ok := model.PodSpec(r); ok {
			for _, v := range model.Slice(spec, "volumes") {
				source := v["ephemeral"]
				if source == nil {
					continue
				}
				switch t := model.Map(v, "ephemeral")["volumeClaimTemplate"]; {
				case isMap(t):
					add(model.Map(v, "ephemeral", "volumeClaimTemplate"))
				case t != nil || !isMap(source):
					c.sc.wrongType("an ephemeral volume is not a map, so its StorageClass was not judged")
				}
			}
		}
	}
	return out
}

// claimsRead reports, for a live scan, whether every claim a StatefulSet template stands for was
// read: <template>-<set>-<ordinal>. A template without a class then says
// nothing, because the claims recorded the default of the day they were made.
// A template that names its class is judged either way.
func (c *scanInput) claimsRead(set model.Resource, template map[string]any) bool {
	// In files anybody can add a claim, which must not remove a finding.
	if _, named, _, _ := claimClasses(template); named || !c.sc.fromCluster {
		return false
	}
	replicas, first := 1.0, 0.0
	if n, ok := model.Num(set, "spec", "replicas"); ok {
		replicas = n
	}
	if n, ok := model.Num(set, "spec", "ordinals", "start"); ok {
		first = n
	}
	claims := map[string]bool{}
	for _, pvc := range c.sc.ofKindIn(c.all, "PersistentVolumeClaim", set.Namespace()) {
		claims[pvc.Name()] = true
	}
	// The count of claims bounds the loop, whatever replicas says.
	if replicas < 1 || replicas > float64(len(claims)) || first < 0 || first > math.MaxInt32 {
		return false
	}
	prefix := model.Str(template, "metadata", "name") + "-" + set.Name() + "-"
	for i := range int(replicas) {
		if !claims[prefix+strconv.Itoa(int(first)+i)] {
			return false
		}
	}
	return true
}

// GPW-321.
func checkVolumeClasses(c *scanInput) []hit {
	ix := c.sc.index(c.all)
	var defaults []string
	for _, sc := range c.sc.ofKind(c.all, "StorageClass") {
		for _, a := range defaultClassAnnotations {
			if v := model.Map(sc, "metadata", "annotations")[a]; v != nil && !isString(v) {
				c.sc.wrongType("the default class annotation of StorageClass %q is not a string", sc.Name())
			}
		}
		if slices.ContainsFunc(defaultClassAnnotations, func(a string) bool {
			return model.Str(sc, "metadata", "annotations", a) == "true"
		}) {
			defaults = append(defaults, sc.Name())
		}
	}
	users := map[string]map[string]bool{} // class name -> tenant namespaces
	for _, claim := range c.volumeClaims() {
		ns := claim.namespace
		names, named, unnamed, wrong := claimClasses(claim.claim)
		if wrong != "" {
			c.sc.wrongType("%s", wrong)
		}
		if unnamed {
			c.sc.unknown("a volume claim asks for no StorageClass; the volume behind it was not judged")
		}
		if !named {
			names = defaults
			if len(names) == 0 && wrong == "" && !unnamed {
				c.sc.unknown("a volume claim names no StorageClass and no default one was read")
			}
		}
		for _, name := range names {
			if users[name] == nil {
				users[name] = map[string]bool{}
			}
			users[name][ns] = true
		}
	}
	names := make([]string, 0, len(users))
	for name := range users {
		names = append(names, name)
	}
	sort.Strings(names)
	var out []hit
	for _, name := range names {
		classes := ix.byKindName["StorageClass"][name]
		if len(classes) == 0 {
			c.sc.unknown("no StorageClass %q was read", name)
			continue
		}
		// Of several definitions of one name, the worst one counts.
		worst, verdict := classes[0], volumeOK
		for _, sc := range classes {
			if v := judgeClass(sc); v > verdict {
				worst, verdict = sc, v
			}
		}
		if verdict == volumeNotJudged && classWrong(worst) {
			c.sc.wrongType("the provisioner or parameters of StorageClass %q have the wrong type, so volume encryption was not judged", name)
		} else if verdict == volumeNotJudged {
			c.sc.unknown("StorageClass %q uses provisioner %q: volume encryption depends on the provider or driver, and was not judged",
				name, model.Str(worst, "provisioner"))
		}
		if verdict != volumeOff {
			continue
		}
		message := fmt.Sprintf("tenant volumes use a StorageClass of provisioner %q that does not turn on volume encryption", model.Str(worst, "provisioner"))
		const key = "volume encryption"
		var others []string
		for ns := range users[name] {
			if c.sc.confidentialNamespace(ns) {
				out = append(out, hit{res: worst, severity: "medium", affected: ns, key: key, message: message + "; used by a namespace declared confidential"})
			} else {
				others = append(others, printable(ns))
			}
		}
		if len(others) > 0 {
			sort.Strings(others)
			out = append(out, hit{res: worst, key: key, message: message + "; used by namespaces " + shortList(others)})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].affected < out[j].affected })
	return out
}

// GPW-322. Sources of the settings:
// Cilium v1.20.0 https://github.com/cilium/cilium/blob/v1.20.0/install/kubernetes/cilium/templates/cilium-configmap.yaml
// Calico v3.33.0 https://github.com/projectcalico/calico/blob/v3.33.0/api/pkg/apis/projectcalico/v3/felixconfig.go
// OpenShift https://github.com/openshift/api/blob/master/operator/v1/types_network.go
func checkPodNetwork(c *scanInput) []hit {
	severity := ""
	if len(c.sc.confidentialPatterns) > 0 {
		severity = "medium"
	}
	var out []hit
	recognized := false
	off := func(r model.Resource, what string) {
		out = append(out, hit{res: r, severity: severity, clusterWide: true, key: "pod network encryption", message: what})
	}
	on := func(plugin string) {
		c.sc.uncovered("%s pod traffic encryption is on in the settings; that does not cover RDMA or secondary networks, "+
			"and traffic within a node or from the host network may not be covered", plugin)
	}
	for _, m := range c.sc.ofKind(c.all, "ConfigMap") {
		ns := m.Namespace()
		if m.Name() != "cilium-config" || ns != "kube-system" && ns != "cilium" && ns != "" {
			continue
		}
		recognized = true
		set := func(k string) bool { return strings.EqualFold(model.Str(m, "data", k), "true") }
		switch {
		case set("enable-wireguard") || set("enable-ipsec"):
			on("Cilium")
		case set("enable-ztunnel") && slices.ContainsFunc([]string{"enable-wireguard", "enable-ipsec"}, func(k string) bool {
			v := model.Map(m, "data")[k]
			return v != nil && !isString(v)
		}):
			c.sc.wrongType("the WireGuard or IPsec setting of Cilium is not a string, so pod network encryption was not judged")
		case set("enable-ztunnel"):
			c.sc.unknown("Cilium uses ztunnel, whose coverage depends on which workloads are enrolled")
		default:
			off(m, "Cilium transparent encryption is off (neither WireGuard nor IPsec is enabled), so pod traffic between nodes is not encrypted by the network plugin")
		}
	}
	for _, f := range c.sc.ofKind(c.all, "FelixConfiguration") {
		if f.Name() != "default" {
			continue
		}
		recognized = true
		v4, v6 := model.Bool(f, "spec", "wireguardEnabled"), model.Bool(f, "spec", "wireguardEnabledV6")
		wrong := slices.ContainsFunc([]string{"wireguardEnabled", "wireguardEnabledV6"}, func(k string) bool {
			v := model.Map(f, "spec")[k]
			_, ok := v.(bool)
			return v != nil && !ok
		})
		switch {
		case wrong && (v4 || v6):
			c.sc.wrongType("a WireGuard setting of Calico is not true or false, so it was not judged")
			continue
		case v4 && v6:
			on("Calico")
			continue
		case v4:
			c.sc.uncovered("Calico WireGuard is on for IPv4 only; IPv6 is not covered by that setting, " +
				"nor are RDMA, secondary networks and possibly traffic within a node")
			continue
		case v6:
			c.sc.unknown("Calico WireGuard is enabled for IPv6 only; IPv4 pod traffic is not covered by that setting, " +
				"and whether the cluster carries any was not judged")
			continue
		}
		off(f, "Calico WireGuard encryption is off, so pod traffic between nodes is not encrypted by the network plugin")
	}
	for _, n := range c.sc.ofKind(c.all, "Network") {
		if !strings.HasPrefix(n.APIVersion(), "operator.openshift.io/") || n.Name() != "cluster" ||
			model.Str(n, "spec", "defaultNetwork", "type") != "OVNKubernetes" {
			spec, network := n["spec"], model.Map(n, "spec")["defaultNetwork"]
			typ := model.Map(n, "spec", "defaultNetwork")["type"]
			if _, text := typ.(string); spec != nil && !isMap(spec) || network != nil && !isMap(network) || typ != nil && !text {
				if strings.HasPrefix(n.APIVersion(), "operator.openshift.io/") && n.Name() == "cluster" {
					c.sc.wrongType("the network type in the Network object is not a string, so its encryption setting was not judged")
				}
			}
			continue
		}
		recognized = true
		ipsec := model.Map(n, "spec", "defaultNetwork", "ovnKubernetesConfig", "ipsecConfig")
		mode := model.Str(ipsec, "mode")
		switch {
		case ipsec["mode"] != nil && !isString(ipsec["mode"]):
			c.sc.wrongType("the IPsec mode of OVN-Kubernetes is not a string, so it was not judged")
		case ipsec == nil || mode == "Disabled":
			off(n, "OVN-Kubernetes IPsec is off, so pod traffic between nodes is not encrypted by the network plugin")
		case mode == "Full":
			on("OVN-Kubernetes")
		case mode == "External":
			c.sc.unknown("OVN-Kubernetes IPsec mode is External, which covers node traffic set up outside the operator")
		case mode == "":
			c.sc.unknown("OVN-Kubernetes has an ipsecConfig with no mode")
		default:
			c.sc.unknown("OVN-Kubernetes IPsec mode %q is not a known one", mode)
		}
	}
	if !recognized {
		c.sc.unknown("the network plugin was not recognized, so its encryption setting was not judged")
	}
	return out
}

// GPW-130. TLS for Slurm RPC traffic appeared in 25.05, with tls/none as the
// default: https://slurm.schedmd.com/tls.html and
// https://github.com/SchedMD/slurm/blob/slurm-25-05-0-1/src/api/config_info.c
type tlsVerdict int

const (
	tlsOn tlsVerdict = iota
	tlsOff
	tlsNotJudged
	tlsTooOld
)

func slurmTLS(cfg model.Resource) (tlsVerdict, string) {
	release := cfg.Setting("slurm_version")
	if v, ok := advisory.ParseVersion(release); ok && len(v.Parts) >= 2 {
		if major, minor := v.Parts[0], v.Parts[1]; major < 25 || major == 25 && minor < 5 {
			return tlsTooOld, fmt.Sprintf("Slurm %q has no TLS for its own traffic, it was added in 25.05", release)
		}
	}
	// A printed value is judged even when the release cannot be read. A
	// missing line is never taken to mean off.
	if _, printed := model.Map(cfg, "spec")["tlstype"]; !printed {
		return tlsNotJudged, "scontrol show config has no TLSType"
	}
	switch typ := cfg.Setting("tlstype"); typ {
	case "", "none", "tls/none":
		return tlsOff, ""
	case "tls/s2n", "s2n":
		return tlsOn, ""
	default:
		return tlsNotJudged, fmt.Sprintf("TLSType %q is not a known value", typ)
	}
}

func checkSlurmTLS(cfg model.Resource, _ []model.Resource, sc *scope) []string {
	if v, _ := slurmTLS(cfg); v == tlsOff {
		return []string{sc.key("TLSType is tls/none or unset, so Slurm does not use TLS for its own traffic", "TLSType")}
	}
	return nil
}

// slurmTLSGap is what SettingNotes reports for GPW-130.
func slurmTLSGap(all []model.Resource) string {
	for _, r := range all {
		if r.Kind() == model.KindSlurmConfig {
			if v, why := slurmTLS(r); v == tlsNotJudged {
				return why
			}
		}
	}
	return ""
}

// slurmTLSTooOld reports whether the release has no TLS to judge.
func slurmTLSTooOld(all []model.Resource) string {
	for _, r := range all {
		if r.Kind() == model.KindSlurmConfig {
			if v, why := slurmTLS(r); v == tlsTooOld {
				return why
			}
		}
	}
	return ""
}
