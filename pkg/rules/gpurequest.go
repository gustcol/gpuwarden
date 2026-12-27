// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// What it takes for a pod to hold an NVIDIA GPU the scheduler gave it, where
// that silences a finding (GPW-009, GPW-047), and the ways a pod spec asks for
// GPUs past the scheduler. The quota and inventory rules are more generous,
// see model.IsGPUResource: there a request raises a finding.

package rules

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// deviceListRoot is where NVIDIA's container toolkit looks for devices asked
// for as mounts (DeviceListAsVolumeMountsRoot, v1.17.8 and v1.20.3). It
// compares the path as written, so /run/nvidia-container-devices is not read.
const deviceListRoot = "/var/run/nvidia-container-devices"

// draClassPrefix starts the extended resource every DeviceClass can be asked
// for under (resource.k8s.io, Kubernetes v1.34).
const draClassPrefix = "deviceclass.resource.kubernetes.io/"

// gpuDriverClasses are the classes NVIDIA's DRA driver ships.
var gpuDriverClasses = []string{"gpu.nvidia.com", "mig.nvidia.com", "vfio.gpu.nvidia.com"}

// extendedName matches a name Kubernetes takes as an extended resource: a
// domain that is not one of its own, then the name.
var extendedName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?/[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$`)

func validExtendedResource(name string) bool {
	return extendedName.MatchString(name) && !strings.HasPrefix(name, "requests.") &&
		!strings.Contains(strings.SplitN(name, "/", 2)[0], "kubernetes.io")
}

// trustsSharingConfig says whether a sharing config found in ns may excuse
// anything. A tenant can run a DaemonSet with the device plugin's name in its
// own namespace, with whatever config it likes, and the GPU operator's usual
// namespace name is free for the taking on a cluster without the operator. So
// the name counts only for the config a ClusterPolicy points at, and only when
// no policy says where the operator runs. operator is what policies say, in a
// live scan.
func (sc *scope) trustsSharingConfig(ns string, fromPolicy bool, operator map[string]bool) bool {
	return sc.declared[ns] || sc.namedPlatform(ns) || operator[ns] ||
		fromPolicy && len(operator) == 0 && model.IsGPUOperatorNamespace(ns)
}

// trustedResources returns the resource names the sharing configs of platform
// namespaces advertise GPUs under. It is narrower than gpuResources, which the
// rules that raise findings use: this one silences them.
func (sc *scope) trustedResources(all []model.Resource) map[string]bool {
	if sc.trusted != nil {
		return sc.trusted
	}
	sc.trusted = map[string]bool{}
	add := func(names ...string) {
		for _, n := range names {
			if validExtendedResource(n) {
				sc.trusted[n] = true
			}
		}
	}
	operator := map[string]bool{}
	for _, p := range sc.ofKind(all, "ClusterPolicy") {
		if ns := model.Str(p, "status", "namespace"); ns != "" && sc.fromCluster {
			operator[ns] = true
		}
	}
	seen := map[pluginConfig]bool{}
	for _, res := range all {
		at, want, _ := pluginConfigOf(res)
		if len(want) == 0 || !at.platform && !sc.trustsSharingConfig(at.namespace, false, operator) || seen[at] {
			continue
		}
		if sc.stopped() {
			break
		}
		seen[at] = true
		for _, cm := range sc.ofKind(all, "ConfigMap") {
			if !want[cm.Name()] || at.platform && !sc.trustsSharingConfig(cm.Namespace(), true, operator) || !at.platform && cm.Namespace() != at.namespace {
				continue
			}
			only, _ := configKeysInForce(cm, at.defaultKey, sc.nodeConfigKeys(all))
			for _, e := range configMapSharing(cm, only) {
				if e.unparsed {
					for _, n := range e.names {
						add(n, n+".shared")
					}
					continue
				}
				add(e.advertised, e.resource+".shared")
			}
		}
	}
	return sc.trusted
}

// allocatable returns status.allocatable of every node that reports it, and
// every resource name any of them offers. A node without it, as in most
// manifest files, says nothing.
func (sc *scope) allocatable(all []model.Resource) (map[string]map[string]any, map[string]bool) {
	if sc.nodeOffers == nil {
		sc.nodeOffers, sc.offered = map[string]map[string]any{}, map[string]bool{}
		for _, n := range sc.ofKind(all, "Node") {
			a := model.Map(n, "status", "allocatable")
			if len(a) == 0 {
				continue
			}
			sc.nodeOffers[n.Name()] = a
			for name := range a {
				sc.offered[name] = true
			}
		}
	}
	return sc.nodeOffers, sc.offered
}

// draBacked says whether DRA can serve name as an extended resource. A class in
// a file cannot make a name up.
func (sc *scope) draBacked(name string, published bool, all []model.Resource) bool {
	gpuClasses := sc.draIndex(all).GPUClasses()
	if class, ok := strings.CutPrefix(name, draClassPrefix); ok {
		return slices.Contains(gpuDriverClasses, class) || sc.fromCluster && slices.Contains(gpuClasses, class)
	}
	for _, c := range sc.ofKind(all, "DeviceClass") {
		if model.Str(c, "spec", "extendedResourceName") == name && slices.Contains(gpuClasses, c.Name()) {
			return published || sc.fromCluster
		}
	}
	return false
}

// claimed says whether the scheduler made a DRA claim for this container and
// resource. In a file a status says nothing.
func (sc *scope) claimed(pod model.Resource, container, name string) bool {
	return sc.fromCluster && slices.ContainsFunc(model.Slice(pod, "status", "extendedResourceClaimStatus", "requestMappings"), func(m map[string]any) bool {
		return model.Str(m, "containerName") == container && model.Str(m, "resourceName") == name
	})
}

// claimedGPU reports whether DRA is certain to give the container an NVIDIA
// GPU. Any alternative is not enough where the claim excuses a finding: a
// tenant writes the claim, and a container that ends up with another device
// keeps its NVIDIA_VISIBLE_DEVICES.
func (sc *scope) claimedGPU(res model.Resource, spec, container map[string]any, all []model.Resource) bool {
	return sc.claimHolds(res, spec, container, all, sc.fromCluster)
}

// claimStatusNote ends a message in a file scan when the claim status would
// have excused the container in a live one.
const claimStatusNote = " (the claim asks for allocationMode All, and a claim status is only believed in a live scan)"

// noteClaimStatus adds claimStatusNote to msg where it applies. key is what
// names the problem, so the note does not change the fingerprint.
func (sc *scope) noteClaimStatus(msg, key string, res model.Resource, spec map[string]any, containers []map[string]any, all []model.Resource) string {
	if sc.fromCluster || !slices.ContainsFunc(containers, func(c map[string]any) bool { return sc.claimHolds(res, spec, c, all, true) }) {
		return msg
	}
	return sc.key(msg+claimStatusNote, key)
}

func (sc *scope) claimHolds(res model.Resource, spec, container map[string]any, all []model.Resource, liveStatus bool) bool {
	nvidia := func(class string) bool { return slices.Contains(gpuDriverClasses, class) }
	for _, use := range model.Slice(container, "resources", "claims") {
		name := model.Str(use, "name")
		// The API refuses two entries with one name, a file can have them:
		// every one has to hold.
		entries, held := 0, 0
		for _, entry := range model.Slice(spec, "resourceClaims") {
			if name == "" || model.Str(entry, "name") != name {
				continue
			}
			ref := model.ClaimRef{Claim: model.Str(entry, "resourceClaimName"), Template: model.Str(entry, "resourceClaimTemplateName")}
			// A running pod names the claim that was made from its template.
			// The template may have been replaced since.
			if sc.fromCluster && res.Kind() == "Pod" && ref.Claim == "" {
				for _, made := range model.Slice(res, "status", "resourceClaimStatuses") {
					if model.Str(made, "name") == name {
						ref = model.ClaimRef{Claim: model.Str(made, "resourceClaimName")}
					}
				}
			}
			entries++
			if sc.draIndex(all).AlwaysHolds(res.Namespace(), ref, model.Str(use, "request"), liveStatus, nvidia) {
				held++
			}
		}
		if entries > 0 && held == entries {
			return true
		}
	}
	return false
}

// handedOut says whether the container can really get the resource. unjudged
// means that it may, but the node the pod names was not read.
//
// Without nodeName a name the plugin can publish is enough: the scheduler
// places the pod only once a node offers it, so a GPU pool that is scaled to
// zero is no finding. With nodeName the node has to list it, because the
// kubelet drops an extended resource its node does not have and admits the pod
// (removeMissingExtendedResources, Kubernetes v1.34.0). Presence in
// allocatable counts, not the quantity, as that is what the kubelet looks at.
// A node in a file can rule a name out but cannot make one up.
func (sc *scope) handedOut(name string, pod model.Resource, node, container string, all []model.Resource) (ok, unjudged bool) {
	published := model.PluginResourceName(name) || sc.trustedResources(all)[name]
	byNode, anyNode := sc.allocatable(all)
	offeredLive := sc.fromCluster && anyNode[name] && (published || model.NvidiaGPUName(name))
	named, read := byNode[node]
	if _, has := named[name]; node != "" && has {
		return published || offeredLive, false
	}
	// DRA serves it on the nodes that do not offer it, through a claim the
	// scheduler makes. With nodeName the scheduler is skipped, so only a claim
	// in the status counts.
	dra := sc.draBacked(name, published, all)
	ok = published || offeredLive || dra
	switch {
	case node == "":
		return ok, false
	case dra && sc.claimed(pod, container, name):
		return true, false
	case read:
		return false, false
	}
	return ok, ok
}

// nvidiaRequest reports whether a container asks for more than zero of an
// NVIDIA GPU resource that can be handed out. rejected names the GPU
// resources it asks for that do not count.
func (sc *scope) nvidiaRequest(pod model.Resource, spec, container map[string]any, all []model.Resource) (ok bool, rejected []string) {
	trusted := sc.trustedResources(all)
	var names []string
	for _, section := range []string{"limits", "requests"} {
		for name, v := range model.Map(container, "resources", section) {
			if model.QuantityPositive(v) {
				names = append(names, name)
			}
		}
	}
	sort.Strings(names)
	unjudged := false
	for _, name := range slices.Compact(names) {
		dra := strings.HasPrefix(name, draClassPrefix)
		if strings.HasPrefix(name, "nvidia.com/") || trusted[name] || dra {
			given, unsure := sc.handedOut(name, pod, model.Str(spec, "nodeName"), cname(container), all)
			if given && !unsure {
				return true, nil
			}
			if given {
				unjudged = true
				continue
			}
		}
		if dra || model.IsGPUResource(name, nil) || trusted[name] {
			rejected = append(rejected, name)
		}
	}
	if unjudged {
		sc.notJudged(unreadNode)
		return true, nil
	}
	return false, rejected
}

// rejectedRequest adds to msg why the GPU requests in names did not count. The
// message stays the finding's key, so the note does not change the
// fingerprint.
func (sc *scope) rejectedRequest(msg string, names []string) string {
	if len(names) == 0 {
		return msg
	}
	slices.Sort(names)
	return sc.key(fmt.Sprintf("%s (the request for %s does not count: it is not an NVIDIA GPU that a node or the device plugin in this input can hand out)",
		msg, strings.Join(slices.Compact(names), ", ")), msg)
}

// Why GPW-009 or GPW-047 could not judge a pod.
const (
	unreadNode     = "a GPU request was not judged, the node the pod names was not read"
	unreadVariable = "NVIDIA_VISIBLE_DEVICES was not judged, it comes from a Secret, from a ConfigMap that is not in the input or from a field that is not known here"
	unreadCDI      = "a CDI device annotation was not judged, it cannot be read or names a device that is not known here as an NVIDIA GPU"
	unreadClaim    = "a mount on the device list path was not judged, its claim or PersistentVolume is not in the input or not bound"
)

// notJudged records that the running check could not judge the object.
func (sc *scope) notJudged(why string) { sc.unjudged = append(sc.unjudged, why) }

// GPURequestNotes lists what GPW-009 and GPW-047 could not judge.
func GPURequestNotes(rs []Rule, resources []model.Resource, o Options) []Skip {
	return gpuRequestNotes(context.Background(), rs, resources, o)
}

func gpuRequestNotes(ctx context.Context, rs []Rule, resources []model.Resource, o Options) []Skip {
	var out []Skip
	for _, check := range []string{"gpu-env-bypass", "gpu-nvidia-runtime"} {
		id := o.noteRule(rs, check)
		if id == "" {
			continue
		}
		sc := newScope(resources, o)
		sc.ctx = ctx
		places := map[string][]string{}
		for _, res := range resources {
			// Not tenantPods: it leaves out a manifest that names no
			// namespace, and these two rules report on one.
			ns := res.Namespace()
			if _, ok := model.PodSpec(res); !ok || ns != "" && !sc.workload(ns) ||
				len(o.Namespaces) > 0 && !slices.Contains(o.Namespaces, ns) {
				continue
			}
			if sc.stopped() {
				break
			}
			sc.unjudged, sc.keys, sc.gone, sc.sevs = nil, nil, nil, nil
			checks[check](res, resources, sc)
			for _, why := range sc.unjudged {
				places[why] = append(places[why], strings.TrimPrefix(ns+"/"+res.Kind()+"/"+res.Name(), "/"))
			}
		}
		for _, why := range []string{unreadNode, unreadVariable, unreadCDI, unreadClaim} {
			if len(places[why]) > 0 {
				out = append(out, Skip{RuleID: id, Reason: SkipNotJudged, Partial: true,
					Detail: fmt.Sprintf("%s (%s)", why, shortList(places[why]))})
			}
		}
	}
	return out
}
