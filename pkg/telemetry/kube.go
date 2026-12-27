// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// PodInfo is what the agent needs to know about a pod on its node.
type PodInfo struct {
	UID        string
	Namespace  string
	Name       string
	GPURequest int
	OwnerKind  string // kind of the controlling owner, "None" if there is none
	// UnresolvedClaims counts the pod's DRA claims that could not be resolved
	// to a DeviceClass (no claim index, or the claim was not readable). They
	// are not counted in GPURequest: a pod with a claim of an unknown kind may
	// hold a GPU that nobody accounted for.
	UnresolvedClaims int
	// WaitingClaims is UnresolvedClaims for a pod none of whose containers has
	// started. It cannot use a GPU yet, so it is not reported as unresolved
	// unless the same round attributes GPU use to it.
	WaitingClaims int
	// LostClaims counts the claims of a started pod that were removed or
	// replaced while it ran. They give it nothing and are not unresolved.
	LostClaims int
	// NotRead says why the pod's spec was not read, "" when it was. Such a pod
	// counts one unresolved claim, so that nothing takes it for a pod without
	// a GPU.
	NotRead string
	// LargeClaims and UnreadClaims name, as namespace/name, the claims and
	// templates of the pod that were too large or were not reached.
	LargeClaims, UnreadClaims []string
	// WaitingGPUs is what GPURequest would be for such a pod. A kubelet can
	// hold a pod that never starts, so it counts only when the same round
	// attributes GPU use to the pod, which shows that it has started.
	WaitingGPUs int
}

// PodSource lists the pods scheduled on the node.
type PodSource interface {
	Pods(ctx context.Context) ([]PodInfo, error)
}

// StaticPods is a fixed list, for tests and for --pods-file.
type StaticPods []PodInfo

// Pods implements PodSource.
func (s StaticPods) Pods(context.Context) ([]PodInfo, error) { return s, nil }

// FilePods reads a Kubernetes PodList JSON file (kubectl get pods -A -o json).
type FilePods string

// Pods implements PodSource.
func (f FilePods) Pods(context.Context) ([]PodInfo, error) {
	data, err := os.ReadFile(string(f))
	if err != nil {
		return nil, err
	}
	return ParsePodList(data, "")
}

// KubePods lists pods with spec.nodeName=Node through the API server. It only
// issues GET requests: on the pods, on its Node, and on the DRA kinds when a pod
// has claims.
type KubePods struct {
	Node   string
	Base   string // for example https://10.0.0.1:443
	Token  func() (string, error)
	Client *http.Client

	notice string
	// refused stops asking for the Node once RBAC has said no.
	refused     bool
	watch       claimWatch
	claimNotice string
	listCut     bool // the last pod list is not whole
	// apiTime is apiTime when 0; tests set it.
	apiTime time.Duration
	// draVersion is the version of the DRA API that last answered.
	draVersion string
}

// claimWatch remembers the claims of the pods of one KubePods between rounds.
type claimWatch struct {
	// read holds the claims, by namespace/name, that the last round could
	// ask for. One it could not ask for is not known to be gone.
	read map[string]bool
	pods map[string]map[string]*claimSeen // pod, then claim entry
	cut  bool                             // the pod list of this round is not whole
}

type claimSeen struct {
	uid    string // of the object that was there while the pod ran
	misses int    // rounds in a row without that object
	lost   bool
}

// lost reports whether a claim of a running pod was taken away. A claim in use
// is kept by its finalizer, so one that is gone or is another object in two
// rounds in a row was removed by hand. younger says that the object was made
// after the pod started, so it is not remembered as the pod's. count is false
// while the pod has not started. A pod that is being deleted counts like any
// other: it can be kept running for as long as its owner likes.
func (w *claimWatch) lost(pod, entry string, o model.ClaimObject, found, known, younger, count bool) bool {
	if w == nil {
		return false
	}
	s := w.pods[pod][entry]
	if s == nil {
		if !count {
			return false
		}
		if w.pods == nil {
			w.pods = map[string]map[string]*claimSeen{}
		}
		if w.pods[pod] == nil {
			w.pods[pod] = map[string]*claimSeen{}
		}
		s = &claimSeen{}
		w.pods[pod][entry] = s
	}
	switch {
	case s.lost || !count:
	case !known:
		s.misses = 0
	case !found || s.uid != "" && o.UID != s.uid:
		s.misses++
		s.lost = s.misses >= 2
	default:
		s.misses = 0
		if !younger {
			s.uid = o.UID
		}
	}
	return s.lost
}

// replaced reports whether the object is not the one that was there before.
func (w *claimWatch) replaced(pod, entry, uid string) bool {
	if w == nil {
		return false
	}
	s := w.pods[pod][entry]
	return s != nil && s.uid != "" && s.uid != uid
}

// partial makes the next keep forget nothing.
func (w *claimWatch) partial() *claimWatch {
	w.cut = true
	return w
}

// keep forgets the pods that are not listed any more.
func (w *claimWatch) keep(pods map[string]bool) {
	if w == nil || w.cut {
		if w != nil {
			w.cut = false
		}
		return
	}
	maps.DeleteFunc(w.pods, func(pod string, _ map[string]*claimSeen) bool { return !pods[pod] })
}

// ClaimNotice says why the last Pods call could not read the claims, "" when
// it could, or when the cluster has no DRA API or does not let the agent use it.
func (k *KubePods) ClaimNotice() string { return k.claimNotice }

// PodListCut says that the last Pods call returned only a part of the pod
// list, so that a pod it does not have may well be on the node.
func (k *KubePods) PodListCut() bool { return k.listCut }

// NodeNotice says why the last Pods call could not use what the node offers,
// "" when it could.
func (k *KubePods) NodeNotice() string { return k.notice }

// offered reads status.allocatable of the node. nil means it is not known.
func (k *KubePods) offered(ctx context.Context) map[string]string {
	if k.refused {
		return nil
	}
	var node struct {
		Status struct {
			Allocatable map[string]string `json:"allocatable"`
		} `json:"status"`
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.Base+"/api/v1/nodes/"+url.PathEscape(k.Node), nil)
	if err == nil && k.Token != nil {
		var tok string
		tok, err = k.Token()
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	why := ""
	if err == nil {
		req.Header.Set("Accept", "application/json")
		var resp *http.Response
		if resp, err = k.Client.Do(req); err == nil {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				why = resp.Status
				k.refused = resp.StatusCode == http.StatusForbidden
			} else {
				err = json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&node)
			}
		}
	}
	if err != nil {
		why = err.Error()
	} else if why == "" && len(node.Status.Allocatable) == 0 {
		why = "it has no allocatable resources"
	}
	k.notice = ""
	if why != "" {
		k.notice = "cannot read what node " + k.Node + " offers (" + why + "): counting every GPU resource name NVIDIA's device plugin can publish"
		return nil
	}
	return node.Status.Allocatable
}

const saDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// InClusterPods builds a KubePods from the service account mounted in the pod.
func InClusterPods(node string) (*KubePods, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, fmt.Errorf("not running in a cluster (KUBERNETES_SERVICE_HOST is not set)")
	}
	ca, err := os.ReadFile(saDir + "/ca.crt")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("no certificate in %s/ca.crt", saDir)
	}
	hostPort := host + ":" + port
	if strings.Contains(host, ":") {
		hostPort = "[" + host + "]:" + port
	}
	return &KubePods{
		Node: node,
		Base: "https://" + hostPort,
		// The token is projected and rotated, so read it on every call.
		Token: func() (string, error) {
			b, err := os.ReadFile(saDir + "/token")
			return strings.TrimSpace(string(b)), err
		},
		Client: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}},
	}, nil
}

// Pods implements PodSource. The requests of one call share a deadline.
func (k *KubePods) Pods(parent context.Context) ([]PodInfo, error) {
	k.claimNotice, k.listCut = "", false
	limit := cmp.Or(k.apiTime, apiTime)
	ctx, cancel := context.WithTimeout(parent, limit)
	defer cancel()
	nodeCtx, cancelNode := context.WithTimeout(ctx, nodeTime)
	defer cancelNode()
	offered := k.offered(nodeCtx)
	var why []string
	pl, err := k.pods(ctx)
	if err != nil {
		// What was read before the list broke off still counts.
		if parent.Err() != nil || len(pl.Items) == 0 {
			return nil, err
		}
		k.listCut = true
		if ctx.Err() != nil {
			why = append(why, fmt.Sprintf("the pods were not all read within %s", limit))
		} else {
			why = append(why, "the pod list broke off: "+err.Error())
		}
	}
	var claims claimRead
	k.watch.read = map[string]bool{}
	if hasResourceClaims(pl) {
		claims = k.draIndex(ctx, claimRefs(pl))
	}
	if claims.failed != nil {
		why = append(why, claims.failed.Error())
	}
	large := 0
	for _, m := range claims.missed {
		if m == notReadLarge {
			large++
		}
	}
	if large > 0 {
		why = append(why, fmt.Sprintf("%d claim(s) are too large to keep", large))
	}
	unread := 0
	for i := range pl.Items {
		if pl.Items[i].notRead != "" {
			unread++
		}
	}
	if unread > 0 {
		why = append(why, fmt.Sprintf("%d pod(s) are too large to keep", unread))
	}
	if why != nil {
		k.claimNotice = "not everything could be read, so some pods may be unresolved (" + strings.Join(why, "; ") + ")"
	}
	watch := &k.watch
	if err != nil {
		// A pod that was not listed is not gone.
		return podInfos(pl, k.Node, claims, offered, watch.partial()), nil
	}
	return podInfos(pl, k.Node, claims, offered, watch), nil
}

// hasResourceClaims reports whether any pod in the list has a DRA claim, so
// the agent only reads the DRA kinds when it needs them.
func hasResourceClaims(pl *podList) bool {
	for _, p := range pl.Items {
		if len(p.Spec.ResourceClaims) > 0 || p.Status.ExtendedClaims.Claim != "" {
			return true
		}
	}
	return false
}

func (p *podItem) finished() bool {
	return p.Status.Phase == "Succeeded" || p.Status.Phase == "Failed"
}

type podOwner struct {
	Kind       string `json:"kind"`
	Controller *bool  `json:"controller"`
}

type podList struct {
	Items []podItem `json:"items"`
}

type podItem struct {
	notRead  string // why only the name and owner were kept
	Metadata struct {
		UID       string     `json:"uid"`
		Name      string     `json:"name"`
		Namespace string     `json:"namespace"`
		Owners    []podOwner `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		NodeName       string      `json:"nodeName"`
		Containers     []container `json:"containers"`
		InitContainers []container `json:"initContainers"`
		// ResourceClaims are the pod's DRA claims (spec.resourceClaims).
		ResourceClaims []struct {
			Name                      string `json:"name"`
			ResourceClaimName         string `json:"resourceClaimName"`
			ResourceClaimTemplateName string `json:"resourceClaimTemplateName"`
		} `json:"resourceClaims"`
	} `json:"spec"`
	Status struct {
		Phase      string `json:"phase"`
		StartTime  string `json:"startTime"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
			At     string `json:"lastTransitionTime"`
		} `json:"conditions"`
		ExtendedClaims struct {
			Claim    string         `json:"resourceClaimName"`
			Mappings []claimMapping `json:"requestMappings"`
		} `json:"extendedResourceClaimStatus"`
		// MadeClaims names the claim made from each template.
		MadeClaims []struct {
			Name              string `json:"name"`
			ResourceClaimName string `json:"resourceClaimName"`
		} `json:"resourceClaimStatuses"`
		Containers     []containerStatus `json:"containerStatuses"`
		InitContainers []containerStatus `json:"initContainerStatuses"`
	} `json:"status"`
}

type claimMapping struct {
	Container string `json:"containerName"`
	Resource  string `json:"resourceName"`
	Request   string `json:"requestName"`
}

type containerState struct {
	Running    *struct{} `json:"running"`
	Terminated *struct{} `json:"terminated"`
}

type containerStatus struct {
	State     containerState `json:"state"`
	LastState containerState `json:"lastState"`
}

// started reports whether the container has ever run.
func (s containerStatus) started() bool {
	return s.State.Running != nil || s.State.Terminated != nil || s.LastState.Running != nil || s.LastState.Terminated != nil
}

type container struct {
	Name      string `json:"name"`
	Resources struct {
		Limits   map[string]string `json:"limits"`
		Requests map[string]string `json:"requests"`
		Claims   []struct {
			Name    string `json:"name"`
			Request string `json:"request"`
		} `json:"claims"`
	} `json:"resources"`
}

// ParsePodList reads a PodList. If node is not empty, pods on other nodes are
// dropped. Finished pods (Succeeded, Failed) are dropped.
//
// A pod that holds a GPU through DRA (spec.resourceClaims) has no GPU resource
// on its containers. Without the claims this function cannot tell a GPU claim
// from another one, so it does not credit any: counting every claim as a GPU
// request would let a pod with a harmless claim hide GPU use that nobody
// accounted for. The claims are reported in PodInfo.UnresolvedClaims, and the
// anomaly layer reports GPU use by such a pod as ANM-007. Use ParsePodListDRA
// when the claims are known.
func ParsePodList(data []byte, node string) ([]PodInfo, error) {
	return ParsePodListDRA(data, node, nil)
}

// ParsePodListDRA is ParsePodList with the DRA index of the cluster: a claim
// counts as a GPU device only when a container of the pod has started and the
// claim's allocation gives it an NVIDIA GPU, see model.DRAIndex.LiveClaim. A
// claim that may or may not, one the index does not know, and every claim when
// the index is nil, is not counted and shows up in PodInfo.UnresolvedClaims, or
// in PodInfo.WaitingClaims while no container has started. The same holds for
// the claim behind a DRA-backed extended resource.
func ParsePodListDRA(data []byte, node string, dra *model.DRAIndex) ([]PodInfo, error) {
	return parsePodList(data, node, dra, nil, nil)
}

// parsePodList is ParsePodListDRA with status.allocatable of the node, nil when
// it is not known. The kubelet starts a pod with nodeName that asks for a
// resource the node does not have, so such a request is not a GPU.
func parsePodList(data []byte, node string, dra *model.DRAIndex, offered map[string]string, watch *claimWatch) ([]PodInfo, error) {
	var pl podList
	if err := json.Unmarshal(data, &pl); err != nil {
		return nil, err
	}
	return podInfos(&pl, node, claimRead{idx: dra}, offered, watch), nil
}

// podInfos is parsePodList with the pods and claims already decoded.
func podInfos(pl *podList, node string, claims claimRead, offered map[string]string, watch *claimWatch) []PodInfo {
	dra := claims.idx
	var out []PodInfo
	listed := map[string]bool{}
	for _, p := range pl.Items {
		if node != "" && p.Spec.NodeName != node {
			continue
		}
		if p.finished() {
			continue
		}
		if p.notRead != "" {
			listed[p.Metadata.Namespace+"/"+p.Metadata.Name+"/"+p.Metadata.UID] = true
			out = append(out, PodInfo{UID: p.Metadata.UID, Namespace: p.Metadata.Namespace, Name: p.Metadata.Name, OwnerKind: p.ownerKind(), UnresolvedClaims: 1, NotRead: p.notRead})
			continue
		}
		// The kubelet prepares every claim before it starts a container. A
		// pod it refuses, or one still waiting, may name a claim it will
		// never hold.
		started := slices.ContainsFunc(append(p.Status.Containers, p.Status.InitContainers...), containerStatus.started)
		podKey := p.Metadata.Namespace + "/" + p.Metadata.Name + "/" + p.Metadata.UID
		listed[podKey] = true
		startTime, err := time.Parse(time.RFC3339, p.Status.StartTime)
		if err != nil {
			startTime = time.Time{}
		}
		// The API server writes the time a pod was scheduled, so it is on the
		// clock that stamps claims. Without it, as with nodeName, it is the
		// node's start time.
		for _, c := range p.Status.Conditions {
			if c.Type != "PodScheduled" || c.Status != "True" {
				continue
			}
			if at, err := time.Parse(time.RFC3339, c.At); err == nil {
				startTime = at
			}
		}
		// object is the claim as collected, and whether it was made after the
		// pod was scheduled.
		object := func(name string) (o model.ClaimObject, found, younger bool) {
			o, found = dra.ClaimObject(p.Metadata.Namespace, name)
			return o, found, found && !startTime.IsZero() && o.Created.After(startTime)
		}
		lostClaims := 0
		// lost is asked once a round for each claim entry of the pod.
		lost := func(entry, name string) bool {
			if name == "" {
				return false
			}
			o, found, younger := object(name)
			if !watch.lost(podKey, entry, o, found, watch != nil && watch.read[p.Metadata.Namespace+"/"+name], younger, started) {
				return false
			}
			lostClaims++
			return true
		}
		// judge is LiveClaim for this pod: the claim has to be allocated on the
		// pod's node and to be no younger than its scheduling, or it may not be the
		// one the pod runs with.
		judge := func(entry string, ref model.ClaimRef, takes []string) (gpu, unsure bool) {
			gpu, unsure = dra.LiveClaim(p.Metadata.Namespace, ref, takes)
			if !gpu || ref.Claim == "" {
				return gpu, unsure
			}
			o, _, younger := object(ref.Claim)
			if o.Node == "" || o.Node != p.Spec.NodeName || o.Created.IsZero() || younger || watch.replaced(podKey, entry, o.UID) || started && startTime.IsZero() {
				return false, true
			}
			return gpu, unsure
		}
		// One claim is behind all the pod's extended resources.
		extClaim := model.ClaimRef{Claim: p.Status.ExtendedClaims.Claim}
		extGPU, extUnsure := map[string]bool{}, false
		if len(p.Status.ExtendedClaims.Mappings) > 0 && !lost("", extClaim.Claim) {
			for _, m := range p.Status.ExtendedClaims.Mappings {
				gpu, unsure := judge("", extClaim, []string{m.Request})
				extGPU[m.Request] = gpu
				extUnsure = extUnsure || unsure || gpu && !started
			}
		}
		counts := func(container, name string) bool {
			// The scheduler made a DRA claim for it. Any driver can be behind
			// an extended resource, whatever its name says.
			i := slices.IndexFunc(p.Status.ExtendedClaims.Mappings, func(m claimMapping) bool {
				return m.Container == container && m.Resource == name
			})
			if i < 0 {
				return nodeCounts(offered, name)
			}
			return extGPU[p.Status.ExtendedClaims.Mappings[i].Request] && started
		}
		sum, maxInit := 0, 0
		for _, c := range p.Spec.Containers {
			sum += gpuCount(c, counts)
		}
		for _, c := range p.Spec.InitContainers {
			if n := gpuCount(c, counts); n > maxInit {
				maxInit = n
			}
		}
		if maxInit > sum {
			sum = maxInit
		}
		unresolved := 0
		var largeClaims, unreadClaims []string
		if len(p.Status.ExtendedClaims.Mappings) > 0 {
			key := draRef{plural: "resourceclaims", namespace: p.Metadata.Namespace, name: extClaim.Claim}
			switch claims.missed[key.key()] {
			case notReadLarge:
				largeClaims = append(largeClaims, p.Metadata.Namespace+"/"+key.name)
			case notReadBudget:
				unreadClaims = append(unreadClaims, p.Metadata.Namespace+"/"+key.name)
			}
		}
		if extUnsure {
			unresolved++
		}
		for _, c := range p.Spec.ResourceClaims {
			ref := model.ClaimRef{Claim: c.ResourceClaimName, Template: c.ResourceClaimTemplateName}
			// The template may have been replaced since the claim was made.
			for _, made := range p.Status.MadeClaims {
				if ref.Claim == "" && made.Name == c.Name && made.ResourceClaimName != "" {
					ref = model.ClaimRef{Claim: made.ResourceClaimName}
				}
			}
			var takes []string
			for _, containers := range [][]container{p.Spec.Containers, p.Spec.InitContainers} {
				for _, ct := range containers {
					for _, use := range ct.Resources.Claims {
						if use.Name != "" && use.Name == c.Name {
							takes = append(takes, use.Request)
						}
					}
				}
			}
			if lost(c.Name, ref.Claim) {
				continue
			}
			key := draRef{plural: "resourceclaims", namespace: p.Metadata.Namespace, name: ref.Claim}
			if ref.Claim == "" {
				key.plural, key.name = "resourceclaimtemplates", ref.Template
			}
			switch claims.missed[key.key()] {
			case notReadLarge:
				largeClaims = append(largeClaims, p.Metadata.Namespace+"/"+key.name)
			case notReadBudget:
				unreadClaims = append(unreadClaims, p.Metadata.Namespace+"/"+key.name)
			}
			switch gpu, unsure := judge(c.Name, ref, takes); {
			case gpu && started:
				sum++
			case gpu || unsure:
				unresolved++
			}
		}
		waiting, waitingGPUs := 0, 0
		if !started {
			unresolved, waiting = 0, unresolved
			sum, waitingGPUs = 0, sum
		}
		out = append(out, PodInfo{UID: p.Metadata.UID, Namespace: p.Metadata.Namespace, Name: p.Metadata.Name, GPURequest: sum, OwnerKind: p.ownerKind(), UnresolvedClaims: unresolved, WaitingClaims: waiting, WaitingGPUs: waitingGPUs, LostClaims: lostClaims, LargeClaims: largeClaims, UnreadClaims: unreadClaims})
	}
	watch.keep(listed)
	return out
}

func (p *podItem) ownerKind() string {
	for _, o := range p.Metadata.Owners {
		if o.Controller != nil && *o.Controller {
			return o.Kind
		}
	}
	return "None"
}

// nodeCounts says whether a resource name is an NVIDIA GPU, the only kind the
// DCGM exporter reports use of. With the node, its name has to be one the node
// offers. Without it, the names are taken on trust: what NVIDIA's device plugin
// publishes and nvidia.com/gpu.*, which renamed GPUs often use.
func nodeCounts(offered map[string]string, name string) bool {
	if offered == nil {
		return model.PluginResourceName(name) || strings.HasPrefix(name, "nvidia.com/gpu.")
	}
	_, ok := offered[name]
	return ok && model.NvidiaGPUName(name)
}

// gpuCount counts the GPU devices a container asks for, under every name that
// counts for its pod. A limit wins over a request.
func gpuCount(c container, counts func(container, name string) bool) int {
	n := 0
	seen := map[string]bool{}
	add := func(m map[string]string) {
		for name, q := range m {
			if seen[name] || !counts(c.Name, name) {
				continue
			}
			if v, ok := model.QuantityInt(q); ok && v > 0 {
				n += v
				seen[name] = true
			}
		}
	}
	add(c.Resources.Limits)
	add(c.Resources.Requests)
	return n
}
