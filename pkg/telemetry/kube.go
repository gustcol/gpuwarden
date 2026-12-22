// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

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
// issues GET requests on /api/v1/pods.
type KubePods struct {
	Node   string
	Base   string // for example https://10.0.0.1:443
	Token  func() (string, error)
	Client *http.Client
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

// Pods implements PodSource.
func (k *KubePods) Pods(ctx context.Context) ([]PodInfo, error) {
	q := url.Values{"fieldSelector": {"spec.nodeName=" + k.Node}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.Base+"/api/v1/pods?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if k.Token != nil {
		tok, err := k.Token()
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := k.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("listing pods: %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return nil, err
	}
	var idx *model.DRAIndex
	if hasResourceClaims(body) {
		idx = k.draIndex(ctx)
	}
	return ParsePodListDRA(body, k.Node, idx)
}

// hasResourceClaims reports whether any pod in the list has a DRA claim, so
// the agent only reads the DRA kinds when it needs them.
func hasResourceClaims(data []byte) bool {
	var pl podList
	if json.Unmarshal(data, &pl) != nil {
		return false
	}
	for _, p := range pl.Items {
		if len(p.Spec.ResourceClaims) > 0 {
			return true
		}
	}
	return false
}

// draKinds are the resource.k8s.io kinds the agent reads to tell a GPU claim
// from another one: plural name and kind.
var draKinds = []struct{ plural, kind string }{
	{"deviceclasses", "DeviceClass"},
	{"resourceclaims", "ResourceClaim"},
	{"resourceclaimtemplates", "ResourceClaimTemplate"},
}

// draVersions are tried in order: v1 is GA, the beta ones are older clusters.
var draVersions = []string{"v1", "v1beta2", "v1beta1"}

// draIndex builds the DRA index with GET requests on resource.k8s.io. The API
// is optional: a cluster without it, or a service account that may not read
// it, gives a kind that is simply missing. When no kind could be read the
// result is nil, and the pod's claims stay unresolved. It never fails the
// pod inventory.
func (k *KubePods) draIndex(ctx context.Context) *model.DRAIndex {
	var all []model.Resource
	read := 0
	for _, dk := range draKinds {
		for _, v := range draVersions {
			items, ok := k.listKind(ctx, "/apis/resource.k8s.io/"+v+"/"+dk.plural, dk.kind)
			if ok {
				all = append(all, items...)
				read++
				break
			}
		}
	}
	if read == 0 {
		return nil
	}
	return model.NewDRAIndex(all)
}

// listKind GETs a list endpoint and returns its items with the kind set (the
// items of a list carry none). ok is false on any error or non-200 answer.
func (k *KubePods) listKind(ctx context.Context, path, kind string) ([]model.Resource, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.Base+path, nil)
	if err != nil {
		return nil, false
	}
	if k.Token != nil {
		tok, err := k.Token()
		if err != nil {
			return nil, false
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := k.Client.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, false
	}
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if json.Unmarshal(body, &list) != nil {
		return nil, false
	}
	out := make([]model.Resource, 0, len(list.Items))
	for _, it := range list.Items {
		it["kind"] = kind
		out = append(out, model.Resource(it))
	}
	return out, true
}

type podList struct {
	Items []struct {
		Metadata struct {
			UID       string `json:"uid"`
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
			Owners    []struct {
				Kind       string `json:"kind"`
				Controller *bool  `json:"controller"`
			} `json:"ownerReferences"`
		} `json:"metadata"`
		Spec struct {
			NodeName       string      `json:"nodeName"`
			Containers     []container `json:"containers"`
			InitContainers []container `json:"initContainers"`
			// ResourceClaims are the pod's DRA claims (spec.resourceClaims).
			ResourceClaims []struct {
				ResourceClaimName         string `json:"resourceClaimName"`
				ResourceClaimTemplateName string `json:"resourceClaimTemplateName"`
			} `json:"resourceClaims"`
		} `json:"spec"`
		Status struct {
			Phase string `json:"phase"`
		} `json:"status"`
	} `json:"items"`
}

type container struct {
	Resources struct {
		Limits   map[string]string `json:"limits"`
		Requests map[string]string `json:"requests"`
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
// counts as a GPU device only when it resolves to a GPU DeviceClass. A claim
// the index does not know, and every claim when the index is nil, is not
// counted and shows up in PodInfo.UnresolvedClaims.
func ParsePodListDRA(data []byte, node string, dra *model.DRAIndex) ([]PodInfo, error) {
	var pl podList
	if err := json.Unmarshal(data, &pl); err != nil {
		return nil, err
	}
	var out []PodInfo
	for _, p := range pl.Items {
		if node != "" && p.Spec.NodeName != node {
			continue
		}
		if p.Status.Phase == "Succeeded" || p.Status.Phase == "Failed" {
			continue
		}
		sum, maxInit := 0, 0
		for _, c := range p.Spec.Containers {
			sum += gpuCount(c)
		}
		for _, c := range p.Spec.InitContainers {
			if n := gpuCount(c); n > maxInit {
				maxInit = n
			}
		}
		if maxInit > sum {
			sum = maxInit
		}
		unresolved := 0
		for _, c := range p.Spec.ResourceClaims {
			ref := model.ClaimRef{Claim: c.ResourceClaimName, Template: c.ResourceClaimTemplateName}
			switch {
			case dra.ClaimsUseGPU(p.Metadata.Namespace, []model.ClaimRef{ref}):
				sum++
			case !dra.ClaimKnown(p.Metadata.Namespace, ref):
				unresolved++
			}
		}
		owner := "None"
		for _, o := range p.Metadata.Owners {
			if o.Controller != nil && *o.Controller {
				owner = o.Kind
				break
			}
		}
		out = append(out, PodInfo{UID: p.Metadata.UID, Namespace: p.Metadata.Namespace, Name: p.Metadata.Name, GPURequest: sum, OwnerKind: owner, UnresolvedClaims: unresolved})
	}
	return out, nil
}

// gpuCount counts the GPU devices a container asks for: every GPU resource
// name (model.IsGPUResource: nvidia.com/gpu, nvidia.com/gpu.shared, the MIG
// resources nvidia.com/mig-*, ...). A limit wins over a request.
func gpuCount(c container) int {
	n := 0
	seen := map[string]bool{}
	add := func(m map[string]string) {
		for name, q := range m {
			if seen[name] || !model.IsGPUResource(name, nil) {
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
