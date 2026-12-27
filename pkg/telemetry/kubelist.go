// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// The agent runs with a small memory limit and API objects can be large. So
// lists are read page by page and item by item, only the fields that are used
// are kept, and what is kept is bounded: first for each object, so that one
// that is too large is left out alone, then for the whole round.
const (
	listPage  = 100
	maxPages  = 500
	maxPage   = 512 << 20 // bytes on the wire of one page
	maxClaims = 4000      // claims and templates read in one round
	// onePod and oneObject are the most kept of one pod and of one DRA
	// object. A node runs some hundred pods at most, so their sum stays under
	// podBudget and one user's pods cannot push out another's.
	onePod     = 32 << 10
	oneObject  = 64 << 10
	podBudget  = 8 << 20
	draBudgetB = 4 << 20
	// maxObject is the most read of one object of any list. The API server
	// takes no request over 3 MiB.
	maxObject = 4 << 20
	// apiTime is how long a round reads from the API server, so that one that
	// is slow or never ends does not hold back the heartbeat.
	apiTime  = 30 * time.Second
	nodeTime = 5 * time.Second // of it for the Node
)

// Why a pod or a claim was not read.
const (
	notReadLarge  = "too large"
	notReadBudget = "not reached"
)

var errBudget = errors.New("too large to keep in memory")

type statusError struct {
	code   int
	status string
}

func (e statusError) Error() string { return e.status }

// absent says that the server does not have it or may not give it to the
// agent, which is how a cluster without DRA, or without the RBAC, looks.
func absent(err error) bool {
	var s statusError
	return errors.As(err, &s) && (s.code == http.StatusNotFound || s.code == http.StatusForbidden)
}

// list GETs a list endpoint page by page and hands every item to each, see
// decodeList. No more than one item is held besides what each keeps.
func (k *KubePods) list(ctx context.Context, path, kind string, q url.Values, each func(item []byte, big *objectID) error) error {
	if q == nil {
		q = url.Values{}
	}
	q.Set("limit", fmt.Sprint(listPage))
	// Time is checked between objects too, for a page that is already here.
	timed := func(item []byte, big *objectID) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return each(item, big)
	}
	for range maxPages {
		next, err := k.page(ctx, path+"?"+q.Encode(), kind, timed)
		if err != nil || next == "" {
			return err
		}
		q.Set("continue", next)
	}
	return fmt.Errorf("more than %d pages", maxPages)
}

func (k *KubePods) page(ctx context.Context, path, kind string, each func(item []byte, big *objectID) error) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.Base+path, nil)
	if err != nil {
		return "", err
	}
	if k.Token != nil {
		tok, err := k.Token()
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := k.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", statusError{resp.StatusCode, resp.Status}
	}
	return decodeList(io.LimitReader(resp.Body, maxPage), kind, maxObject, each)
}

// pods reads the pods of the node and keeps only the fields podList has.
// Finished pods are dropped. A pod that is too large keeps its name and owner,
// so that it is still known, and is marked as not read. When the list fails,
// the pods read so far are returned with the error.
func (k *KubePods) pods(ctx context.Context) (*podList, error) {
	pl := &podList{}
	size := 0
	q := url.Values{"fieldSelector": {"spec.nodeName=" + k.Node}}
	err := k.list(ctx, "/api/v1/pods", "Pod", q, func(item []byte, big *objectID) error {
		if big != nil {
			if big.name == "" {
				return errors.New("a pod that is too large to read has no name")
			}
			p := podItem{notRead: notReadLarge}
			p.Metadata.Namespace, p.Metadata.Name, p.Metadata.UID, p.Spec.NodeName = big.namespace, big.name, big.uid, k.Node
			pl.Items = append(pl.Items, p)
			return nil
		}
		var p podItem
		if err := json.Unmarshal(item, &p); err != nil {
			return err
		}
		if p.finished() {
			return nil
		}
		p.Metadata.Owners = controllerOnly(p.Metadata.Owners)
		var mapped []string
		for _, m := range p.Status.ExtendedClaims.Mappings {
			mapped = append(mapped, m.Resource)
		}
		p.Spec.Containers, p.Spec.InitContainers = slimContainers(p.Spec.Containers, mapped), slimContainers(p.Spec.InitContainers, mapped)
		p.Status.Containers, p.Status.InitContainers = oneStarted(p.Status.Containers), oneStarted(p.Status.InitContainers)
		kept, err := json.Marshal(&p)
		if err != nil {
			return err
		}
		n := len(kept)
		switch {
		case n > onePod:
			p, n = p.identity(notReadLarge), 0
		case size+n > podBudget:
			p, n = p.identity(notReadBudget), 0
		default:
			// Dropping entries does not free the arrays and maps that held
			// them, so only what was counted is kept: a fresh copy of it.
			p = podItem{}
			if err := json.Unmarshal(kept, &p); err != nil {
				return err
			}
		}
		size += n
		pl.Items = append(pl.Items, p)
		return nil
	})
	if err != nil {
		if ctx.Err() != nil {
			err = fmt.Errorf("the time a round has for the API server ran out: %w", err)
		}
		return pl, fmt.Errorf("listing pods: %w", err)
	}
	return pl, nil
}

// identity is what is kept of a pod that is not read: who it is.
func (p *podItem) identity(why string) podItem {
	var out podItem
	out.Metadata, out.Spec.NodeName, out.Status.Phase = p.Metadata, p.Spec.NodeName, p.Status.Phase
	out.notRead = why
	return out
}

func controllerOnly(owners []podOwner) []podOwner {
	for _, o := range owners {
		if o.Controller != nil && *o.Controller {
			return []podOwner{o}
		}
	}
	return nil
}

// slimContainers drops what cannot give a pod a GPU: a resource that is not
// nvidia.com/ and was not made from a claim, a quantity that is no request,
// and containers that then ask for nothing. A pod may have thousands of both.
func slimContainers(in []container, mapped []string) []container {
	var out []container // not in[:0], which would keep the whole array
	useless := func(name, quantity string) bool {
		n, ok := model.QuantityInt(quantity)
		return !ok || n <= 0 || !strings.HasPrefix(name, "nvidia.com/") && !slices.Contains(mapped, name)
	}
	for _, c := range in {
		maps.DeleteFunc(c.Resources.Limits, useless)
		maps.DeleteFunc(c.Resources.Requests, useless)
		if len(c.Resources.Limits)+len(c.Resources.Requests)+len(c.Resources.Claims) > 0 {
			out = append(out, c)
		}
	}
	return out
}

// oneStarted keeps one container that has run, which is all that is asked.
func oneStarted(in []containerStatus) []containerStatus {
	if i := slices.IndexFunc(in, containerStatus.started); i >= 0 {
		return []containerStatus{in[i]} // a slice of in would keep all of it
	}
	return nil
}

type draRef struct{ plural, kind, namespace, name string }

func (r draRef) key() string { return r.plural + "/" + r.namespace + "/" + r.name }

// claimRefs names the claims and templates of the pods, taking one of each
// namespace in turn.
func claimRefs(pl *podList) []draRef {
	byNS := map[string][]draRef{}
	var order []string
	seen := map[draRef]bool{}
	add := func(r draRef) {
		if r.name == "" || seen[r] {
			return
		}
		seen[r] = true
		if byNS[r.namespace] == nil {
			order = append(order, r.namespace)
		}
		byNS[r.namespace] = append(byNS[r.namespace], r)
	}
	for _, p := range pl.Items {
		ns := p.Metadata.Namespace
		made := map[string]string{}
		for _, m := range p.Status.MadeClaims {
			made[m.Name] = m.ResourceClaimName
		}
		for _, c := range p.Spec.ResourceClaims {
			claim, template := c.ResourceClaimName, c.ResourceClaimTemplateName
			// The template is only needed while no claim was made from it.
			if claim == "" && made[c.Name] != "" {
				claim, template = made[c.Name], ""
			}
			add(draRef{"resourceclaims", "ResourceClaim", ns, claim})
			add(draRef{"resourceclaimtemplates", "ResourceClaimTemplate", ns, template})
		}
		add(draRef{"resourceclaims", "ResourceClaim", ns, p.Status.ExtendedClaims.Claim})
	}
	var out []draRef
	for i := 0; len(out) < len(seen); i++ {
		for _, ns := range order {
			if i < len(byNS[ns]) {
				out = append(out, byNS[ns][i])
			}
		}
	}
	return out
}

// draVersions are tried in order: v1 is GA, the beta ones are older clusters.
var draVersions = []string{"v1", "v1beta2", "v1beta1"}

// claimRead is what one round got of the DRA objects.
type claimRead struct {
	idx *model.DRAIndex // nil when nothing could be read
	// missed says why a claim or template, by draRef.key, was not read.
	missed map[string]string
	failed error // why something that should have been readable was not
}

// draIndex reads the DeviceClasses and the claims and templates the pods name,
// each by its name.
// The API is optional: a cluster without it, or a service account that may not
// read it, gives a kind that is simply missing. It never fails the pod
// inventory.
func (k *KubePods) draIndex(ctx context.Context, refs []draRef) claimRead {
	out := claimRead{missed: map[string]string{}}
	idx := model.NewDRAIndex(nil)
	size, read, full := 0, false, false
	denied := map[string]bool{} // plural and namespace
	// get reports whether the server answered for the object.
	get := func(r draRef) (answered bool) {
		if denied[r.plural+"/"+r.namespace] {
			return false
		}
		versions := draVersions
		if k.draVersion != "" {
			versions = append([]string{k.draVersion}, versions...)
		}
		for i, v := range versions {
			if i > 0 && v == k.draVersion {
				continue
			}
			path, q := "/apis/resource.k8s.io/"+v+"/", url.Values{}
			if r.namespace != "" {
				path += "namespaces/" + url.PathEscape(r.namespace) + "/"
				q.Set("fieldSelector", "metadata.name="+r.name)
			}
			err := k.list(ctx, path+r.plural, r.kind, q, func(item []byte, big *objectID) error {
				tooLarge := func(name string) {
					out.missed[r.key()] = notReadLarge
					if r.name == "" {
						out.failed = fmt.Errorf("DeviceClass %q is too large to keep", name)
					}
				}
				if big != nil {
					if r.name == "" || big.name == r.name {
						tooLarge(big.name)
					}
					return nil
				}
				o := &model.DRAObject{}
				if err := json.Unmarshal(item, o); err != nil {
					return err
				}
				if r.name != "" && o.Metadata.Name != r.name {
					return nil
				}
				n := o.Size()
				if n > oneObject {
					tooLarge(o.Metadata.Name)
					return nil
				}
				if size+n > draBudgetB {
					return errBudget
				}
				size += n
				idx.Add(o, r.kind, model.DRAAPIGroup+"/"+v)
				return nil
			})
			var status statusError
			switch {
			case err == nil:
				k.draVersion, read = v, true
				return true
			case errors.As(err, &status) && status.code == http.StatusNotFound:
				continue
			case errors.As(err, &status) && status.code == http.StatusForbidden:
				denied[r.plural+"/"+r.namespace] = true
			case errors.Is(err, errBudget):
				full = true
				out.failed = fmt.Errorf("reading %s: %w", r.plural, err)
			case ctx.Err() != nil:
				full = true
				out.failed = errors.New("claims were not all read in the time a round has")
			default:
				out.failed = fmt.Errorf("reading %s: %w", r.plural, err)
				out.missed[r.key()] = notReadBudget
			}
			return false
		}
		return false
	}
	get(draRef{plural: "deviceclasses", kind: "DeviceClass"})
	for i, r := range refs {
		if i == maxClaims && !full {
			full = true
			out.failed = fmt.Errorf("the pods of this node name %d claims and templates, more than the %d read in a round", len(refs), maxClaims)
		}
		answered := false
		if !full {
			answered = get(r)
		}
		// Once the round is full, nothing more is asked.
		if full && !answered {
			out.missed[r.key()] = notReadBudget
		}
		// An object that was left out is not known to be gone.
		if answered && r.kind == "ResourceClaim" && out.missed[r.key()] == "" {
			k.watch.read[r.namespace+"/"+r.name] = true
		}
	}
	if read {
		out.idx = idx
	}
	return out
}
