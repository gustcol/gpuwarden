// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// resIndex is built once per scan from the full resource list, so a check that
// runs once per object does not walk every object again. Lists keep the order
// of the input, which keeps the output the same as a plain scan of `all`.
type resIndex struct {
	byKind     map[string][]model.Resource
	byKindNS   map[string]map[string][]model.Resource
	byKindName map[string]map[string][]model.Resource
	// nsObject is the first Namespace or Project object of each name.
	nsObject map[string]model.Resource
	// nsObjectLast is the last one, for lookups that let a later object win.
	nsObjectLast map[string]model.Resource
	// podsOnNode holds the Pods by spec.nodeName.
	podsOnNode map[string][]model.Resource
	// inNS holds every resource of a namespace, whatever its kind.
	inNS    map[string][]model.Resource
	kueue   bool
	volcano bool
	// hami says that a node carries HAMi's annotation, see hamiInstalled.
	hami bool
}

func newResIndex(all []model.Resource) *resIndex {
	ix := &resIndex{
		byKind:       map[string][]model.Resource{},
		byKindNS:     map[string]map[string][]model.Resource{},
		inNS:         map[string][]model.Resource{},
		nsObject:     map[string]model.Resource{},
		podsOnNode:   map[string][]model.Resource{},
		nsObjectLast: map[string]model.Resource{},
		byKindName:   map[string]map[string][]model.Resource{},
	}
	for _, r := range all {
		k := r.Kind()
		ix.byKind[k] = append(ix.byKind[k], r)
		ns := r.Namespace()
		m := ix.byKindNS[k]
		if m == nil {
			m = map[string][]model.Resource{}
			ix.byKindNS[k] = m
		}
		m[ns] = append(m[ns], r)
		ix.inNS[ns] = append(ix.inNS[ns], r)
		bn := ix.byKindName[k]
		if bn == nil {
			bn = map[string][]model.Resource{}
			ix.byKindName[k] = bn
		}
		bn[r.Name()] = append(bn[r.Name()], r)
		if k == "Pod" {
			if n := model.Str(r, "spec", "nodeName"); n != "" {
				ix.podsOnNode[n] = append(ix.podsOnNode[n], r)
			}
		}
		if k == "Node" && !ix.hami {
			_, ix.hami = model.Map(r, "metadata", "annotations")[hamiNodeAnnotation]
		}
		if k == "Namespace" || k == "Project" {
			ix.nsObjectLast[r.Name()] = r
			if _, seen := ix.nsObject[r.Name()]; !seen {
				ix.nsObject[r.Name()] = r
			}
		}
		switch {
		case (k == kindKueueCluster || k == kindKueueLocal) && strings.HasPrefix(r.APIVersion(), kueueAPIGroup):
			ix.kueue = true
		case k == kindVolcanoQueue && strings.HasPrefix(r.APIVersion(), volcanoAPIGroup):
			ix.volcano = true
		}
	}
	return ix
}

// index returns the per-scan index of all, building it on first use. A scope
// is made for one resource list, so the cache never mixes two lists.
func (s *scope) index(all []model.Resource) *resIndex {
	if s == nil {
		return newResIndex(all)
	}
	if s.idx == nil {
		s.idx = newResIndex(all)
	}
	return s.idx
}

// ofKind returns the resources of one kind, in input order.
func (s *scope) ofKind(all []model.Resource, kind string) []model.Resource {
	return s.index(all).byKind[kind]
}

// ofKindIn returns the resources of one kind in one namespace, in input order.
func (s *scope) ofKindIn(all []model.Resource, kind, ns string) []model.Resource {
	return s.index(all).byKindNS[kind][ns]
}
