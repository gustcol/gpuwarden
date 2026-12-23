// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package collect reads resources from manifest files or from a live cluster.
// It only ever reads: the live collector runs `get` and nothing else.
package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// FromDir reads every .yaml, .yml and .json file under dir and stops with an
// error at the first file it could not use. Callers that carry on past a bad
// file use ScanDir.
func FromDir(dir string) ([]model.Resource, error) {
	r, err := ScanDir(dir)
	if err != nil {
		return nil, err
	}
	if len(r.Skipped) > 0 {
		return nil, fmt.Errorf("%s: %s", Quoted(r.Skipped[0].Path), r.Skipped[0].Reason)
	}
	return r.Resources, nil
}

// DecodeJSON parses the JSON a CLI prints with -o json and flattens List
// objects. Live output is always JSON, so it does not go through the YAML
// decoder; --dir input keeps using Decode.
func DecodeJSON(data []byte) ([]model.Resource, error) {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if doc == nil {
		return nil, nil
	}
	return (&Budget{}).flatten(context.Background(), doc, 0)
}

// Decode parses one or more YAML or JSON documents and flattens List objects.
// Documents and values are the ones kubectl would send, see pkg/kubeyaml.
func Decode(data []byte) ([]model.Resource, error) {
	return (&Budget{}).Decode(context.Background(), data)
}

// maxListDepth is how deep Lists may hold Lists. Nothing real has more than one
// or two levels, and a List in memory can hold itself.
const maxListDepth = 100

// flatten opens a List the way kubectl does. For kubectl every object with
// items is a list, whatever its kind, so an object of another kind is returned
// next to what it holds. An item whose kind and apiVersion are both missing or
// empty gets those of the list (a PodList holds Pods). An item that is not an
// object is returned as model.NotRead: it must not disappear. It shares the maps
// with doc and never writes to them. Lists from memory can share their items, so
// every List counts as an object, or a few could stand for millions.
func (b *Budget) flatten(ctx context.Context, doc map[string]any, depth int) ([]model.Resource, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := b.addObject(); err != nil {
		return nil, err
	}
	kind, _ := doc["kind"].(string)
	rawItems, hasItems := doc["items"]
	items, isArray := rawItems.([]any)
	isList := strings.HasSuffix(kind, "List")
	var out []model.Resource
	switch {
	case !hasItems || kind == "":
		return []model.Resource{doc}, nil
	case !isList:
		out = append(out, doc)
	case !isArray && rawItems != nil:
		return []model.Resource{model.NotRead("the items of a list are not an array")}, nil
	}
	if depth == maxListDepth && len(items) > 0 {
		return append(out, model.NotRead("lists are nested too deep")), nil
	}
	for i, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			out = append(out, model.NotRead(fmt.Sprintf("item %d of a list is not an object", i+1)))
			continue
		}
		if unset(m["kind"]) && unset(m["apiVersion"]) {
			m = maps.Clone(m)
			if m == nil {
				m = map[string]any{}
			}
			m["kind"], m["apiVersion"] = strings.TrimSuffix(kind, "List"), doc["apiVersion"]
		}
		res, err := b.flatten(ctx, m, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, res...)
	}
	return out, nil
}

func unset(v any) bool { return v == nil || v == "" }
