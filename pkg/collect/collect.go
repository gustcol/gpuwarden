// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package collect reads resources from manifest files or from a live cluster.
// It only ever reads: the live collector runs `get` and nothing else.
package collect

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/gustcol/gpuwarden/pkg/kubeyaml"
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
		return nil, fmt.Errorf("%s: %s", r.Skipped[0].Path, r.Skipped[0].Reason)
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
	return flatten(doc), nil
}

// Decode parses one or more YAML or JSON documents and flattens List objects.
// The values are the ones kubectl would send, see pkg/kubeyaml.
func Decode(data []byte) ([]model.Resource, error) {
	var out []model.Resource
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		doc, err := decodeDocument(dec)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if doc == nil {
			continue
		}
		out = append(out, flatten(doc)...)
	}
	return out, nil
}

// decodeDocument reads the next document, or returns io.EOF.
func decodeDocument(dec *yaml.Decoder) (map[string]any, error) {
	var node yaml.Node
	if err := dec.Decode(&node); err != nil {
		return nil, err
	}
	return kubeyaml.Decode(&node)
}

// flatten opens a List the way kubectl does. For kubectl every object with
// items is a list, whatever its kind, so an object of another kind is returned
// next to what it holds. An item without kind and apiVersion gets those of the
// list (a PodList holds Pods). An item that is not an object is returned as
// model.NotRead: it must not disappear.
func flatten(doc map[string]any) []model.Resource {
	kind, _ := doc["kind"].(string)
	rawItems, hasItems := doc["items"]
	items, isArray := rawItems.([]any)
	isList := strings.HasSuffix(kind, "List")
	var out []model.Resource
	switch {
	case !hasItems || kind == "":
		return []model.Resource{doc}
	case !isList:
		out = append(out, doc)
	case !isArray && rawItems != nil:
		return []model.Resource{model.NotRead("the items of a list are not an array")}
	}
	for i, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			out = append(out, model.NotRead(fmt.Sprintf("item %d of a list is not an object", i+1)))
			continue
		}
		if m["kind"] == nil && m["apiVersion"] == nil {
			m = maps.Clone(m)
			m["kind"], m["apiVersion"] = strings.TrimSuffix(kind, "List"), doc["apiVersion"]
			if m["apiVersion"] == nil {
				delete(m, "apiVersion")
			}
		}
		out = append(out, flatten(m)...)
	}
	return out
}
