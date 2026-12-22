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
	"strings"

	"gopkg.in/yaml.v3"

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
func Decode(data []byte) ([]model.Resource, error) {
	var out []model.Resource
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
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

func flatten(doc map[string]any) []model.Resource {
	kind, _ := doc["kind"].(string)
	items, hasItems := doc["items"].([]any)
	if !strings.HasSuffix(kind, "List") || !hasItems {
		return []model.Resource{doc}
	}
	var out []model.Resource
	for _, item := range items {
		if m, ok := item.(map[string]any); ok {
			out = append(out, flatten(m)...)
		}
	}
	return out
}
