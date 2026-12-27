// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
	"gopkg.in/yaml.v3"
)

const (
	kubeletMaxFiles = 5000
	kubeletMaxFile  = 1 << 20
)

// The policies of imagePullCredentialsVerificationPolicy:
// https://kubernetes.io/docs/reference/config-api/kubelet-config.v1beta1/
var kubeletPullPolicies = []string{"", "NeverVerify", "NeverVerifyPreloadedImages", "NeverVerifyAllowlistedImages", "AlwaysVerify"}

// The gates that decide whether the policy is used at all.
var kubeletPullGates = []string{"KubeletEnsureSecretPulledImages", "AllAlpha", "AllBeta"}

// KubeletConfigDir reads the saved kubelet configurations in dir, one file for
// each node: <node name>.json with the answer of
// /api/v1/nodes/<node>/proxy/configz, or <node name>.yaml with the node's
// config.yaml. A node is known by the file name alone. Nothing else of a file
// is kept or printed.
func KubeletConfigDir(dir string) (*model.KubeletConfigs, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := &model.KubeletConfigs{Nodes: map[string]model.KubeletPull{}}
	var g gaps
	files := 0
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		if files == kubeletMaxFiles {
			g.add("the folder holds more than %d files, and the rest was not read", kubeletMaxFiles)
			break
		}
		files++
		node, known := "", false
		for _, ext := range []string{".json", ".yaml", ".yml"} {
			if stem, ok := strings.CutSuffix(name, ext); ok && stem != "" {
				node, known = stem, true
				break
			}
		}
		if !known {
			g.add("%s is not named <node>.json, .yaml or .yml, so it was not read", Printable(name))
			continue
		}
		data, err := readFabricFile(dir, name, kubeletMaxFile)
		var pull model.KubeletPull
		if err == nil {
			pull, err = kubeletPull(data)
			if err != nil {
				err = fmt.Errorf("%s %w", Printable(name), err)
			}
		}
		if err != nil {
			g.add("%v, so that node was not judged", err)
			pull = model.KubeletPull{Bad: true}
		}
		if _, twice := out.Nodes[node]; twice {
			g.add("two files are named for node %s, so it was not judged", Printable(node))
			pull = model.KubeletPull{Bad: true}
		}
		out.Nodes[node] = pull
	}
	if files == 0 {
		g.add("the folder holds no kubelet configuration")
	}
	out.Problems = g
	return out, nil
}

// kubeletPull reads one file. Its errors never quote the file.
func kubeletPull(data []byte) (model.KubeletPull, error) {
	var out model.KubeletPull
	unreadable := errors.New("is not a kubelet configuration")
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc map[string]any
	if dec.Decode(&doc) != nil {
		return out, unreadable
	}
	var more any
	if err := dec.Decode(&more); !errors.Is(err, io.EOF) {
		return out, unreadable
	}
	config := doc
	if inner, ok := doc["kubeletconfig"]; ok {
		config, _ = inner.(map[string]any)
	} else if doc["kind"] != "KubeletConfiguration" {
		return out, unreadable
	} else {
		out.FromFile = true
	}
	if len(config) == 0 {
		return out, unreadable
	}
	if v := config["imagePullCredentialsVerificationPolicy"]; v != nil {
		text, ok := v.(string)
		if !ok || !slices.Contains(kubeletPullPolicies, text) {
			return out, errors.New("has an imagePullCredentialsVerificationPolicy that is not known")
		}
		out.Policy = text
	}
	if v := config["featureGates"]; v != nil {
		gates, ok := v.(map[string]any)
		if !ok {
			return out, errors.New("has featureGates that are not a map")
		}
		for _, name := range kubeletPullGates {
			set, present := gates[name]
			if !present {
				continue
			}
			on, ok := set.(bool)
			if !ok {
				return out, errors.New("has a feature gate that is not true or false")
			}
			if out.Gates == nil {
				out.Gates = map[string]bool{}
			}
			out.Gates[name] = on
		}
	}
	return out, nil
}
