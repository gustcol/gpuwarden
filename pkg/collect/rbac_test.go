// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The scanner's ClusterRole is checked here because kubectl cannot validate it
// without a cluster. It must stay read only, with no wildcards, and it must
// cover every kind the collector reads.
func TestScannerRBACIsReadOnlyAndCoversCollector(t *testing.T) {
	data, err := os.ReadFile("../../deploy/scanner-rbac.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	granted := map[string]bool{} // resource name -> granted
	kinds := map[string]bool{}
	for {
		var d struct {
			Kind  string `yaml:"kind"`
			Rules []struct {
				APIGroups []string `yaml:"apiGroups"`
				Resources []string `yaml:"resources"`
				Verbs     []string `yaml:"verbs"`
				URLs      []string `yaml:"nonResourceURLs"`
			} `yaml:"rules"`
		}
		if err := dec.Decode(&d); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		kinds[d.Kind] = true
		for _, r := range d.Rules {
			if len(r.Verbs) == 0 {
				t.Errorf("rule without verbs: %+v", r)
			}
			for _, v := range r.Verbs {
				if v != "get" && v != "list" {
					t.Errorf("verb %q is not read only", v)
				}
			}
			for _, x := range append(append(append([]string{}, r.APIGroups...), r.Resources...), r.URLs...) {
				if strings.Contains(x, "*") {
					t.Errorf("wildcard %q", x)
				}
			}
			for _, res := range r.Resources {
				granted[res] = true
			}
		}
	}
	for _, k := range []string{"ServiceAccount", "ClusterRole", "ClusterRoleBinding"} {
		if !kinds[k] {
			t.Errorf("missing %s", k)
		}
	}
	// Every kind the live collector reads needs a grant. arg is "resource" or
	// "resource.group"; the namespaces fallback reads projects too.
	need := []string{"projects"}
	for _, k := range namespacedKinds {
		need = append(need, strings.SplitN(k.arg, ".", 2)[0])
	}
	for _, res := range need {
		if !granted[res] {
			t.Errorf("deploy/scanner-rbac.yaml does not grant get/list on %s, which the collector reads", res)
		}
	}
	for _, res := range []string{
		"runtimeclasses", "ciliumnetworkpolicies", "ciliumclusterwidenetworkpolicies",
		"deviceclasses", "resourceslices", "resourceclaims", "resourceclaimtemplates",
		"clusterqueues", "localqueues", "queues", "rayclusters",
		"adminnetworkpolicies", "baselineadminnetworkpolicies", "clusternetworkpolicies",
		"apiservers", "networks", "felixconfigurations", "kbsconfigs", "trusteeconfigs",
		"kubevirts",
	} {
		if !granted[res] {
			t.Errorf("missing optional grant %s", res)
		}
	}
}
