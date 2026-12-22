// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func yamlDocs(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var d map[string]any
		if err := dec.Decode(&d); errors.Is(err, io.EOF) {
			return out
		} else if err != nil {
			t.Fatal(path, err)
		}
		out = append(out, d)
	}
}

// promtool tests rules.yaml; the cluster gets prometheusrule.yaml.
func TestPrometheusRuleMatchesTheTestedRules(t *testing.T) {
	rules := yamlDocs(t, "../../deploy/prometheus/promtool/rules.yaml")[0]
	cr := yamlDocs(t, "../../deploy/prometheus/prometheusrule.yaml")[0]
	spec, _ := cr["spec"].(map[string]any)
	if cr["kind"] != "PrometheusRule" || !reflect.DeepEqual(spec["groups"], rules["groups"]) {
		t.Error("prometheusrule.yaml and rules.yaml differ")
	}
}

// The example workloads get no RBAC of their own and no writable root.
func TestPrometheusManifestsAreLeastPrivilege(t *testing.T) {
	files, _ := filepath.Glob("../../deploy/prometheus/*.yaml")
	containers, netpols := 0, 0
	for _, f := range files {
		for _, d := range yamlDocs(t, f) {
			switch d["kind"] {
			case "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding":
				t.Errorf("%s: adds %v", f, d["kind"])
			case "NetworkPolicy":
				netpols++
			case "Deployment", "CronJob":
				b, _ := yaml.Marshal(d)
				s := string(b)
				for _, want := range []string{"runAsNonRoot: true", "readOnlyRootFilesystem: true", "allowPrivilegeEscalation: false", "- ALL", "RuntimeDefault", "limits:"} {
					if !strings.Contains(s, want) {
						t.Errorf("%s: %v lacks %s", f, d["kind"], want)
					}
				}
				containers++
				token := strings.Contains(s, "automountServiceAccountToken: true")
				if token != (d["kind"] == "CronJob") {
					t.Errorf("%s: %v token mounted = %v", f, d["kind"], token)
				}
			}
		}
	}
	if containers != 2 || netpols == 0 {
		t.Errorf("%d workloads, %d network policies", containers, netpols)
	}
}
