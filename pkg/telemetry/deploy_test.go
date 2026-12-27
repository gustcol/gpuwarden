// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

// loadDocs reads every YAML document in the files matching glob.
func loadDocs(t *testing.T, glob string) []map[string]any {
	t.Helper()
	files, err := filepath.Glob(glob)
	if err != nil || len(files) == 0 {
		t.Fatalf("no files for %s", glob)
	}
	var docs []map[string]any
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		for {
			var d map[string]any
			if err := dec.Decode(&d); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			if d != nil {
				docs = append(docs, d)
			}
		}
	}
	return docs
}

func dig(m any, path ...string) any {
	for _, p := range path {
		mm, ok := m.(map[string]any)
		if !ok {
			return nil
		}
		m = mm[p]
	}
	return m
}

// The deploy manifests are checked here because kubectl cannot validate them
// without a cluster. This guards the properties the docs promise.
func TestDeployManifests(t *testing.T) {
	for _, d := range loadDocs(t, "../../deploy/agent/*.yaml") {
		if d["apiVersion"] == nil || d["kind"] == nil || dig(d, "metadata", "name") == nil {
			t.Errorf("incomplete object: %v", d)
		}
		switch d["kind"] {
		case "ClusterRole":
			for _, r := range d["rules"].([]any) {
				// The agent lists pods, gets its Node and, to resolve DRA claims,
				// reads three kinds of resource.k8s.io. Any other resource is an
				// unused grant.
				res := dig(r, "resources").([]any)
				groups := dig(r, "apiGroups").([]any)
				switch {
				case len(groups) == 1 && groups[0] == "":
					if len(res) != 1 || res[0] != "pods" && res[0] != "nodes" {
						t.Errorf("core RBAC resources = %v, want only pods or nodes", res)
					}
					if verbs := fmt.Sprint(dig(r, "verbs")); res[0] == "nodes" && verbs != "[get]" {
						t.Errorf("verbs on nodes = %s, want only get", verbs)
					}
				case len(groups) == 1 && groups[0] == "resource.k8s.io":
					want := map[string]bool{"deviceclasses": true, "resourceclaims": true, "resourceclaimtemplates": true}
					if len(res) != len(want) {
						t.Errorf("resource.k8s.io RBAC resources = %v", res)
					}
					for _, x := range res {
						if !want[x.(string)] {
							t.Errorf("unexpected resource.k8s.io resource %v", x)
						}
					}
				default:
					t.Errorf("unexpected RBAC apiGroups %v", groups)
				}
				for _, v := range dig(r, "verbs").([]any) {
					if v != "get" && v != "list" {
						t.Errorf("RBAC verb %v is not read only", v)
					}
				}
			}
		case "DaemonSet":
			spec := dig(d, "spec", "template", "spec")
			if dig(spec, "hostPID") == true || dig(spec, "hostNetwork") == true || dig(spec, "volumes") != nil {
				t.Error("default DaemonSet must not use hostPID, hostNetwork or volumes")
			}
			if dig(spec, "securityContext", "runAsNonRoot") != true {
				t.Error("default DaemonSet must set runAsNonRoot")
			}
			if dig(spec, "securityContext", "runAsUser") != nil {
				t.Error("runAsUser must stay unset so restricted-v2 can assign one")
			}
			c := dig(spec, "containers").([]any)[0]
			if dig(c, "securityContext", "readOnlyRootFilesystem") != true || dig(c, "securityContext", "allowPrivilegeEscalation") != false {
				t.Error("container must have a read-only root filesystem and no privilege escalation")
			}
			if dig(c, "securityContext", "capabilities", "drop").([]any)[0] != "ALL" {
				t.Error("container must drop ALL capabilities")
			}
		}
	}
	var hostPID bool
	for _, d := range loadDocs(t, "../../deploy/agent/optional/*.yaml") {
		if d["kind"] == "DaemonSet" && dig(d, "spec", "template", "spec", "hostPID") == true {
			hostPID = true
			c := dig(d, "spec", "template", "spec", "containers").([]any)[0]
			// Listing another user's fd directory needs DAC_READ_SEARCH,
			// reading its links needs SYS_PTRACE. Nothing else is granted.
			if got := fmt.Sprint(dig(c, "securityContext", "capabilities", "add")); got != "[DAC_READ_SEARCH SYS_PTRACE]" {
				t.Errorf("hostPID capabilities = %s", got)
			}
			if dig(c, "securityContext", "appArmorProfile") != nil {
				t.Error("appArmorProfile is an opt-in, commented out in the manifest")
			}
		}
		if d["kind"] == "DaemonSet" {
			c := dig(d, "spec", "template", "spec", "containers").([]any)[0]
			if got := dig(c, "resources", "limits", "cpu"); got != "500m" {
				t.Errorf("hostPID cpu limit = %v", got)
			}
		}
		if d["kind"] == "SecurityContextConstraints" {
			if got := fmt.Sprint(d["allowedCapabilities"]); got != "[DAC_READ_SEARCH SYS_PTRACE]" {
				t.Errorf("SCC allowedCapabilities = %s", got)
			}
		}
	}
	if !hostPID {
		t.Error("optional overlay should hold the hostPID DaemonSet")
	}
	// The opt-in is there to uncomment.
	data, err := os.ReadFile("../../deploy/agent/optional/hostpid.yaml")
	if err != nil || !bytes.Contains(data, []byte("# appArmorProfile:\n            #   type: Unconfined")) {
		t.Errorf("no commented appArmorProfile block: %v", err)
	}
}
