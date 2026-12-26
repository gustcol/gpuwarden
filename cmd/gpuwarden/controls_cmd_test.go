// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/verify"
)

var overclaims = regexp.MustCompile(`(?i)compliant|compliance|complies|certified|meets|satisf|passes`)

func TestControlsListsTheMap(t *testing.T) {
	code, out, errOut := capture(t, func() int { return run([]string{"controls"}) })
	if code != 0 || !strings.Contains(out, "SP 800-234 SC-4") || !strings.Contains(out, "Not in the map") {
		t.Errorf("exit %d, %q", code, errOut)
	}
	if w := overclaims.FindString(out); w != "" {
		t.Errorf("output holds %q", w)
	}
}

func TestControlsReadsAScan(t *testing.T) {
	scan := filepath.Join(t.TempDir(), "scan.json")
	capture(t, func() int { return run([]string{"scan", "--dir", "../../test/fixtures/bad", "--json", scan}) })
	code, out, errOut := capture(t, func() int { return run([]string{"controls", "--results", scan}) })
	if code != 0 || !strings.Contains(out, "evidence toward SP 800-53 SC-4 for the objects scanned on ") ||
		!strings.Contains(out, "speak against it") || !strings.Contains(out, "no verify file given") {
		t.Errorf("exit %d, %q\n%s", code, errOut, out)
	}
	if w := overclaims.FindString(out); w != "" {
		t.Errorf("output holds %q", w)
	}
}

func TestControlsRefusesBadInput(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := filepath.Join(dir, "good.json")
	capture(t, func() int { return run([]string{"scan", "--dir", "../../test/fixtures/good", "--json", good}) })
	for name, args := range map[string][]string{
		"missing file":           {"--results", filepath.Join(dir, "none")},
		"empty file":             {"--results", write("empty", "")},
		"not JSON":               {"--results", write("text", "hello")},
		"other schema":           {"--results", write("v2", `{"schemaVersion":"2"}`)},
		"cut report":             {"--results", write("cut", `{"schemaVersion":"1"}`)},
		"empty --results":        {"--results", ""},
		"empty --verify":         {"--results", good, "--verify", ""},
		"bad --verify":           {"--results", good, "--verify", write("v", "{")},
		"scan as verify":         {"--results", good, "--verify", good},
		"verify without results": {"--verify", good},
		"extra argument":         {"extra"},
		"unknown flag":           {"--nope"},
	} {
		code, out, errOut := capture(t, func() int { return run(append([]string{"controls"}, args...)) })
		if code != 2 || out != "" || errOut == "" {
			t.Errorf("%s: exit %d, stdout %q", name, code, out)
		}
	}
	if code, out, _ := capture(t, func() int { return run([]string{"controls", "-h"}) }); code != 0 || !strings.Contains(out, "--results") {
		t.Errorf("-h: exit %d, %q", code, out)
	}
}

const twoTenants = `apiVersion: v1
kind: Pod
metadata: {name: broken, namespace: tenant-a}
spec:
  containers: [{name: c, image: img, securityContext: {privileged: true}}]
---
apiVersion: v1
kind: Pod
metadata: {name: fine, namespace: tenant-b}
spec:
  securityContext: {runAsNonRoot: true}
  containers: [{name: c, image: img, securityContext: {allowPrivilegeEscalation: false}}]
`

// leastPrivilege scans the two tenants and returns the line of AC-6 and the
// whole reading.
func leastPrivilege(t *testing.T, manifests string, scanArgs ...string) (line, all string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pods.yaml"), []byte(manifests), 0o600); err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(t.TempDir(), "scan.json")
	capture(t, func() int { return run(append([]string{"scan", "--dir", dir, "--json", report}, scanArgs...)) })
	code, out, errOut := capture(t, func() int { return run([]string{"controls", "--results", report}) })
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	_, line, _ = strings.Cut(out, "evidence toward SP 800-53 AC-6 ")
	line, _, _ = strings.Cut(line, "\n")
	return line, out
}

const bestResult = "nothing found by the mapped rules and probes"

const ac6Clean = "nothing found in the part that ran; 4 of 14 rules and probes not fully judged"

func TestControlsFullScanOfTwoTenants(t *testing.T) {
	if line, _ := leastPrivilege(t, twoTenants); !strings.Contains(line, "speak against it") {
		t.Error(line)
	}
	_, fine, _ := strings.Cut(twoTenants, "---\n")
	// AC-6 maps a rule on NFS export lists and one on Lustre settings, which a
	// Kubernetes scan does not run, and two on Slurm clusters, of which there is none here. So the best
	// result is out of its reach and the reading says why.
	if line, out := leastPrivilege(t, fine); !strings.HasSuffix(line, ac6Clean) || !strings.Contains(out, "GPW-073") {
		t.Errorf("%s\n%s", line, out)
	}
}

func narrowed(t *testing.T, say string, scanArgs ...string) {
	t.Helper()
	full, _ := leastPrivilege(t, twoTenants)
	line, out := leastPrivilege(t, twoTenants, scanArgs...)
	if line == "" || line == full || strings.HasSuffix(line, bestResult) || !strings.Contains(out, say) {
		t.Errorf("%s: want %q in\n%s", line, say, out)
	}
}

func tempFile(t *testing.T, name, data string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestControlsNamespaceIsNotTheBestResult(t *testing.T) {
	narrowed(t, "limited with --namespace", "--namespace", "tenant-b")
}

func TestControlsSystemNamespacesIsNotTheBestResult(t *testing.T) {
	narrowed(t, "--system-namespaces", "--system-namespaces", "tenant-a")
}

func TestControlsTenantNamespacesIsNotTheBestResult(t *testing.T) {
	narrowed(t, "tenantNamespaces", "--config", tempFile(t, "c.yaml", "tenantNamespaces: [tenant-b]\n"))
}

func TestControlsPlatformNamespacesIsNotTheBestResult(t *testing.T) {
	narrowed(t, "platform namespaces", "--platform-namespaces", "tenant-a")
}

// A catalogue that keeps an id and a title and swaps the check.
func TestControlsSwappedCheckIsNotTheBestResult(t *testing.T) {
	var b strings.Builder
	b.WriteString("rules:\n")
	for _, id := range []string{"GPW-004", "GPW-005", "GPW-012", "GPW-013", "GPW-021", "GPW-042", "GPW-051", "GPW-054", "GPW-055"} {
		fmt.Fprintf(&b, "  - {id: %s, title: Privileged container, severity: high, check: host-ipc}\n", id)
	}
	narrowed(t, "another check", "--rules", tempFile(t, "rules.yaml", b.String()))
}

// A profile declares platform namespaces. A control whose rules judge them
// anyway can still have the best result.
func TestControlsOpenShiftProfileDeclaresANamespace(t *testing.T) {
	_, fine, _ := strings.Cut(twoTenants, "---\n")
	dir := t.TempDir()
	writeFile(t, dir, "pods.yaml", fine)
	scan := filepath.Join(t.TempDir(), "scan.json")
	capture(t, func() int { return run([]string{"scan", "--dir", dir, "--json", scan, "--profile", "openshift"}) })
	var probes []verify.ProbeResult
	for _, p := range verify.All() {
		probes = append(probes, verify.ProbeResult{ID: p.ID, Name: p.Name, Verdict: verify.Pass,
			Broken: &verify.ModeResult{Outcome: verify.Found}, Isolated: &verify.ModeResult{Outcome: verify.NotFound}})
	}
	data, err := verify.Marshal(verify.BuildReport(verify.Meta{CLI: "kubectl", Platform: "kubernetes"}, probes))
	if err != nil {
		t.Fatal(err)
	}
	_, out, errOut := capture(t, func() int {
		return run([]string{"controls", "--results", scan, "--verify", tempFile(t, "v.json", string(data))})
	})
	// The profile declares cert-manager, so the rules a sharing config there
	// could change stay open. A control without such rules says nothing of it.
	block := func(control string) string {
		_, b, _ := strings.Cut(out, "evidence toward "+control+" for the objects scanned on ")
		b, _, _ = strings.Cut(b, "\nevidence toward ")
		b, _, _ = strings.Cut(b, "\n\n")
		return b
	}
	ai := block("AI Conformance 1.37 secure_accelerator_access")
	first, _, _ := strings.Cut(ai, "\n")
	if first == "" || strings.HasSuffix(first, bestResult) || !strings.Contains(ai, "sharing config") {
		t.Errorf("%s\n%s%s", ai, out, errOut)
	}
	if sc := block("SP 800-53 SC-39"); sc == "" || strings.Contains(sc, "platform namespaces") {
		t.Errorf("SC-39: %s\n%s", sc, out)
	}
}

// A sharing config in a declared namespace renames the GPU. The new name then
// counts as a GPU request, which clears findings of GPW-009 and GPW-047.
func TestControlsSharingConfigInPlatformNamespace(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "renamed.yaml", `
apiVersion: nvidia.com/v1
kind: ClusterPolicy
metadata: {name: policy}
spec: {devicePlugin: {config: {name: plugin-config, default: any}}}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: plugin-config, namespace: tenant-a}
data:
  any: |
    version: v1
    sharing:
      timeSlicing:
        resources: [{name: nvidia.com/gpu, rename: example.com/widget, replicas: 4}]
---
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata: {name: nvidia}
handler: nvidia
---
apiVersion: v1
kind: Pod
metadata: {name: b, namespace: tenant-b}
spec:
  runtimeClassName: nvidia
  containers:
    - name: c
      env: [{name: NVIDIA_VISIBLE_DEVICES, value: all}]
      resources: {limits: {example.com/widget: 1}}
`)
	var probes []verify.ProbeResult
	for _, p := range verify.All() {
		probes = append(probes, verify.ProbeResult{ID: p.ID, Name: p.Name, Verdict: verify.Pass,
			Broken: &verify.ModeResult{Outcome: verify.Found}, Isolated: &verify.ModeResult{Outcome: verify.NotFound}})
	}
	data, err := verify.Marshal(verify.BuildReport(verify.Meta{CLI: "kubectl", Platform: "kubernetes"}, probes))
	if err != nil {
		t.Fatal(err)
	}
	probed := tempFile(t, "v.json", string(data))
	result := func(extra ...string) (string, string) {
		scan := filepath.Join(t.TempDir(), "scan.json")
		capture(t, func() int { return run(append([]string{"scan", "--dir", dir, "--json", scan}, extra...)) })
		_, out, errOut := capture(t, func() int {
			return run([]string{"controls", "--results", scan, "--verify", probed})
		})
		_, block, ok := strings.Cut(out, "evidence toward AI Conformance 1.37 secure_accelerator_access ")
		if !ok {
			t.Fatalf("no result: %s%s", out, errOut)
		}
		block, _, _ = strings.Cut(block, "\nevidence toward ")
		return out, block
	}
	out, _ := result()
	for _, id := range []string{"GPW-009", "GPW-047"} {
		if !strings.Contains(out, id+" (1 finding)") {
			t.Fatalf("%s not found without the option:\n%s", id, out)
		}
	}
	out, after := result("--platform-namespaces", "tenant-a")
	first, _, _ := strings.Cut(after, "\n")
	if strings.HasSuffix(first, bestResult) || !strings.Contains(after, "sharing config") {
		t.Errorf("looks clean with the config in a declared namespace:\n%s", out)
	}
}

func TestControlsFramework(t *testing.T) {
	_, plain, _ := capture(t, func() int { return run([]string{"controls"}) })
	code, chosen, _ := capture(t, func() int { return run([]string{"controls", "--framework", "nist,ai-conformance"}) })
	if code != 0 || chosen != plain {
		t.Errorf("exit %d, the default is another output", code)
	}
	code, out, errOut := capture(t, func() int { return run([]string{"controls", "--framework", "nis2", "--framework=c5"}) })
	if code != 0 || !strings.Contains(out, "Annex 6.8.1") || !strings.Contains(out, "OPS-31") || strings.Contains(out, "SP 800-53 SC-4") {
		t.Errorf("exit %d\n%s%s", code, out, errOut)
	}
	for _, bad := range []string{"", ",", "soc2", "nis2,pci"} {
		code, out, errOut := capture(t, func() int { return run([]string{"controls", "--framework", bad}) })
		if code != 2 || out != "" || !strings.Contains(errOut, "framework") {
			t.Errorf("%q: exit %d %s", bad, code, errOut)
		}
	}
}
