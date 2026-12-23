// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

const claimsTenantA = "---\napiVersion: nvidia.com/v1\nkind: ClusterPolicy\nmetadata: {name: p}\nstatus: {namespace: tenant-a}\n"

// A caller that forgets every option gets the strict reading. Evidence counts
// only when the caller says it comes from a cluster.
func TestEvidenceCountsOnlyFromACluster(t *testing.T) {
	pod := strings.Replace(tenantPod, "%s", "tenant-a", 1)
	for _, c := range []struct {
		name, doc string
		opts      rules.Options
		want      int
	}{
		{"zero options", pod + claimsTenantA, rules.Options{}, 1},
		{"live", pod + claimsTenantA, rules.Options{FromCluster: true}, 0},
		{"zero options, kube-system", systemPod, rules.Options{}, 1},
		{"live, kube-system", systemPod, rules.Options{FromCluster: true}, 0},
		{"declared", pod, rules.Options{SystemNamespaces: []string{"tenant-?"}}, 0},
		{"declared, live", pod, rules.Options{FromCluster: true, SystemNamespaces: []string{"tenant-a"}}, 0},
		{"declared but named", pod, rules.Options{SystemNamespaces: []string{"tenant-a"}, Explicit: "tenant-a"}, 1},
	} {
		id := "GPW-002"
		if strings.Contains(c.name, "kube-system") {
			id = "GPW-004"
		}
		if got := run(t, id, c.doc, c.opts); len(got) != c.want {
			t.Errorf("%s: %d findings, want %d", c.name, len(got), c.want)
		}
		res, err := collect.Decode([]byte(c.doc))
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := rules.SkippedSystem(res, c.opts); (n > 0) != (c.want == 0) {
			t.Errorf("%s: SkippedSystem = %d", c.name, n)
		}
	}
}

// The tenant side of a grant follows the same rule, in both kinds of scan.
func TestGrantToAClaimedPlatformNamespace(t *testing.T) {
	doc := crb("cluster-admin", "[{kind: ServiceAccount, name: default, namespace: tenant-a}]") + claimsTenantA
	if got := run(t, "GPW-042", doc, rules.Options{}); len(got) != 1 {
		t.Errorf("files: %+v", got)
	}
	if got := run(t, "GPW-042", doc, rules.Options{FromCluster: true}); len(got) != 0 {
		t.Errorf("live: %+v", got)
	}
}

// In both kinds of scan a grant to a service account of kube-public or
// kube-node-lease is reported, and one to kube-system is not.
func TestGrantToAnEmptySystemNamespace(t *testing.T) {
	for ns, want := range map[string]int{"kube-public": 1, "kube-node-lease": 1, "kube-system": 0} {
		for _, subject := range []string{
			"[{kind: ServiceAccount, name: default, namespace: " + ns + "}]",
			"[{kind: User, name: 'system:serviceaccount:" + ns + ":default'}]",
		} {
			for _, live := range []bool{true, false} {
				if got := run(t, "GPW-042", crb("cluster-admin", subject), rules.Options{FromCluster: live}); len(got) != want {
					t.Errorf("%s, live %v: %+v", subject, live, got)
				}
			}
		}
	}
}

// What files say about the platform still counts where it adds a finding or
// raises a severity: the strict reading must not lose anything.
func TestClaimsInFilesStillAddFindings(t *testing.T) {
	old := clusterPolicy("  toolkit: {enabled: false}\n  driver: {enabled: false}") +
		workload("Deployment", "gpu-operator", "gpu-operator", "nvcr.io/nvidia/gpu-operator:v26.3.1")
	if got, _ := versions(t, old, rules.Options{}); len(got) != 1 {
		t.Errorf("vulnerable operator in files: %+v", got)
	}
	binding := roleBinding("tenant-a", "Role", "r", `[{kind: ServiceAccount, name: x, namespace: tenant-b}]`) +
		strings.ReplaceAll(nsRole, "%s", "tenant-a") + claimsTenantA
	if got := run(t, "GPW-042", binding, rules.Options{}); len(got) != 1 || got[0].Severity != "critical" {
		t.Errorf("binding in a claimed platform namespace: %+v", got)
	}
}

// Files cannot prove that they hold every SCC and every grant of a cluster.
func TestSCCsInFilesDoNotProveNonRoot(t *testing.T) {
	doc := deployDoc("") + restrictedV2
	if got := evalRule(t, "GPW-012", doc, rules.Options{Platform: "openshift"}); len(got) != 1 {
		t.Errorf("files: %+v", got)
	}
	if got := evalRule(t, "GPW-012", doc, rules.Options{Platform: "openshift", FromCluster: true}); len(got) != 0 {
		t.Errorf("live: %+v", got)
	}
}

// The device plugin reads its config with the same YAML library as kubectl.
func TestPluginConfigWithOddKeysIsStillRead(t *testing.T) {
	config := strings.Replace(timeSliced, "sharing:", "1: x\n    sharing:", 1)
	if config == timeSliced {
		t.Fatal("test setup failed")
	}
	if got := run(t, "GPW-035", withConfig(config), rules.Options{}); len(got) != 2 {
		t.Errorf("got %+v", got)
	}
}
