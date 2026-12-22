// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// The OpenShift default system:scope-impersonation binding can only narrow a
// token's scopes. Any wider impersonate rule is still reported.
func TestScopeImpersonationIsNotAPower(t *testing.T) {
	role := func(groups, resources string) string {
		return "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: system:scope-impersonation}\n" +
			"rules: [{apiGroups: [" + groups + "], resources: [" + resources + "], verbs: [impersonate]}]\n---\n" +
			"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: system:scope-impersonation}\n" +
			"roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: system:scope-impersonation}\n" +
			"subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: system:authenticated}]\n---\n"
	}
	cases := []struct {
		name, groups, resources string
		want                    int
	}{
		{"OpenShift default", "authentication.k8s.io", "userextras/scopes.authorization.openshift.io", 0},
		{"every user extra", "authentication.k8s.io", "userextras", 1},
		{"scopes plus users", "authentication.k8s.io", "userextras/scopes.authorization.openshift.io, users", 1},
		{"core group users", "''", "users", 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := run(t, "GPW-042", role(c.groups, c.resources), rules.Options{})
			if len(got) != c.want {
				t.Fatalf("want %d, got %+v", c.want, got)
			}
			if c.want == 1 && !strings.Contains(got[0].Message, "impersonate") {
				t.Errorf("message should name impersonate: %s", got[0].Message)
			}
		})
	}
}
