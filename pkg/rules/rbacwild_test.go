// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// Wildcard verbs, wildcard resources in privilege-bearing groups, credential
// reads and deletecollection (review findings on GPW-042).
func TestTenantClusterGrantWildcardsFailClosed(t *testing.T) {
	for _, c := range []struct {
		name, rule, sev, text string // sev "" means no finding
	}{
		// 1. Wildcard verbs with no other matching power stay reported.
		{"star verbs on configmaps", `{apiGroups: [""], resources: [configmaps], verbs: ["*"]}`, "high", "all verbs on configmaps in core"},
		{"star verbs on a CRD kind", `{apiGroups: [example.com], resources: [widgets], verbs: ["*"]}`, "high", "all verbs on widgets in example.com"},
		{"star verbs with names stay limited", `{apiGroups: [""], resources: [configmaps], resourceNames: [x], verbs: ["*"]}`, "", ""},
		{"crd write", `{apiGroups: [apiextensions.k8s.io], resources: [customresourcedefinitions], verbs: [update]}`, "high", "CustomResourceDefinitions"},
		{"crd deletecollection", `{apiGroups: [apiextensions.k8s.io], resources: [customresourcedefinitions], verbs: [deletecollection]}`, "high", ""},
		{"crd read", `{apiGroups: [apiextensions.k8s.io], resources: [customresourcedefinitions], verbs: [get, list]}`, "", ""},
		{"apiservices write", `{apiGroups: [apiregistration.k8s.io], resources: [apiservices], verbs: [create]}`, "high", "APIServices"},
		{"apiservices read", `{apiGroups: [apiregistration.k8s.io], resources: [apiservices], verbs: [get]}`, "", ""},
		{"mutating webhook deletecollection", `{apiGroups: [admissionregistration.k8s.io], resources: [mutatingwebhookconfigurations], verbs: [deletecollection]}`, "high", ""},
		// 2. Wildcard resource in privilege-bearing groups is everything.
		{"rbac wildcard write", `{apiGroups: [rbac.authorization.k8s.io], resources: ["*"], verbs: [create]}`, "critical", ""},
		{"admissionregistration wildcard write", `{apiGroups: [admissionregistration.k8s.io], resources: ["*"], verbs: [patch]}`, "critical", ""},
		{"certificates wildcard write", `{apiGroups: [certificates.k8s.io], resources: ["*"], verbs: [update]}`, "critical", ""},
		{"authentication wildcard write", `{apiGroups: [authentication.k8s.io], resources: ["*"], verbs: [create]}`, "critical", ""},
		{"authorization wildcard write", `{apiGroups: [authorization.k8s.io], resources: ["*"], verbs: [create]}`, "critical", ""},
		{"apiextensions wildcard write", `{apiGroups: [apiextensions.k8s.io], resources: ["*"], verbs: [delete]}`, "critical", ""},
		{"apiregistration wildcard write", `{apiGroups: [apiregistration.k8s.io], resources: ["*"], verbs: [delete]}`, "critical", ""},
		{"oauth wildcard write", `{apiGroups: [oauth.openshift.io], resources: ["*"], verbs: [create]}`, "critical", ""},
		{"user wildcard write", `{apiGroups: [user.openshift.io], resources: ["*"], verbs: [update]}`, "critical", ""},
		{"security wildcard write", `{apiGroups: [security.openshift.io], resources: ["*"], verbs: [create]}`, "critical", ""},
		{"privileged group among others", `{apiGroups: [kubeflow.org, rbac.authorization.k8s.io], resources: ["*"], verbs: [create]}`, "critical", ""},
		{"rbac wildcard read only", `{apiGroups: [rbac.authorization.k8s.io], resources: ["*"], verbs: [get, list]}`, "", ""},
		{"unscoped escalate on wildcard resources", `{apiGroups: [kubeflow.org], resources: ["*"], verbs: [escalate]}`, "critical", ""},
		{"unscoped bind on wildcard resources", `{apiGroups: [rbac.authorization.k8s.io], resources: ["*"], verbs: [bind]}`, "critical", ""},
		{"unscoped impersonate on wildcard resources", `{apiGroups: [""], resources: ["*"], verbs: [impersonate]}`, "critical", ""},
		{"impersonate on wildcard resources with names", `{apiGroups: [""], resources: ["*"], resourceNames: [bob], verbs: [impersonate]}`, "high", ""},
		{"oauth tokens read", `{apiGroups: [oauth.openshift.io], resources: ["*"], verbs: [get, list]}`, "high", "OAuth tokens"},
		{"oauth tokens named read", `{apiGroups: [oauth.openshift.io], resources: [oauthaccesstokens], verbs: [list]}`, "high", "OAuth tokens"},
		{"identities read", `{apiGroups: [user.openshift.io], resources: ["*"], verbs: [get]}`, "high", "identities"},
		{"users read only is not a credential", `{apiGroups: [user.openshift.io], resources: [users], verbs: [get]}`, "", ""},
		{"core wildcard read still reported", `{apiGroups: [""], resources: ["*"], verbs: [list]}`, "high", "secrets"},
		// 3. deletecollection counts wherever delete does.
		{"resourcequotas deletecollection", `{apiGroups: [""], resources: [resourcequotas], verbs: [deletecollection]}`, "high", ""},
		{"limitranges deletecollection", `{apiGroups: [""], resources: [limitranges], verbs: [deletecollection]}`, "high", ""},
		{"networkpolicies deletecollection", `{apiGroups: [networking.k8s.io], resources: [networkpolicies], verbs: [deletecollection]}`, "high", ""},
		{"namespaces deletecollection", `{apiGroups: [""], resources: [namespaces], verbs: [deletecollection]}`, "high", ""},
		{"nodes deletecollection", `{apiGroups: [""], resources: [nodes], verbs: [deletecollection]}`, "high", ""},
		{"deployments deletecollection", `{apiGroups: [apps], resources: [deployments], verbs: [deletecollection]}`, "high", ""},
		{"validatingadmissionpolicies deletecollection", `{apiGroups: [admissionregistration.k8s.io], resources: [validatingadmissionpolicies], verbs: [deletecollection]}`, "high", ""},
		{"one group wildcard deletecollection", `{apiGroups: [kubeflow.org], resources: ["*"], verbs: [deletecollection]}`, "high", ""},
		{"core wildcard deletecollection", `{apiGroups: [""], resources: ["*"], verbs: [deletecollection]}`, "critical", ""},
	} {
		got := run(t, "GPW-042", crb("r", tenantSA)+clusterRole(c.rule), rules.Options{})
		switch {
		case c.sev == "" && len(got) != 0:
			t.Errorf("%s: unexpected findings %+v", c.name, got)
		case c.sev != "" && (len(got) != 1 || got[0].Severity != c.sev):
			t.Errorf("%s: want one %s finding, got %+v", c.name, c.sev, got)
		case c.text != "" && len(got) == 1 && !strings.Contains(got[0].Message, c.text):
			t.Errorf("%s: message %q lacks %q", c.name, got[0].Message, c.text)
		}
	}
}
