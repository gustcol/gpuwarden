// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// evalRule runs the full catalogue and returns only the findings of one rule.
func evalRule(t *testing.T, id, doc string, opts rules.Options) []rules.Finding {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.Decode([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	var out []rules.Finding
	for _, f := range rules.EvaluateWith(rs, res, opts) {
		if f.RuleID == id {
			out = append(out, f)
		}
	}
	return out
}

const saDoc = `
apiVersion: v1
kind: ServiceAccount
metadata: {name: quiet, namespace: t}
automountServiceAccountToken: false
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: loud, namespace: t}
---
apiVersion: v1
kind: Pod
metadata: {name: %s, namespace: t}
spec:
  %s
  containers: [{name: c}]
`

func automount(t *testing.T, podName, podSpecLines string) int {
	t.Helper()
	doc := strings.Replace(strings.Replace(saDoc, "%s", podName, 1), "%s", podSpecLines, 1)
	return len(evalRule(t, "GPW-017", doc, rules.Options{}))
}

func TestAutomountFollowsPodThenServiceAccountThenDefault(t *testing.T) {
	cases := []struct {
		name  string
		spec  string
		wantN int
	}{
		{"pod says false", "automountServiceAccountToken: false", 0},
		{"pod says true, SA says false: pod wins", "serviceAccountName: quiet\n  automountServiceAccountToken: true", 1},
		{"pod silent, SA says false", "serviceAccountName: quiet", 0},
		{"pod silent, SA silent", "serviceAccountName: loud", 1},
		{"pod silent, SA not collected: default is true", "serviceAccountName: missing", 1},
		{"no SA named, default SA absent", "", 1},
		{"legacy serviceAccount field", "serviceAccount: quiet", 0},
	}
	for _, c := range cases {
		if got := automount(t, "p", c.spec); got != c.wantN {
			t.Errorf("%s: want %d finding(s), got %d", c.name, c.wantN, got)
		}
	}
}

func TestDefaultServiceAccountIsUsedWhenNoneIsNamed(t *testing.T) {
	doc := `
kind: ServiceAccount
metadata: {name: default, namespace: t}
automountServiceAccountToken: false
---
kind: Pod
metadata: {name: p, namespace: t}
spec: {containers: [{name: c}]}
`
	if got := evalRule(t, "GPW-017", doc, rules.Options{}); len(got) != 0 {
		t.Fatalf("the default SA opts out, got %+v", got)
	}
}

func TestServiceAccountInAnotherNamespaceDoesNotCount(t *testing.T) {
	doc := `
kind: ServiceAccount
metadata: {name: default, namespace: other}
automountServiceAccountToken: false
---
kind: Pod
metadata: {name: p, namespace: t}
spec: {containers: [{name: c}]}
`
	if got := evalRule(t, "GPW-017", doc, rules.Options{}); len(got) != 1 {
		t.Fatalf("want one finding, got %+v", got)
	}
}

func TestUnreadableServiceAccountsStillJudgeThePod(t *testing.T) {
	opts := rules.Options{Platform: "kubernetes", NotCollected: map[string]bool{"ServiceAccount": true}}
	rs, _ := rules.Default()
	var skip rules.Skip
	for _, s := range rules.Skips(rs, opts) {
		if s.RuleID == "GPW-017" {
			skip = s
		}
	}
	if skip.Reason != rules.SkipNotCollected || !skip.Partial || !strings.Contains(skip.Detail, "ServiceAccount") {
		t.Fatalf("GPW-017 should be listed as a partial not-collected skip: %+v", skip)
	}
	if !rules.Incomplete(rules.Skips(rs, opts)) {
		t.Fatal("a partial skip still makes the scan incomplete")
	}
	pod := func(spec string) string {
		return "kind: Pod\nmetadata: {name: p, namespace: t}\nspec:\n  " + spec + "\n  containers: [{name: c}]\n"
	}
	if got := evalRule(t, "GPW-017", pod("automountServiceAccountToken: false"), opts); len(got) != 0 {
		t.Errorf("an explicit false is safe: %+v", got)
	}
	if got := evalRule(t, "GPW-017", pod("automountServiceAccountToken: true"), opts); len(got) != 1 {
		t.Errorf("an explicit true is a finding: %+v", got)
	}
	got := evalRule(t, "GPW-017", pod("serviceAccountName: x"), opts)
	if len(got) != 1 || !strings.Contains(got[0].Message, "could not be read") {
		t.Errorf("unset with an unknown SA: %+v", got)
	}
}

func TestDuplicateServiceAccountsTakeTheUnsafeValue(t *testing.T) {
	pod := "---\nkind: Pod\nmetadata: {name: p, namespace: t}\nspec: {serviceAccountName: x, containers: [{name: c}]}\n"
	sa := func(v string) string {
		return "---\nkind: ServiceAccount\nmetadata: {name: x, namespace: t}\n" + v
	}
	cases := []struct {
		name, doc string
		want      int
	}{
		{"both false", sa("automountServiceAccountToken: false\n") + sa("automountServiceAccountToken: false\n"), 0},
		{"false and true", sa("automountServiceAccountToken: false\n") + sa("automountServiceAccountToken: true\n"), 1},
		{"false and silent", sa("automountServiceAccountToken: false\n") + sa("\n"), 1},
		{"true first", sa("automountServiceAccountToken: true\n") + sa("automountServiceAccountToken: false\n"), 1},
	}
	for _, c := range cases {
		if got := evalRule(t, "GPW-017", strings.TrimPrefix(pod+c.doc, "---\n"), rules.Options{}); len(got) != c.want {
			t.Errorf("%s: want %d, got %+v", c.name, c.want, got)
		}
	}
}
