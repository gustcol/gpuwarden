// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// GPW-054 reads the feature gates of the kube-apiserver pod and GPW-322 a
// claim that a pod may show: without the pods they are not complete.
func TestRulesThatReadPodsSaySo(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	said := map[string]bool{}
	for _, s := range rules.Skips(rs, rules.Options{Platform: rules.PlatformKubernetes, NotCollected: map[string]bool{"Pod": true}}) {
		said[s.RuleID] = s.Reason == rules.SkipNotCollected
	}
	for _, id := range []string{"GPW-054", "GPW-322"} {
		if !said[id] {
			t.Errorf("%s does not say it lacks the pods", id)
		}
	}
}
