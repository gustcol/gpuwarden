// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

func TestKeySurvivesAnAdvisoryRefresh(t *testing.T) {
	kube, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	slurm, err := rules.DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.FromDir("../../test/fixtures/bad")
	if err != nil {
		t.Fatal(err)
	}
	conf := model.Resource{"kind": model.KindSlurmConfig, "metadata": map[string]any{"name": "slurm.conf"},
		"spec": map[string]any{"slurm_version": "24.05.3"}}
	for id, find := range map[string]func() []rules.Finding{
		"GPW-056": func() []rules.Finding { return rules.Evaluate(kube, res) },
		"GPW-113": func() []rules.Finding { return rules.EvaluateFor(slurm, []model.Resource{conf}, rules.PlatformSlurm) },
	} {
		pick := func() (keys, messages string) {
			for _, f := range find() {
				if f.RuleID == id {
					if f.Key == "" {
						t.Errorf("%s has no key: %s", id, f.Message)
					}
					keys, messages = keys+f.Key+"\n", messages+f.Message+"\n"
				}
			}
			return keys, messages
		}
		keys, messages := pick()
		undo := rules.RefreshAdvisories()
		newKeys, newMessages := pick()
		undo()
		if keys == "" || keys != newKeys {
			t.Errorf("%s: keys %q became %q", id, keys, newKeys)
		}
		if messages == newMessages || !strings.Contains(newMessages, "CVE-2099-0001") {
			t.Errorf("%s: the refresh changed nothing", id)
		}
	}
}

// Every kind a rule can lack must have a name callers can give.
func TestEveryNeededKindHasAName(t *testing.T) {
	for _, kind := range rules.NeededKinds() {
		if got, ok := collect.KindOf(kind); !ok || got != kind {
			t.Errorf("collect.KindOf(%q) = %q, %v", kind, got, ok)
		}
	}
}
