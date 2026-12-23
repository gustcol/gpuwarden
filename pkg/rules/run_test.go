// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"errors"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

func TestRunStopsWhenCanceled(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out, err := rules.Run(ctx, rs, syntheticCluster(100, true), rules.Options{})
	if !errors.Is(err, context.Canceled) || len(out.Findings) != 0 {
		t.Errorf("err = %v with %d findings, want context.Canceled and none", err, len(out.Findings))
	}
}

func TestRunStopsAtTheFindingLimits(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	res := syntheticCluster(100, true)
	for name, o := range map[string]rules.Options{
		"findings":      {MaxFindings: 10},
		"message bytes": {MaxMessageBytes: 100},
	} {
		if _, err := rules.Run(context.Background(), rs, res, o); !errors.Is(err, rules.ErrTooManyFindings) {
			t.Errorf("%s: err = %v, want ErrTooManyFindings", name, err)
		}
	}
	out, err := rules.Run(context.Background(), rs, res, rules.Options{MaxFindings: 1 << 20, MaxMessageBytes: 1 << 30})
	if err != nil || len(out.Findings) != len(rules.Evaluate(rs, res)) {
		t.Errorf("under the limits: %d findings, err %v", len(out.Findings), err)
	}
}

func TestRunKeepsSeveralNamespaces(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	pod := func(ns string) model.Resource {
		return model.Resource{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "p", "namespace": ns},
			"spec": map[string]any{"hostIPC": true}}
	}
	res := []model.Resource{pod("a"), pod("b"), pod("c"), pod("kube-system")}
	out, err := rules.Run(context.Background(), rs, res, rules.Options{Namespaces: []string{"a", "kube-system"}})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range out.Findings {
		got[f.Namespace] = true
	}
	if !got["a"] || !got["kube-system"] || got["b"] || got["c"] || out.Resources != 2 {
		t.Errorf("namespaces %v, %d resources; want a and kube-system, 2", got, out.Resources)
	}
}
