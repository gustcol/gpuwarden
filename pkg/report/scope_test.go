// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"encoding/json"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

func TestScopeRecordsClusterAndConfig(t *testing.T) {
	rs, _ := rules.Default()
	rep := report.Build(report.Input{Version: "test", SourceType: "live", SourceLoc: "kubectl", Rules: rs,
		TenantNamespaces: []string{"team-*"}, GPUDrivers: []string{"gpu.nvidia.com"}, FailOn: "medium", Profile: "k3s",
		ClusterServer: "https://10.0.0.1:6443", ClusterContext: "lab"})
	out, err := report.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Scope struct {
			TenantNamespaces []string `json:"tenantNamespaces"`
			GPUDrivers       []string `json:"gpuDrivers"`
			FailOn           string   `json:"failOn"`
			Profile          string   `json:"profile"`
			Cluster          struct {
				Server  string `json:"server"`
				Context string `json:"context"`
			} `json:"cluster"`
		} `json:"scope"`
	}
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	s := m.Scope
	if s.Cluster.Server != "https://10.0.0.1:6443" || s.Cluster.Context != "lab" || s.FailOn != "medium" ||
		s.Profile != "k3s" || len(s.TenantNamespaces) != 1 || len(s.GPUDrivers) != 1 {
		t.Errorf("scope %+v", s)
	}
}
