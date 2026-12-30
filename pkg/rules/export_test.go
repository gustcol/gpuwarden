// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"

	"github.com/gustcol/gpuwarden/pkg/advisory"
	"github.com/gustcol/gpuwarden/pkg/model"
)

// RefreshAdvisories changes everything an update of the advisory list can
// change about a flaw that stays known, and returns how to undo it.
func RefreshAdvisories() (undo func()) {
	old := advisories
	db := *old
	db.Advisories = append([]advisory.Advisory(nil), old.Advisories...)
	for i := range db.Advisories {
		a := &db.Advisories[i]
		a.CVEs = append([]string{"CVE-2099-0001"}, a.CVEs...)
		a.Checked, a.Source, a.Condition = "2099-01-01", "https://example.com/new", "new condition"
	}
	advisories = &db
	return func() { advisories = old }
}

// NeededKinds lists the Kubernetes kinds in checkNeeds and checkPartial.
func NeededKinds() []string {
	set := map[string]bool{}
	for _, m := range []map[string][]string{checkNeeds, checkPartial} {
		for _, kinds := range m {
			for _, k := range kinds {
				if !strings.HasPrefix(k, "Slurm") && !strings.HasPrefix(k, "InfiniBand") && !strings.HasPrefix(k, "OpenSM") && !strings.HasPrefix(k, "NFS") && !strings.HasPrefix(k, "Lustre") && !strings.HasPrefix(k, "NVLink") && !strings.HasPrefix(k, "BlueField") && !strings.HasPrefix(k, "KVM") {
					set[k] = true
				}
			}
		}
	}
	return sortedKeys(set)
}

// GPUMetricsWork judges every object and returns how many Services and config
// files GPW-067 read.
func GPUMetricsWork(resources []model.Resource) (services, configs int) {
	sc := newScope(resources, Options{})
	for _, res := range resources {
		checkGPUMetrics(res, resources, sc)
	}
	return sc.metrics.servicesRead, sc.metrics.configsRead
}

// SetNFSBudget changes the work limit of GPW-077 for one test.
func SetNFSBudget(t interface{ Cleanup(func()) }, n int) {
	old := nfsBudget
	nfsBudget = n
	t.Cleanup(func() { nfsBudget = old })
}

// The policy pack in deploy/policies holds copies of these.
var (
	GPUHostDirs      = gpuHostDirs
	GPUDriverClasses = gpuDriverClasses
)

const DRAClassPrefix = draClassPrefix
