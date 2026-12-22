// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package events

import "time"

// Finding is what a rule reports.
type Finding struct {
	ID           string     `json:"id"`       // XLR-101
	Scenario     string     `json:"scenario"` // S1
	Severity     string     `json:"severity"` // low, medium, high
	Category     string     `json:"category"` // abuse or waste; waste never rates above low
	Score        float64    `json:"score"`    // 0 to 100
	Reason       string     `json:"reason"`   // one plain sentence
	Tenant       string     `json:"tenant,omitempty"`
	User         string     `json:"user,omitempty"`
	JobID        string     `json:"jobId,omitempty"`
	Node         string     `json:"node,omitempty"`
	Namespace    string     `json:"namespace,omitempty"`
	Pod          string     `json:"pod,omitempty"`
	Layers       []string   `json:"layers"`                 // layers that gave evidence: scheduler, gpu, network, host
	NotEvaluated []string   `json:"notEvaluated,omitempty"` // layers the rule wanted and did not have
	Evidence     []Evidence `json:"evidence"`
	FirstSeen    time.Time  `json:"firstSeen"`
	LastSeen     time.Time  `json:"lastSeen"`
	Count        int        `json:"count"`
}

// Evidence is one observation behind a finding.
type Evidence struct {
	Kind    Kind      `json:"kind"`
	Source  string    `json:"source"`
	Time    time.Time `json:"time"`
	Summary string    `json:"summary"` // built by the rule from typed fields, never raw log text
}
