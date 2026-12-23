// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// GPW-114 for each combination of release and settings. A field left as "-"
// is a line that is missing from `scontrol show config`.
func TestSlurmOpenMetrics(t *testing.T) {
	const (
		on      = "metrics/openmetrics"
		null    = "(null)"
		missing = "-"
		ignore  = "ignore_private_data"
		open    = "open"
		clean   = "clean"
		unknown = "not judged"
		na      = "not applicable"
	)
	cases := []struct {
		version, metricsType, private, users, params, comm, want string
	}{
		// Releases without the endpoint.
		{"24.05.3", missing, "none", missing, missing, null, na},
		{"25.05.9", missing, "jobs", missing, missing, null, na},
		// MetricsType missing where the release should print it.
		{"25.11.8", missing, "none", missing, missing, null, unknown},
		{"26.05.4", missing, "none", null, null, null, unknown},
		{"unknown", missing, "none", null, null, null, unknown},
		{missing, missing, "none", null, null, null, unknown},
		// Metrics off.
		{"25.11.8", null, "none", missing, missing, null, clean},
		{"26.05.4", null, "none", null, ignore, null, clean},
		// HTTP off.
		{"26.05.4", on, "none", null, null, "disable_http", clean},
		{"25.11.8", on, "none", missing, missing, "NoAddrCache,DISABLE_HTTP", clean},
		{"26.05.4", on, "none", null, null, "NoAddrCache", open},
		{"26.05.4", on, "none", null, null, missing, open},
		// 25.11: only PrivateData counts.
		{"25.11.8", on, "none", missing, missing, null, open},
		{"25.11.0-0rc1", on, "none", missing, missing, null, open},
		{"25.11.8", on, "jobs,usage,users", missing, missing, null, clean},
		{"25.11.8", on, "events", missing, missing, null, clean},
		{"25.11.8", on, missing, missing, missing, null, unknown},
		{"25.11.8", on, "none", null, null, null, open},
		{"25.11.8", on, "jobs", null, ignore, null, clean},
		// 26.05 and newer.
		{"26.05.4", on, "none", null, null, null, open},
		{"26.05.4", on, "none", null, ignore, null, open},
		{"26.05.4", on, "none", "prometheus", null, null, clean},
		{"26.05.4", on, "none", "prometheus", ignore, null, clean},
		// MetricsAuthUsers="" is set, not unset.
		{"26.05.4", on, "none", "", null, null, clean},
		{"26.05.4", on, "jobs", "", ignore, null, clean},
		{"25.11.8", on, "none", "", missing, null, open},
		{"26.05.4", on, "jobs", null, null, null, clean},
		{"26.05.4", on, "accounts", null, null, null, clean},
		{"26.05.4", on, "accounts,events,jobs,nodes,partitions,reservations,usage,users", null, null, null, clean},
		{"26.05.4", on, "jobs", null, ignore, null, open},
		{"26.11.1", on, "users", null, "foo,IGNORE_PRIVATE_DATA", null, open},
		{"26.05.4", on, "jobs", null, "ignore_private_data_not", null, clean},
		{"26.05.4", on, "jobs", "prometheus", ignore, null, clean},
		{"26.05.4", on, missing, "prometheus", null, null, clean},
		{"26.05.4", on, missing, null, null, null, unknown},
		// Options that an older scontrol does not print.
		{"26.05.4", on, "none", missing, missing, null, unknown},
		{"26.05.4", on, "jobs", missing, missing, null, unknown},
		{"26.05.4", on, "jobs", null, missing, null, unknown},
		{"26.05.4", on, "none", null, missing, null, open},
		// Unreadable release: judged only when the 26.05 lines are there.
		{"unknown", on, "none", null, null, null, open},
		{"unknown", on, "jobs", null, null, null, clean},
		{missing, on, "none", missing, missing, null, unknown},
	}
	rs, err := rules.DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		cfg := "ClusterName = c\n"
		for _, kv := range [][2]string{
			{"SLURM_VERSION", c.version}, {"MetricsType", c.metricsType}, {"PrivateData", c.private},
			{"MetricsAuthUsers", c.users}, {"MetricsParameters", c.params}, {"CommunicationParameters", c.comm},
		} {
			if kv[1] != missing {
				cfg += kv[0] + " = " + kv[1] + "\n"
			}
		}
		res := collect.BuildSlurm(map[string][]byte{"config": []byte(cfg)})
		opts := rules.Options{Platform: rules.PlatformSlurm, NotCollected: res.NotCollected}
		found := false
		for _, f := range rules.EvaluateWith(rs, res.Resources, opts) {
			found = found || f.RuleID == "GPW-114"
		}
		got := clean
		if found {
			got = open
		}
		notes := rules.VersionNotes(rs, res.Resources, opts)
		for _, s := range notes {
			if s.RuleID != "GPW-114" {
				continue
			}
			if found {
				t.Errorf("%q: a finding and a note: %s", cfg, s.Detail)
			}
			switch {
			case s.Reason == rules.SkipSetting && s.Partial:
				got = unknown
			case s.Reason == rules.SkipPlatform && !s.Partial && strings.Contains(s.Detail, "25.11"):
				got = na
			default:
				t.Errorf("%q: unexpected note %+v", cfg, s)
			}
		}
		if got != c.want {
			t.Errorf("%q: got %s, want %s", cfg, got, c.want)
		}
		if rules.Incomplete(notes) != (c.want == unknown) {
			t.Errorf("%q: Incomplete = %v for %s", cfg, rules.Incomplete(notes), c.want)
		}
	}
}
