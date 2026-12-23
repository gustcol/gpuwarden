// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/advisory"
	"github.com/gustcol/gpuwarden/pkg/model"
)

// SkipSetting marks a rule that ran but could not judge because the collected
// configuration does not hold a value it needs. The entries are Partial: the
// scan is not incomplete for them.
const SkipSetting = "setting-unknown"

// metricsVerdict is what GPW-114 concludes from `scontrol show config`.
type metricsVerdict int

const (
	metricsClosed        metricsVerdict = iota // not served, or a login is asked
	metricsOpen                                // anyone who reaches the port can read
	metricsNotJudged                           // a needed value is not in the output
	metricsNotApplicable                       // the release has no metrics endpoint
)

func init() {
	checks["slurm-open-metrics"] = slurmConfigCheck(checkSlurmOpenMetrics)
	checkNeeds["slurm-open-metrics"] = []string{model.KindSlurmConfig}
}

// slurmOpenMetrics follows slurmctld (src/common/read_config.c and
// src/slurmctld/http.c):
//
//   - No MetricsType: no plugin is loaded and the endpoints return nothing.
//   - CommunicationParameters=disable_http: no HTTP at all.
//   - 25.11: PrivateData with any value refuses every request; otherwise there
//     is no login. MetricsAuthUsers and MetricsParameters do not exist.
//   - 26.05 and newer: MetricsAuthUsers asks for a login. Without it,
//     PrivateData asks for one too, unless MetricsParameters has
//     ignore_private_data.
//
// The second result says why: for an open endpoint what opens it, otherwise
// what could not be judged or why the rule does not apply.
func slurmOpenMetrics(cfg model.Resource) (metricsVerdict, string) {
	spec := model.Map(cfg, "spec")
	has := func(key string) bool { _, ok := spec[key]; return ok }

	release := cfg.Setting("slurm_version")
	major, minor, known := 0, 0, false
	if v, ok := advisory.ParseVersion(release); ok {
		major, minor, known = v.Parts[0], v.Parts[1], true
	}

	if !has("metricstype") {
		if known && (major < 25 || major == 25 && minor < 11) {
			return metricsNotApplicable, fmt.Sprintf("Slurm %s has no metrics endpoint, it was added in 25.11", release)
		}
		return metricsNotJudged, "scontrol show config has no MetricsType"
	}
	if cfg.Setting("metricstype") == "" {
		return metricsClosed, ""
	}
	if strings.Contains(strings.ToLower(cfg.Setting("communicationparameters")), "disable_http") {
		return metricsClosed, ""
	}

	// 25.11 has no MetricsAuthUsers or MetricsParameters.
	old := known && major == 25 && minor == 11
	// An empty value (MetricsAuthUsers="") still turns the login on: only an
	// unset option prints as (null).
	users, printed := spec["metricsauthusers"].(string)
	if !old && printed && strings.TrimSpace(users) != "(null)" {
		return metricsClosed, ""
	}
	if !has("privatedata") {
		return metricsNotJudged, "scontrol show config has no PrivateData"
	}
	private := slurmPrivateDataSet(cfg.Setting("privatedata"))
	if old {
		if private {
			return metricsClosed, ""
		}
		return metricsOpen, "PrivateData is none"
	}
	// From here the answer depends on options of 26.05. An older scontrol
	// does not print them.
	if !has("metricsauthusers") {
		return metricsNotJudged, "scontrol show config has no MetricsAuthUsers, which can restrict the endpoints from 26.05"
	}
	if !private {
		return metricsOpen, "PrivateData is none and MetricsAuthUsers is unset"
	}
	if !has("metricsparameters") {
		return metricsNotJudged, "scontrol show config has no MetricsParameters, which can open the endpoints despite PrivateData"
	}
	// slurmctld compares whole comma separated words, ignoring case.
	for _, p := range strings.Split(cfg.Setting("metricsparameters"), ",") {
		if strings.EqualFold(p, "ignore_private_data") {
			return metricsOpen, "MetricsParameters has ignore_private_data and MetricsAuthUsers is unset"
		}
	}
	return metricsClosed, ""
}

// slurmPrivateDataSet reports whether slurmctld reads any flag from a
// PrivateData value. It looks for these words anywhere in the value.
func slurmPrivateDataSet(v string) bool {
	v = strings.ToLower(v)
	for _, w := range []string{"account", "event", "job", "node", "partition", "reservation", "usage", "user", "all"} {
		if strings.Contains(v, w) {
			return true
		}
	}
	return false
}

// checkSlurmOpenMetrics (GPW-114).
func checkSlurmOpenMetrics(cfg model.Resource, _ []model.Resource) []string {
	v, why := slurmOpenMetrics(cfg)
	if v != metricsOpen {
		return nil
	}
	return []string{fmt.Sprintf(
		"MetricsType is %s, %s, so anyone who can reach the slurmctld port can read the metrics without a login, including job counts per user and account",
		cfg.Setting("metricstype"), why)}
}

// slurmMetricsNotes says when GPW-114 does not apply or could not judge, so
// neither reads as a clean result.
func slurmMetricsNotes(ruleID string, all []model.Resource) []Skip {
	for _, res := range all {
		if res.Kind() != model.KindSlurmConfig {
			continue
		}
		switch v, why := slurmOpenMetrics(res); v {
		case metricsNotApplicable:
			return []Skip{{RuleID: ruleID, Reason: SkipPlatform, Detail: why, Explain: true}}
		case metricsNotJudged:
			return []Skip{{RuleID: ruleID, Reason: SkipSetting, Partial: true, Detail: "Slurm metrics not judged: " + why}}
		}
	}
	return nil
}
