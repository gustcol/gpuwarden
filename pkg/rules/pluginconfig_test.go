// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// A plugin config that kubeyaml refuses still says under which names the GPUs
// are published, so pods that ask for those stay GPU pods.
func TestRefusedPluginConfigKeepsItsResourceNames(t *testing.T) {
	entry := "{name: nvidia.com/gpu, rename: example.com/slice, replicas: 4}"
	shared := "version: v1\nsharing:\n  timeSlicing:\n    resources: [" + entry + "]\n"
	for name, config := range map[string]string{
		"readable":     shared,
		"late merge":   shared + "x: {a: 1, <<: {a: 2}}\n",
		"in the merge": "version: v1\nsharing:\n  timeSlicing: {resources: [], <<: {resources: [" + entry + "]}}\n",
		"two merges":   "version: v1\nsharing: {<<: {timeSlicing: {resources: [" + entry + "]}}, <<: {mps: {}}}\n",
		"alias as key": "version: v1\nx: &timeSlicing other\nsharing: {timeSlicing: {resources: [" + entry + "]}, *timeSlicing : 1}\n",
		"null key":     shared + "~: 1\n",
		"broken YAML":  shared + "x: [\n",
		"escaped": strings.NewReplacer("rename:", `"ren\x61me":`, "example.com/slice", `"example.com\x2fslice"`,
			"timeSlicing:", `"timeSl\x69cing":`).Replace(shared) + "x: {a: 1, <<: {a: 2}}\n",
	} {
		doc := strings.ReplaceAll(withConfig(config), "limits: {nvidia.com/gpu: 1}", "limits: {example.com/slice: 1}")
		if got := run(t, "GPW-035", doc, rules.Options{}); len(got) != 2 {
			t.Errorf("%s: %d findings, want one for each of the 2 GPU tenants: %+v", name, len(got), got)
		}
	}
}
