// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	_ "embed"
	"fmt"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// PlatformNVLink is the platform of a scan made with --nvlink-dir.
const PlatformNVLink = "nvlink"

// nvlinkDefault is the ID of the default partition.
const nvlinkDefault = 32766

//go:embed nvlink.yaml
var nvlinkCatalogue []byte

// DefaultNVLink returns the rules for saved NVLink partitions.
func DefaultNVLink() ([]Rule, error) { return Load(nvlinkCatalogue) }

func init() {
	for check, run := range map[string]func(*scanInput) []hit{
		"nvlink-shared":  checkNVLinkShared,
		"nvlink-default": checkNVLinkDefault,
	} {
		scanChecks[check] = scanCheck{run: run}
		checkNeeds[check] = []string{model.KindNVLinkData}
		checkPartial[check] = []string{model.KindNVLinkGaps}
	}
}

// nvlinkHolders says which tenants have GPUs in a partition and where, and
// names them and their GPUs in a key, so that a tenant or GPU added later
// gives a new finding that an accepted one does not cover. A GPU that moves to
// another slot keeps its UUID and so its key.
func nvlinkHolders(r model.Resource) (tenants int, shown, key string) {
	members, _ := model.Map(r, "spec")["members"].([]model.NVLinkMember)
	places := map[string][]string{}
	ids := map[string][]string{}
	labels := map[string]string{}
	for _, m := range members {
		id := m.Location
		if m.UUID != 0 {
			id = fmt.Sprint(m.UUID)
		}
		places[m.Tenant] = append(places[m.Tenant], m.Location)
		ids[m.Tenant] = append(ids[m.Tenant], id)
		labels[m.Tenant] = m.Label
	}
	names := make([]string, 0, len(places))
	for name := range places {
		names = append(names, name)
	}
	slices.Sort(names)
	var say, keys []string
	for _, name := range names {
		at := places[name]
		slices.Sort(at)
		where := strings.Join(at, ", ")
		if len(at) > 4 {
			where = fmt.Sprintf("%s and %d more", strings.Join(at[:4], ", "), len(at)-4)
		}
		say = append(say, fmt.Sprintf("%s (GPU %s)", labels[name], where))
		slices.Sort(ids[name])
		keys = append(keys, fmt.Sprintf("%q %s", name, strings.Join(slices.Compact(ids[name]), ",")))
	}
	if len(say) > 8 {
		say = append(say[:8], fmt.Sprintf("%d more", len(say)-8))
	}
	return len(names), strings.Join(say, "; "), strings.Join(keys, "; ")
}

func nvlinkName(r model.Resource) string {
	if label := model.Str(r, "spec", "label"); label != "" {
		return r.Name() + " (" + label + ")"
	}
	return r.Name()
}

// checkNVLinkShared (GPW-088): the GPUs of one partition share one NVLink
// isolation domain.
func checkNVLinkShared(c *scanInput) []hit {
	var out []hit
	for _, r := range c.all {
		if r.Kind() != model.KindNVLinkPartition {
			continue
		}
		if n, shown, key := nvlinkHolders(r); n > 1 {
			out = append(out, hit{res: r, key: "shared " + key, message: fmt.Sprintf(
				"NVLink partition %s holds GPUs of %d tenants: %s, so NVLink does not keep them apart", nvlinkName(r), n, shown)})
		}
	}
	return out
}

// checkNVLinkDefault (GPW-089): the default partition takes in GPUs as the
// control plane finds them.
func checkNVLinkDefault(c *scanInput) []hit {
	var out []hit
	for _, r := range c.all {
		if r.Kind() != model.KindNVLinkPartition || specInt(r, "id") != nvlinkDefault {
			continue
		}
		if n, shown, key := nvlinkHolders(r); n > 0 {
			out = append(out, hit{res: r, key: "default " + key, message: fmt.Sprintf(
				"tenant GPUs are in the NVLink default partition %s: %s. It is made to hold every GPU and can take in GPUs found later, another tenant's included", nvlinkName(r), shown)})
		}
	}
	return out
}
