// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// scanUFM evaluates a copy of a saved fixture after replacing old with new in
// one file (file "" changes nothing).
func scanUFM(t *testing.T, variant, file, old, new string) ([]rules.Finding, []rules.Skip) {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join("../../test/fixtures/ufm", variant)
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if e.Name() == file {
			if !strings.Contains(string(data), old) {
				t.Fatalf("%s does not hold %q", file, old)
			}
			data = []byte(strings.Replace(string(data), old, new, 1))
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := collect.UFMFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rules.DefaultUFM()
	if err != nil {
		t.Fatal(err)
	}
	opts := rules.Options{Platform: rules.PlatformFabric, NotCollected: res.NotCollected, PartlyRead: res.PartlyRead, Details: res.Details}
	return rules.EvaluateWith(rs, res.Resources, opts), rules.Skips(rs, opts)
}

func has(fs []rules.Finding, id, severity, text string) bool {
	for _, f := range fs {
		if f.RuleID == id && f.Severity == severity && strings.Contains(f.Message, text) {
			return true
		}
	}
	return false
}

func TestUFMBadFixture(t *testing.T) {
	fs, _ := scanUFM(t, "bad", "", "", "")
	for _, w := range []struct{ id, sev, text string }{
		{"GPW-201", "high", "of tenant team-a as a full member of the default partition"},
		{"GPW-201", "high", "tenants team-a, team-b"},
		{"GPW-202", "high", "m_key is zero"},
		{"GPW-202", "medium", "sm_key is default"},
		{"GPW-202", "medium", "sa_key is default"},
	} {
		if !has(fs, w.id, w.sev, w.text) {
			t.Errorf("no %s %s finding with %q in %+v", w.id, w.sev, w.text, fs)
		}
	}
	if len(fs) != 5 {
		t.Errorf("%d findings: %+v", len(fs), fs)
	}
}

func TestUFMGoodFixture(t *testing.T) {
	fs, skips := scanUFM(t, "good", "", "", "")
	if len(fs) != 0 || len(skips) != 0 {
		t.Errorf("findings %+v, skips %+v", fs, skips)
	}
}

func TestUFMVariants(t *testing.T) {
	for name, c := range map[string]struct {
		file, old, new string
		sev, text      string // "" means no finding
	}{
		"full and limited tenants": {"ufm-pkeys.json", "\"0x2\": {\n    \"guids\": [", "\"0x2\": {\n    \"guids\": [{\"guid\": \"0002c903000a0001\", \"membership\": \"limited\"},", "high", "tenants team-a, team-b"},
		"level 0":                  {"ufm-smconf.json", `"m_key_protection_level": 2`, `"m_key_protection_level": 0`, "high", "m_key_protection_level is 0"},
		"level 1":                  {"ufm-smconf.json", `"m_key_protection_level": 2`, `"m_key_protection_level": 1`, "low", "m_key_protection_level is 1"},
		"per port overrides 0":     {"ufm-smconf.json", "\"m_key_protection_level\": 2,\n  \"m_key_per_port\": false", "\"m_key_protection_level\": 0,\n  \"m_key_per_port\": true", "", ""},
		"enforcement off":          {"ufm-smconf.json", `"no_partition_enforcement": false`, `"no_partition_enforcement": true`, "medium", "partition enforcement is off"},
		"one direction":            {"ufm-smconf.json", `"part_enforce": "both"`, `"part_enforce": "in"`, "low", "one direction"},
		"sm_key zero":              {"ufm-smconf.json", `"sm_key": "set"`, `"sm_key": "zero"`, "medium", "sm_key is zero"},
	} {
		t.Run(name, func(t *testing.T) {
			fs, _ := scanUFM(t, "good", c.file, c.old, c.new)
			if c.sev == "" {
				if len(fs) != 0 {
					t.Errorf("findings %+v", fs)
				}
				return
			}
			if len(fs) != 1 || fs[0].Severity != c.sev || !strings.Contains(fs[0].Message, c.text) {
				t.Errorf("findings %+v", fs)
			}
		})
	}
}

// Without the tenant file nothing about membership can be judged, and the scan
// says so.
func TestUFMWithoutTenants(t *testing.T) {
	dir := t.TempDir()
	res, err := collect.UFMFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	rs, _ := rules.DefaultUFM()
	skips := rules.Skips(rs, rules.Options{Platform: rules.PlatformFabric, NotCollected: res.NotCollected, Details: res.Details})
	if len(skips) != 2 || !rules.Incomplete(skips) {
		t.Errorf("skips %+v", skips)
	}
}

func TestUFMRulesStayOnTheFabric(t *testing.T) {
	rs, err := rules.DefaultUFM()
	if err != nil {
		t.Fatal(err)
	}
	base, _ := rules.Default()
	for _, r := range rs {
		if r.AppliesTo(rules.PlatformKubernetes) || r.AppliesTo(rules.PlatformSlurm) {
			t.Errorf("%s runs outside the fabric", r.ID)
		}
	}
	for _, r := range base {
		if r.AppliesTo(rules.PlatformFabric) {
			t.Errorf("%s runs on the fabric", r.ID)
		}
	}
}

// Two tenants whose names print the same are still two tenants, and the message
// tells them apart.
func TestUFMTenantNamesThatPrintAlike(t *testing.T) {
	long := strings.Repeat("n", 90)
	for name, pair := range map[string][2]string{
		"cut at 80 bytes": {long + "-blue", long + "-green"},
		"quoted form":     {`"a\u0001"`, `'"a\x01"'`},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			src := "../../test/fixtures/ufm/bad"
			entries, err := os.ReadDir(src)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				data, err := os.ReadFile(filepath.Join(src, e.Name()))
				if err != nil {
					t.Fatal(err)
				}
				if e.Name() == "tenants.yaml" {
					data = []byte(strings.NewReplacer("team-a:", pair[0]+":", "team-b:", pair[1]+":").Replace(string(data)))
				}
				if err := os.WriteFile(filepath.Join(dir, e.Name()), data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			res, err := collect.UFMFromDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			rs, _ := rules.DefaultUFM()
			fs := rules.EvaluateWith(rs, res.Resources, rules.Options{Platform: rules.PlatformFabric})
			var shared string
			for _, f := range fs {
				if f.RuleID == "GPW-201" && strings.Contains(f.Message, "in partition 0x0001") {
					shared = f.Message
				}
			}
			if shared == "" {
				t.Fatalf("sharing between the two tenants was not reported: %+v", fs)
			}
			list := shared[strings.Index(shared, "tenants ")+len("tenants ") : strings.Index(shared, " in partition")]
			a, b, ok := strings.Cut(list, ", ")
			if !ok || a == b {
				t.Errorf("the message does not tell them apart: %s", shared)
			}
		})
	}
}

// A port is judged by its saved table when there is one, and by what UFM lists
// otherwise, as in the OpenSM scan. A table saved before UFM's partitions
// changed must not add up with the listing into sharing that never existed.
// A UFM collection has no tables today, so the resources are built here.
func TestUFMStaleTablesAreNotSharing(t *testing.T) {
	const a, b = "0x0000000000000010", "0x0000000000000020"
	rs, err := rules.DefaultUFM()
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		listed         []string // full members of partition 5 in UFM
		tableA, tableB []any    // nil: no table
		want           string   // in the message; "" means no finding
	}{
		"stale table":        {[]string{b}, []any{0x7fff, 0x8005}, []any{0x7fff}, ""},
		"sharing in UFM":     {[]string{a, b}, []any{0x7fff}, []any{0x7fff}, "UFM lists ports of tenants a, b"},
		"sharing in tables":  {[]string{b}, []any{0x7fff, 0x8005}, []any{0x7fff, 0x8005}, "saved P_Key tables"},
		"table and listing":  {[]string{b}, []any{0x7fff, 0x8005}, nil, "saved P_Key tables"},
		"no tables, one":     {[]string{b}, nil, nil, ""},
		"no tables, sharing": {[]string{a, b}, nil, nil, "UFM lists ports of tenants a, b"},
	} {
		t.Run(name, func(t *testing.T) {
			members := map[string]any{}
			for _, g := range c.listed {
				members[g] = "full"
			}
			res := []model.Resource{model.NewFabric(model.KindFabricPartition, "0x0005", map[string]any{"pkey": 5, "ports": members})}
			for _, p := range []struct {
				tenant, guid string
				table        []any
			}{{"a", a, c.tableA}, {"b", b, c.tableB}} {
				spec := map[string]any{"tenant": p.tenant, "label": p.tenant, "guid": p.guid}
				if p.table != nil {
					spec["pkeys"] = p.table
				}
				res = append(res, model.NewFabric(model.KindFabricPort, p.guid, spec))
			}
			fs := rules.EvaluateWith(rs, res, rules.Options{Platform: rules.PlatformFabric})
			if c.want == "" {
				if len(fs) != 0 {
					t.Errorf("findings %+v", fs)
				}
				return
			}
			if len(fs) != 1 || fs[0].Severity != "high" || !strings.Contains(fs[0].Message, c.want) {
				t.Errorf("findings %+v", fs)
			}
		})
	}
}

// When UFM gave only part of an answer, the rule runs on it and the skip says
// that only part was read.
func TestUFMPartialAnswers(t *testing.T) {
	for name, c := range map[string]struct{ variant, file, old, new, id, text string }{
		"paging stopped":   {"bad", "ufm-collection.json", `"ports": "ok"`, `"ports": "paging stopped at page 2 of 3"`, "GPW-201", "read only part of InfiniBandPartitionData (ports: paging stopped"},
		"request refused":  {"bad", "ufm-collection.json", `"pkeys": "ok"`, `"pkeys": "HTTP 403"`, "GPW-201", "read only part of InfiniBandPartitionData (pkeys: HTTP 403"},
		"setting left out": {"bad", "", "", "", "GPW-202", "read only part of OpenSMConfig ("},
	} {
		t.Run(name, func(t *testing.T) {
			fs, skips := scanUFM(t, c.variant, c.file, c.old, c.new)
			if !rules.Incomplete(skips) {
				t.Errorf("not incomplete: %+v", skips)
			}
			found := false
			for _, s := range skips {
				found = found || s.RuleID == c.id && s.Partial && strings.Contains(s.Detail, c.text)
			}
			if !found {
				t.Errorf("skips %+v", skips)
			}
			if !slices.ContainsFunc(fs, func(f rules.Finding) bool { return f.RuleID == c.id }) {
				t.Errorf("what was read is not judged: %+v", fs)
			}
		})
	}
}
