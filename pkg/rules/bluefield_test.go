// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

const (
	privPrivileged = "Host configurations\n-------------------\nhost index                    : 0\nlevel                         : PRIVILEGED\n\nPort functions status:\n-----------------------\ndisable_rshim                 : FALSE\ndisable_tracer                : FALSE\ndisable_port_owner            : FALSE\ndisable_counter_rd            : FALSE\n\n"
	privRestricted = "Host configurations\n-------------------\nhost index                    : 0\nlevel                         : RESTRICTED\n\nPort functions status:\n-----------------------\ndisable_rshim                 : TRUE\ndisable_tracer                : TRUE\ndisable_port_owner            : TRUE\ndisable_counter_rd            : TRUE\n\n"
	cfgHeader      = "\nDevice #1:\n----------\n\nDevice type:        BlueField3\nConfigurations:                              Default             Current             Next Boot\n"
	cfgOwners      = "        INTERNAL_CPU_PAGE_SUPPLIER          ECPF(0)             ECPF(0)             ECPF(0)\n" +
		"        INTERNAL_CPU_ESWITCH_MANAGER        ECPF(0)             ECPF(0)             ECPF(0)\n" +
		"        INTERNAL_CPU_IB_VPORT0              ECPF(0)             ECPF(0)             ECPF(0)\n"
	cfgDPU = cfgHeader + cfgOwners + "*       INTERNAL_CPU_OFFLOAD_ENGINE         ENABLED(0)          ENABLED(0)          ENABLED(0)\n"
	cfgNIC = cfgHeader + cfgOwners + "        INTERNAL_CPU_OFFLOAD_ENGINE         ENABLED(0)          DISABLED(1)         DISABLED(1)\n"
)

// scanBlueField scans one card and returns "rule key" for each finding, and
// whether the scan is incomplete.
func scanBlueField(t *testing.T, files map[string]string) (got []string, incomplete bool) {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := collect.BlueFieldFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rules.DefaultBlueField()
	if err != nil {
		t.Fatal(err)
	}
	run, err := rules.Run(context.Background(), rs, res.Resources, rules.Options{Platform: rules.PlatformBlueField,
		NotCollected: res.NotCollected, PartlyRead: res.PartlyRead, Details: res.Details})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range run.Findings {
		got = append(got, f.RuleID)
	}
	slices.Sort(got)
	return got, rules.Incomplete(run.Skips)
}

func TestBlueFieldCard(t *testing.T) {
	multi := strings.NewReplacer(": 0\n", ": 0            1\n", ": RESTRICTED", ": RESTRICTED   PRIVILEGED", ": TRUE", ": TRUE         FALSE").Replace(privRestricted)
	separated := cfgDPU + "        INTERNAL_CPU_MODEL                  EMBEDDED_CPU(1)     SEPARATED_HOST(0)   SEPARATED_HOST(0)\n"
	nextOnly := "Configurations:                              Next Boot\n        INTERNAL_CPU_OFFLOAD_ENGINE         ENABLED(0)\n"
	pending := cfgHeader + cfgOwners + "*       INTERNAL_CPU_OFFLOAD_ENGINE         ENABLED(0)          DISABLED(1)         ENABLED(0)\n"
	for _, c := range []struct {
		name, priv, cfg string
		want            string
		incomplete      bool
	}{
		{"restricted", privRestricted, cfgDPU, "", false},
		{"read only mark", privRestricted, strings.Replace(cfgDPU, "*       ", "RO      ", 1), "", false},
		{"privileged", privPrivileged, cfgDPU, "GPW-085", false},
		{"one of two hosts", multi, cfgDPU, "GPW-085", false},
		{"nic mode", privPrivileged, cfgNIC, "GPW-086", false},
		{"nic now, dpu next", privPrivileged, pending, "GPW-085 GPW-086", false},
		{"restricted, nic now", privRestricted, pending, "GPW-086", false},
		{"rshim left", strings.Replace(privRestricted, "rshim                 : TRUE", "rshim                 : FALSE", 1), cfgDPU, "GPW-087", false},
		{"separated host", privRestricted, separated, "GPW-085", false},
		{"no privhost", "", cfgDPU, "", true},
		{"no mlxconfig", privRestricted, "", "", true},
		{"privileged without mlxconfig", privPrivileged, "", "GPW-085", true},
		{"nic without privhost", "", cfgNIC, "GPW-086", true},
		{"next boot only", privRestricted, nextOnly, "", true},
		{"no mode setting", privRestricted, cfgHeader, "", true},
		{"second device without mode", privRestricted, cfgDPU + strings.Replace(cfgHeader, "#1", "#2", 1), "", true},
		{"unknown level", strings.Replace(privRestricted, "RESTRICTED", "UNKNOWN", 1), cfgDPU, "", true},
		{"unknown mode value", privRestricted, strings.ReplaceAll(cfgDPU, "ENABLED(0)", "N/A"), "", true},
		{"tool error", "-E- Failed to open the device\n", cfgDPU, "", true},
		{"tool error after output", privRestricted + "-E- failed\n", cfgDPU, "", true},
		{"cut before rshim", privRestricted[:strings.Index(privRestricted, "disable_rshim")], cfgDPU, "", true},
		{"cut in a line", privRestricted[:len(privRestricted)-10], cfgDPU, "", true},
		{"error added to a finding", privPrivileged + "-E- x\n", cfgDPU, "GPW-085", true},
		{"restricted added to privileged", privPrivileged + privRestricted, cfgDPU, "GPW-085", false},
		{"dpu added to nic", privRestricted, cfgNIC + cfgDPU, "GPW-086", true},
		{"empty", "\n", "\n", "", true},
		{"host owns the switch", privRestricted, strings.ReplaceAll(cfgDPU, "ECPF(0)", "EXT_HOST_PF(1)"), "GPW-085", false},
		{"host owns it from the next boot", privRestricted, strings.Replace(cfgDPU, "ECPF(0)             ECPF(0)             ECPF(0)", "ECPF(0)             ECPF(0)             EXT_HOST_PF(1)", 1), "GPW-085", false},
		{"owner not shown", privRestricted, cfgHeader + cfgDPU[len(cfgHeader+cfgOwners):], "", true},
		{"query without --full", strings.Replace(privRestricted, "host index                    : 0\n", "", 1), cfgDPU, "", true},
		{"hosts without a level", strings.Replace(privRestricted, ": 0\n", ": 0  1  2  3\n", 1), cfgDPU, "", true},
		{"two devices", privRestricted, cfgDPU + strings.Replace(cfgDPU, "#1", "#2", 1), "", true},
		{"not a BlueField", privRestricted, strings.Replace(cfgDPU, "BlueField3", "ConnectX7", 1), "", true},
		{"cut after disable_rshim", privRestricted[:strings.Index(privRestricted, "disable_tracer")], cfgDPU, "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{}
			if c.priv != "" {
				files["mlxprivhost-a.txt"] = c.priv
			}
			if c.cfg != "" {
				files["mlxconfig-a.txt"] = c.cfg
			}
			got, incomplete := scanBlueField(t, files)
			if strings.Join(got, " ") != c.want || incomplete != c.incomplete {
				t.Errorf("findings %q incomplete %v, want %q %v", got, incomplete, c.want, c.incomplete)
			}
		})
	}
}

func TestBlueFieldFolder(t *testing.T) {
	if got, incomplete := scanBlueField(t, nil); len(got) != 0 || !incomplete {
		t.Errorf("empty folder: %q %v", got, incomplete)
	}
	if _, incomplete := scanBlueField(t, map[string]string{"mlxprivhost-a.txt": privRestricted, "mlxconfig-a.txt": cfgDPU, "mlxprivhost-b.log": privPrivileged}); !incomplete {
		t.Error("a file with another name was passed over")
	}
}

func TestBlueFieldFixtures(t *testing.T) {
	for name, want := range map[string]string{"good": "", "bad": "GPW-085 GPW-086 GPW-087"} {
		res, err := collect.BlueFieldFromDir(filepath.Join("../../test/fixtures/bluefield", name))
		if err != nil {
			t.Fatal(err)
		}
		if len(res.PartlyRead)+len(res.NotCollected) > 0 {
			t.Errorf("%s: %v", name, res.Details)
		}
		rs, _ := rules.DefaultBlueField()
		run, err := rules.Run(context.Background(), rs, res.Resources, rules.Options{Platform: rules.PlatformBlueField})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range run.Findings {
			got = append(got, f.RuleID)
		}
		slices.Sort(got)
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

// A new restriction keeps only the flags it is given.
func TestBlueFieldRemediationGivesAllFlags(t *testing.T) {
	rs, err := rules.DefaultBlueField()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.ID == "GPW-086" {
			continue
		}
		for _, flag := range []string{"--disable_rshim", "--disable_tracer", "--disable_counter_rd", "--disable_port_owner"} {
			if !strings.Contains(r.Remediation, flag) {
				t.Errorf("%s: no %s", r.ID, flag)
			}
		}
	}
}
