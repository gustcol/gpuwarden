// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// The current-* fixtures are synthetic: they follow the output format of the
// 26.11.1 source and were not captured from a cluster.
func TestSlurmCurrentFixtures(t *testing.T) {
	ids, skips := slurmScan(t, slurmFixtures+"current-good")
	if len(ids) != 0 || len(skips) != 0 {
		t.Errorf("current-good: findings %v, skips %v", ids, skips)
	}
	// Every rule but the version one (26.11.1 has no listed flaw) and GPW-124,
	// which needs namespace/linux where this cluster has no plugin at all.
	var want []string
	for _, id := range slurmRuleIDs {
		if id != "GPW-113" && id != "GPW-124" {
			want = append(want, id)
		}
	}
	ids, _ = slurmScan(t, slurmFixtures+"current-bad")
	if strings.Join(ids, ",") != strings.Join(want, ",") {
		t.Errorf("current-bad: want %v, got %v", want, ids)
	}
	for _, name := range []string{"good", "bad", "current-good", "current-bad"} {
		if _, unjudged, unchecked := slurmVerdict(t, slurmFixtures+name); unjudged+unchecked != "" {
			t.Errorf("%s: unexpected notes: %q, %q", name, unjudged, unchecked)
		}
	}
}

// slurmVerdict returns the finding ids, the ids of the rules with a setting
// they could not judge (the scan is then incomplete) and the ids of the rules
// noted only because the release was not checked (it is not).
func slurmVerdict(t *testing.T, dir string) (findings, unjudged, unchecked string) {
	t.Helper()
	rs, err := rules.DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.SlurmFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	opts := rules.Options{Platform: rules.PlatformSlurm, NotCollected: res.NotCollected}
	ids, gaps, releases := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, f := range rules.EvaluateWith(rs, res.Resources, opts) {
		ids[f.RuleID] = true
	}
	notes := append(rules.VersionNotes(rs, res.Resources, opts), rules.SettingNotes(rs, res.Resources, opts)...)
	for _, s := range notes {
		var m map[string]bool
		switch s.Reason {
		case rules.SkipSetting:
			m = gaps
		case rules.SkipRelease:
			m = releases
		default:
			continue
		}
		if !s.Partial || s.Detail == "" {
			t.Errorf("unexpected note %+v", s)
		}
		m[s.RuleID] = true
	}
	if rules.Incomplete(notes) != (len(gaps) > 0) {
		t.Errorf("Incomplete = %v with unjudged %v", rules.Incomplete(notes), gaps)
	}
	join := func(m map[string]bool) string {
		var out []string
		for id := range m {
			out = append(out, id)
		}
		sort.Strings(out)
		return strings.Join(out, ",")
	}
	return join(ids), join(gaps), join(releases)
}

// without removes every line of the config output that starts with key.
func without(keys ...string) func(string, string) string {
	return func(f, text string) string {
		if f != "scontrol-show-config.txt" {
			return text
		}
		var out []string
		for _, line := range strings.Split(text, "\n") {
			drop := false
			for _, k := range keys {
				name, _, _ := strings.Cut(line, "=")
				name, _, _ = strings.Cut(strings.TrimSpace(name), "[")
				drop = drop || name == k
			}
			if !drop {
				out = append(out, line)
			}
		}
		return strings.Join(out, "\n")
	}
}

func release(v string) func(string, string) string {
	return func(f, text string) string {
		if f == "scontrol-show-config.txt" {
			return strings.Replace(text, "= 26.11.1", "= "+v, 1)
		}
		return text
	}
}

func TestSlurmSettingForms(t *testing.T) {
	const cfg, part = "scontrol-show-config.txt", "scontrol-show-partition.txt"
	ns := func(v string) func(string, string) string { return replaceIn(cfg, "namespace/tmpfs", v) }
	gpu := func(v string) func(string, string) string { return replaceIn(part, "Exclusive=NODE", v) }
	noCgroupFile := func(f, text string) string {
		if f == "cgroup.conf" {
			return ""
		}
		return text
	}
	cases := []struct {
		name           string
		edit           func(string, string) string
		want, unjudged string
	}{
		// Epilog, indexed or plain.
		{"one indexed epilog", without("Epilog[1]"), "", ""},
		{"only the second index", replaceIn(cfg, "Epilog[0]               = /etc/slurm/epilog.d/10-processes\n", ""), "", ""},
		{"no epilog line", without("Epilog"), "GPW-105", ""},
		{"EpilogSlurmctld is not an epilog", allOf(without("Epilog"), replaceIn(cfg, "EpilogSlurmctld         = (null)", "EpilogSlurmctld[0]      = /etc/slurm/ctld.sh")), "GPW-105", ""},
		{"no epilog line on 24.05", allOf(without("Epilog"), release("24.05.8")), "GPW-105", ""},
		{"plain null before 24.05", allOf(without("Epilog"), release("23.11.11"), replaceIn(cfg, "MpiDefault ", "Epilog = (null)\nMpiDefault ")), "GPW-105", ""},
		{"no epilog line before 24.05", allOf(without("Epilog"), release("23.11.11")), "", "GPW-105"},

		// Namespace plugins, new and old names.
		{"namespace linux without namespace.yaml", ns("namespace/linux"), "", "GPW-124"},
		{"short plugin name", ns("linux"), "", "GPW-124"},
		{"legacy value under the new key", ns("job_container/tmpfs"), "", ""},
		{"namespace none", ns("namespace/none"), "GPW-107", ""},
		{"namespace null", ns("(null)"), "GPW-107", ""},
		{"old key", replaceIn(cfg, "NamespaceType           = namespace/tmpfs", "JobContainerType        = job_container/tmpfs"), "", ""},
		{"neither key", without("NamespaceType"), "", "GPW-107"},

		// Partition exclusivity since 26.05.
		{"exclusive user", gpu("Exclusive=USER"), "", ""},
		{"exclusive topo", gpu("Exclusive=TOPO"), "", ""},
		{"not exclusive", gpu("Exclusive=NO"), "GPW-103,GPW-112", ""},
		{"unknown exclusive value", gpu("Exclusive=RACK"), "", "GPW-103,GPW-112"},
		{"no exclusivity field", gpu("Shared=NO"), "", "GPW-103,GPW-112"},

		// Settings that every release prints: a missing line is not "unset".
		{"no ProctrackType", without("ProctrackType"), "", "GPW-101"},
		{"no TaskPlugin", without("TaskPlugin"), "", "GPW-102"},
		{"no AccountingStorageEnforce", without("AccountingStorageEnforce"), "", "GPW-106"},
		{"no PrologFlags", without("PrologFlags"), "", "GPW-108"},
		{"no PrivateData", without("PrivateData"), "", "GPW-109"},

		// SelectTypeParameters is left out when nothing is set.
		{"no SelectTypeParameters", without("SelectTypeParameters"), "GPW-104", ""},

		// cgroup settings: the running config always prints them, the file
		// leaves defaults out.
		{"section without ConstrainDevices", allOf(noCgroupFile, without("ConstrainDevices")), "", "GPW-100"},
		{"section without ConstrainCores", allOf(noCgroupFile, without("ConstrainCores")), "", "GPW-111"},
		{"file without ConstrainDevices", replaceIn("cgroup.conf", "ConstrainDevices=yes", ""), "GPW-100", ""},
	}
	const all = "GPW-100,GPW-101,GPW-102,GPW-103,GPW-104,GPW-105,GPW-106,GPW-107,GPW-108,GPW-109,GPW-110,GPW-111,GPW-112"
	for _, c := range cases {
		unchecked := ""
		if strings.Contains(c.name, "before 24.05") {
			unchecked = all // GPW-114 does not apply to a release this old
		}
		got, unjudged, notes := slurmVerdict(t, copyFixture(t, "current-good", c.edit))
		if got != c.want || unjudged != c.unjudged || notes != unchecked {
			t.Errorf("%s: want %q, unjudged %q, unchecked %q; got %q, %q, %q", c.name, c.want, c.unjudged, unchecked, got, unjudged, notes)
		}
	}
}

// On a release newer than the checked ones, or an unreadable one, a missing
// setting is never a finding. Every settings rule says the release was not
// checked, and only real gaps make the scan incomplete.
func TestSlurmUncheckedRelease(t *testing.T) {
	const all = "GPW-100,GPW-101,GPW-102,GPW-103,GPW-104,GPW-105,GPW-106,GPW-107,GPW-108,GPW-109,GPW-110,GPW-111,GPW-112,GPW-114,GPW-123,GPW-124,GPW-130"
	for _, v := range []string{"27.05.0", "unknown", "(null)"} {
		got, unjudged, unchecked := slurmVerdict(t, copyFixture(t, "current-good", release(v)))
		if got != "" || unjudged != "" || unchecked != all {
			t.Errorf("%s, all lines printed: got %q, %q, %q", v, got, unjudged, unchecked)
		}
		got, unjudged, unchecked = slurmVerdict(t, copyFixture(t, "current-good", allOf(release(v), without("Epilog", "SelectTypeParameters"))))
		if got != "" || unjudged != "GPW-104,GPW-105" || unchecked != all {
			t.Errorf("%s, lines missing: got %q, %q, %q", v, got, unjudged, unchecked)
		}
	}
	// A value that is printed is still judged. The bad cgroup.conf leaves
	// ConstrainDevices out, so GPW-100 is not among them.
	got, unjudged, _ := slurmVerdict(t, copyFixture(t, "current-bad", allOf(release("27.05.0"), without("MetricsType"))))
	if want := "GPW-101,GPW-102,GPW-103,GPW-104,GPW-106,GPW-107,GPW-108,GPW-109,GPW-110,GPW-111,GPW-112,GPW-115,GPW-116,GPW-117,GPW-118,GPW-119,GPW-120,GPW-121,GPW-122,GPW-123,GPW-130"; got != want {
		t.Errorf("27.05 bad: want %q, got %q", want, got)
	}
	if want := "GPW-100,GPW-105,GPW-114"; unjudged != want {
		t.Errorf("27.05 bad: want unjudged %q, got %q", want, unjudged)
	}
	// A default that applies on the checked releases is not assumed later.
	got, unjudged, _ = slurmVerdict(t, copyFixture(t, "current-good", allOf(release("27.05.0"), replaceIn("cgroup.conf", "ConstrainDevices=yes", ""))))
	if got != "" || unjudged != "GPW-100" {
		t.Errorf("27.05 cgroup.conf default: got %q, %q", got, unjudged)
	}

	rs, _ := rules.DefaultSlurm()
	res, err := collect.SlurmFromDir(copyFixture(t, "current-good", release("27.05.0")))
	if err != nil {
		t.Fatal(err)
	}
	notes := rules.SettingNotes(rs, res.Resources, rules.Options{Platform: rules.PlatformSlurm, NotCollected: res.NotCollected})
	if len(notes) == 0 || !strings.Contains(notes[0].Detail, "27.05.0") || !strings.Contains(notes[0].Detail, "24.05 to 26.11") {
		t.Errorf("message should name the release and the checked range: %+v", notes)
	}
}

// The messages name the key and value the current releases print.
func TestSlurmMessagesNameTheCurrentKeys(t *testing.T) {
	rs, err := rules.DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.SlurmFromDir(slurmFixtures + "current-bad")
	if err != nil {
		t.Fatal(err)
	}
	msgs := map[string]string{}
	for _, f := range rules.EvaluateWith(rs, res.Resources, rules.Options{Platform: rules.PlatformSlurm}) {
		msgs[f.RuleID] += f.Message
	}
	for id, want := range map[string]string{"GPW-103": "Exclusive is NO", "GPW-107": "NamespaceType is unset"} {
		if !strings.Contains(msgs[id], want) {
			t.Errorf("%s: want %q in %q", id, want, msgs[id])
		}
	}
}

// The fixture that holds a finding of both rules.
func TestSlurmIsolationFixture(t *testing.T) {
	ids, _ := slurmScan(t, slurmFixtures+"isolation")
	for _, want := range []string{"GPW-123", "GPW-124"} {
		if !slices.Contains(ids, want) {
			t.Errorf("want %s, got %v", want, ids)
		}
	}
}
