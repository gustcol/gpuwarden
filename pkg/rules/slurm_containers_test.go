// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

var containerRuleIDs = []string{"GPW-115", "GPW-116", "GPW-117", "GPW-118", "GPW-119"}

// containerScan scans a directory that holds only the given container files
// and returns the findings and the skips of the container rules.
func containerScan(t *testing.T, files map[string]string) (ids []string, skips map[string]rules.Skip, messages string) {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return containerScanDir(t, dir)
}

func containerScanDir(t *testing.T, dir string) (ids []string, skips map[string]rules.Skip, messages string) {
	t.Helper()
	rs, err := rules.DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.SlurmFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	run, err := rules.Run(context.Background(), rs, res.Resources,
		rules.Options{Platform: rules.PlatformSlurm, NotCollected: res.NotCollected})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range run.Findings {
		if slices.Contains(containerRuleIDs, f.RuleID) {
			ids = append(ids, f.RuleID)
			messages += f.Message + "\n"
		}
	}
	sort.Strings(ids)
	skips = map[string]rules.Skip{}
	for _, s := range run.Skips {
		if slices.Contains(containerRuleIDs, s.RuleID) {
			skips[s.RuleID] = s
		}
	}
	return ids, skips, messages
}

const (
	// The comments of the packaged files show the release.
	header         = "# ALLOW SETUID-MOUNT ${TYPE}: [see specific types below]\n# DEFAULT: iflimited\n"
	stockApptainer = header + "allow setuid = yes\nmax loop devices = 256\n# allow setuid-mount extfs = no\n"
	hardened       = stockApptainer + "allow setuid-mount encrypted = no\n"
	header12       = "# ALLOW SETUID-MOUNT ${TYPE}: [BOOL]\n# DEFAULT: yes, except no for extfs\n"
	kernelHeader   = "# ALLOW KERNEL SQUASHFS: [BOOL]\n"
	stockSing      = "allow setuid = yes\nmax loop devices = 256\nallow kernel squashfs = yes\nallow kernel extfs = yes\n"
	pyxisLine      = "required /usr/local/lib/slurm/spank_pyxis.so"
)

func TestContainerSettings(t *testing.T) {
	cases := []struct {
		name, file, text string
		want             string // finding ids joined
	}{
		// The packaged file still lets the kernel mount an encrypted SIF.
		{"apptainer defaults", "apptainer.conf", stockApptainer, "GPW-116"},
		{"encrypted mounts off", "apptainer.conf", hardened, ""},
		{"encrypted containers off", "apptainer.conf", stockApptainer + "allow container encrypted = no\n", ""},
		{"encrypted SIF with squashfs off", "apptainer.conf", header + "allow setuid-mount squashfs = no\n", "GPW-116"},
		{"extfs", "apptainer.conf", hardened + "allow setuid-mount extfs = yes\n", "GPW-115"},
		{"extfs without setuid", "apptainer.conf", "allow setuid = no\nallow setuid-mount extfs = yes\nallow setuid-mount squashfs = yes\n", ""},
		{"the first value wins", "apptainer.conf", hardened + "allow setuid-mount extfs = no\nallow setuid-mount extfs = yes\n", ""},
		{"commented out", "apptainer.conf", hardened + "  # allow setuid-mount extfs = yes\n", ""},
		{"squashfs yes", "apptainer.conf", "allow setuid-mount encrypted = no\r\nallow setuid-mount squashfs = yes\r\n", "GPW-116"},
		{"squashfs yes with owners limited", "apptainer.conf", "allow setuid-mount squashfs = yes\nlimit container owners = root\n", ""},
		{"iflimited with a listed path", "apptainer.conf", hardened + "limit container paths = /opt/images\n", ""},
		{"iflimited with /tmp", "apptainer.conf", hardened + "limit container paths = /opt/images, /tmp/\n", "GPW-116"},
		{"iflimited with /home", "apptainer.conf", hardened + "limit container paths = /home\n", "GPW-116"},
		{"extfs with owners limited", "apptainer.conf", hardened + "allow setuid-mount extfs = yes\nlimit container owners = root\n", ""},
		{"extfs with the root group only", "apptainer.conf", hardened + "allow setuid-mount extfs = yes\nlimit container groups = root\n", ""},
		{"extfs with a group of users", "apptainer.conf", hardened + "allow setuid-mount extfs = yes\nlimit container groups = users\n", "GPW-115"},
		{"extfs with a shared path under /opt", "apptainer.conf", hardened + "allow setuid-mount extfs = yes\nlimit container paths = /opt/shared\n", "GPW-115"},
		{"no with /tmp", "apptainer.conf", hardened + "allow setuid-mount squashfs = no\nlimit container paths = /tmp\n", ""},
		{"1.1.8 to 1.2 default squashfs", "apptainer.conf", header12 + "allow setuid-mount encrypted = no\n", "GPW-116"},
		{"singularity defaults", "singularity.conf", stockSing, "GPW-115,GPW-116"},
		{"singularity unset is yes", "singularity.conf", "allow setuid = yes\nmax loop devices = 256\n", "GPW-115,GPW-116"},
		{"singularity off", "singularity.conf", kernelHeader + "allow kernel squashfs = no\nallow kernel extfs = no\n", ""},
		{"singularity without setuid", "singularity.conf", "allow setuid = no\n", ""},
		{"singularity with owners limited", "singularity.conf", "max loop devices = 256\nlimit container owners = root\n", ""},

		{"enroot stock", "enroot.conf", "#ENROOT_DATA_PATH ${XDG_DATA_HOME}/enroot\n", ""},
		{"data shared", "enroot.conf", "ENROOT_DATA_PATH /raid/data\n", "GPW-117"},
		{"data shared, equals and tabs", "enroot.conf", "  ENROOT_DATA_PATH\t=\t/raid/data # mine $(id -u)\n", "GPW-117"},
		{"single quotes keep the variable literal", "enroot.conf", "ENROOT_DATA_PATH '/raid/$(id -u)'\n", "GPW-117"},
		{"double quotes expand", "enroot.conf", "ENROOT_DATA_PATH \"/raid/$(id -u)\"\n", ""},
		{"user variable", "enroot.conf", "ENROOT_DATA_PATH /raid/${USER}\nENROOT_CACHE_PATH /raid/c/`id -un`\nENROOT_CONFIG_PATH ~/.enroot\n", ""},
		{"group cache", "enroot.conf", "ENROOT_CACHE_PATH /raid/c/group-$(id -g)\n", ""},
		{"cache and config shared", "enroot.conf", "ENROOT_CACHE_PATH /raid/c\nENROOT_CONFIG_PATH /dev/shm/enroot\n", "GPW-118,GPW-118"},
		{"root owned config", "enroot.conf", "ENROOT_CONFIG_PATH /etc/enroot\n", ""},
		{"config under /usr", "enroot.conf", "ENROOT_CONFIG_PATH /usr/share/enroot\n", ""},
		{"escaped variable is literal", "enroot.conf", "ENROOT_DATA_PATH /raid/\\$USER\n", "GPW-117"},
		{"a last line without a newline is not read", "enroot.conf", "ENROOT_DATA_PATH /raid/shared", ""},
		{"runtime and temp are not judged", "enroot.conf", "ENROOT_RUNTIME_PATH /run/enroot\nENROOT_TEMP_PATH /tmp\n", ""},
		{"empty value is the default", "enroot.conf", "ENROOT_DATA_PATH \"\"\n", ""},

		{"pyxis default", "plugstack.conf", pyxisLine + "\n", ""},
		{"pyxis under tmp", "plugstack.conf", "optional spank_pyxis.so runtime_path=/dev/shm/pyxis\n", "GPW-119"},
		{"pyxis in tmp itself", "plugstack.conf", pyxisLine + " runtime_path=/tmp\n", "GPW-119"},
		{"commented pyxis line", "plugstack.conf", "# " + pyxisLine + " runtime_path=/tmp/p\n", ""},
		{"another plugin", "plugstack.conf", "required /usr/lib/other.so runtime_path=/tmp/p\n", ""},
	}
	for _, c := range cases {
		files := map[string]string{c.file: c.text}
		if strings.HasPrefix(c.file, "plugstack") {
			files["enroot.conf"] = "#ENROOT_DATA_PATH x\n"
		}
		ids, _, _ := containerScan(t, files)
		slices.Sort(ids)
		if got := strings.Join(ids, ","); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// The first value of an Enroot setting wins, across the drop-ins too.
func TestEnrootDropIns(t *testing.T) {
	ids, _, msg := containerScan(t, map[string]string{
		"enroot.conf":              "#stock\n",
		"enroot.conf.d/10-a.conf":  "ENROOT_DATA_PATH /raid/shared\n",
		"enroot.conf.d/20-b.conf":  "ENROOT_DATA_PATH /raid/$(id -u)\n",
		"enroot.conf.d/README":     "ENROOT_CACHE_PATH /ignored\n",
		"enroot.conf.d/.hide.conf": "ENROOT_CACHE_PATH /ignored\n",
	})
	if strings.Join(ids, ",") != "GPW-117" || !strings.Contains(msg, "enroot.conf.d/10-a.conf") {
		t.Errorf("ids %v, message %q", ids, msg)
	}
}

func TestContainerGaps(t *testing.T) {
	long := strings.Repeat("#", 5<<20)
	cases := []struct {
		name  string
		files map[string]string
		rule  string
		want  string // text in the detail
	}{
		{"pyxis without enroot.conf", map[string]string{"plugstack.conf": pyxisLine}, "GPW-117", "although Enroot is in use"},
		{"drop-ins without enroot.conf", map[string]string{"enroot.conf.d/a.conf": "ENROOT_DATA_PATH /x"}, "GPW-118", "although Enroot is in use"},
		{"empty enroot.conf", map[string]string{"enroot.conf": ""}, "GPW-117", "does not look like"},
		{"error text", map[string]string{"apptainer.conf": "cat: permission denied\n"}, "GPW-115", "does not look like"},
		{"refused value", map[string]string{"apptainer.conf": "allow setuid-mount extfs = yes # why\n"}, "GPW-115", "refuses"},
		{"too large", map[string]string{"enroot.conf": long}, "GPW-117", "larger than"},
		{"no release, extfs unset", map[string]string{"apptainer.conf": "allow setuid = yes\nallow setuid-mount squashfs = no\nallow container encrypted = no\n"}, "GPW-115", "1.1.7"},
		{"no release, encrypted no", map[string]string{"apptainer.conf": "max loop devices = 256\nallow setuid-mount encrypted = no\nallow setuid-mount squashfs = no\n"}, "GPW-116", "1.1.7"},
		{"old singularity, extfs no", map[string]string{"singularity.conf": "allow kernel extfs = no\nallow kernel squashfs = no\n"}, "GPW-115", "3.11.2"},
		{"apptainer drop-ins", map[string]string{"apptainer.conf": hardened, "conf.d/x.conf": "allow setuid-mount extfs = yes\n"}, "GPW-115", "1.7"},
		{"drop-ins without plugstack.conf", map[string]string{"enroot.conf": "#\n", "plugstack.conf.d/pyxis.conf": pyxisLine + "\n"}, "GPW-119", "is not in the input"},
		{"per user under tmp", map[string]string{"enroot.conf": "ENROOT_DATA_PATH /tmp/enroot-data/user-$(id -u)\n"}, "GPW-117", "can create it first"},
		{"per group cache under tmp", map[string]string{"enroot.conf": "ENROOT_CACHE_PATH /tmp/c/group-$(id -g)\n"}, "GPW-118", "can create it first"},
		{"quoted tilde", map[string]string{"enroot.conf": "ENROOT_DATA_PATH \"~/enroot\"\n"}, "GPW-117", "not known"},
		{"another include beside drop-ins", map[string]string{"plugstack.conf": "include /opt/site/*.conf\n", "plugstack.conf.d/x.conf": "required /usr/lib/other.so\n"}, "GPW-119", "not known"},
		{"unknown variable", map[string]string{"enroot.conf": "ENROOT_DATA_PATH /raid/$SITE\n"}, "GPW-117", "not known"},
		{"unknown command", map[string]string{"enroot.conf": "ENROOT_CACHE_PATH $(/opt/site-dir)\n"}, "GPW-118", "not known"},
		{"relative", map[string]string{"enroot.conf": "ENROOT_DATA_PATH data\n"}, "GPW-117", "not known"},
		{"a directory where a file should be", map[string]string{"enroot.conf/x": "y"}, "GPW-117", "could not be read"},
		{"includes not saved", map[string]string{"plugstack.conf": "include /etc/slurm/plugstack.conf.d/*.conf\n"}, "GPW-119", "not known"},
	}
	for _, c := range cases {
		ids, skips, _ := containerScan(t, c.files)
		s := skips[c.rule]
		if slices.Contains(ids, c.rule) || s.Reason != rules.SkipSetting || !strings.Contains(s.Detail, c.want) {
			t.Errorf("%s: findings %v, skip %+v", c.name, ids, s)
		}
		if !rules.Incomplete([]rules.Skip{s}) {
			t.Errorf("%s: the scan counts as complete", c.name)
		}
	}
}

// containerFindings returns the findings of the container rules for a folder.
func containerFindings(t *testing.T, dir string) []rules.Finding {
	t.Helper()
	rs, err := rules.DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.SlurmFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	run, err := rules.Run(context.Background(), rs, res.Resources,
		rules.Options{Platform: rules.PlatformSlurm, NotCollected: res.NotCollected})
	if err != nil {
		t.Fatal(err)
	}
	var out []rules.Finding
	for _, f := range run.Findings {
		if slices.Contains(containerRuleIDs, f.RuleID) {
			out = append(out, f)
		}
	}
	return out
}

// Without any file, and no sign of a tool, the rules do not apply and say so.
func TestContainerFilesNotGiven(t *testing.T) {
	ids, skips, _ := containerScan(t, nil)
	if len(ids) != 0 || len(skips) != len(containerRuleIDs) {
		t.Fatalf("findings %v, skips %v", ids, skips)
	}
	for _, s := range skips {
		if s.Reason != rules.SkipPlatform || s.Partial {
			t.Errorf("skip %+v", s)
		}
	}
}

// A finding from one file stays when another cannot be read.
func TestContainerFindingBesideAGap(t *testing.T) {
	ids, skips, _ := containerScan(t, map[string]string{"apptainer.conf": "junk\n", "singularity.conf": stockSing})
	if strings.Join(ids, ",") != "GPW-115,GPW-116" || !skips["GPW-115"].Partial {
		t.Errorf("findings %v, skips %v", ids, skips)
	}
}

func TestContainerRulesNotInClusterScans(t *testing.T) {
	rs, err := rules.WithSlurmClusters(nil, rules.Options{NotCollected: map[string]bool{"NodeSet": true}})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if slices.Contains(containerRuleIDs, r.ID) {
			t.Errorf("%s is in the cluster catalogue", r.ID)
		}
	}
}

func TestContainerFixtures(t *testing.T) {
	for dir, want := range map[string]string{"bad": strings.Join(containerRuleIDs, ","), "good": ""} {
		ids, skips, _ := containerScanDir(t, slurmFixtures+dir)
		if got := strings.Join(ids, ","); got != want || len(skips) != 0 {
			t.Errorf("%s: findings %q, skips %v", dir, got, skips)
		}
	}
}

// Permissions are in no config file, and ecl.toml is not read: both are noted
// without failing the scan.
func TestContainerNotesOnly(t *testing.T) {
	enroot := func(text string) map[string]string { return map[string]string{"enroot.conf": text} }
	pyxis := func(path string) map[string]string {
		return map[string]string{"enroot.conf": "#\n", "plugstack.conf": pyxisLine + " runtime_path=" + path + "\n"}
	}
	app := func(text string) map[string]string { return map[string]string{"apptainer.conf": hardened + text} }
	cases := []struct {
		name  string
		files map[string]string
		rule  string
		want  string
	}{
		{"limit path", app("limit container paths = /scratch/ro\n"), "GPW-116", ""},
		{"listed path, squashfs yes", app("allow setuid-mount squashfs = yes\nlimit container paths = /scratch\n"), "GPW-116", "who can write"},
		{"limit group, squashfs yes", app("allow setuid-mount squashfs = yes\nlimit container groups = users\n"), "GPW-116", "who is in them"},
		{"ecl", app(""), "GPW-116", "ecl.toml"},
		{"per group", enroot("ENROOT_DATA_PATH /raid/$(id -g)\n"), "GPW-117", "members of a group"},
		{"per user under scratch", enroot("ENROOT_DATA_PATH /scratch/$(id -u)\n"), "GPW-117", "who can create"},
		{"fixed config path", enroot("ENROOT_CONFIG_PATH /raid/config\n"), "GPW-118", "who can write hooks"},
		{"pyxis scratch", pyxis("/scratch/pyxis"), "GPW-119", "can create it first"},
	}
	for _, c := range cases {
		_, skips, _ := containerScan(t, c.files)
		s := skips[c.rule]
		if c.want == "" {
			continue
		}
		if !s.Partial || !strings.Contains(s.Detail, c.want) || rules.Incomplete([]rules.Skip{s}) {
			t.Errorf("%s: skip %+v", c.name, s)
		}
	}
}

// Enroot takes the first value that does not come out empty, so the worst of
// those that can take effect is judged.
func TestEnrootFirstValue(t *testing.T) {
	later := "ENROOT_DATA_PATH /raid/shared\n"
	for name, first := range map[string]string{
		"empty quotes":       "ENROOT_DATA_PATH \"\"\n",
		"unset at load time": "ENROOT_DATA_PATH ${XDG_DATA_HOME}/enroot\n",
		"no final newline":   "ENROOT_DATA_PATH /raid/$(id -u)",
	} {
		ids, _, _ := containerScan(t, map[string]string{"enroot.conf": first, "enroot.conf.d/a.conf": later})
		if strings.Join(ids, ",") != "GPW-117" {
			t.Errorf("%s: findings %v", name, ids)
		}
	}
}

// Forms that can give every user the same value are not taken as per user.
func TestEnrootOnlyExactForms(t *testing.T) {
	for _, v := range []string{"${XDG_DATA_HOME:-/raid/shared}/enroot", "/raid/$(id -u root)", "/raid/${USER:-all}"} {
		ids, skips, _ := containerScan(t, map[string]string{"enroot.conf": "ENROOT_DATA_PATH " + v + "\n"})
		if len(ids) != 0 || skips["GPW-117"].Reason != rules.SkipSetting {
			t.Errorf("%s: findings %v, skip %+v", v, ids, skips["GPW-117"])
		}
	}
}

// Slurm loads an include where it stands, whatever the name of the files.
func TestPlugstackIncludes(t *testing.T) {
	tmp, run := pyxisLine+" runtime_path=/tmp/p\n", pyxisLine+"\n"
	all := "include /etc/slurm/plugstack.conf.d/*\n"
	for name, c := range map[string]struct {
		main, file, text string
		found            bool
	}{
		"a name without .conf":     {all, "pyxis", tmp, true},
		"not matched":              {"include plugstack.conf.d/*.conf\n", "pyxis", tmp, false},
		"included before the line": {all + run, "x.conf", tmp, true},
		"included after the line":  {run + all, "x.conf", tmp, true},
		"not included":             {run, "x.conf", tmp, false},
	} {
		ids, _, _ := containerScan(t, map[string]string{"enroot.conf": "#\n", "plugstack.conf": c.main, "plugstack.conf.d/" + c.file: c.text})
		if slices.Contains(ids, "GPW-119") != c.found {
			t.Errorf("%s: findings %v", name, ids)
		}
	}
}

func TestContainerDanglingLinks(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"apptainer.conf", "enroot.conf"} {
		if err := os.Symlink(filepath.Join(dir, "gone"), filepath.Join(dir, n)); err != nil {
			t.Fatal(err)
		}
	}
	_, skips, _ := containerScanDir(t, dir)
	for _, id := range []string{"GPW-115", "GPW-117"} {
		if s := skips[id]; s.Reason != rules.SkipSetting || !strings.Contains(s.Detail, "could not be read") {
			t.Errorf("%s: skip %+v", id, s)
		}
	}
}

// An accepted finding with no usable limit must not hide one where users can
// write, so the limit state is part of the fingerprint.
func TestExtfsKeyHasLimitState(t *testing.T) {
	seen := map[string]string{}
	for _, limit := range []string{"", "limit container paths = /scratch/ro\n", "limit container paths = /tmp\n"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "apptainer.conf"), []byte(hardened+"allow setuid-mount extfs = yes\n"+limit), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, f := range containerFindings(t, dir) {
			if f.RuleID != "GPW-115" {
				continue
			}
			if other, ok := seen[f.Key]; ok {
				t.Errorf("%q and %q share the key %q", other, limit, f.Key)
			}
			seen[f.Key] = limit
		}
	}
	if len(seen) != 3 {
		t.Errorf("keys %v", seen)
	}
}

// The packaged default takes the starter, which the files do not show.
func TestEncryptedDefaultIsLow(t *testing.T) {
	for text, want := range map[string]string{stockApptainer: "low", stockApptainer + "allow setuid-mount squashfs = yes\n": "medium"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "apptainer.conf"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		fs := containerFindings(t, dir)
		if len(fs) != 1 || fs[0].Severity != want || !strings.Contains(fs[0].Message, "setuid starter is installed") {
			t.Errorf("want %s, got %+v", want, fs)
		}
	}
}

// containerMessages returns the findings of one rule for some files.
func containerMessages(t *testing.T, files map[string]string, rule string) []string {
	t.Helper()
	dir := t.TempDir()
	for n, text := range files {
		p := filepath.Join(dir, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var out []string
	for _, f := range containerFindings(t, dir) {
		if f.RuleID == rule {
			out = append(out, f.Message)
		}
	}
	return out
}

// The owner limit only compares who owns the image file, so an ordinary user in
// the list runs images of their own.
func TestLimitOwnersOnlyRootHolds(t *testing.T) {
	on := hardened + "allow setuid-mount extfs = yes\nallow setuid-mount squashfs = yes\n"
	for owners, holds := range map[string]bool{"root": true, "root, root": true, "alice": false, "root, alice": false} {
		for name, text := range map[string]string{
			"apptainer.conf":   on + "limit container owners = " + owners + "\n",
			"singularity.conf": stockSing + "limit container owners = " + owners + "\n",
		} {
			ids, skips, _ := containerScan(t, map[string]string{name: text})
			if slices.Contains(ids, "GPW-115") == holds || slices.Contains(ids, "GPW-116") {
				t.Errorf("%s owners %s: findings %v", name, owners, ids)
			}
			if s := skips["GPW-116"]; strings.Contains(s.Detail, "limit container owners") == holds {
				t.Errorf("%s owners %s: skip %+v", name, owners, s)
			}
		}
	}
}

// Up to 1.1.7 there are no setuid-mount options: their defaults are not quoted,
// and the squashfs state stays noted beside the encrypted finding.
func TestUnknownReleaseBesideAnEncryptedFinding(t *testing.T) {
	files := map[string]string{"apptainer.conf": "allow setuid = yes\nmax loop devices = 256\nallow setuid-mount extfs = no\n"}
	_, skips, _ := containerScan(t, files)
	if s := skips["GPW-116"]; s.Reason != rules.SkipSetting || !strings.Contains(s.Detail, "allow setuid-mount squashfs is unset") {
		t.Errorf("skip %+v", s)
	}
	msgs := containerMessages(t, files, "GPW-116")
	if len(msgs) != 1 || strings.Contains(msgs[0], "means yes") || !strings.Contains(msgs[0], "is not set") {
		t.Errorf("messages %v", msgs)
	}
	msgs = containerMessages(t, map[string]string{"singularity.conf": "max loop devices = 256\n"}, "GPW-115")
	if len(msgs) != 1 || strings.Contains(msgs[0], "default is yes") {
		t.Errorf("singularity messages %v", msgs)
	}
}

func TestContainerPathEdges(t *testing.T) {
	for _, v := range []string{"$HOME/../shared", "/raid/$USER/../shared", "~/../shared", "/run/$(id -u)/.."} {
		ids, skips, _ := containerScan(t, map[string]string{"enroot.conf": "ENROOT_DATA_PATH " + v + "\n"})
		if len(ids) != 0 || skips["GPW-117"].Reason != rules.SkipSetting {
			t.Errorf("%s: findings %v, skip %+v", v, ids, skips["GPW-117"])
		}
	}
	for _, dir := range []string{"/run/lock", "/var/lock"} {
		_, skips, _ := containerScan(t, map[string]string{"enroot.conf": "ENROOT_DATA_PATH " + dir + "/$(id -u)\n"})
		if s := skips["GPW-117"]; s.Reason != rules.SkipSetting || !strings.Contains(s.Detail, "every user can write") {
			t.Errorf("%s: skip %+v", dir, s)
		}
		ids, _, _ := containerScan(t, map[string]string{"enroot.conf": "#\n", "plugstack.conf": pyxisLine + " runtime_path=" + dir + "/p\n"})
		if !slices.Contains(ids, "GPW-119") {
			t.Errorf("%s: findings %v", dir, ids)
		}
	}
}

// A value behind one that may be empty only takes effect then.
func TestEnrootFallbackSaysWhen(t *testing.T) {
	msgs := containerMessages(t, map[string]string{"enroot.conf": "ENROOT_DATA_PATH /raid/$USER\n",
		"enroot.conf.d/a.conf": "ENROOT_DATA_PATH /raid/shared\n"}, "GPW-117")
	if len(msgs) != 1 || !strings.Contains(msgs[0], "when USER is not set") {
		t.Errorf("messages %v", msgs)
	}
	msgs = containerMessages(t, map[string]string{"enroot.conf": "ENROOT_DATA_PATH /raid/shared\n"}, "GPW-117")
	if len(msgs) != 1 || strings.Contains(msgs[0], "is not set") {
		t.Errorf("messages %v", msgs)
	}
}

// Enroot runs hooks from the sysconf path too.
func TestEnrootSysconfPath(t *testing.T) {
	for v, want := range map[string]string{"/tmp/enroot": "GPW-118", "/etc/enroot": ""} {
		ids, _, _ := containerScan(t, map[string]string{"enroot.conf": "ENROOT_SYSCONF_PATH " + v + "\n"})
		if strings.Join(ids, ",") != want {
			t.Errorf("%s: findings %v", v, ids)
		}
	}
	_, skips, _ := containerScan(t, map[string]string{"enroot.conf": "ENROOT_SYSCONF_PATH /raid/enroot\n"})
	if s := skips["GPW-118"]; !strings.Contains(s.Detail, "who can write hooks") {
		t.Errorf("skip %+v", s)
	}
}

// Slurm 25.11.9 compares pointers to find a plugin it already has, so it loads
// a second Pyxis line too.
func TestEveryPyxisLine(t *testing.T) {
	tmp, run := pyxisLine+" runtime_path=/tmp/p\n", pyxisLine+"\n"
	for name, main := range map[string]string{"second": run + tmp, "first": tmp + run} {
		ids, skips, _ := containerScan(t, map[string]string{"enroot.conf": "#\n", "plugstack.conf": main})
		if !slices.Contains(ids, "GPW-119") {
			t.Errorf("%s: findings %v", name, ids)
		}
		if s := skips["GPW-119"]; s.Reason != rules.SkipNotJudged || !strings.Contains(s.Detail, "more than one") {
			t.Errorf("%s: skip %+v", name, s)
		}
	}
}

// An include that matches nothing in a plugstack.conf.d that was saved is
// complete input.
func TestPlugstackIncludeWithoutMatch(t *testing.T) {
	_, skips, _ := containerScan(t, map[string]string{"enroot.conf": "#\n",
		"plugstack.conf":          "include /etc/slurm/plugstack.conf.d/*.conf\n",
		"plugstack.conf.d/README": "x\n"})
	if s, ok := skips["GPW-119"]; ok {
		t.Errorf("skip %+v", s)
	}
}

// With a limit that holds, the release does not matter.
func TestLimitThatHoldsLeavesNothingUnjudged(t *testing.T) {
	for _, owners := range []string{"root", "root,"} {
		ids, skips, _ := containerScan(t, map[string]string{"apptainer.conf": "max loop devices = 256\nlimit container owners = " + owners + "\n"})
		if len(ids) != 0 || skips["GPW-115"].Reason != "" || skips["GPW-116"].Reason != "" {
			t.Errorf("%q: findings %v, skips %+v %+v", owners, ids, skips["GPW-115"], skips["GPW-116"])
		}
	}
}
