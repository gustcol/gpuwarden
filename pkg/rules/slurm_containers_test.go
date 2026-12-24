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
	stockApptainer = "allow setuid = yes\nmax loop devices = 256\n# allow setuid-mount extfs = no\n"
	stockSing      = "allow setuid = yes\nmax loop devices = 256\nallow kernel squashfs = yes\nallow kernel extfs = yes\n"
	pyxisLine      = "required /usr/local/lib/slurm/spank_pyxis.so"
)

func TestContainerSettings(t *testing.T) {
	cases := []struct {
		name, file, text string
		want             string // finding ids joined
	}{
		{"apptainer defaults", "apptainer.conf", stockApptainer, ""},
		{"extfs", "apptainer.conf", stockApptainer + "allow setuid-mount extfs = yes\n", "GPW-115"},
		{"extfs without setuid", "apptainer.conf", "allow setuid = no\nallow setuid-mount extfs = yes\nallow setuid-mount squashfs = yes\n", ""},
		{"the first value wins", "apptainer.conf", "allow setuid-mount extfs = no\nallow setuid-mount extfs = yes\n", ""},
		{"commented out", "apptainer.conf", stockApptainer + "  # allow setuid-mount extfs = yes\n", ""},
		{"squashfs yes", "apptainer.conf", "allow setuid-mount squashfs = yes\r\n", "GPW-116"},
		{"squashfs yes with owners limited", "apptainer.conf", "allow setuid-mount squashfs = yes\nlimit container owners = root\n", ""},
		{"iflimited with a root owned path", "apptainer.conf", stockApptainer + "limit container paths = /opt/images\n", ""},
		{"iflimited with /tmp", "apptainer.conf", stockApptainer + "limit container paths = /opt/images, /tmp/\n", "GPW-116"},
		{"iflimited with /home", "apptainer.conf", stockApptainer + "limit container paths = /home\n", "GPW-116"},
		{"extfs with owners limited", "apptainer.conf", "allow setuid-mount extfs = yes\nlimit container owners = root\n", ""},
		{"extfs with a root owned path", "apptainer.conf", "allow setuid-mount extfs = yes\nlimit container paths = /opt/images\n", ""},
		{"extfs with a path the scan cannot judge", "apptainer.conf", "allow setuid-mount extfs = yes\nlimit container paths = /scratch\n", "GPW-115"},
		{"singularity with owners limited", "singularity.conf", "limit container owners = root\n", ""},
		{"no with /tmp", "apptainer.conf", "allow setuid-mount squashfs = no\nlimit container paths = /tmp\n", ""},
		{"singularity defaults", "singularity.conf", stockSing, "GPW-115,GPW-116"},
		{"singularity unset is yes", "singularity.conf", "allow setuid = yes\nmax loop devices = 256\n", "GPW-115,GPW-116"},
		{"singularity off", "singularity.conf", "allow kernel squashfs = no\nallow kernel extfs = no\n", ""},
		{"singularity without setuid", "singularity.conf", "allow setuid = no\n", ""},

		{"enroot stock", "enroot.conf", "#ENROOT_DATA_PATH ${XDG_DATA_HOME}/enroot\n", ""},
		{"data shared", "enroot.conf", "ENROOT_DATA_PATH /raid/data\n", "GPW-117"},
		{"data shared, equals and tabs", "enroot.conf", "  ENROOT_DATA_PATH\t=\t/raid/data # mine $(id -u)\n", "GPW-117"},
		{"single quotes keep the variable literal", "enroot.conf", "ENROOT_DATA_PATH '/raid/$(id -u)'\n", "GPW-117"},
		{"double quotes expand", "enroot.conf", "ENROOT_DATA_PATH \"/raid/$(id -u)\"\n", ""},
		{"user variable", "enroot.conf", "ENROOT_DATA_PATH /raid/${USER}\nENROOT_CACHE_PATH /raid/c/`id -un`\nENROOT_CONFIG_PATH ~/.enroot\n", ""},
		{"group cache", "enroot.conf", "ENROOT_CACHE_PATH /raid/c/group-$(id -g)\n", ""},
		{"cache and config shared", "enroot.conf", "ENROOT_CACHE_PATH /raid/c\nENROOT_CONFIG_PATH /etc/site/enroot\n", "GPW-118,GPW-118"},
		{"runtime and temp are not judged", "enroot.conf", "ENROOT_RUNTIME_PATH /run/enroot\nENROOT_TEMP_PATH /tmp\n", ""},
		{"empty value is the default", "enroot.conf", "ENROOT_DATA_PATH \"\"\n", ""},

		{"pyxis default", "plugstack.conf", pyxisLine + "\n", ""},
		{"pyxis under tmp", "plugstack.conf", "optional spank_pyxis.so runtime_path=/dev/shm/pyxis\n", "GPW-119"},
		{"pyxis in tmp itself", "plugstack.conf", pyxisLine + " runtime_path=/tmp\n", "GPW-119"},
		{"commented pyxis line", "plugstack.conf", "# " + pyxisLine + " runtime_path=/tmp/p\n", ""},
		{"another plugin", "plugstack.conf", "required /usr/lib/other.so runtime_path=/tmp/p\n", ""},
		{"pyxis in a drop-in", "plugstack.conf.d/pyxis.conf", pyxisLine + " runtime_path=/var/tmp/p\n", "GPW-119"},
	}
	for _, c := range cases {
		files := map[string]string{c.file: c.text}
		if strings.HasPrefix(c.file, "plugstack") {
			files["enroot.conf"] = "#ENROOT_DATA_PATH x\n"
		}
		ids, _, _ := containerScan(t, files)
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
		{"limit path nobody can judge", map[string]string{"apptainer.conf": stockApptainer + "limit container paths = /scratch\n"}, "GPW-116", "who can write"},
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
		if len(ids) != 0 || s.Reason != rules.SkipSetting || !strings.Contains(s.Detail, c.want) {
			t.Errorf("%s: findings %v, skip %+v", c.name, ids, s)
		}
		if !rules.Incomplete([]rules.Skip{s}) {
			t.Errorf("%s: the scan counts as complete", c.name)
		}
	}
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
