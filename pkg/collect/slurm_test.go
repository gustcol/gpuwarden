// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/model"
)

func TestParseSlurmPairsKeepsValuesWithSpacesAndEquals(t *testing.T) {
	line := "NodeName=gpu01 Gres=gpu:a100:4(S:0-1) OS=Linux 5.14.0-427.el9.x86_64 #1 SMP RealMemory=1031000 " +
		"CfgTRES=cpu=64,mem=1031000M,gres/gpu=4 AllocTRES= Reason=Not responding [slurm@2026-01-15T10:00:00]"
	got := ParseSlurmPairs(line)
	want := map[string]string{
		"nodename":   "gpu01",
		"gres":       "gpu:a100:4(S:0-1)",
		"os":         "Linux 5.14.0-427.el9.x86_64 #1 SMP",
		"realmemory": "1031000",
		"cfgtres":    "cpu=64,mem=1031000M,gres/gpu=4",
		"alloctres":  "",
		"reason":     "Not responding [slurm@2026-01-15T10:00:00]",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: want %q, got %q", k, v, got[k])
		}
	}
}

func TestParseSlurmConfigSectionsAndNull(t *testing.T) {
	c := parseSlurmConfig([]byte("Configuration data as of 2026-01-15T10:22:41\r\n" +
		"ClusterName = c1\r\nSchedulerParameters = bf_interval=60,max_rpc_cnt=150\r\nEpilog = (null)\r\n\r\n" +
		"Cgroup Support Configuration:\r\nConstrainDevices = yes\r\n"))
	if c.main["clustername"] != "c1" {
		t.Errorf("clustername: %q", c.main["clustername"])
	}
	if c.main["schedulerparameters"] != "bf_interval=60,max_rpc_cnt=150" {
		t.Errorf("value with '=' was cut: %q", c.main["schedulerparameters"])
	}
	if c.setting("epilog") != "" {
		t.Errorf("(null) should read as unset")
	}
	if c.sections[cgroupSection]["constraindevices"] != "yes" {
		t.Errorf("cgroup section not read: %v", c.sections)
	}
	if _, leaked := c.main["constraindevices"]; leaked {
		t.Errorf("section key leaked into the main config")
	}
}

func TestParseSlurmConfTolerance(t *testing.T) {
	got := ParseSlurmConf("# comment\n\n  ConstrainDevices = yes   # trailing\nCgroupMountpoint=/sys/fs/cgroup\n" +
		"AllowedDevicesFile=/etc/slurm/a \\\n  \nconstraincores=no\nConstrainCores=yes\nnot a pair\n")
	if got["constraindevices"] != "yes" {
		t.Errorf("spaces around '=' or comment broke the value: %q", got["constraindevices"])
	}
	if got["constraincores"] != "yes" {
		t.Errorf("last value should win, got %q", got["constraincores"])
	}
	if got["cgroupmountpoint"] != "/sys/fs/cgroup" {
		t.Errorf("mountpoint: %q", got["cgroupmountpoint"])
	}
	if got["alloweddevicesfile"] != "/etc/slurm/a" {
		t.Errorf("continuation: %q", got["alloweddevicesfile"])
	}
}

func TestSlurmFromDirFixtures(t *testing.T) {
	res, err := SlurmFromDir("../../test/fixtures/slurm/bad")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.NotCollected) != 0 {
		t.Errorf("nothing should be missing: %v", res.NotCollected)
	}
	count := map[string]int{}
	for _, r := range res.Resources {
		count[r.Kind()]++
	}
	want := map[string]int{
		model.KindSlurmConfig: 1, model.KindSlurmPartition: 2, model.KindSlurmNode: 6,
		model.KindSlurmCgroup: 1, model.KindSlurmGres: 1,
	}
	for k, n := range want {
		if count[k] != n {
			t.Errorf("%s: want %d, got %d", k, n, count[k])
		}
	}
}

func TestSlurmFromDirMissingFilesAreNotCollected(t *testing.T) {
	dir := t.TempDir()
	res, err := SlurmFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{model.KindSlurmConfig, model.KindSlurmPartition, model.KindSlurmNode, model.KindSlurmCgroup} {
		if !res.NotCollected[k] {
			t.Errorf("%s should be not collected", k)
		}
	}
	if res.NotCollected[model.KindSlurmGres] {
		t.Errorf("gres.conf is optional and must not count as a gap")
	}
	if _, err := SlurmFromDir(filepath.Join(dir, "nope")); err == nil {
		t.Errorf("a missing directory is an error")
	}
}

func TestSlurmCgroupFallsBackToRunningConfig(t *testing.T) {
	cfg := "ClusterName = c\nSLURM_CONF = /etc/slurm/slurm.conf\n\nCgroup Support Configuration:\nConstrainDevices = no\n"
	res := BuildSlurm(map[string][]byte{"config": []byte(cfg), "partition": nil, "node": nil})
	if res.NotCollected[model.KindSlurmCgroup] {
		t.Fatalf("the cgroup section of the config should stand in for the file")
	}
	for _, r := range res.Resources {
		if r.Kind() == model.KindSlurmCgroup {
			if r.Setting("constraindevices") != "no" || r.Setting("source") != "scontrol show config" {
				t.Errorf("unexpected cgroup resource: %v", r)
			}
			return
		}
	}
	t.Fatal("no cgroup resource")
}

func TestSlurmGarbledConfigIsNotCollected(t *testing.T) {
	res := BuildSlurm(map[string][]byte{"config": []byte("slurm_load_ctl_conf error: Unable to contact slurm controller\n")})
	if !res.NotCollected[model.KindSlurmConfig] {
		t.Errorf("output without any key=value should not count as a config")
	}
}

// fakeScontrol answers scontrol calls; a key in fail makes that call fail.
type fakeScontrol struct {
	out   map[string]string
	fail  map[string]bool
	calls []string
}

func (f *fakeScontrol) run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	key := strings.Join(args, " ")
	if f.fail[key] {
		return nil, []byte("slurm_load_node error: Unable to contact slurm controller"), errors.New("exit status 1")
	}
	return []byte(f.out[key]), nil, nil
}

func liveFixture(t *testing.T) *fakeScontrol {
	t.Helper()
	read := func(n string) string {
		b, err := os.ReadFile(filepath.Join("../../test/fixtures/slurm/good", n))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	return &fakeScontrol{out: map[string]string{
		"show config":          read(SlurmFileConfig),
		"show partition -a -o": read(SlurmFilePartition),
		"show node -a -o":      read(SlurmFileNode),
	}, fail: map[string]bool{}}
}

func TestSlurmLiveRunsOnlyReadCommands(t *testing.T) {
	f := liveFixture(t)
	var read []string
	res, err := Slurm(SlurmOptions{Run: f.run, Warn: io.Discard, ReadFile: func(p string) ([]byte, error) {
		read = append(read, p)
		return []byte("ConstrainDevices=yes\n"), nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"scontrol show config", "scontrol show partition -a -o", "scontrol show node -a -o"}
	if strings.Join(f.calls, "|") != strings.Join(want, "|") {
		t.Errorf("calls: %v", f.calls)
	}
	// SLURM_CONF in the fixture is /etc/slurm/slurm.conf.
	if len(read) != 2 || !strings.HasPrefix(read[0], "/etc/slurm/") {
		t.Errorf("files read: %v", read)
	}
	if len(res.NotCollected) != 0 {
		t.Errorf("not collected: %v", res.NotCollected)
	}
}

func TestSlurmLiveOneFailingSourceSkipsOnlyThatSource(t *testing.T) {
	f := liveFixture(t)
	f.fail["show node -a -o"] = true
	res, err := Slurm(SlurmOptions{Run: f.run, Warn: io.Discard,
		ReadFile: func(string) ([]byte, error) { return nil, os.ErrPermission }})
	if err != nil {
		t.Fatal(err)
	}
	if !res.NotCollected[model.KindSlurmNode] || res.NotCollected[model.KindSlurmPartition] || res.NotCollected[model.KindSlurmConfig] {
		t.Errorf("not collected: %v", res.NotCollected)
	}
	// The files are unreadable, but the running config printed the cgroup section.
	if res.NotCollected[model.KindSlurmCgroup] {
		t.Errorf("cgroup should come from the config section")
	}
}

func TestSlurmLiveErrors(t *testing.T) {
	missing := func(context.Context, string, ...string) ([]byte, []byte, error) {
		return nil, nil, &exec.Error{Name: "scontrol", Err: exec.ErrNotFound}
	}
	if _, err := Slurm(SlurmOptions{Run: missing, Warn: io.Discard}); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("want a not found error, got %v", err)
	}
	f := &fakeScontrol{out: map[string]string{}, fail: map[string]bool{
		"show config": true, "show partition -a -o": true, "show node -a -o": true}}
	if _, err := Slurm(SlurmOptions{Run: f.run, Warn: io.Discard}); err == nil {
		t.Errorf("all commands failing should stop the scan")
	}
}
