// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

const (
	fixCfg  = "ProctrackType = proctrack/cgroup\nTaskPlugin = task/cgroup\nEpilog = (null)\nSLURM_CONF = /etc/slurm/slurm.conf\n"
	fixPart = "PartitionName=gpu Nodes=gpu[01-02] ExclusiveUser=NO OverSubscribe=YES:4\n"
	fixNode = "NodeName=gpu01 Gres=gpu:4 State=IDLE\n"
)

// slurmIDs evaluates the Slurm rules on built resources.
func slurmIDs(t *testing.T, res *Result) (ids []string, skips []rules.Skip) {
	t.Helper()
	rs, err := rules.DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	o := rules.Options{Platform: "slurm", NotCollected: res.NotCollected, Details: res.Details}
	for _, f := range rules.EvaluateWith(rs, res.Resources, o) {
		ids = append(ids, f.RuleID)
	}
	return ids, rules.Skips(rs, o)
}

func has(ids []string, id string) bool {
	for _, i := range ids {
		if i == id {
			return true
		}
	}
	return false
}

// 9: a source that is there but holds no records is not "no partitions".
func TestSlurmEmptyOrErrorSourcesAreNotCollected(t *testing.T) {
	cases := []struct {
		name       string
		part, node string
		kinds      []string
		detail     string
	}{
		{"empty files", "", "", []string{model.KindSlurmPartition, model.KindSlurmNode}, "empty input"},
		{"error text in node file", fixPart, "slurm_load_node error: Unable to contact slurm controller\n",
			[]string{model.KindSlurmNode}, "slurm_load_node error"},
		{"error text in partition file", "slurm_load_partitions error: Unable to contact slurm controller\n", fixNode,
			[]string{model.KindSlurmPartition}, "slurm_load_partitions error"},
	}
	for _, c := range cases {
		res := BuildSlurm(map[string][]byte{"config": []byte(fixCfg), "partition": []byte(c.part),
			"node": []byte(c.node), "cgroup": []byte("ConstrainCores=yes\n")})
		for _, k := range c.kinds {
			if !res.NotCollected[k] {
				t.Errorf("%s: %s should be not collected", c.name, k)
			}
			if !strings.Contains(res.Details[k], c.detail) {
				t.Errorf("%s: detail %q should mention %q", c.name, res.Details[k], c.detail)
			}
		}
		ids, skips := slurmIDs(t, res)
		if has(ids, "GPW-103") && len(c.kinds) > 0 {
			t.Errorf("%s: GPW-103 must be skipped, not fire on partial data", c.name)
		}
		if !rules.Incomplete(skips) {
			t.Errorf("%s: scan must be incomplete (exit 3)", c.name)
		}
		found := false
		for _, s := range skips {
			if s.RuleID == "GPW-103" && strings.Contains(s.Detail, c.detail) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: skip detail of GPW-103 should quote the first line: %v", c.name, skips)
		}
	}
}

func TestSlurmEmptyFilesInDirAreNotCollected(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{SlurmFileConfig, SlurmFilePartition, SlurmFileNode} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := SlurmFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{model.KindSlurmConfig, model.KindSlurmPartition, model.KindSlurmNode} {
		if !res.NotCollected[k] {
			t.Errorf("%s should be not collected", k)
		}
	}
}

func TestSlurmLiveEmptyNodeOutputIsNotCollected(t *testing.T) {
	f := liveFixture(t)
	f.out["show node -a -o"] = "slurm_load_node error: Unable to contact slurm controller\n"
	res, err := Slurm(SlurmOptions{Run: f.run, Warn: io.Discard,
		ReadFile: func(string) ([]byte, error) { return nil, os.ErrPermission }})
	if err != nil {
		t.Fatal(err)
	}
	if !res.NotCollected[model.KindSlurmNode] || !strings.Contains(res.Details[model.KindSlurmNode], "Unable to contact") {
		t.Errorf("not collected %v, details %v", res.NotCollected, res.Details)
	}
}

// 10: several pairs on one line.
func TestParseSlurmConfSeveralPairsPerLine(t *testing.T) {
	cases := []struct {
		name, text, want string
	}{
		{"no after yes on one line", "ConstrainDevices=yes\nConstrainCores=yes ConstrainDevices=no\n", "no"},
		{"yes after no on one line", "ConstrainDevices=no\nConstrainCores=yes ConstrainDevices=yes\n", "yes"},
		{"pair first on the line", "ConstrainDevices=no ConstrainCores=yes\nConstrainDevices=yes\n", "yes"},
		{"quoted value with a space", `AllowedDevicesFile="/etc/slurm/a b" ConstrainDevices=yes` + "\n", "yes"},
		{"spaces around equals", "ConstrainCores = yes  ConstrainDevices = no\n", "no"},
	}
	for _, c := range cases {
		got := ParseSlurmConf(c.text)
		if got["constraindevices"] != c.want {
			t.Errorf("%s: ConstrainDevices = %q, want %q (all: %v)", c.name, got["constraindevices"], c.want, got)
		}
		if got["constraincores"] == "yes ConstrainDevices=no" {
			t.Errorf("%s: pairs were not split", c.name)
		}
	}
	if got := ParseSlurmConf(`AllowedDevicesFile="/etc/slurm/a b" ConstrainDevices=yes`); got["alloweddevicesfile"] != "/etc/slurm/a b" {
		t.Errorf("quoted value: %q", got["alloweddevicesfile"])
	}
}

func TestSlurmSecondPairOnLineTurnsOffConstrainDevices(t *testing.T) {
	res := BuildSlurm(map[string][]byte{"config": []byte(fixCfg), "partition": []byte(fixPart), "node": []byte(fixNode),
		"cgroup": []byte("ConstrainDevices=yes\nConstrainCores=yes ConstrainDevices=no\n")})
	ids, _ := slurmIDs(t, res)
	if !has(ids, "GPW-100") {
		t.Errorf("GPW-100 should fire, got %v", ids)
	}
}

// 11: free text cannot rewrite real fields.
func TestParseSlurmPairsFreeTextCannotOverwriteKeys(t *testing.T) {
	got := ParseSlurmPairs("NodeName=gpu01 Gres=gpu:4 Reason=x Gres=(null)")
	if got["gres"] != "gpu:4" {
		t.Errorf("Gres = %q, want gpu:4", got["gres"])
	}
	got = ParseSlurmPairs("NodeName=gpu01 Gres=gpu:4 State=DOWN+DRAIN Reason=maintenance State=IDLE Partitions=none")
	if got["state"] != "DOWN+DRAIN" || got["partitions"] != "" {
		t.Errorf("text after Reason= leaked into keys: %v", got)
	}
	if !strings.Contains(got["reason"], "State=IDLE") {
		t.Errorf("Reason should hold the rest of the line: %q", got["reason"])
	}
	// A key that repeats outside Reason keeps the GPU reading.
	got = ParseSlurmPairs("NodeName=n Gres=(null) Gres=gpu:2")
	if got["gres"] != "gpu:2" {
		t.Errorf("repeated Gres should keep the GPU: %q", got["gres"])
	}
	got = ParseSlurmPairs("NodeName=n Gres=gpu:2 Gres=(null)")
	if got["gres"] != "gpu:2" {
		t.Errorf("repeated Gres should keep the GPU: %q", got["gres"])
	}
	got = ParseSlurmPairs("NodeName=n Gres=gpu:2 Comment=none")
	if got["nodename"] != "n" || got["comment"] != "none" || got["gres"] != "gpu:2" {
		t.Errorf("plain record: %v", got)
	}
	// The other free text fields take the rest of the line too.
	for _, free := range []string{"Comment", "Extra", "KV"} {
		got = ParseSlurmPairs("PartitionName=p " + free + "=x ExclusiveUser=YES")
		if got["exclusiveuser"] != "" {
			t.Errorf("text after %s= leaked into keys: %v", free, got)
		}
	}
}

func TestSlurmReasonTextDoesNotHideGPUNode(t *testing.T) {
	node := "NodeName=gpu01 Gres=gpu:4 State=DOWN Reason=x Gres=(null)\n"
	res := BuildSlurm(map[string][]byte{"config": []byte(fixCfg), "partition": []byte(fixPart), "node": []byte(node),
		"cgroup": []byte("ConstrainCores=yes\n")})
	ids, _ := slurmIDs(t, res)
	if !has(ids, "GPW-103") || !has(ids, "GPW-100") {
		t.Errorf("GPU node must still be seen, got %v", ids)
	}
}

// 12: never parse a truncated file.
func TestReadLimitedRefusesLongFiles(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte(strings.Repeat("a", 11)), 0o644); err != nil {
		t.Fatal(err)
	}
	if data, err := readLimited(p, 11); err != nil || len(data) != 11 {
		t.Errorf("a file at the limit is fine: %d %v", len(data), err)
	}
	if _, err := readLimited(p, 10); err == nil {
		t.Errorf("a file over the limit must be an error, not truncated")
	}
}

func TestSlurmOversizedSourcesAreNotCollected(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(SlurmFileConfig, fixCfg)
	write(SlurmFilePartition, fixPart)
	write(SlurmFileNode, fixNode)
	// cgroup.conf over its 4 MiB limit, with the setting that matters past the cut.
	write(SlurmFileCgroup, strings.Repeat("# filler\n", slurmMaxFile/9+10)+"ConstrainDevices=no\n")
	res, err := SlurmFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !res.NotCollected[model.KindSlurmCgroup] || !strings.Contains(res.Details[model.KindSlurmCgroup], "MiB") {
		t.Errorf("oversized cgroup.conf: not collected %v, details %v", res.NotCollected, res.Details)
	}
	for _, r := range res.Resources {
		if r.Kind() == model.KindSlurmCgroup {
			t.Errorf("a truncated cgroup.conf was parsed")
		}
	}
}

func TestSlurmLiveOversizedOutputIsNotCollected(t *testing.T) {
	f := liveFixture(t)
	f.out["show node -a -o"] = fixNode + strings.Repeat("#", slurmMaxOutput)
	res, err := Slurm(SlurmOptions{Run: f.run, Warn: io.Discard,
		ReadFile: func(string) ([]byte, error) { return nil, os.ErrPermission }})
	if err != nil {
		t.Fatal(err)
	}
	if !res.NotCollected[model.KindSlurmNode] || !strings.Contains(res.Details[model.KindSlurmNode], "64 MiB") {
		t.Errorf("not collected %v, details %v", res.NotCollected, res.Details)
	}
	for _, r := range res.Resources {
		if r.Kind() == model.KindSlurmNode {
			t.Errorf("a node from an oversized output was parsed")
		}
	}
}

// A long free text field must not take quadratic time.
func TestParseSlurmPairsLongTextIsFast(t *testing.T) {
	line := "NodeName=n Gres=gpu:1 Reason=x" + strings.Repeat(" y", 400_000)
	start := time.Now()
	got := ParseSlurmPairs(line)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("parsing took %v", d)
	}
	if len(got["reason"]) != 1+2*400_000 {
		t.Errorf("reason is %d bytes", len(got["reason"]))
	}
}

// Only the Slurm files of a ConfigMap are kept, never slurmdbd.conf, which
// holds the database password.
func TestSlurmConfigMapsAreTrimmed(t *testing.T) {
	res, err := Decode([]byte(`
{apiVersion: v1, kind: ConfigMap, metadata: {name: c-config, namespace: s}, data: {slurm.conf: a=b, extra.conf: c=d, slurmdbd.conf: StoragePass=x, run.sh: x}}
---
{apiVersion: v1, kind: ConfigMap, metadata: {name: other, namespace: s}, data: {app.conf: a=b}}
---
{apiVersion: v1, kind: ConfigMap, metadata: {name: empty, namespace: s}}
`))
	if err != nil {
		t.Fatal(err)
	}
	got := FilterConfigMaps(res)
	if len(got) != 1 || got[0].Name() != "c-config" {
		t.Fatalf("kept: %v", got)
	}
	data := model.Map(got[0], "data")
	if len(data) != 2 || data["slurm.conf"] != "a=b" || data["extra.conf"] != "c=d" {
		t.Errorf("data: %v", data)
	}
}

// The Storage Scale settings (GPW-071) and the ConfigMaps of a Slurm cluster
// are kept side by side, also when a file names a ConfigMap of another file.
func TestStorageAndSlurmConfigMapsAreBothKept(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{
		"a.yaml": `{apiVersion: v1, kind: ConfigMap, metadata: {name: c-extra, namespace: s}, data: {extra.conf: c=d, run.sh: x}}
---
{apiVersion: v1, kind: ConfigMap, metadata: {name: spectrum-scale-config, namespace: ibm-spectrum-scale-csi}, data: {spectrum-scale-config.json: "{}"}}
`,
		"b.yaml": `{apiVersion: slinky.slurm.net/v1beta1, kind: Controller, metadata: {name: c, namespace: s}, spec: {configFileRefs: [{name: c-extra}]}}
`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := ScanDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	kept := map[string]map[string]any{}
	for _, r := range got.Resources {
		if r.Kind() == "ConfigMap" {
			kept[r.Name()] = model.Map(r, "data")
		}
	}
	if len(kept["spectrum-scale-config"]) != 1 || kept["c-extra"]["extra.conf"] != "c=d" || kept["c-extra"]["run.sh"] != nil {
		t.Errorf("kept: %v", kept)
	}
}
