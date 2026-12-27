// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

// The step script of deploy/ai-cloud-validation, run on fixtures. The asserts
// follow what the checks of isvctl v1.2.0 read: `success`, `skipped`,
// `skip_reason`, `error`, `operations`, `keys` and `partitions_with_pkey`.
// The suite itself is not needed.

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const aicvDir = "../../deploy/ai-cloud-validation"

type aicvEntry struct {
	Passed     *bool  `json:"passed"`
	Skipped    bool   `json:"skipped"`
	Error      string `json:"error"`
	SkipReason string `json:"skip_reason"`
}

type aicvOutput struct {
	Success    *bool                `json:"success"`
	Platform   string               `json:"platform"`
	Skipped    bool                 `json:"skipped"`
	SkipReason string               `json:"skip_reason"`
	Error      string               `json:"error"`
	Operations map[string]aicvEntry `json:"operations"`
	Partitions *int                 `json:"partitions_with_pkey"`
	Keys       map[string]struct {
		Configured *bool `json:"configured"`
	} `json:"keys"`
}

func (o aicvOutput) state() string {
	e := o.Operations["no_isolation_finding"]
	switch {
	case e.Skipped:
		return "skipped"
	case e.Passed == nil:
		return "no entry"
	case *e.Passed:
		return "passed"
	}
	return "failed"
}

func aicvTools(t *testing.T) string {
	t.Helper()
	for _, tool := range []string{"sh", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("CI") != "" {
				t.Fatal(tool, "is needed in CI")
			}
			t.Skip("needs", tool)
		}
	}
	bin := filepath.Join(t.TempDir(), "gpuwarden")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	return bin
}

func aicvStep(t *testing.T, bin string, args ...string) (aicvOutput, int) {
	t.Helper()
	cmd := exec.Command("sh", append([]string{filepath.Join(aicvDir, "step.sh")}, args...)...)
	cmd.Env = append(os.Environ(), "GPUWARDEN="+bin)
	stdout, err := cmd.Output()
	code := 0
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	var o aicvOutput
	if err := json.Unmarshal(stdout, &o); err != nil {
		t.Fatalf("%v: not one JSON document: %v\n%s", args, err, stdout)
	}
	if o.Success == nil || o.Platform == "" {
		t.Fatalf("%v: the suite's generic schema needs success and platform: %s", args, stdout)
	}
	return o, code
}

// aicvCopy copies a fixture folder without the files named.
func aicvCopy(t *testing.T, from string, without ...string) string {
	t.Helper()
	to := t.TempDir()
	files, err := os.ReadDir(from)
	if err != nil {
		t.Fatal(err)
	}
files:
	for _, f := range files {
		for _, w := range without {
			if f.Name() == w {
				continue files
			}
		}
		data, err := os.ReadFile(filepath.Join(from, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(to, f.Name()), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return to
}

func TestAICloudValidationStep(t *testing.T) {
	bin := aicvTools(t)
	const fx = "../../test/fixtures/"
	noSM := aicvCopy(t, fx+"ufm/good", "ufm-smconf.json")
	noOpenSM := aicvCopy(t, fx+"fabric/good", "opensm.conf")
	for _, c := range []struct {
		name, report, source, input string
		exit                        int
		success                     bool
		// state is the sub-check of the scan report, or "skipped"/"failed"
		// for the InfiniBand checks.
		state, text string
	}{
		{"manifests bad", "scan", "dir", fx + "bad", 1, false, "failed", "GPW-001 critical Pod "},
		{"manifests not judged", "scan", "dir", fx + "good", 0, true, "skipped", "cilium-not-evaluated"},
		{"slurm good", "scan", "slurm-dir", fx + "slurm/good", 0, true, "passed", ""},
		{"slurm bad", "scan", "slurm-dir", fx + "slurm/bad", 1, false, "failed", "GPW-1"},
		{"ufm good", "scan", "ufm-dir", fx + "ufm/good", 0, true, "passed", ""},
		{"ufm bad", "scan", "ufm-dir", fx + "ufm/bad", 1, false, "failed", "GPW-201 high InfiniBandPartition"},
		{"ufm incomplete", "scan", "ufm-dir", noSM, 3, false, "skipped", "GPW-202"},
		{"fabric bad", "scan", "fabric-dir", fx + "fabric/bad", 1, false, "failed", "GPW-202"},
		{"fabric incomplete", "scan", "fabric-dir", noOpenSM, 3, false, "skipped", "GPW-202"},

		{"partitions good", "ib-partitions", "ufm-dir", fx + "ufm/good", 0, true, "skipped", "never passed"},
		{"partitions bad", "ib-partitions", "ufm-dir", fx + "ufm/bad", 1, false, "failed", "GPW-201"},
		{"partitions bad opensm", "ib-partitions", "fabric-dir", fx + "fabric/bad", 1, false, "failed", "GPW-201"},
		{"partitions incomplete", "ib-partitions", "ufm-dir", noSM, 3, false, "skipped", "Not judged: GPW-202"},

		{"keys bad", "ib-keys", "ufm-dir", fx + "ufm/bad", 1, false, "failed", "GPW-202"},
		{"keys opensm good", "ib-keys", "fabric-dir", fx + "fabric/good", 0, true, "skipped", "does not say which keys"},
		{"keys incomplete", "ib-keys", "ufm-dir", noSM, 3, false, "skipped", "GPW-202"},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, code := aicvStep(t, bin, "--report="+c.report, "--source="+c.source, "--input="+c.input)
			if code != c.exit || *o.Success != c.success {
				t.Errorf("exit %d success %v, want %d %v: %+v", code, *o.Success, c.exit, c.success, o)
			}
			state, text := o.state(), o.Operations["no_isolation_finding"].Error+o.Operations["no_isolation_finding"].SkipReason
			if c.report != "scan" {
				state, text = "failed", o.Error
				if o.Skipped {
					state, text = "skipped", o.SkipReason
				}
				if o.Keys != nil || o.Partitions != nil {
					t.Errorf("a failure or a skip must carry no evidence: %+v", o)
				}
			}
			if state != c.state || !strings.Contains(text, c.text) {
				t.Errorf("%s %q, want %s with %q", state, text, c.state, c.text)
			}
		})
	}

	// A pattern that matches no tenant would otherwise read as a pass.
	t.Run("narrowed tenants", func(t *testing.T) {
		cfg := filepath.Join(t.TempDir(), "scan.yaml")
		if err := os.WriteFile(cfg, []byte("tenantNamespaces: [no-such-*]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		o, _ := aicvStep(t, bin, "--source=slurm-dir", "--input="+fx+"slurm/good")
		if o.state() != "passed" {
			t.Fatalf("control: %+v", o)
		}
		o, _ = aicvStep(t, bin, "--source=dir", "--input="+fx+"good", "--config="+cfg)
		if o.state() != "skipped" || !strings.Contains(o.Operations["no_isolation_finding"].SkipReason, "no-such-*") {
			t.Errorf("%+v", o)
		}
	})

	t.Run("keys good", func(t *testing.T) {
		o, code := aicvStep(t, bin, "--report=ib-keys", "--source=ufm-dir", "--input="+fx+"ufm/good")
		if code != 0 || !*o.Success || o.Skipped || o.Partitions == nil || *o.Partitions != 3 {
			t.Fatalf("exit %d: %+v", code, o)
		}
		for _, name := range []string{"p_key", "management_key"} {
			if c := o.Keys[name].Configured; c == nil || !*c {
				t.Errorf("%s is not configured: %+v", name, o.Keys[name])
			}
		}
		if len(o.Keys) != 7 || o.Keys["node2node_key"].Configured != nil {
			t.Errorf("keys GPUWarden does not read must be null: %+v", o.Keys)
		}
	})
}

// Nothing here may pass or be skipped, and the step must not exit 0.
func TestAICloudValidationStepWithoutAResult(t *testing.T) {
	bin := aicvTools(t)
	bad := "--input=../../test/fixtures/bad"
	fake := func(body string) string {
		p := filepath.Join(t.TempDir(), "fake")
		if err := os.WriteFile(p, []byte("#!/bin/sh\n[ \"$1\" != version ] || { echo 9.9.9; exit 0; }\n"+
			"while [ $# -gt 0 ]; do [ \"$1\" != --json ] || out=$2; shift; done\n"+body+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	report := `{"schemaVersion":"1","tool":{"name":"gpuwarden","version":"9.9.9"},"skippedRules":[],"findings":[],"summary":{"resources":1},"catalogue":{"rules":[]}}`
	write := func(json string, code string) string { return "printf '%s' '" + json + "' >\"$out\"; exit " + code }

	// The control: the fake report as it stands is a pass.
	if o, code := aicvStep(t, fake(write(report, "0")), "--source=dir", bad); code != 0 || o.state() != "passed" {
		t.Fatalf("control: exit %d %+v", code, o)
	}

	for name, c := range map[string]struct {
		bin  string
		args []string
	}{
		"missing binary":    {filepath.Join(t.TempDir(), "absent"), []string{"--source=dir", bad}},
		"broken JSON":       {fake(write(`{"schemaVersion":`, "0")), []string{"--source=dir", bad}},
		"two documents":     {fake(write(report+report, "0")), []string{"--source=dir", bad}},
		"no report":         {fake("exit 0"), []string{"--source=dir", bad}},
		"crash":             {fake(write(report, "2")), []string{"--source=dir", bad}},
		"killed":            {fake("kill -9 $$"), []string{"--source=dir", bad}},
		"other schema":      {fake(write(strings.Replace(report, `"1"`, `"2"`, 1), "0")), []string{"--source=dir", bad}},
		"other tool":        {fake(write(strings.Replace(report, `"name":"gpuwarden"`, `"name":"x"`, 1), "0")), []string{"--source=dir", bad}},
		"code disagrees":    {fake(write(report, "1")), []string{"--source=dir", bad}},
		"wrong version":     {bin, []string{"--source=dir", bad, "--require-version=v0.0.0"}},
		"empty folder":      {bin, []string{"--source=dir", "--input=" + t.TempDir()}},
		"no input":          {bin, []string{"--source=dir", "--input="}},
		"unknown source":    {bin, []string{"--source=", bad}},
		"partitions of k8s": {bin, []string{"--report=ib-partitions", "--source=dir", bad}},
		"platform of slurm": {bin, []string{"--source=slurm-dir", "--input=../../test/fixtures/slurm/good", "--platform=openshift"}},
	} {
		t.Run(name, func(t *testing.T) {
			o, code := aicvStep(t, c.bin, c.args...)
			if code != 2 || *o.Success || o.Skipped || o.state() != "failed" || o.Error == "" {
				t.Errorf("exit %d: %+v", code, o)
			}
		})
	}
}

// Text from scanned objects is data.
func TestAICloudValidationStepKeepsNamesAsData(t *testing.T) {
	bin := aicvTools(t)
	dir := t.TempDir()
	mark := filepath.Join(t.TempDir(), "ran")
	name := `x"}\n$(touch ` + mark + `){{ 7*7 }}`
	pod, err := json.Marshal(map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": name, "namespace": "tenant"},
		"spec":     map[string]any{"hostIPC": true, "containers": []any{map[string]any{"name": "c", "image": "i"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pod.yaml"), pod, 0o600); err != nil {
		t.Fatal(err)
	}
	o, code := aicvStep(t, bin, "--source=dir", "--input="+dir)
	if code != 1 || !strings.Contains(o.Error, "tenant/"+name) {
		t.Errorf("exit %d: %q", code, o.Error)
	}
	if _, err := os.Stat(mark); err == nil {
		t.Error("a name was run")
	}
}

// A step without these can hide a later step, or be read by another schema.
func TestAICloudValidationConfigs(t *testing.T) {
	for _, file := range []string{"scan.yaml", "infiniband.yaml"} {
		cfg := yamlDocs(t, filepath.Join(aicvDir, file))[0]
		commands, _ := cfg["commands"].(map[string]any)["gpuwarden"].(map[string]any)
		tests, _ := cfg["tests"].(map[string]any)
		validations, _ := tests["validations"].(map[string]any)
		bound := map[string]bool{}
		for _, v := range validations {
			bound[v.(map[string]any)["step"].(string)] = true
		}
		steps, _ := commands["steps"].([]any)
		if len(steps) == 0 || len(steps) != len(bound) {
			t.Errorf("%s: %d steps and %d with checks", file, len(steps), len(bound))
		}
		for _, s := range steps {
			step := s.(map[string]any)
			if step["continue_on_failure"] != true || step["output_schema"] != "generic" || !bound[step["name"].(string)] {
				t.Errorf("%s: step %v", file, step["name"])
			}
		}
	}
}
