// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
)

// isolationRun evaluates one of the two rules on the saved output of a cluster
// with one node that has shards.
func isolationRun(t *testing.T, id, release, plugin, cgroup, namespace string) (found []string, incomplete string) {
	t.Helper()
	in := map[string][]byte{
		"config": []byte("SLURM_VERSION = " + release + "\nNamespaceType = " + plugin + "\nTaskPlugin = task/affinity,task/cgroup\n"),
		"node":   []byte("NodeName=gpu1 Gres=gpu:2,shard:8\nNodeName=gpu2 Gres=gpu:2\n"),
		"cgroup": []byte(cgroup),
	}
	if namespace != "" {
		in["namespace"] = []byte(namespace)
	}
	res := collect.BuildSlurm(in)
	rs, err := DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	rs = slices.DeleteFunc(rs, func(r Rule) bool { return r.ID != id })
	out, err := Run(context.Background(), rs, res.Resources, Options{NotCollected: res.NotCollected, Details: res.Details})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range out.Findings {
		found = append(found, f.Message)
	}
	for _, s := range SettingNotes(rs, res.Resources, Options{}) {
		if s.Reason == SkipSetting {
			incomplete += s.Detail
		}
	}
	return found, incomplete
}

func TestSlurmShardMemory(t *testing.T) {
	const on = "ConstrainDevices=yes\nConstrainDeviceMemory=yes\n"
	for name, c := range map[string]struct {
		release, cgroup string
		findings        int
		doubt           bool
	}{
		"set":                   {"26.11.1", on, 0, false},
		"left out":              {"26.11.1", "ConstrainDevices=yes\n", 1, false},
		"without devices":       {"26.11.1", "ConstrainDeviceMemory=yes\n", 1, false},
		"older release":         {"26.05.2", "ConstrainDevices=yes\n", 0, false},
		"newer, left out":       {"27.05.0", "ConstrainDevices=yes\n", 0, true},
		"newer, devices off":    {"27.05.0", "ConstrainDevices=no\n", 1, false},
		"unreadable, left out":  {"x", "ConstrainDevices=yes\n", 0, true},
		"unreadable, set to no": {"x", "ConstrainDevices=yes\nConstrainDeviceMemory=no\n", 1, false},
		"cgroup v1":             {"26.11.1", on + "CgroupPlugin=cgroup/v1\n", 1, false},
		"cgroups off":           {"26.11.1", on + "CgroupPlugin=disabled\n", 1, false},
		"cgroup autodetect":     {"26.11.1", on + "CgroupPlugin=autodetect\n", 0, false},
	} {
		found, doubt := isolationRun(t, "GPW-123", c.release, "namespace/tmpfs", c.cgroup, "")
		if len(found) != c.findings || (doubt != "") != c.doubt {
			t.Errorf("%s: %q, doubt %q", name, found, doubt)
		}
		for _, f := range found {
			if !strings.HasPrefix(f, "GPU node gpu1 has shard GRES") {
				t.Errorf("%s: %q", name, f)
			}
		}
	}
}

func TestSlurmNamespaceDirs(t *testing.T) {
	const base = "defaults:\n  base_path: /var/nvme/ns\n"
	node := func(options string) string {
		return base + "node_confs:\n  - nodes: \"gpu[1-2]\"\n    options:\n" + options
	}
	for name, c := range map[string]struct {
		file     string
		findings int
		doubt    bool
		release  string
	}{
		"defaults":                  {file: base},
		"no base_path":              {file: "defaults:\n  dirs: /tmp,/dev/shm\n", findings: 1},
		"nothing":                   {file: "{}\n", findings: 1},
		"base_path none":            {file: "defaults:\n  base_path: None\n", findings: 1},
		"no shm":                    {file: base + "  dirs: /tmp/,/var/tmp\n", findings: 1},
		"dir_confs":                 {file: base + "  dir_confs:\n    - path: /tmp\n    - path: /dev/shm\n"},
		"dir_confs wins over dirs":  {file: base + "  dir_confs:\n    - path: /tmp\n  dirs: /tmp,/dev/shm\n", findings: 1},
		"dir_confs on 25.11":        {file: base + "  dir_confs:\n    - path: /tmp\n", doubt: true, release: "25.11.9"},
		"one node off":              {file: base + "node_confs:\n  - nodes: [gpu2]\n    options:\n      base_path: none\n", findings: 1},
		"every node overridden":     {file: "node_confs:\n  - nodes: \"gpu[1-2]\"\n    options:\n      base_path: /x\n"},
		"the override fixes it":     {file: "defaults:\n  dirs: /var/tmp\n  base_path: /x\nnode_confs:\n  - nodes: \"gpu[1-2]\"\n    options:\n      dirs: /tmp,/dev/shm\n"},
		"override leaves shm out":   {file: node("      dirs: /tmp\n"), findings: 2},
		"the first entry counts":    {file: node("      base_path: /y\n") + "  - nodes: gpu1\n    options:\n      base_path: none\n"},
		"a script may mount":        {file: base + "  dirs: /tmp\n  init_script: /etc/slurm/ns.sh\n", doubt: true},
		"a script and nothing else": {file: base + "  clone_ns_script: /etc/slurm/ns.sh\n"},
		"missing":                   {doubt: true},
		"unknown key":               {file: base + "  dir: /tmp\n", doubt: true},
		"not yaml":                  {file: "BasePath=/x\n", doubt: true},
		"two documents":             {file: base + "---\n" + base, doubt: true},
		"node list cut":             {file: base + "node_confs:\n  - nodes: \"gpu[1-\"\n    options:\n      base_path: none\n", doubt: true},
	} {
		release := c.release
		if release == "" {
			release = "26.11.1"
		}
		found, doubt := isolationRun(t, "GPW-124", release, "namespace/linux", "ConstrainDevices=yes\n", c.file)
		if len(found) != c.findings || (doubt != "") != c.doubt {
			t.Errorf("%s: %q, doubt %q", name, found, doubt)
		}
		for _, f := range found {
			if strings.Contains(f, "/var/nvme") {
				t.Errorf("%s shows a path of the file: %q", name, f)
			}
		}
	}
	if found, doubt := isolationRun(t, "GPW-124", "26.11.1", "namespace/tmpfs", "", ""); len(found) != 0 || doubt != "" {
		t.Errorf("tmpfs: %q %q", found, doubt)
	}
}

func FuzzSlurmNamespaces(f *testing.F) {
	f.Add("defaults:\n  base_path: /x\n  dirs: /tmp\nnode_confs:\n  - nodes: \"gpu[1-4]\"\n    options:\n      dir_confs: [{path: /tmp}]\n")
	f.Add("a: &a [*a]\n")
	f.Fuzz(func(t *testing.T, data string) {
		res := collect.BuildSlurm(map[string][]byte{"namespace": []byte(data),
			"config": []byte("SLURM_VERSION = 26.11.1\nNamespaceType = namespace/linux\n")})
		slurmNamespaces(res.Resources[0], res.Resources)
	})
}

func TestSlurmShardMemoryOfOneDevice(t *testing.T) {
	rs, err := DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	rs = slices.DeleteFunc(rs, func(r Rule) bool { return r.ID != "GPW-123" })
	for name, c := range map[string]struct {
		gres, types, taskPlugin string
		findings                int
		doubt                   string
	}{
		"device left out":     {gres: "Name=gpu File=/dev/nvidia0 DmemRegion=OFF NodeName=gpu[1-2]\nName=gpu File=/dev/nvidia1\n", findings: 1},
		"left out everywhere": {gres: "Name=gpu File=/dev/nvidia0 DmemRegion=off\n", findings: 1},
		"another node":        {gres: "Name=gpu File=/dev/nvidia0 DmemRegion=off NodeName=gpu2\n"},
		"no TaskPlugin":       {taskPlugin: "-", doubt: "no TaskPlugin"},
		"spaces around =":     {gres: "Name = gpu File = /dev/nvidia0 DmemRegion = off\n", findings: 1},
		"MIG instances":       {types: "1g.10gb", doubt: "MIG"},
		"MIG in gres.conf":    {gres: "Name=gpu Type=a100_1g.5gb File=/dev/nvidia-caps/cap1 NodeName=gpu1\n", doubt: "MIG"},
	} {
		kind := c.types
		if kind == "" {
			kind = "a100"
		}
		config := "SLURM_VERSION = 26.11.1\n"
		if c.taskPlugin != "-" {
			config += "TaskPlugin = task/cgroup\n"
		}
		in := map[string][]byte{
			"config": []byte(config),
			"node":   []byte("NodeName=gpu1 Gres=gpu:" + kind + ":2,shard:8\n"),
			"cgroup": []byte("ConstrainDevices=yes\nConstrainDeviceMemory=yes\nCgroupPlugin=cgroup/v2\n"),
		}
		in["gres"] = []byte("Name=gpu File=/dev/nvidia0\n")
		if c.gres != "" {
			in["gres"] = []byte(c.gres)
		}
		res := collect.BuildSlurm(in)
		out, err := Run(context.Background(), rs, res.Resources, Options{NotCollected: res.NotCollected, Details: res.Details})
		if err != nil {
			t.Fatal(err)
		}
		doubt := ""
		for _, s := range SettingNotes(rs, res.Resources, Options{}) {
			doubt += s.Detail
		}
		if len(out.Findings) != c.findings || (c.doubt == "") != (doubt == "") || !strings.Contains(doubt, c.doubt) {
			t.Errorf("%s: %v, doubt %q", name, out.Findings, doubt)
		}
	}
}

// With the plugin off no script runs, so a script leaves no doubt. An unknown
// key is named by its line.
func TestSlurmNamespaceScriptWhileOff(t *testing.T) {
	for _, file := range []string{
		"defaults:\n  init_script: /x.sh\n  base_path: none\n",
		"defaults:\n  init_script: /x.sh\n",
	} {
		found, doubt := isolationRun(t, "GPW-124", "26.11.1", "namespace/linux", "", file)
		if len(found) == 0 || doubt != "" {
			t.Errorf("%q: %q, doubt %q", file, found, doubt)
		}
	}
	found, doubt := isolationRun(t, "GPW-124", "26.11.1", "namespace/linux", "", "defaults:\n  base_path: /n\n  secretkey: 1\n")
	if len(found) != 0 || !strings.Contains(doubt, "(line 3)") || strings.Contains(doubt, "secretkey") {
		t.Errorf("%q, doubt %q", found, doubt)
	}
}

// What the files cannot show leaves a note: no pass, and the scan stays
// complete.
func TestSlurmShardMemoryNotCovered(t *testing.T) {
	const on = "ConstrainDevices=yes\nConstrainDeviceMemory=yes\n"
	const v2 = on + "CgroupPlugin=cgroup/v2\n"
	const gpu, inc = "Name=gpu File=/dev/nvidia0\n", "Include /etc/slurm/more\n"
	rs, err := DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	rs = slices.DeleteFunc(rs, func(r Rule) bool { return r.ID != "GPW-123" })
	for name, c := range map[string]struct {
		cgroup, gres, note string
		notJudged          bool
	}{
		"all set":                       {cgroup: v2, gres: gpu},
		"autodetect":                    {cgroup: on + "CgroupPlugin=autodetect\n", gres: gpu, note: "autodetect"},
		"default":                       {cgroup: on, gres: gpu, note: "autodetect"},
		"set after the include":         {cgroup: inc + v2, gres: gpu},
		"settings before the include":   {cgroup: v2 + inc, gres: gpu, note: "Include line of cgroup.conf", notJudged: true},
		"the plugin before the include": {cgroup: "CgroupPlugin=cgroup/v2\n" + inc + on, gres: gpu, note: "can change CgroupPlugin"},
		"commented out":                 {cgroup: v2 + "# " + inc, gres: gpu},
		"no gres.conf":                  {cgroup: v2, note: "gres.conf was not read"},
		"an include in gres.conf":       {cgroup: v2, gres: gpu + inc, note: "gres.conf has an Include line"},
	} {
		in := map[string][]byte{
			"config": []byte("SLURM_VERSION = 26.11.1\nTaskPlugin = task/cgroup\n"),
			"node":   []byte("NodeName=gpu1 Gres=gpu:2,shard:8\n"),
			"cgroup": []byte(c.cgroup),
		}
		if c.gres != "" {
			in["gres"] = []byte(c.gres)
		}
		res := collect.BuildSlurm(in)
		note, notJudged := "", false
		for _, s := range SettingNotes(rs, res.Resources, Options{}) {
			notJudged = notJudged || s.Reason == SkipSetting
			note += s.Detail
		}
		if (c.note == "") != (note == "") || !strings.Contains(note, c.note) || notJudged != c.notJudged || strings.Contains(note, "/etc/slurm/more") {
			t.Errorf("%s: note %q, not judged %v", name, note, notJudged)
		}
	}
}
