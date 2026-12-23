// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Paths follow src/plugins/cgroup of Slurm. All values are synthetic.
func TestParseSlurmCgroup(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"v2 job id", "0::/system.slice/slurmstepd.scope/job_123/step_0/user/task_0\n", "123"},
		{"v2 batch step", "0::/system.slice/slurmstepd.scope/job_123/step_batch/user\n", "123"},
		{"v2 SLUID", "0::/system.slice/slurmstepd.scope/sEKNKTV3WPV500/step_extern/slurm\n", "sEKNKTV3WPV500"},
		{"v2 several slurmd", "0::/system.slice/node1_slurmstepd.scope/job_5/step_interactive/user\n", "5"},
		{"v2 another slice", "0::/compute.slice/slurmstepd.scope/job_5/step_1/user\n", "5"},
		{"v1", "12:devices:/slurm/uid_1001/job_42/step_0\n5:freezer:/slurm/uid_1001/job_42/step_0\n1:name=systemd:/system.slice/slurmd.service\n", "42"},
		{"v1 several slurmd", "3:devices:/slurm_node1/uid_0/job_42/step_batch/task_0\n", "42"},
		{"v1 hierarchies disagree", "3:devices:/slurm/uid_0/job_1\n4:freezer:/slurm/uid_0/job_2\n", ""},
		{"slurmd itself", "0::/system.slice/slurmstepd.scope/system\n", ""},
		{"made by a user", "0::/user.slice/user-1001.slice/user@1001.service/job_1/step_0\n", ""},
		{"a user's scope of that name", "0::/user.slice/slurmstepd.scope/job_1/step_0\n", ""},
		{"deeper down", "0::/system.slice/x.service/slurmstepd.scope/job_1/step_0\n", ""},
		{"no step", "0::/system.slice/slurmstepd.scope/job_1\n", ""},
		{"host", "0::/system.slice/sshd.service\n", ""},
		{"empty", "", ""},
	}
	for _, c := range cases {
		if got := ParseSlurmCgroup(c.in); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// The GPU numbers come from stat, so a renamed device node keeps its number,
// and nvidiactl and nvidia-modeset are not GPUs. A pod is not a Slurm job.
func TestScanProcRecordsSlurmJobAndMinors(t *testing.T) {
	root := fakeProc(t, map[int][]string{
		10: {"/tmp/renamed", "/dev/nvidiactl", "/dev/nvidia-modeset", "/dev/nvidia0"},
	}, map[int]string{10: "0::/system.slice/slurmstepd.scope/job_77/step_0/user/task_0\n"})
	res, err := ScanProcWith(root, ScanOptions{Stat: statByTarget(map[string]DevNode{
		"/tmp/renamed":        {CharDev: true, Major: 195, Minor: 3},
		"/dev/nvidia0":        {CharDev: true, Major: 195, Minor: 0},
		"/dev/nvidiactl":      {CharDev: true, Major: 195, Minor: 255},
		"/dev/nvidia-modeset": {CharDev: true, Major: 195, Minor: 254},
	})})
	if err != nil || len(res.Hits) != 1 {
		t.Fatal(res, err)
	}
	h := res.Hits[0]
	if h.SlurmJob != "77" || h.Cgroup != CgroupHost || !slices.Equal(h.GPUMinors, []int{0, 3}) {
		t.Errorf("%+v", h)
	}
}

// An agent in its own cgroup namespace sees paths that climb out of it.
func TestParseSlurmCgroupNamespace(t *testing.T) {
	for in, want := range map[string]string{
		"0::/../../system.slice/slurmstepd.scope/job_5/step_0/user/task_0":              "5",
		"0::/../slurmstepd.scope/job_5/step_0/user/task_0":                              "5",
		"0::/../../../system.slice/gpu01_slurmstepd.scope/job_5/step_batch/user/task_0": "5",
		"4:devices:/../../slurm/uid_1001/job_5/step_0":                                  "5",
		"0::/../../user.slice/user-1.slice/x.slice/slurmstepd.scope/job_5/step_0":       "",
		"0::/slurmstepd.scope/job_5/step_0":                                             "",
		"0::/../../user-1000.slice/slurmstepd.scope/job_5/step_0":                       "",
		"0::/../x.service/slurmstepd.scope/job_5/step_0":                                "",
		"0::/../x.slice/y/slurmstepd.scope/job_5/step_0":                                "",
	} {
		if got := ParseSlurmCgroup(in + "\n"); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// GPU and capability numbers are written only for a process that is known to
// be outside pods, so pod records keep the shape they had.
func TestScanProcRecordsCapsOutsidePodsOnly(t *testing.T) {
	fds := []string{"/dev/nvidia0", "/dev/nvidia-caps/nvidia-cap2", "/dev/nvidia-caps/nvidia-cap30"}
	root := fakeProc(t, map[int][]string{10: fds, 11: fds, 12: fds}, map[int]string{
		10: "0::/system.slice/slurmstepd.scope/job_77/step_0/user/task_0\n",
		11: podCgroup("cri-containerd"),
	})
	if err := os.WriteFile(filepath.Join(root, "devices"), []byte("Character devices:\n195 nvidia\n235 nvidia-caps\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := ScanProcWith(root, ScanOptions{Stat: statByTarget(map[string]DevNode{
		"/dev/nvidia0":                  {CharDev: true, Major: 195, Minor: 0},
		"/dev/nvidia-caps/nvidia-cap2":  {CharDev: true, Major: 235, Minor: 2},
		"/dev/nvidia-caps/nvidia-cap30": {CharDev: true, Major: 235, Minor: 30},
	})})
	if err != nil || len(res.Hits) != 3 {
		t.Fatal(res, err)
	}
	if h := res.Hits[0]; !slices.Equal(h.GPUMinors, []int{0}) || !slices.Equal(h.CapMinors, []int{2, 30}) {
		t.Errorf("%+v", h)
	}
	// A pod, and a process whose cgroup could not be read.
	for _, h := range res.Hits[1:] {
		if len(h.GPUMinors)+len(h.CapMinors) != 0 {
			t.Errorf("%+v", h)
		}
	}
}
