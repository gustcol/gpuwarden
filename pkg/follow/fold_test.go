// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package follow_test

import (
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/follow"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// Two processes of a kind are kept for a round and a third is folded away. One
// that differs in anything that is judged is of another kind: without the pod
// in the key, the processes of one tenant could fold away those of another.
func TestFoldingKeepsWhatDiffers(t *testing.T) {
	uid := 1000
	for name, change := range map[string]func(*telemetry.Record){
		"node":         func(r *telemetry.Record) { r.Node = "n2" },
		"namespace":    func(r *telemetry.Record) { r.Namespace = "team-b" },
		"pod":          func(r *telemetry.Record) { r.Pod = "other" },
		"pod uid":      func(r *telemetry.Record) { r.PodUID = "u2" },
		"container":    func(r *telemetry.Record) { r.Container = "sidecar" },
		"container id": func(r *telemetry.Record) { r.ContainerID = "c2" },
		"comm":         func(r *telemetry.Record) { r.Comm = "miner" },
		"exe":          func(r *telemetry.Record) { r.Exe = "/tmp/miner" },
		"cgroup":       func(r *telemetry.Record) { r.Cgroup = "system.slice" },
		"match":        func(r *telemetry.Record) { r.Match = "maps" },
		"devices":      func(r *telemetry.Record) { r.Devices = []string{"/dev/nvidia1"} },
		"slurm job":    func(r *telemetry.Record) { r.SlurmJob = "7" },
		"unit":         func(r *telemetry.Record) { r.SystemdUnit = "x.service" },
		"verified":     func(r *telemetry.Record) { r.ExeVerified = true },
		"mismatch":     func(r *telemetry.Record) { r.ExeMismatch = true },
		"uid":          func(r *telemetry.Record) { r.UID = &uid },
		"mount ns":     func(r *telemetry.Record) { r.MountNS = 2 },
		"round":        func(r *telemetry.Record) { r.Time = r.Time.Add(time.Second) },
	} {
		f := follow.New(options(), []string{"a"})
		base := correlate.TRec{Record: telemetry.Record{Type: telemetry.TypeGPUProcess, Time: at(1), Node: "n1", Namespace: "team-a", Pod: "train",
			PodUID: "u1", Container: "main", ContainerID: "c1", Comm: "python3", Exe: "/usr/bin/python3", Cgroup: "kubepods", Devices: []string{"/dev/nvidia0"}}}
		for i, want := range []bool{false, false, true} {
			r := base
			pid := i + 1
			r.PID = &pid
			if got := follow.Folded(f, &r); got != want {
				t.Fatalf("process %d folded: %t", i+1, got)
			}
		}
		other := base
		change(&other.Record)
		if follow.Folded(f, &other) {
			t.Errorf("a process with another %s was folded away", name)
		}
	}
}
