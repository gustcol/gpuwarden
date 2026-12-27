// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// maxGPUDirs bounds the look into /proc/driver/nvidia/gpus, and maxMinor the
// device number read there.
const (
	maxGPUDirs = 128
	maxMinor   = 1 << 16
)

// gpuUsage makes the records of the GPUs that no pod is named for. No owner is
// guessed: which job used a GPU is for the reader to tell from the gpu_process
// records, by the device number.
func (a *Agent) gpuUsage(base Record, usage []DCGMUsage) []Record {
	minors := deviceMinors(a.cfg.ProcRoot)
	var out []Record
	for _, u := range usage {
		r := base
		r.Type, r.Source, r.NoPod = TypeGPUUsage, SourceDCGM, true
		r.GPU, r.GPUUUID, r.MIG = u.GPU, u.UUID, u.MIG
		r.FBUsedMiB, r.GPUUtilPercent = u.FBUsedMiB, u.UtilPercent
		if m, ok := minors[u.UUID]; ok {
			r.GPUMinors = []int{m}
		}
		out = append(out, r)
	}
	return out
}

// deviceMinors maps the UUID of each GPU to the number of its device file,
// from the information file of the NVIDIA driver. The exporter counts GPUs in
// its own order, which need not be that of the device files. It is empty when
// the driver's files cannot be read.
func deviceMinors(procRoot string) map[string]int {
	out := map[string]int{}
	dir := filepath.Join(procRoot, "driver", "nvidia", "gpus")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries[:min(len(entries), maxGPUDirs)] {
		data, err := readSmall(filepath.Join(dir, e.Name(), "information"))
		if err != nil {
			continue
		}
		uuid, minor := "", -1
		for _, line := range strings.Split(string(data), "\n") {
			key, value, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			switch value = strings.TrimSpace(value); key {
			case "GPU UUID":
				uuid = value
			case "Device Minor":
				if n, err := strconv.ParseUint(value, 10, 32); err == nil && n < maxMinor {
					minor = int(n)
				}
			}
		}
		if uuid != "" && minor >= 0 {
			out[uuid] = minor
		}
	}
	return out
}
