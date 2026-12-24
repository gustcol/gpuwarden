// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The lab script must name output that can't be read, not blame its own
// positive control for it.
func TestMemoryHealthScriptNamesUnreadableOutput(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the script is for Linux")
	}
	script, err := filepath.Abs("../../lab/gpu/memory-health.sh")
	if err != nil {
		t.Fatal(err)
	}
	for name, state := range map[string]string{"unknown": "unknown", "with a warning": "warning"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			fake := func(name, body string) string {
				p := filepath.Join(dir, name)
				if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
					t.Fatal(err)
				}
				return p
			}
			smi := fake("nvidia-smi", "echo 'index, ecc.mode.current, ecc.mode.pending'\necho '0, [Unknown Error], [Unknown Error]'")
			warden := fake("gpuwarden", `echo '{"checks":[{"id":"gpu-memory","state":"`+state+
				`","message":"a value of GPU 0 cannot be read and is not judged"},{"id":"gpu-iommu","state":"ok"}]}'`)
			cmd := exec.Command("bash", script, filepath.Join(dir, "results"))
			cmd.Env = append(os.Environ(), "NVIDIA_SMI="+smi, "GPUWARDEN="+warden, "TMPDIR="+dir)
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), "nvidia-smi output can't be read") ||
				strings.Contains(string(out), "FAIL: positive control") {
				t.Errorf("%v: %s", err, out)
			}
		})
	}
}
