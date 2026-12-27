// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
)

// The running program passes only against its own file, not against another
// file with the same content, and not where there is no file.
func TestSameFileOfARunningProgram(t *testing.T) {
	sleep, err := os.Open("/bin/sleep")
	if err != nil {
		t.Skip(err)
	}
	defer sleep.Close()
	data, err := io.ReadAll(sleep)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	own, other := filepath.Join(dir, "daemon"), filepath.Join(dir, "copy")
	for _, p := range []string{own, other} {
		if err := os.WriteFile(p, data, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(own, "30")
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	running := "/proc/" + strconv.Itoa(cmd.Process.Pid) + "/exe"
	if same, checked := sameFile(running, own); !same || !checked {
		t.Error("the program's own file did not pass")
	}
	// Another file and no file are both answers, a process that is not there
	// is none.
	for _, p := range []string{other, filepath.Join(dir, "none")} {
		if same, checked := sameFile(running, p); same || !checked {
			t.Errorf("%s: same %v, checked %v", filepath.Base(p), same, checked)
		}
	}
	if same, checked := sameFile(filepath.Join(dir, "none"), own); same || checked {
		t.Errorf("no process: same %v, checked %v", same, checked)
	}
}
