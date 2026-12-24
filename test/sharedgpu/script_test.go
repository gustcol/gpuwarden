// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

//go:build unix

// Package sharedgpu tests that lab/gpu/shared-gpu.sh always puts the device
// plugin config back.
package sharedgpu

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const fakeKubectl = `#!/usr/bin/env bash
a="$*"
echo "$a" >>"$ZZ/calls"
case "$a" in
*current-context*) echo fake ;;
*"config view"*) echo https://stub ;;
*"get nodes -o"*) echo n1 ;;
*"get node n1"*)
  n=1; s=none
  [ -f "$ZZ/mode" ] && { n=4; s=$(cat "$ZZ/mode"); }
  echo "{\"metadata\":{\"labels\":{\"nvidia.com/gpu.count\":\"1\",\"nvidia.com/gpu.sharing-strategy\":\"$s\"}},\"status\":{\"allocatable\":{\"nvidia.com/gpu\":\"$n\"}}}" ;;
*"get pods -A"*) echo '{"items":[]}' ;;
*'"name":"gpw-shared-gpu"'*) case "$a" in *timeSlicing*) echo time-slicing ;; *) echo mps ;; esac >"$ZZ/mode" ;;
*"patch clusterpolicies"*) rm -f "$ZZ/mode"; echo RESTORED >>"$ZZ/calls" ;;
*"get clusterpolicies"*) echo '{"spec":{"devicePlugin":{}}}' ;;
*"apply -f -"*) cat >/dev/null ;;
esac
`

// The fake probe prints for a while, as the real one does.
const fakeProbe = `#!/usr/bin/env bash
case "$*" in *-h*) echo "  --allow-fault x"; exit 0 ;; esac
touch "$ZZ/probing"
for _ in 1 2 3 4 5 6 7 8 9 10; do echo probing; sleep 1; done
`

func TestScriptPutsTheConfigBack(t *testing.T) {
	for _, tool := range []string{"bash", "python3", "timeout"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool)
		}
	}
	for name, tc := range map[string]struct {
		sig syscall.Signal
		// lose closes the reader of the script's output first, as a "| tee"
		// that dies of the same Ctrl-C does, or a closed terminal.
		lose bool
	}{
		"interrupted":                    {syscall.SIGINT, false},
		"interrupted and output is gone": {syscall.SIGINT, true},
		"hangup and output is gone":      {syscall.SIGHUP, true},
		"output is gone":                 {0, true},
		"terminated":                     {syscall.SIGTERM, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			write := func(file, body string) string {
				p := filepath.Join(dir, file)
				if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
				return p
			}
			write("kubectl", fakeKubectl)
			probe := write("gw", fakeProbe)
			kube := write("kubeconfig", "x\n")
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			cmd := exec.Command("bash", "../../lab/gpu/shared-gpu.sh", kube, filepath.Join(dir, "out"))
			cmd.Env = append(os.Environ(), "ZZ="+dir, "GPUWARDEN="+probe, "PATH="+dir+":"+os.Getenv("PATH"), "STEADY_SECONDS=1")
			cmd.Stdout, cmd.Stderr = w, w
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			w.Close()
			defer func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }()
			go func() {
				buf := make([]byte, 4096)
				for {
					if _, err := r.Read(buf); err != nil {
						return
					}
				}
			}()
			for i := 0; ; i++ {
				if _, err := os.Stat(filepath.Join(dir, "probing")); err == nil {
					break
				}
				if i > 600 {
					t.Fatal("the probe never started")
				}
				time.Sleep(100 * time.Millisecond)
			}
			if tc.lose {
				r.Close()
			}
			if tc.sig != 0 {
				_ = syscall.Kill(-cmd.Process.Pid, tc.sig)
			}
			done := make(chan struct{})
			go func() { _ = cmd.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(90 * time.Second):
				t.Fatal("the script did not end")
			}
			calls, err := os.ReadFile(filepath.Join(dir, "calls"))
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"RESTORED", "delete pod -n tenant-a", "delete pod -n tenant-b"} {
				if !strings.Contains(string(calls), want) {
					t.Errorf("no %q after the script ended", want)
				}
			}
		})
	}
}
