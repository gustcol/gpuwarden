// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The plugin stack as a packaged install has it: scontrol prints
// PlugStackConfig as (null), plugstack.conf sits next to slurm.conf and the
// Pyxis line is a link in plugstack.conf.d. lab/slurm/collect.sh has to copy
// both, or the scan does not see Pyxis at all.
func TestSlurmCollectScriptPlugstack(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not there")
	}
	script, err := filepath.Abs("../../lab/slurm/collect.sh")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(script); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	etc, bin, out := filepath.Join(root, "slurm"), filepath.Join(root, "bin"), filepath.Join(root, "out")
	share := filepath.Join(root, "share")
	for _, d := range []string{filepath.Join(etc, "plugstack.conf.d"), bin, share} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, text string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(etc, "plugstack.conf"), "include "+etc+"/plugstack.conf.d/*\n", 0o644)
	write(filepath.Join(share, "pyxis.conf"), "required /usr/local/lib/slurm/spank_pyxis.so runtime_path=/tmp/pyxis\n", 0o644)
	if err := os.Symlink(filepath.Join(share, "pyxis.conf"), filepath.Join(etc, "plugstack.conf.d", "pyxis.conf")); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(bin, "scontrol"), "#!/bin/sh\necho 'PlugStackConfig         = (null)'\necho 'SLURM_CONF              = "+etc+"/slurm.conf'\n", 0o755)

	cmd := exec.Command(bash, script, out)
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	log, err := cmd.CombinedOutput()
	// 3: there is no cgroup.conf or gres.conf here.
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != 3) {
		t.Fatalf("collect.sh: %v\n%s", err, log)
	}

	conf, unread, _ := readPlugstack(out)
	if len(unread) != 0 {
		t.Fatalf("not read: %s\n%s", strings.Join(unread, "; "), log)
	}
	lines, _ := conf["lines"].([]any)
	if len(lines) != 1 || lines[0].(map[string]any)["runtime_path"] != "/tmp/pyxis" {
		t.Fatalf("Pyxis lines = %v\n%s", lines, log)
	}
}
