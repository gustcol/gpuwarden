// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package labcleanup

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The clean-up functions of the steps, with every delete, patch and uninstall
// failing when STUCK is set.
const unconfirmedStep = `set -euo pipefail
. lab/gpu/lib.sh
. lab/gpu/k8s.sh
. lab/gpu/two-node-rules.sh
. lab/gpu/two-node-agent.sh
GPU_NS=gpu-operator N1=n1 N2=n2 JOB_NS_A=a JOB_NS_B=b DL="$STEP_DIR" STEP_BAD=0
: >"$STEP_DIR/driver"
: >"$STEP_DIR/volcano.yaml"
kc() {
  case " $* " in
    *" delete "* | *" patch "*) [ -z "$STUCK" ] ;;
    *" get namespace "*) echo two-node:two-node ;;
  esac
}
ns_mark() { echo two-node; }
helm_lab() { [ -z "$STUCK" ]; }
toolkit_policy() { [ -z "$STUCK" ]; }
mig_set() { [ -z "$STUCK" ]; }
until_ok() { shift; "$@"; }
log() { :; }
labels_back() { :; }
wait_node() { :; }
gpu_back() { :; }
replicas_back() { :; }
kueue_only_ours() { :; }
kueue_remove() { kc delete kueue || unconfirmed "kueue"; }
`

func TestCleanUpNotConfirmed(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, body, stuck string) (int, bool, string) {
		t.Helper()
		dir := t.TempDir()
		cmd := exec.Command("timeout", "60", "bash", "-c", unconfirmedStep+body)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "STEP_DIR="+dir, "LAB_HOME="+dir, "STUCK="+stuck)
		out, err := cmd.CombinedOutput()
		exit := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			exit = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		_, err = os.Stat(filepath.Join(dir, "passed"))
		return exit, err == nil, string(out)
	}
	cases := map[string]string{"before the end of the step": "clean_rules\nrules_end\n"}
	for _, fn := range []string{"clean_rules", "agent_off", "ts_cleanup", "mig_cleanup", "metrics_cleanup", "metrics_off",
		"volcano_off", "sharing_off", "dra_off", "hami_off", "toolkit_off", "kueue_off"} {
		cases[fn] = "trap 'step_cleanup " + fn + "' EXIT\npass\n"
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if exit, _, out := run(t, body, "1"); exit != 10 {
				t.Errorf("nothing could be removed: exit %d, want 10 (FAIL):\n%s", exit, out)
			}
			if exit, passed, out := run(t, body, ""); exit != 0 || !passed {
				t.Errorf("all is removed: exit %d, passed %v:\n%s", exit, passed, out)
			}
		})
	}
}

// Every clean-up of a step goes through step_cleanup.
func TestCleanUpTraps(t *testing.T) {
	for _, file := range []string{"k8s.sh", "two-node.sh", "two-node-rules.sh", "two-node-agent.sh"} {
		body, err := os.ReadFile(filepath.Join("../../lab/gpu", file))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(body), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "trap ") && strings.HasSuffix(line, " EXIT") && line != "trap - EXIT" &&
				!strings.HasPrefix(line, "trap 'step_cleanup ") && !strings.HasPrefix(line, `trap "cp `) {
				t.Errorf("%s: %s", file, line)
			}
		}
	}
}
