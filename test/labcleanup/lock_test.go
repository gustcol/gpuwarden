// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package labcleanup

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const lockedSession = `set -euo pipefail
SESSION=int SESSION_TITLE=int SESSION_SCRIPT="$ZZ/session.sh"
. "$REPO/lab/gpu/lib.sh"
step preflight 60 - gate "p"
step slow      60 - -    "slow"
step_preflight() { pass; }
step_slow() { echo ran >>"$ZZ/ran"; until [ -f "$ZZ/release" ]; do command sleep 0.1; done; pass; }
run_session "$@"
`

// Of two runs started together exactly one gets in, also over a lock that a
// dead run left.
func TestTwoStartsAtOnce(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	slots := make(chan struct{}, 6)
	for _, gap := range []time.Duration{0, 10 * time.Millisecond} {
		for _, stale := range []bool{false, true} {
			for i := range 15 {
				t.Run(fmt.Sprintf("%v apart, stale %v, %d", gap, stale, i), func(t *testing.T) {
					t.Parallel()
					slots <- struct{}{}
					defer func() { <-slots }()
					dir := t.TempDir()
					session := filepath.Join(dir, "session.sh")
					files := map[string]string{session: lockedSession}
					if stale {
						files[filepath.Join(dir, "home/lock/7")] = "999999999 boot 1\n"
					}
					for path, body := range files {
						if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
							t.Fatal(err)
						}
					}
					var cmds [2]*exec.Cmd
					var outs [2]strings.Builder
					for n := range cmds {
						cmd := exec.Command("timeout", "60", "bash", session, "--results", filepath.Join(dir, fmt.Sprint("results", n)))
						cmd.Env = append(os.Environ(), "ZZ="+dir, "REPO="+root, "LAB_HOME="+filepath.Join(dir, "home"))
						cmd.Stdout, cmd.Stderr = &outs[n], &outs[n]
						cmds[n] = cmd
					}
					if err := cmds[0].Start(); err != nil {
						t.Fatal(err)
					}
					time.Sleep(gap)
					if err := cmds[1].Start(); err != nil {
						t.Fatal(err)
					}
					// The run that got in stays in its step until the other one has
					// ended, however slow that one is.
					var codes [2]int
					ended := make(chan error, 2)
					for n, cmd := range cmds {
						go func() {
							var ee *exec.ExitError
							err := cmd.Wait()
							if errors.As(err, &ee) {
								codes[n], err = ee.ExitCode(), nil
							}
							ended <- err
						}()
					}
					release := func() {
						if err := os.WriteFile(filepath.Join(dir, "release"), nil, 0o600); err != nil {
							t.Error(err)
						}
					}
					for n := range 2 {
						select {
						case err := <-ended:
							if err != nil {
								t.Error(err)
							}
							if n == 0 {
								release()
							}
						case <-time.After(45 * time.Second):
							// Both got in.
							release()
							if err := <-ended; err != nil {
								t.Error(err)
							}
						}
					}
					ran, err := os.ReadFile(filepath.Join(dir, "ran"))
					if err != nil || string(ran) != "ran\n" || codes[0]+codes[1] != 2 {
						t.Errorf("ran %q, exits %v:\n%s\n%s", ran, codes, outs[0].String(), outs[1].String())
					}
				})
			}
		}
	}
}
