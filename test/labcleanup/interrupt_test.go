// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package labcleanup

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Runs bash on a terminal of its own, with SIGINT as a shell in a terminal has
// it. When the step says it has started, it sends what WHAT names: Ctrl-C, or
// TERM to the process group of the session or of the step.
const signals = `
import os, pty, signal, sys, time
what, work = sys.argv[1], os.environ["ZZ"]
pid, fd = pty.fork()
if pid == 0:
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    os.execvp("bash", ["bash"] + sys.argv[2:])
out, sent, again = b"", False, False
while True:
    try:
        b = os.read(fd, 4096)
    except OSError:
        break
    if not b:
        break
    out += b
    if not sent and b"step has started" in out:
        if what == "int":
            os.write(fd, b"\x03")
        elif what == "term-session":
            os.killpg(pid, signal.SIGTERM)
        else:
            step = int(open(work + "/step-group").read())
            os.killpg(step, signal.SIGTERM)
        sent = True
    if what == "term-step" and sent and not again and b"cleaning" in out:
        os.killpg(step, signal.SIGTERM)  # a second one, during the clean-up
        again = True
sys.stdout.write(out.decode(errors="replace"))
st = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
sys.exit(st if sent else 99)
`

// The clean-up writes before and between its calls, as toolkit-envvar does.
const signalSession = `set -euo pipefail
SESSION=int SESSION_TITLE=int SESSION_SCRIPT="$ZZ/session.sh"
. "$REPO/lab/gpu/lib.sh"
step preflight 60 - gate   "p"
step slow      60 - -      "slow"
step next      60 - -      "next"
step restore   60 - always "restore"
step_preflight() { pass; }
off() { echo cleaning; kubectl label node n1 gpw- ; echo restoring; kubectl label node n2 gpw-; }
step_slow() {
  echo "$PPID" >"$ZZ/step-group"
  trap 'step_cleanup off' EXIT
  echo "step has started"
  # Ends when the session has noted its signal. A step that gets one ends before.
  until [ -f "$RESULTS/stopped" ]; do command sleep 0.1; done
  echo "goes on"; touch "$ZZ/finished"; pass
}
step_next() { touch "$ZZ/next"; pass; }
step_restore() { touch "$ZZ/restore-ran"; pass; }
run_session "$@"
`

func TestSignalsDuringAStep(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	for what, tc := range map[string]struct {
		exit int
		next bool
	}{
		"int":          {130, false},
		"term-session": {143, false},
		// Only the step gets it: it stops, and the session goes on.
		"term-step": {1, true},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			files := map[string]string{
				"session.sh":  signalSession,
				"bin/kubectl": "#!/bin/sh\ncommand sleep 1\necho \"$*\" >>\"$ZZ/calls\"\n",
			}
			for name, body := range files {
				path := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("timeout", "60", "python3", "-I", "-c", signals, what,
				filepath.Join(dir, "session.sh"), "--results", filepath.Join(dir, "results"))
			cmd.Env = append(os.Environ(), "ZZ="+dir, "REPO="+root, "LAB_HOME="+filepath.Join(dir, "home"),
				"PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"))
			out, _ := cmd.CombinedOutput()
			if code := cmd.ProcessState.ExitCode(); code != tc.exit {
				t.Errorf("exit %d, want %d:\n%s", code, tc.exit, out)
			}
			calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
			if string(calls) != "label node n1 gpw-\nlabel node n2 gpw-\n" {
				t.Errorf("the clean-up did not finish: %q\n%s", calls, out)
			}
			// A signal that the step does not get leaves it to finish its work.
			for name, want := range map[string]bool{"restore-ran": true, "next": tc.next, "finished": what != "term-step"} {
				if _, err := os.Stat(filepath.Join(dir, name)); (err == nil) != want {
					t.Errorf("%s there: %v, want %v:\n%s", name, err == nil, want, out)
				}
			}
		})
	}
}

// Sends a signal each time one of the texts shows up: "text=what", where what is
// int, term, hup, or close, which hangs the terminal up.
const manySignals = `
import os, pty, signal, sys, time
work = os.environ["ZZ"]
plan = [a.split("=", 1) for a in sys.argv[2:]]
pid, fd = pty.fork()
if pid == 0:
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    os.execvp("bash", ["bash", sys.argv[1], "--results", work + "/results"])
out = b""
while True:
    try:
        b = os.read(fd, 4096)
    except OSError:
        break
    if not b:
        break
    out += b
    while plan and plan[0][0].encode() in out:
        what = plan.pop(0)[1]
        if what == "close":
            os.close(fd)
            break
        for _ in range(3):
            if what == "int":
                os.write(fd, b"\x03")
            else:
                os.killpg(pid, signal.SIGTERM if what == "term" else signal.SIGHUP)
            time.sleep(0.1)
    else:
        continue
    break
st = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
sys.stdout.write(out.decode(errors="replace"))
sys.exit(st)
`

const restoreSession = `set -euo pipefail
SESSION=int SESSION_TITLE=int SESSION_SCRIPT="$ZZ/session.sh"
. "$REPO/lab/gpu/lib.sh"
step preflight 60 - gate   "p"
step slow      60 - -      "slow"
step restore   60 - always "restore"
step report    60 - always "report"
step_preflight() { pass; }
off() { echo cleaning; command sleep 1; echo restoring; touch "$ZZ/cleaned"; }
step_slow() { trap 'step_cleanup off' EXIT; echo "slow has started"; command sleep 1; pass; }
step_restore() { echo "restore has started"; command sleep 1; echo putting back; touch "$ZZ/restored"; pass; }
step_report() { touch "$ZZ/reported"; pass; }
# The run ends only when a signal has been noted, also one sent at the summary.
give_back() { until [ -f "$RESULTS/stopped" ]; do command sleep 0.1; done; }
run_session "$@"
`

func TestSeveralSignals(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		plan []string
		exit int
	}{
		"in the step, its clean-up, after it, restore, the summary": {[]string{
			"slow has started=int", "cleaning=int", "-- slow:=int", "restore has started=term", "results: =int",
		}, 130},
		"right after the step":   {[]string{"-- slow:=int"}, 130},
		"between steps":          {[]string{"-- preflight:=term", "== =int"}, 143},
		"first one in restore":   {[]string{"restore has started=int", "-- restore:=hup"}, 130},
		"in the summary":         {[]string{"results: =int"}, 130},
		"hangup, then more":      {[]string{"slow has started=hup", "restore has started=int"}, 129},
		"the terminal goes away": {[]string{"slow has started=close"}, 129},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			session := filepath.Join(dir, "session.sh")
			if err := os.WriteFile(session, []byte(restoreSession), 0o755); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("timeout", append([]string{"60", "python3", "-I", "-c", manySignals, session}, tc.plan...)...)
			cmd.Env = append(os.Environ(), "ZZ="+dir, "REPO="+root, "LAB_HOME="+filepath.Join(dir, "home"))
			out, _ := cmd.CombinedOutput()
			if code := cmd.ProcessState.ExitCode(); code != tc.exit {
				t.Errorf("exit %d, want %d:\n%s", code, tc.exit, out)
			}
			for _, file := range []string{"restored", "reported"} {
				if _, err := os.Stat(filepath.Join(dir, file)); err != nil {
					t.Errorf("not %s:\n%s", file, out)
				}
			}
			summary, err := os.ReadFile(filepath.Join(dir, "results", "summary.md"))
			if err != nil || !strings.Contains(string(summary), "| report | report | PASS |") || !strings.Contains(string(summary), "a person has to read it.") {
				t.Errorf("the summary is cut: %v\n%s\n%s", err, summary, out)
			}
			if tc.plan[0] == "slow has started=close" {
				return // nothing more can be read
			}
			if !strings.Contains(string(out), "DELETE THE VM") {
				t.Errorf("no reminder:\n%s", out)
			}
			if n := strings.Count(string(out), "signal received"); n != 1 {
				t.Errorf("the message came %d times:\n%s", n, out)
			}
		})
	}
}

// The time limit still starts a clean-up: the step has its signals, although the
// session around it ignores them.
func TestTimeLimitStartsTheCleanUp(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	session := filepath.Join(dir, "session.sh")
	// The limit leaves a slow machine the time to get into the step. The step
	// would go on for much longer, and says so if nothing stops it.
	body := strings.NewReplacer(`step slow      60 - -      "slow"`, `step slow      10 - -      "slow"`,
		"command sleep 1; pass", `command sleep 60; touch "$ZZ/ran-on"; pass`,
		`until [ -f "$RESULTS/stopped" ]; do command sleep 0.1; done; }`, `:; }`).Replace(restoreSession)
	if err := os.WriteFile(session, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("timeout", "120", "bash", session, "--results", filepath.Join(dir, "results"))
	cmd.Env = append(os.Environ(), "ZZ="+dir, "REPO="+root, "LAB_HOME="+filepath.Join(dir, "home"))
	out, _ := cmd.CombinedOutput()
	if _, err := os.Stat(filepath.Join(dir, "ran-on")); err == nil {
		t.Errorf("the time limit did not stop the step:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "cleaned")); err != nil || !strings.Contains(string(out), "stopped at the time limit") {
		t.Errorf("no clean-up at the time limit:\n%s", out)
	}
}

const killedSession = `set -euo pipefail
SESSION=int SESSION_TITLE=int SESSION_SCRIPT="$ZZ/session.sh"
. "$REPO/lab/gpu/lib.sh"
step preflight 60 - gate   "p"
step slow      60 - -      "slow"
step next      60 - -      "next"
step restore   60 - always "restore"
step_preflight() { pass; }
step_slow() { touch "$ZZ/started"; until [ -f "$ZZ/release" ]; do command sleep 0.1; done; touch "$ZZ/slow-done"; pass; }
step_next() { touch "$ZZ/next"; pass; }
step_restore() { touch "$ZZ/restored"; pass; }
run_session "$@"
`

// After a kill -9 of the session alone, its child runs only the steps that
// always run, and no new run starts while the child or a step of it works.
func TestSessionKilled(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	for name, childToo := range map[string]bool{"the session": false, "the session and its child": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			session := filepath.Join(dir, "session.sh")
			if err := os.WriteFile(session, []byte(killedSession), 0o755); err != nil {
				t.Fatal(err)
			}
			env := append(os.Environ(), "ZZ="+dir, "REPO="+root, "LAB_HOME="+filepath.Join(dir, "home"))
			again := func() (string, int) {
				cmd := exec.Command("timeout", "60", "bash", session, "--results", filepath.Join(dir, "results2"), "--only", "restore")
				cmd.Env = env
				out, _ := cmd.CombinedOutput()
				return string(out), cmd.ProcessState.ExitCode()
			}
			there := func(file string) bool { _, err := os.Stat(filepath.Join(dir, file)); return err == nil }
			wait := func(what string, done func() bool) {
				for end := time.Now().Add(30 * time.Second); !done(); time.Sleep(100 * time.Millisecond) {
					if time.Now().After(end) {
						t.Fatal("waited for " + what)
					}
				}
			}
			log, err := os.Create(filepath.Join(dir, "log"))
			if err != nil {
				t.Fatal(err)
			}
			defer log.Close()
			first := exec.Command("bash", session, "--results", filepath.Join(dir, "results"))
			first.Env, first.Stdout, first.Stderr = env, log, log
			if err := first.Start(); err != nil {
				t.Fatal(err)
			}
			wait("the step", func() bool { return there("started") })
			if out, code := again(); code != 2 || !strings.Contains(out, "still work") {
				t.Errorf("a second run beside the first: exit %d:\n%s", code, out)
			}
			if err := first.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			_ = first.Wait()
			if childToo {
				was, err := os.ReadFile(filepath.Join(dir, "home", "running"))
				if err != nil {
					t.Fatal(err)
				}
				pid, err := strconv.Atoi(strings.Fields(string(was))[0])
				if err != nil {
					t.Fatal(err)
				}
				if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
					t.Fatal(err)
				}
			}
			if out, code := again(); code != 2 || !strings.Contains(out, "still work") || there("restored") {
				t.Errorf("a run while the step works: exit %d:\n%s", code, out)
			}
			if err := os.WriteFile(filepath.Join(dir, "release"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			wait("the step's end", func() bool { return there("slow-done") })
			if !childToo {
				wait("restore", func() bool { return there("restored") })
			}
			var out string
			var code int
			wait("a run that is let in", func() bool { out, code = again(); return code != 2 })
			if code != 0 || !there("restored") {
				t.Errorf("a run afterwards: exit %d:\n%s", code, out)
			}
			if there("next") {
				t.Error("a step ran after the session was gone")
			}
		})
	}
}

// A note left behind, also one whose number another program has now, holds
// nothing up.
func TestStaleRunningNote(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	session := filepath.Join(dir, "session.sh")
	if err := os.WriteFile(session, []byte(killedSession), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "release"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "home"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, note := range []string{strconv.Itoa(os.Getpid()) + " boot 1\n", "999999999 boot 1\n", "rubbish\n"} {
		if err := os.WriteFile(filepath.Join(dir, "home", "running"), []byte(note), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("timeout", "60", "bash", session, "--results", filepath.Join(dir, "results"), "--only", "restore")
		cmd.Env = append(os.Environ(), "ZZ="+dir, "REPO="+root, "LAB_HOME="+filepath.Join(dir, "home"))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%q: %v\n%s", note, err, out)
		}
	}
}
