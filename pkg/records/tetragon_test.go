// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package records

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/events"
)

const tgExec = `{"process_exec":{"process":{"exec_id":"a","pid":10,"uid":0,"binary":"/bin/sh","arguments":"SECRET_ARG","cwd":"SECRET_CWD","environment_variables":[{"key":"T","value":"SECRET_ENV"}],"flags":"execve clone","start_time":"2026-03-01T10:00:00Z","pod":{"namespace":"tenant-a","name":"job-0","uid":"u1","pod_labels":{"k":"SECRET_LABEL"}}},"parent":{"pid":1,"binary":"/usr/bin/shim","arguments":"SECRET_PARENT"}},"node_name":"n1","time":"2026-03-01T10:00:00.1Z"}`

func tgExit() string {
	return strings.Replace(strings.Replace(tgExec, "process_exec", "process_exit", 1), `"time":"2026-03-01T10:00:00.1Z"`, `"time":"2026-03-01T10:00:05Z"`, 1)
}

func tetragon(t *testing.T, in string) ([]events.Event, Stats) {
	t.Helper()
	evs, st, err := Tetragon([]io.Reader{strings.NewReader(in)})
	if err != nil {
		t.Fatal(err)
	}
	return evs, st
}

// noSecret fails when anything of the output carries a command line or the
// environment.
func noSecret(t *testing.T, evs []events.Event, st Stats) {
	t.Helper()
	b, err := json.Marshal([]any{evs, st})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("SECRET")) {
		t.Errorf("secret in output: %s", b)
	}
}

func TestTetragonExecAndExit(t *testing.T) {
	for _, in := range []string{tgExec + "\n" + tgExit() + "\n", tgExit() + "\n" + tgExec + "\n"} {
		evs, st := tetragon(t, in)
		noSecret(t, evs, st)
		if len(evs) != 1 || len(st.NotJudged) > 0 {
			t.Fatalf("%+v %+v", evs, st)
		}
		e := evs[0]
		if e.Kind != events.KindProc || e.Source != "tetragon" || e.Node != "n1" || e.Namespace != "tenant-a" || e.Pod != "job-0" || e.PodUID != "u1" ||
			e.Proc.PID != 10 || e.Proc.PPID != 1 || *e.Proc.UID != 0 || e.Proc.Binary != "/bin/sh" || e.Proc.Cgroup != "kubepods" ||
			e.Proc.End == nil || e.Proc.End.Sub(e.Time).Seconds() != 5 || e.Time.Second() != 0 {
			t.Errorf("%+v %+v", e, e.Proc)
		}
	}
	// An exit alone still says that the process ran.
	if evs, _ := tetragon(t, tgExit()); len(evs) != 1 || evs[0].Proc.End == nil {
		t.Errorf("%+v", evs)
	}
}

func TestTetragonRealExport(t *testing.T) {
	b, err := os.ReadFile("../../test/fixtures/tetragon/tetragon.log")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte("SECRET_ARG_marker")) {
		t.Fatal("the fixture lost its marker")
	}
	evs, st := tetragon(t, string(b))
	noSecret(t, evs, st)
	if len(evs) == 0 || len(st.NotJudged) > 0 {
		t.Fatalf("an ordinary export: %d events, %+v", len(evs), st)
	}
	b, err = os.ReadFile("../../test/fixtures/tetragon/ratelimit.log")
	if err != nil {
		t.Fatal(err)
	}
	if _, st := tetragon(t, string(b)); len(st.NotJudged) != 1 {
		t.Errorf("dropped events: %+v", st)
	}
}

// A line that is there twice is read once, also without an exec_id to merge
// by.
func TestTetragonRepeat(t *testing.T) {
	line := strings.Replace(tgExec, `"exec_id":"a",`, ``, 1)
	evs, st := tetragon(t, line+"\n"+line+"\n")
	if len(evs) != 1 || len(st.NotJudged) != 0 {
		t.Fatal(evs, st)
	}
}

func TestTetragonNotJudged(t *testing.T) {
	sub := func(a, b string) string { return strings.Replace(tgExec, a, b, 1) }
	for name, line := range map[string]string{
		"cut":           tgExec[:len(tgExec)/2],
		"other file":    `{"flow":{"verdict":"FORWARDED"}}`,
		"not JSON":      `SECRET_ARG not json`,
		"bad type":      sub(`"pid":10`, `"pid":"SECRET_ARG"`),
		"bad time":      sub(`"start_time":"2026-03-01T10:00:00Z"`, `"start_time":"SECRET_ARG"`),
		"no pid":        sub(`"pid":10,`, ``),
		"huge pid":      sub(`"pid":10`, `"pid":4294967296`),
		"no node":       sub(`"node_name":"n1",`, ``),
		"missed":        sub(`execve clone`, `execve miss`),
		"no pod name":   sub(`"pod":{"namespace":"tenant-a","name":"job-0",`, `"docker":"abc","pod":{`),
		"throttled":     `{"process_throttle":{"type":"THROTTLE_START","cgroup":"x"},"node_name":"n1"}`,
		"rate limited":  `{"rate_limit_info":{"number_of_dropped_process_events":"2"},"node_name":"n1"}`,
		"new pod, same": tgExec + "\n" + sub(`"name":"job-0"`, `"name":"job-9"`),
		"other binary":  tgExec + "\n" + sub("/bin/sh", "/usr/bin/true"),
		"other uid":     tgExec + "\n" + sub(`"uid":0`, `"uid":1000`),
		"other start":   tgExec + "\n" + sub(`10:00:00Z`, `10:00:01Z`),
		"no start":      sub(`"start_time":"2026-03-01T10:00:00Z",`, ``),
		"early exit":    strings.Replace(tgExit(), "10:00:05Z", "09:00:00Z", 1),
		"two exits":     tgExit() + "\n" + strings.Replace(tgExit(), "10:00:05Z", "10:00:09Z", 1),
	} {
		evs, st := tetragon(t, line+"\n")
		if strings.Contains(line, "\n") && len(evs) != 0 {
			t.Errorf("%s: one of two won: %+v", name, evs[0].Proc)
		}
		noSecret(t, evs, st)
		if len(st.NotJudged) == 0 {
			t.Errorf("%s: judged: %+v", name, evs)
		}
	}
	// Other events are not lost processes.
	if _, st := tetragon(t, `{"process_kprobe":{},"node_name":"n1"}`+"\n"); len(st.NotJudged) != 0 || len(st.Notes) != 1 {
		t.Errorf("kprobe: %+v", st)
	}
}

// A program name with terminal codes is cleaned, and a long one is cut and
// kept.
func TestTetragonNames(t *testing.T) {
	evs, st := tetragon(t, strings.Replace(tgExec, "/bin/sh", `/tmp/\u001b[2J`+strings.Repeat("x", 5000), 1))
	if len(evs) != 1 || len(st.NotJudged) > 0 || strings.ContainsRune(evs[0].Proc.Binary, 0x1b) || len(evs[0].Proc.Binary) > 4100 {
		t.Fatalf("%+v %+v", evs, st)
	}
}

func TestTetragonTwoClusters(t *testing.T) {
	a := strings.Replace(tgExec, `"node_name"`, `"cluster_name":"a","node_name"`, 1)
	_, _, err := Tetragon([]io.Reader{strings.NewReader(a + "\n" + strings.Replace(a, `"cluster_name":"a"`, `"cluster_name":"b"`, 1) + "\n")})
	if err == nil {
		t.Fatal("no error")
	}
}

func FuzzTetragon(f *testing.F) {
	f.Add([]byte(tgExec + "\n" + tgExit() + "\n"))
	f.Add([]byte("{\"process_exit\":{\"process\":null}}\n{\"rate_limit_info\":{}}\n\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		evs, _, err := Tetragon([]io.Reader{bytes.NewReader(data)})
		if err != nil {
			return
		}
		for _, e := range evs {
			if err := e.Validate(); err != nil {
				t.Fatal(err)
			}
			if _, err := json.Marshal(e); err != nil {
				t.Fatal(err)
			}
		}
	})
}
