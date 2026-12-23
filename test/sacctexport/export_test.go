// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package sacctexport tests deploy/slurm/gpuwarden-sacct-export.sh with a
// stand-in sacct and sacctmgr, and reads what it writes with correlate.
package sacctexport

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate"
)

const script = "../../deploy/slurm/gpuwarden-sacct-export.sh"

// The stand-ins are driven by STUB_* variables. sacct prints one job that
// waits for the columns it is asked for, so an unknown column shows.
var stubs = map[string]string{
	"sacct": `#!/usr/bin/env bash
if [ "$1" = --helpformat ]; then
	echo "Account             AdminComment        AllocTRES           ${STUB_COLUMNS-Cluster             Restarts}"
	echo "JobID               JobName             NodeList            User"
	exit 0
fi
echo "$TZ|${SLURM_TIME_FORMAT-unset}|${SLURM_CLUSTERS-unset}|$*" >>"$STUB_LOG"
while [ $# -gt 1 ]; do
	case $1 in
	-S) start=$2 ;;
	-o) columns=$2 ;;
	esac
	shift
done
[ "$STUB_MODE" != nothing ] || exit 0
echo "${columns//,/|}"
if [ "$STUB_MODE" = halfway ]; then
	printf '1|u|a|gpu|COMPL'
	echo "sacct: error: connection to slurmdbd lost" >&2
	exit 1
fi
if [ "$STUB_MODE" = silent-cut ]; then
	printf '1|u|a|gpu|COMPL'
	exit 0
fi
if [ "$STUB_MODE" = error-exit-0 ]; then
	echo "sacct: error: something" >&2
fi
if [ "$STUB_MODE" = fail-one-day ] && [ "${start%T*}" = 2026-03-01 ]; then
	exit 1
fi
if [ "$STUB_MODE" = empty ]; then
	exit 0
fi
for ((i = 1; i <= ${STUB_ROWS:-1}; i++)); do
	row=
	IFS=, read -ra names <<<"$columns"
	for name in "${names[@]}"; do
		case $name in
		JobID) v=$i ;;
		User) v=u ;;
		Account) v=a ;;
		Partition) v=gpu ;;
		State) v=COMPLETED ;;
		Start) v=${start%T*}T01:00:00 ;;
		End) v=${start%T*}T02:00:00 ;;
		NodeList) v=s1 ;;
		AllocTRES) v=gres/gpu=2 ;;
		Cluster) v=c ;;
		Restarts) v=0 ;;
		*) v=$'a name|with\na break' ;;
		esac
		row+="$v|"
	done
	echo "${row%|}"
done
`,
	"sacctmgr": `#!/usr/bin/env bash
case "$*" in
"show configuration")
	echo "Configuration data as of 2026-03-02T00:00:00"
	echo "PrivateData            = ${STUB_LOCAL_PRIVATE:-none}"
	echo
	echo "SlurmDBD configuration:"
	echo "PidFile                = /run/slurmdbd.pid"
	[ -z "${STUB_PRIVATE-none}" ] || echo "PrivateData            = ${STUB_PRIVATE-none}"
	echo "SlurmUser              = slurm(990)"
	;;
*"show user"*) echo "${STUB_LEVEL-None}" ;;
*) exit 1 ;;
esac
`,
	"id": `#!/usr/bin/env bash
case $1 in
-u) echo "${STUB_UID:-1000}" ;;
-un) echo tester ;;
esac
`,
}

type run struct {
	out  string // directory of the exports
	log  string // arguments sacct was run with
	code int
	msg  string
}

// export runs the script at now with the stand-ins; limit is a shell command
// run first.
func export(t *testing.T, dir, now string, limit string, env ...string) run {
	t.Helper()
	// The script is for Linux hosts and uses GNU date.
	if err := exec.Command("date", "-u", "-d", "@0").Run(); err != nil {
		t.Skip("no GNU date")
	}
	bin := t.TempDir()
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	at, err := time.Parse(time.RFC3339, now)
	if err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(bin, "sacct.log")
	cmd := exec.Command("bash", "-c", limit+`"$0" "$@"`, script, "-o", dir, "-n", "2")
	cmd.Env = append([]string{"PATH=" + bin + ":" + os.Getenv("PATH"), "STUB_LOG=" + log,
		fmt.Sprintf("GPUWARDEN_EXPORT_NOW=%d", at.Unix()), "TZ=Europe/Amsterdam", "SLURM_TIME_FORMAT=relative", "SLURM_CLUSTERS=other"}, env...)
	msg, err := cmd.CombinedOutput()
	r := run{out: dir, msg: string(msg)}
	if exit, ok := err.(*exec.ExitError); ok {
		r.code = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(log)
	r.log = string(b)
	return r
}

func files(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names
}

func load(t *testing.T, dir string, names []string) *correlate.Dataset {
	t.Helper()
	d := correlate.NewDataset()
	for _, n := range names {
		if err := d.LoadSacct(filepath.Join(dir, n), time.UTC); err != nil {
			t.Fatal(err)
		}
		if _, ok := d.Export(); !ok {
			t.Fatalf("%s is not read as an export", n)
		}
	}
	return d
}

const noon = "2026-03-03T12:00:00Z"

func TestExportsTheLastDaysAndCorrelateReadsThem(t *testing.T) {
	dir := t.TempDir()
	r := export(t, dir, noon, "")
	want := []string{"sacct-2026-03-01.txt", "sacct-2026-03-02.txt"}
	if r.code != 0 || !slices.Equal(files(t, dir), want) {
		t.Fatalf("exit %d %v\n%s", r.code, files(t, dir), r.msg)
	}
	for _, line := range []string{
		"UTC|unset|unset|-a -D -X -P --local -S 2026-03-02T00:00:00 -E 2026-03-03T00:00:00 -o JobID,User,Account,Partition,State,Start,End,NodeList,AllocTRES,Cluster,Restarts",
		"-S 2026-03-01T00:00:00 -E 2026-03-02T00:00:00",
	} {
		if !strings.Contains(r.log, line) {
			t.Errorf("sacct was not run as %q:\n%s", line, r.log)
		}
	}
	if st, err := os.Stat(filepath.Join(dir, want[0])); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v %v", st.Mode(), err)
	}
	d := load(t, dir, want)
	if len(d.Jobs) != 2 {
		t.Errorf("%+v", d.Jobs)
	}

	// A second run adds nothing and changes nothing.
	before, _ := os.ReadFile(filepath.Join(dir, want[1]))
	r = export(t, dir, noon, "")
	after, _ := os.ReadFile(filepath.Join(dir, want[1]))
	if r.code != 0 || r.log != "" || string(before) != string(after) {
		t.Errorf("exit %d, sacct ran: %q", r.code, r.log)
	}
}

// The periods meet at UTC midnight whatever the local clock does. Europe moves
// its clocks on 29 March 2026.
func TestDaysMeetAcrossADaylightSavingChange(t *testing.T) {
	dir := t.TempDir()
	for _, now := range []string{"2026-03-28T23:30:00Z", "2026-03-29T22:30:00Z", "2026-03-30T00:05:00Z"} {
		if r := export(t, dir, now, ""); r.code != 0 {
			t.Fatalf("%s: exit %d %s", now, r.code, r.msg)
		}
	}
	names := files(t, dir)
	want := []string{"sacct-2026-03-26.txt", "sacct-2026-03-27.txt", "sacct-2026-03-28.txt", "sacct-2026-03-29.txt"}
	if !slices.Equal(names, want) {
		t.Fatalf("%v", names)
	}
	var last time.Time
	for i, n := range names {
		one := load(t, dir, []string{n})
		w, _ := one.Export()
		if i > 0 && !w.Start.Equal(last) {
			t.Errorf("%s starts at %s, the day before ends at %s", n, w.Start, last)
		}
		last = w.End
	}
}

func TestOldSlurmWithoutSomeColumns(t *testing.T) {
	dir := t.TempDir()
	r := export(t, dir, noon, "", "STUB_COLUMNS=Cluster")
	if r.code != 0 || !strings.Contains(r.log, "AllocTRES,Cluster\n") || strings.Contains(r.log, "Restarts") {
		t.Fatalf("exit %d %s\n%s", r.code, r.msg, r.log)
	}
	load(t, dir, files(t, dir))
	if strings.Contains(r.log, "JobName") {
		t.Error("job names are exported")
	}
}

func TestNothingIsLeftOfAFailedExport(t *testing.T) {
	for name, c := range map[string]struct {
		limit string
		env   []string
		code  int
		want  string
	}{
		"sacct fails halfway":        {env: []string{"STUB_MODE=halfway"}, code: 3, want: "connection to slurmdbd lost"},
		"output cut, exit 0":         {env: []string{"STUB_MODE=silent-cut"}, code: 3, want: "cut"},
		"an error on stderr, exit 0": {env: []string{"STUB_MODE=error-exit-0"}, code: 3, want: "reported an error"},
		"a day without jobs":         {env: []string{"STUB_MODE=empty"}, code: 0},
		"sacct prints nothing":       {env: []string{"STUB_MODE=nothing"}, code: 3, want: "no header"},
		// ulimit -f counts blocks of 1024 bytes: writes fail as on a full disk.
		"the disk is full": {limit: "trap '' XFSZ; ulimit -f 4; ", env: []string{"STUB_ROWS=500"}, code: 3, want: "write"},
	} {
		dir := t.TempDir()
		r := export(t, dir, noon, c.limit, c.env...)
		if r.code != c.code || !strings.Contains(r.msg, c.want) {
			t.Errorf("%s: exit %d, want %d with %q\n%s", name, r.code, c.code, c.want, r.msg)
		}
		if c.code != 0 && len(files(t, dir)) != 0 {
			t.Errorf("%s: left %v", name, files(t, dir))
		}
	}
}

func TestADayThatFailsDoesNotStopTheOthers(t *testing.T) {
	dir := t.TempDir()
	r := export(t, dir, noon, "", "STUB_MODE=fail-one-day")
	if r.code != 3 || !slices.Equal(files(t, dir), []string{"sacct-2026-03-02.txt"}) {
		t.Errorf("exit %d %v\n%s", r.code, files(t, dir), r.msg)
	}
}

func TestOnlyACallerWhoSeesAllJobsExports(t *testing.T) {
	for name, c := range map[string]struct {
		env  []string
		code int
	}{
		"nothing is private":        {[]string{"STUB_PRIVATE=none"}, 0},
		"private, a plain user":     {[]string{"STUB_PRIVATE=accounts,jobs,usage"}, 5},
		"private, root":             {[]string{"STUB_PRIVATE=jobs", "STUB_UID=0"}, 0},
		"private, SlurmUser":        {[]string{"STUB_PRIVATE=jobs", "STUB_UID=990"}, 0},
		"private, an operator":      {[]string{"STUB_PRIVATE=jobs", "STUB_LEVEL=Operator"}, 0},
		"private, an administrator": {[]string{"STUB_PRIVATE=jobs", "STUB_LEVEL=Administrator"}, 0},
		"only usage is private":     {[]string{"STUB_PRIVATE=usage,users"}, 0},
		"slurm.conf does not count": {[]string{"STUB_PRIVATE=none", "STUB_LOCAL_PRIVATE=jobs"}, 0},
		"private in slurmdbd only":  {[]string{"STUB_PRIVATE=jobs", "STUB_LOCAL_PRIVATE=none"}, 5},
		"slurmdbd does not say":     {[]string{"STUB_PRIVATE="}, 5},
	} {
		dir := t.TempDir()
		r := export(t, dir, noon, "", c.env...)
		if r.code != c.code || (c.code != 0) != (len(files(t, dir)) == 0) {
			t.Errorf("%s: exit %d, want %d, files %v\n%s", name, r.code, c.code, files(t, dir), r.msg)
		}
		if c.code == 5 && !strings.Contains(r.msg, "PrivateData") {
			t.Errorf("%s: %s", name, r.msg)
		}
	}
}

func TestUsageAndDirectory(t *testing.T) {
	if r := export(t, filepath.Join(t.TempDir(), "absent"), noon, ""); r.code != 4 {
		t.Errorf("absent directory: exit %d %s", r.code, r.msg)
	}
}
