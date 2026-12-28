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
# Another run that finishes the same day while this one is still asking.
if [ -n "${STUB_OTHER_RUN-}" ]; then
	case "$*" in *"-S 2026-03-01T"*) echo other >"$STUB_OTHER_RUN" ;; esac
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
	# A slurmdbd that is down: exit 0, errors and no section of it.
	if [ -n "${STUB_DBD_DOWN-}" ]; then
		echo "sacctmgr: error: Sending PersistInit msg: Connection refused" >&2
		exit 0
	fi
	echo
	echo "SlurmDBD configuration:"
	echo "PidFile                = /run/slurmdbd.pid"
	[ -z "${STUB_PURGE-NONE}" ] || echo "PurgeJobAfter          = ${STUB_PURGE-NONE}"
	[ -z "${STUB_PRIVATE-none}" ] || echo "PrivateData            = ${STUB_PRIVATE-none}"
	echo "SlurmUser              = slurm(990)"
	;;
*"show user"*)
	# A slurmdbd that goes away between the two questions: exit 0 again.
	[ -z "${STUB_USER_DOWN-}" ] || { echo "sacctmgr: error: Connection refused" >&2; exit 0; }
	echo "${STUB_LEVEL-None}" ;;
*) exit 1 ;;
esac
`,
	"sdiag": `#!/usr/bin/env bash
[ "${STUB_QUEUE-0}" != unreadable ] || { echo "sdiag: error: no" >&2; exit 1; }
queue=${STUB_QUEUE-0}
# A queue that drains: empty once the script has waited.
[ "$queue" != drains ] || { queue=7; [ ! -e "$STUB_LOG.slept" ] || queue=0; }
echo "Agent queue size:    0"
echo "DBD Agent queue size: $queue"
`,
	"stat": `#!/usr/bin/env bash
[ -z "${STUB_OWNER-}" ] || { echo "$STUB_OWNER 700"; exit 0; }
PATH=/usr/bin:/bin exec stat "$@"
`,
	"sleep": `#!/usr/bin/env bash
echo "$1" >>"$STUB_LOG.slept"
`,
	"id": `#!/usr/bin/env bash
case $1 in
-u) echo "${STUB_UID:-1000}" ;;
-un) echo "${STUB_USER-tester}" ;;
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

// outDir is a folder that only its owner can write to, in one too.
func outDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{dir, filepath.Dir(dir)} {
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const noon = "2026-03-03T12:00:00Z"

func TestExportsTheLastDaysAndCorrelateReadsThem(t *testing.T) {
	dir := outDir(t)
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
	dir := outDir(t)
	for _, now := range []string{"2026-03-28T23:30:00Z", "2026-03-29T22:30:00Z", "2026-03-30T00:25:00Z"} {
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
	dir := outDir(t)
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
		dir := outDir(t)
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
	dir := outDir(t)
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
		dir := outDir(t)
		r := export(t, dir, noon, "", c.env...)
		if r.code != c.code || (c.code != 0) != (len(files(t, dir)) == 0) {
			t.Errorf("%s: exit %d, want %d, files %v\n%s", name, r.code, c.code, files(t, dir), r.msg)
		}
		if c.code == 5 && !strings.Contains(r.msg, "PrivateData") {
			t.Errorf("%s: %s", name, r.msg)
		}
	}
}

func TestSlurmdbdThatCannotBeReached(t *testing.T) {
	dir := outDir(t)
	r := export(t, dir, noon, "", "STUB_DBD_DOWN=1")
	if r.code != 3 || len(files(t, dir)) != 0 || !strings.Contains(r.msg, "cannot reach slurmdbd") ||
		!strings.Contains(r.msg, "Connection refused") || strings.Contains(r.msg, "PrivateData") {
		t.Errorf("exit %d, files %v\n%s", r.code, files(t, dir), r.msg)
	}
}

// The advice names root once, also when root is who runs the script.
func TestDirectoryOfAnotherUserMessage(t *testing.T) {
	for user, want := range map[string]string{"root": "belongs to root\n", "tester": "belongs to root or tester\n"} {
		r := export(t, outDir(t), noon, "", "STUB_OWNER=4242", "STUB_USER="+user)
		if r.code != 4 || !strings.HasSuffix(r.msg, want) {
			t.Errorf("%s: exit %d\n%q", user, r.code, r.msg)
		}
	}
}

func TestSlurmdbdThatFailsOnShowUser(t *testing.T) {
	dir := outDir(t)
	r := export(t, dir, noon, "", "STUB_PRIVATE=jobs", "STUB_USER_DOWN=1")
	if r.code != 3 || len(files(t, dir)) != 0 || !strings.Contains(r.msg, "Connection refused") {
		t.Errorf("exit %d, files %v\n%s", r.code, files(t, dir), r.msg)
	}
}

// Two runs at once must not write over each other's file.
func TestAFileOfAnotherRunIsNotWrittenOver(t *testing.T) {
	dir := outDir(t)
	day := filepath.Join(dir, "sacct-2026-03-01.txt")
	r := export(t, dir, noon, "", "STUB_OTHER_RUN="+day)
	b, err := os.ReadFile(day)
	if r.code != 0 || err != nil || string(b) != "other\n" {
		t.Errorf("exit %d, %v, %q\n%s", r.code, err, b, r.msg)
	}
	if got := files(t, dir); len(got) != 2 {
		t.Errorf("files %v", got)
	}
}

func TestUsageAndDirectory(t *testing.T) {
	if r := export(t, filepath.Join(t.TempDir(), "absent"), noon, ""); r.code != 4 {
		t.Errorf("absent directory: exit %d %s", r.code, r.msg)
	}
}

func mkdir(t *testing.T, path string, mode os.FileMode) string {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// Whoever can write to the folder, or to one above it, can put links in the
// way of a script that runs as root, or files that pass for exports.
func TestAFolderThatOthersCanWriteToIsRefused(t *testing.T) {
	for name, c := range map[string]struct {
		parent, out os.FileMode
		code        int
	}{
		"private":                  {0o700, 0o700, 0},
		"others can read":          {0o755, 0o755, 0},
		"the group can write":      {0o700, 0o770, 4},
		"everybody can write":      {0o700, 0o707, 4},
		"sticky, the folder":       {0o700, 0o777 | os.ModeSticky, 4},
		"a parent others write to": {0o777, 0o700, 4},
		// Like /tmp: others cannot rename or remove what is not theirs.
		"a sticky parent": {0o777 | os.ModeSticky, 0o700, 0},
	} {
		base := outDir(t)
		parent := mkdir(t, filepath.Join(base, "p"), c.parent)
		out := mkdir(t, filepath.Join(parent, "out"), c.out)
		r := export(t, out, noon, "")
		if r.code != c.code || (c.code != 0) != (len(files(t, out)) == 0) || (c.code != 0) != (r.log == "") {
			t.Errorf("%s: exit %d, want %d, files %v\n%s", name, r.code, c.code, files(t, out), r.msg)
		}
	}
	base := outDir(t)
	out := mkdir(t, filepath.Join(base, "out"), 0o700)
	if err := os.Symlink(out, filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	if r := export(t, filepath.Join(base, "link"), noon, ""); r.code != 4 || !strings.Contains(r.msg, "symbolic link") {
		t.Errorf("a link: exit %d %s", r.code, r.msg)
	}
}

func TestAnExistingDayMustBeAFileOfTheCaller(t *testing.T) {
	for name, make := range map[string]func(path, other string) error{
		"a link":         func(p, other string) error { return os.Symlink(other, p) },
		"a link to none": func(p, other string) error { return os.Symlink(other+".none", p) },
		"a folder":       func(p, _ string) error { return os.Mkdir(p, 0o700) },
	} {
		dir := outDir(t)
		other := filepath.Join(outDir(t), "other")
		if err := os.WriteFile(other, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := make(filepath.Join(dir, "sacct-2026-03-02.txt"), other); err != nil {
			t.Fatal(err)
		}
		r := export(t, dir, noon, "")
		if r.code != 4 || !strings.Contains(r.msg, "sacct-2026-03-02.txt") || !slices.Contains(files(t, dir), "sacct-2026-03-01.txt") {
			t.Errorf("%s: exit %d %v\n%s", name, r.code, files(t, dir), r.msg)
		}
		if b, _ := os.ReadFile(other); string(b) != "keep" {
			t.Errorf("%s: the other file was written", name)
		}
	}
}

func TestOldWorkFoldersAreRemoved(t *testing.T) {
	dir := outDir(t)
	elsewhere := outDir(t)
	old := time.Now().Add(-72 * time.Hour)
	for _, n := range []string{".gpuwarden-export.killed", ".gpuwarden-export.newone", ".export.theirs"} {
		mkdir(t, filepath.Join(dir, n), 0o700)
		if err := os.WriteFile(filepath.Join(dir, n, "table"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{filepath.Join(dir, ".gpuwarden-export.killed"), filepath.Join(dir, ".export.theirs"), elsewhere} {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(elsewhere, filepath.Join(dir, ".gpuwarden-export.linked")); err != nil {
		t.Fatal(err)
	}
	if r := export(t, dir, noon, ""); r.code != 0 {
		t.Fatalf("exit %d %s", r.code, r.msg)
	}
	want := []string{".export.theirs", ".gpuwarden-export.linked", ".gpuwarden-export.newone", "sacct-2026-03-01.txt", "sacct-2026-03-02.txt"}
	if !slices.Equal(files(t, dir), want) {
		t.Errorf("%v", files(t, dir))
	}
	if _, err := os.Stat(elsewhere); err != nil {
		t.Error(err)
	}
}

func header(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "sacct-2026-03-02.txt"))
	if err != nil {
		t.Fatal(err)
	}
	line, _, _ := strings.Cut(string(b), "\n")
	return line
}

// What slurmctld has not sent to slurmdbd yet is not in sacct.
func TestQueueOfSlurmctld(t *testing.T) {
	for queue, c := range map[string]struct {
		code  int
		files int
		want  string
	}{
		"0":          {0, 2, "queue=empty"},
		"drains":     {0, 2, "queue=empty"},
		"3":          {3, 0, ""},
		"unreadable": {0, 2, "queue=unknown"},
		"odd":        {0, 2, "queue=unknown"},
	} {
		dir := outDir(t)
		r := export(t, dir, noon, "", "STUB_QUEUE="+queue)
		if r.code != c.code || len(files(t, dir)) != c.files {
			t.Errorf("%s: exit %d %v\n%s", queue, r.code, files(t, dir), r.msg)
			continue
		}
		if c.files > 0 && !strings.HasSuffix(header(t, dir), " "+c.want) {
			t.Errorf("%s: %s", queue, header(t, dir))
		}
		if c.code == 3 && !strings.Contains(r.msg, "DBD Agent queue") {
			t.Errorf("%s: %s", queue, r.msg)
		}
	}
}

func TestPurgedDaysAreNotWritten(t *testing.T) {
	const night = "2026-03-03T00:20:00Z"
	both := []string{"sacct-2026-03-01.txt", "sacct-2026-03-02.txt"}
	last := both[1:]
	for name, c := range map[string]struct {
		purge, now string
		code       int
		want       []string
	}{
		"not purged":                 {"NONE", night, 0, both},
		"months":                     {"1 months*", night, 0, both},
		"days":                       {"1 days", night, 0, last},
		"hours":                      {"48 hours", night, 0, last},
		"yesterday may be gone":      {"1 days", noon, 3, nil},
		"a few hours":                {"6 hours*", night, 3, nil},
		"a value nobody can read":    {"soon", night, 3, nil},
		"slurmdbd does not say this": {"", night, 3, nil},
	} {
		dir := outDir(t)
		r := export(t, dir, c.now, "", "STUB_PURGE="+c.purge)
		if r.code != c.code || !slices.Equal(files(t, dir), c.want) {
			t.Errorf("%s: exit %d %v, want %d %v\n%s", name, r.code, files(t, dir), c.code, c.want, r.msg)
		}
		if len(c.want) < 2 && !strings.Contains(r.msg, "PurgeJobAfter") {
			t.Errorf("%s: %s", name, r.msg)
		}
	}
}

func TestADayWaitsAQuarterOfAnHour(t *testing.T) {
	dir := outDir(t)
	if r := export(t, dir, "2026-03-03T00:14:59Z", ""); r.code != 0 || !slices.Equal(files(t, dir), []string{"sacct-2026-03-01.txt"}) {
		t.Fatalf("exit %d %v %s", r.code, files(t, dir), r.msg)
	}
	if r := export(t, dir, "2026-03-03T00:15:00Z", ""); r.code != 0 || len(files(t, dir)) != 2 {
		t.Errorf("exit %d %v %s", r.code, files(t, dir), r.msg)
	}
	if r := export(t, outDir(t), "2099-01-01T12:00:00Z", ""); r.code != 2 {
		t.Errorf("a time in the future: exit %d %s", r.code, r.msg)
	}
}
