// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package records

import (
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func syslogDays(t *testing.T, year int, logs []io.Reader) (string, Stats) {
	t.Helper()
	evs, st, err := SSHDLog(logs, year, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range evs {
		got = append(got, e.Time.Format(time.DateOnly))
	}
	return strings.Join(got, " "), st
}

func syslogLines(stamps ...string) (s string) {
	for _, stamp := range stamps {
		s += stamp + " node-1 sshd[1]: " + good + "\n"
	}
	return s
}

func TestSyslogStepsBack(t *testing.T) {
	for _, c := range []struct {
		name   string
		stamps []string
		want   string
	}{
		{"back over New Year", []string{"Jan  2 10:00:00", "Dec 30 10:00:00", "Jan  3 10:00:00"}, "2023-01-02 2023-01-03"},
		{"further over New Year", []string{"Jan 10 10:00:00", "Dec 11 10:00:00", "Jan 11 10:00:00"}, "2023-01-10 2023-01-11"},
		{"100 days back", []string{"Jun 10 10:00:00", "Mar  1 10:00:00", "Jun 11 10:00:00"}, "2023-06-10"},
		{"five months over New Year", []string{"Jun  5 10:00:00", "Jan 10 10:00:00", "Feb  1 10:00:00"}, "2023-06-05"},
	} {
		got, st := syslogDays(t, 2023, readers(syslogLines(c.stamps...)))
		if got != c.want || !st.Incomplete() {
			t.Error(c.name, got, st.NotJudged)
		}
	}
}

// A long watch is logged when it ends, so it does not move the start of the
// log back to when it was opened.
func TestLongWatchIsNotTheStartOfTheLog(t *testing.T) {
	watch := `{"kind":"Event","apiVersion":"audit.k8s.io/v1","stage":"ResponseComplete","verb":"watch",` +
		`"requestReceivedTimestamp":"2026-03-01T02:50:00.000000Z","stageTimestamp":"2026-03-01T02:58:00.000000Z"}` + "\n"
	log := watch + auditLine("1", "carol", "pods", "", "later", "2026-03-01T02:59:00", "")
	evs, st, err := Kube(readers(savedPod("u", "p", "2026-03-01T02:55:00", "")), readers(log))
	healthy(t, "watch", 2, evs, st, err)
}

func TestSyslogNewYearInOneFile(t *testing.T) {
	got, st := syslogDays(t, 2023, readers(syslogLines("Dec 20 10:00:00", "Jan  3 10:00:00", "Feb  1 10:00:00")))
	if got != "2023-12-20 2024-01-03 2024-02-01" || st.Incomplete() {
		t.Error(got, st.NotJudged)
	}
}

// A new year between two files is taken only when their times prove the order.
func TestSyslogYearBetweenFiles(t *testing.T) {
	file := func(stamp string, written time.Time) io.Reader {
		f, err := os.CreateTemp(t.TempDir(), "secure")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		if _, err := f.WriteString(syslogLines(stamp)); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(f.Name(), written, written); err != nil {
			t.Fatal(err)
		}
		return f
	}
	day := func(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 12, 0, 0, 0, time.UTC) }
	old := func() io.Reader { return file("Dec 30 12:00:00", day(2025, 12, 30)) }
	cur := func() io.Reader { return file("Jan  2 12:00:00", day(2026, 1, 2)) }

	got, st := syslogDays(t, 2025, []io.Reader{old(), cur()})
	if got != "2025-12-30 2026-01-02" || st.Incomplete() {
		t.Error("rotated files:", got, st.NotJudged)
	}
	// Times of a copy made later prove nothing.
	copied := []io.Reader{file("Dec 30 12:00:00", day(2026, 5, 1)), file("Jan  2 12:00:00", day(2026, 5, 2))}
	if got, st = syslogDays(t, 2025, copied); got != "2025-12-30" || !st.Incomplete() {
		t.Error("copies:", got, st.NotJudged)
	}
	if got, st = syslogDays(t, 2025, readers(syslogLines("Dec 30 12:00:00"), syslogLines("Jan  2 12:00:00"))); got != "2025-12-30" || !st.Incomplete() {
		t.Error("no files:", got, st.NotJudged)
	}
	if got, st = syslogDays(t, 2026, []io.Reader{cur(), old()}); got != "2026-01-02" || !st.Incomplete() {
		t.Error("newest first:", got, st.NotJudged)
	}
	// Months that run forward, but the times say the second file is older.
	newer := file("Jan  5 12:00:00", day(2026, 1, 5))
	older := file("Oct  5 12:00:00", day(2025, 10, 5))
	if got, st = syslogDays(t, 2026, []io.Reader{newer, older}); got != "2026-01-05" || !st.Incomplete() {
		t.Error("older second:", got, st.NotJudged)
	}
}

// A user ID has 32 bits. More, or less than 0, is a line that cannot be read.
func TestAuditdUserIDRange(t *testing.T) {
	line := func(uid string) string {
		return "type=SYSCALL msg=audit(1772366400.250:7): arch=c000003e syscall=59 success=yes ppid=1 pid=42 uid=" + uid + " exe=\"/a\"\n"
	}
	evs, st, err := Auditd("node-1", readers(line("4294967294")))
	if err != nil || st.Incomplete() || len(evs) != 1 || evs[0].Proc == nil || evs[0].Proc.UID == nil || *evs[0].Proc.UID != 4294967294 {
		t.Errorf("highest user ID: %+v %+v %v", evs, st, err)
	}
	for _, uid := range []string{"4294967296", "-1", "18446744073709551616"} {
		if evs, st, err := Auditd("node-1", readers(line(uid))); err != nil || len(evs) != 0 || !st.Incomplete() {
			t.Errorf("uid %s: %+v %+v %v", uid, evs, st, err)
		}
	}
}

// A create request is a login of its user, from the address the API server
// saw: the last one. The others are what the client sent.
func TestKubeAuditLogins(t *testing.T) {
	ips := `,"sourceIPs":["203.0.113.66","192.0.2.7"]`
	log := auditLine("1", "alice", "pods", "", "a", "2026-03-01T03:00:00", ips) +
		auditLine("2", "alice", "pods", "", "b", "2026-03-01T03:00:05", ips) +
		auditLine("3", controllerUser, "pods", "", "c", "2026-03-01T03:00:06", ips)
	evs, _, err := Kube(readers(list()), readers(log))
	if err != nil {
		t.Fatal(err)
	}
	var logins []string
	for _, e := range evs {
		if e.Login != nil {
			logins = append(logins, e.User+" "+e.Login.Source+" "+e.Login.SourceNet)
		}
	}
	if len(logins) != 1 || logins[0] != "alice 192.0.2.7 192.0.2.0/24" {
		t.Error(logins)
	}
}
