// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package records

import (
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gustcol/gpuwarden/pkg/events"
)

// The readers for accepted SSH logins.
//
// sshd writes the line in auth_log (auth.c):
//
//	Accepted <method>[/<submethod>] for <user> from <address> port <port> ssh2[: <detail>]
//
// https://github.com/openssh/openssh-portable/blob/master/auth.c
//
// A client chooses the user name of a failed login, and it may hold the words
// of an accepted one. So only a message that starts with "Accepted" counts,
// which the message of a failed login never does, and the whole of it has to
// match. sshd escapes line breaks and control characters in what it logs
// (log.c, LOG_VIS), so a name cannot start a new line.
//
// Any local user can write any message to syslog under the name sshd. The
// journal records who really wrote it in fields that start with "_", which a
// client cannot set
// (https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html).
// A syslog text file does not keep them, so its logins are marked unverified.
var (
	acceptedStart = regexp.MustCompile(`^Accepted [^ ]+ for `)
	accepted      = regexp.MustCompile(`^Accepted ([a-z0-9-]+)(?:/[^ ]+)? for ([^ ]+) from ([^ ]+) port ([0-9]{1,5}) ssh2(: .*)?$`)
)

const reasonBadLogin = "accepted login lines that could not be read, such as a user name with a space"

// login reads one sshd message. ok is false for any other message.
func login(msg string, t time.Time, node string, st *Stats) (e events.Event, ok bool) {
	if !acceptedStart.MatchString(msg) {
		return e, false
	}
	m := accepted.FindStringSubmatch(msg)
	if m == nil || !utf8.ValidString(msg) || strings.ContainsFunc(msg, unicode.IsControl) || len(m[2]) > maxNameBytes {
		st.notJudged(reasonBadLogin)
		return e, false
	}
	addr, err := netip.ParseAddr(m[3])
	if err != nil {
		st.notJudged(reasonBadLogin)
		return e, false
	}
	source := addr.WithZone("").Unmap().String()
	method := m[1]
	if method == "publickey" && strings.Contains(m[5], "-CERT ") {
		method = "certificate"
	}
	return events.Event{Kind: events.KindLogin, Source: "sshd", Time: t, Node: text(node), User: text(m[2]),
		Login: &events.Login{Service: "sshd", Method: method, Outcome: "accepted", Source: source, SourceNet: events.SourceNet(source)}}, true
}

// journalValue reads a field of journalctl -o json: a string, or a list of
// bytes when it is not printable text. Anything else (the field was sent
// twice, or it is too long and null) is not read.
func journalValue(raw json.RawMessage) (string, bool) {
	var s string
	if len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, &s) == nil {
		return s, true
	}
	var nums []int
	if json.Unmarshal(raw, &nums) != nil || nums == nil {
		return "", false
	}
	b := make([]byte, len(nums))
	for i, n := range nums {
		if n < 0 || n > 255 {
			return "", false
		}
		b[i] = byte(n)
	}
	return string(b), true
}

var sshdComms = []string{"sshd", "sshd-session", "sshd-auth"}

// fromSSHD says whether the trusted fields show that the sshd of the host
// wrote the entry: it runs as root in a system unit named after ssh. A
// container, a user session and any other user's process fail this.
func fromSSHD(uid, comm, cgroup string) bool {
	if uid != "0" || !slices.Contains(sshdComms, comm) || !strings.HasPrefix(cgroup, "/system.slice/") {
		return false
	}
	unit, _, _ := strings.Cut(strings.TrimPrefix(cgroup, "/system.slice/"), "/")
	return strings.HasPrefix(unit, "ssh") || strings.HasPrefix(unit, "system-ssh")
}

// SSHDJournal reads `journalctl -o json` output and returns the accepted
// logins that sshd itself wrote.
func SSHDJournal(logs []io.Reader) ([]events.Event, Stats, error) {
	var st Stats
	var out []events.Event
	dup := repeats{}
	for _, r := range logs {
		err := eachJSONLine(r, &st, func(_ int, line []byte) error {
			var f map[string]json.RawMessage
			if json.Unmarshal(line, &f) != nil || f == nil {
				st.notJudged("journal " + reasonBadLine)
				return nil
			}
			get := func(name string) string { v, _ := journalValue(f[name]); return v }
			msg, ok := journalValue(f["MESSAGE"])
			sshd := fromSSHD(get("_UID"), get("_COMM"), get("_SYSTEMD_CGROUP"))
			if !ok {
				if sshd {
					st.notJudged("journal entries of sshd without a readable message (use journalctl --all)")
				}
				return nil
			}
			if !acceptedStart.MatchString(msg) {
				return nil
			}
			if !sshd {
				if slices.Contains(sshdComms, get("SYSLOG_IDENTIFIER")) || slices.Contains(sshdComms, get("_COMM")) {
					st.notJudged("lines that claim an accepted login but were not written by the sshd service of the host")
				}
				return nil
			}
			us, err := strconv.ParseInt(get("__REALTIME_TIMESTAMP"), 10, 64)
			node := get("_HOSTNAME")
			if err != nil || us <= 0 || us >= 1<<55 || node == "" || len(node) > maxNameBytes {
				st.notJudged(reasonBadLogin)
				return nil
			}
			// The cursor names the entry in its journal.
			id := []byte(get("__CURSOR"))
			if len(id) == 0 {
				id = line
			}
			if dup.seen(id, &st) {
				return nil
			}
			e, ok := login(msg, time.UnixMicro(us).UTC(), node, &st)
			if !ok {
				return nil
			}
			out, err = add(out, e, &st)
			return err
		})
		if err != nil {
			return nil, st, err
		}
	}
	return out, st, nil
}

// acceptedTag finds an accepted login of sshd wherever it stands in a line,
// for the lines whose header cannot be read.
var acceptedTag = regexp.MustCompile(`sshd(?:-session|-auth)?(?:\[[0-9]+\])?: Accepted `)

// cutAccepted finds the rest of an accepted login whose line was cut inside its
// header, at the start of a line.
var cutAccepted = regexp.MustCompile(`^(?:[^ ]{0,32}: )?Accepted [^ ]+ for `)

// programHeader reads the program of a syslog line.
var programHeader = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2}T[^ ]+|[A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2}) [^ ]+ ([^ :\[]+)(?:\[[0-9]+\])?: `)

// The header of a syslog line: an RFC 3339 time or the traditional
// "Jan  2 15:04:05", the host, and the program with its PID.
var syslogLine = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2}T[^ ]+|[A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2}) ([^ ]+) sshd(?:-session|-auth)?\[[0-9]+\]: (.*)$`)

// SSHDLog reads /var/log/secure or auth.log. Every login is marked
// unverified, because the file does not say who wrote a line.
//
// Traditional time stamps have no year and no zone. year is the year of the
// first line (0 when it is not known), and the files must be given oldest
// first. A new year that falls between two files is used only when their order
// is proven by the files' own times (see fileTimes). A gap of a year or more
// cannot be seen.
func SSHDLog(logs []io.Reader, year int, loc *time.Location) ([]events.Event, Stats, error) {
	var st Stats
	if loc == nil {
		loc = time.UTC
	}
	var out []events.Event
	clock := syslogClock{year: year, loc: loc}
	dup := repeats{}
	for _, r := range logs {
		mod := modTime(r)
		clock.open(mod)
		var last []byte // the last line of any program
		err := eachLine(r, &st, func(_ int, line []byte) error {
			last = append(last[:0], line...)
			m := syslogLine.FindSubmatch(line)
			if m == nil {
				// Another program's line may quote these words, as sudo
				// does with a command.
				if h := programHeader.FindSubmatch(line); h != nil && !slices.Contains(sshdComms, string(h[2])) {
					return nil
				}
				if acceptedTag.Match(line) || cutAccepted.Match(line) {
					st.notJudged("login lines whose header cannot be read")
				}
				return nil
			}
			// Before the clock: a file given twice must not move the year on.
			if dup.seen(line, &st) {
				return nil
			}
			msg := string(m[3])
			if strings.HasPrefix(msg, "message repeated ") && strings.Contains(msg, ": [ Accepted ") {
				st.notJudged("repeated logins that syslog wrote as one line")
			}
			t, why := clock.read(string(m[1]))
			if why != "" {
				if acceptedStart.MatchString(msg) {
					st.notJudged(why)
				}
				return nil
			}
			e, ok := login(msg, t.UTC(), string(m[2]), &st)
			if !ok {
				return nil
			}
			e.Login.Unverified = true
			st.note("logins from a text log are unverified: any local user can write such a line")
			var err error
			out, err = add(out, e, &st)
			return err
		})
		if err != nil {
			return nil, st, err
		}
		clock.close(mod, last)
	}
	return out, st, nil
}

// modTime is when the input was last written, or zero when it is not a file.
func modTime(r io.Reader) time.Time {
	if f, ok := r.(interface{ Stat() (os.FileInfo, error) }); ok {
		if info, err := f.Stat(); err == nil && info.Mode().IsRegular() {
			return info.ModTime()
		}
	}
	return time.Time{}
}

// fileTimes is what the files' own times say about their order. A log that was
// renamed by rotation keeps the time of its last write, which is that of its
// last line. A copy that did not keep it does not fit the line.
type fileTimes struct {
	prev, cur time.Time // of the file before with lines, and of this one
	proven    bool      // prev fits the last line of its file
	fresh     bool      // no line of this file has set the clock yet
}

func (c *syslogClock) open(mod time.Time) {
	c.files.cur, c.files.fresh = mod, c.files.prev != time.Time{} || c.seen
	// A file that was last written before the proven end of the one given
	// before it is the older one: the files were given newest first.
	if c.files.proven && !mod.IsZero() && mod.Before(c.files.prev.Add(-lateLine)) {
		c.lost = true
	}
}

func (c *syslogClock) close(mod time.Time, last []byte) {
	if last == nil {
		return // an empty file says nothing
	}
	c.seen = true
	c.files.prev, c.files.proven = mod, false
	m := programHeader.FindSubmatch(last)
	if m == nil || mod.IsZero() {
		return
	}
	if t, err := time.Parse(time.RFC3339Nano, string(m[1])); err == nil {
		c.files.proven = mod.Sub(t).Abs() <= lateLine
	} else if s, err := time.Parse(time.Stamp, string(m[1])); err == nil {
		for _, year := range []int{mod.Year() - 1, mod.Year(), mod.Year() + 1} {
			t := time.Date(year, s.Month(), s.Day(), s.Hour(), s.Minute(), s.Second(), 0, c.loc)
			c.files.proven = c.files.proven || mod.Sub(t).Abs() <= lateLine
		}
	}
}

// lateLine is how far a line may be behind the one before it: clocks are
// stepped, and lines of two programs can cross at midnight.
const lateLine = 48 * time.Hour

// The steps back in the time stamps of a log without years. Up to lateLine is
// a late line. A new year goes back by almost twelve months, so from newYear on
// it is one. In between the year cannot be told: up to shortStep it is taken
// for one odd line, such as a clock set back, and beyond it the years of all
// later lines are unknown.
const (
	newYear   = 300 * 24 * time.Hour
	shortStep = 60 * 24 * time.Hour
)

// syslogClock gives the years to time stamps in the order of the log.
type syslogClock struct {
	year  int
	loc   *time.Location
	prev  time.Time
	files fileTimes
	seen  bool // a file with lines came before
	lost  bool // the years of the lines from here on are unknown
}

// read returns the time of a stamp, or why it cannot be told.
func (c *syslogClock) read(stamp string) (time.Time, string) {
	if t, err := time.Parse(time.RFC3339Nano, stamp); err == nil {
		// Such a time must not move the clock of the lines that follow.
		if t.UTC().Year() < 1970 || t.UTC().Year() > 9999 || t.After(time.Now().Add(lateLine)) {
			return t, "login lines with a time before 1970 or in the future"
		}
		if c.year > 0 {
			c.prev, c.year = t, t.In(c.loc).Year()
			c.lost, c.files.fresh = false, false
		}
		return t, ""
	}
	s, err := time.Parse(time.Stamp, stamp)
	switch {
	case err != nil:
		return s, reasonBadLogin
	case c.year <= 0:
		return s, "login lines without a year in their time stamp (use --log-year)"
	}
	in := func(year int) time.Time {
		return time.Date(year, s.Month(), s.Day(), s.Hour(), s.Minute(), s.Second(), 0, c.loc)
	}
	const unknown = "login lines that step back in time, so their year cannot be told: give the files oldest first"
	if c.lost {
		return s, unknown
	}
	year, late := c.year, false
	if !c.prev.IsZero() {
		same, before := in(year), in(year-1)
		switch {
		case same.Before(c.prev.Add(-newYear)):
			if c.files.fresh && !(c.files.proven && c.files.cur.After(c.files.prev)) {
				c.lost = true
				return s, "login lines of a new year that starts between two files whose order their times do not prove: give the files oldest first, joined into one (cat auth.log.1 auth.log)"
			}
			year++
		case same.Before(c.prev.Add(-lateLine)):
			c.lost = same.Before(c.prev.Add(-shortStep))
			return s, unknown
		case before.After(c.prev.Add(-lateLine)) && before.Before(c.prev.Add(lateLine)):
			year, late = year-1, true // a late line of last December
		case before.After(c.prev.Add(-shortStep)) && before.Before(c.prev):
			return s, unknown // the same step back, over New Year
		}
	}
	t := in(year)
	if t.Month() != s.Month() || t.Day() != s.Day() {
		return t, "login lines with a day that their year does not have"
	}
	if t.After(time.Now().Add(lateLine)) {
		return t, "login lines that would be in the future: check --log-year and the order of the files"
	}
	if !late {
		c.prev, c.year = t, year
		c.files.fresh = false
	}
	return t, ""
}
