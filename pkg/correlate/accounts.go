// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/baseline"
	"github.com/gustcol/gpuwarden/pkg/events"
)

// XLR-007: a job at an unusual time or size shortly after a login from a new
// source. It reads login and job events (gpuwarden events) and nothing else.
//
// What it trusts:
//
//   - A login is verified when the journal or the Kubernetes audit log says who
//     wrote it. Only verified logins make a source known.
//   - A login from a text log is unverified: any local user can write such a
//     line. It can raise a finding, rated low, and it can do nothing else. It
//     makes no source known, keeps no job out of the history and is not
//     stored.
const (
	// accountWindow is how long after a login a job counts as shortly after.
	accountWindow = 12 * time.Hour
	// A source is known after verified logins on knownDays days, the first of
	// them knownAge or longer before the login that is judged. Someone who
	// logs in quietly for that long does become known.
	knownDays = 3
	knownAge  = 14 * 24 * time.Hour
	// The history of jobs that time and size are compared with.
	profileJobs = 10
	profileSpan = 7 * 24 * time.Hour
	// A start hour is unusual when less than rareShare of the earlier jobs
	// started within hourPad hours of it.
	hourPad   = 2
	rareShare = 0.05
)

// AccountRecord is a login or a job from an events file.
type AccountRecord struct {
	events.Event
	Ref Ref
}

// LoadEvents reads an events file (docs/events-schema.md) and keeps the logins
// and jobs. A file that cannot be read in full is not used.
func (d *Dataset) LoadEvents(path string) error {
	f, err := openLimited(path)
	if err == nil {
		defer f.Close()
		var evs []events.Event
		if evs, err = events.ReadAll(f); err == nil {
			d.AddEvents(path, evs)
			return nil
		}
	}
	d.given["events"] = true
	d.badEvents = fmt.Sprintf("the events file %s could not be read", SafeText(path))
	return fmt.Errorf("%s: %w", SafeText(path), err)
}

// AddEvents adds the logins and jobs of evs.
func (d *Dataset) AddEvents(label string, evs []events.Event) {
	d.given["events"] = true
	src := d.source(label)
	for i, e := range evs {
		if e.Kind == events.KindLogin || e.Kind == events.KindJob {
			d.Events = append(d.Events, AccountRecord{e, Ref{src, i + 1}})
		}
	}
}

// KnownSource is a source the operator vouches for. User "*" is everybody.
type KnownSource struct {
	User string
	Net  netip.Prefix
}

const (
	maxKnownBytes   = 1 << 20
	maxKnownSources = 10_000
)

// LoadKnownSources reads lines of "user address-or-prefix". Lines that start
// with # and empty lines are skipped. Anything else it cannot read is an
// error.
func LoadKnownSources(path string) ([]KnownSource, error) {
	f, err := openLimited(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readKnownSources(f)
}

func readKnownSources(r io.Reader) ([]KnownSource, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxKnownBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxKnownBytes {
		return nil, errors.New("the file is larger than 1 MiB")
	}
	var out []KnownSource
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, maxKnownBytes)
	for n := 1; sc.Scan(); n++ {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if len(f) != 2 {
			return nil, fmt.Errorf("line %d: want a user and an address or prefix", n)
		}
		net, err := netip.ParsePrefix(f[1])
		if err != nil {
			a, aerr := netip.ParseAddr(f[1])
			if aerr != nil || a.Zone() != "" {
				return nil, fmt.Errorf("line %d: not an address or a prefix", n)
			}
			net = netip.PrefixFrom(a, a.BitLen())
		}
		if len(out) >= maxKnownSources {
			return nil, fmt.Errorf("line %d: more than %d sources", n, maxKnownSources)
		}
		out = append(out, KnownSource{f[0], net.Masked()})
	}
	return out, sc.Err()
}

func accountRule(ds *Dataset) ruleDef {
	return ruleDef{
		id: IDNewSource, scenario: "S1", title: "Unusual job shortly after a login from a new source",
		avail: func(func(Layer) bool) (string, string) {
			if ds.badEvents != "" {
				return StatusNotEvaluated, ds.badEvents
			}
			if !slices.ContainsFunc(ds.Events, func(r AccountRecord) bool { return r.Kind == events.KindLogin }) {
				return StatusNotEvaluated, "needs login events (gpuwarden events), and the input holds none"
			}
			return StatusEvaluated, ""
		},
		run: ruleNewSource,
	}
}

// The features of a user in the history. Nothing else is stored: no address,
// only the /24 or /48, and no job id or name.
const (
	histNets    = "nets"    // source networks of verified logins
	histDays    = "days/"   // plus the network: the days it logged in
	histFlagged = "flagged" // networks a finding was about: never learned
	histJobs    = "jobs/"   // plus the hour of the day: hours with a job, and its GPU count
)

type accountJob struct {
	rec      AccountRecord
	user, id string
	written  string // the user as the record has it
	// ids are what names this job for good: a Slurm job id, or the uid of a
	// pod or Job. A name is not one.
	ids   []string
	start time.Time
	gpus  int
}

type accountLogin struct {
	rec      AccountRecord
	written  string // the user as the record has it
	net      string
	verified bool
}

// loginNet is the network of a login: the /24 or /48, or the hash a collector
// wrote in its place.
func loginNet(l *events.Login) string {
	if l.SourceNet != "" {
		return l.SourceNet
	}
	return events.SourceNet(l.Source)
}

func listed(known []KnownSource, user string, l *events.Login) bool {
	a, err := netip.ParseAddr(l.Source)
	var net netip.Prefix
	if err != nil {
		net, _ = netip.ParsePrefix(loginNet(l))
	}
	return slices.ContainsFunc(known, func(k KnownSource) bool {
		if k.User != "*" && k.User != user {
			return false
		}
		if a.IsValid() {
			return k.Net.Contains(a.Unmap())
		}
		return net.IsValid() && k.Net.Bits() <= net.Bits() && k.Net.Contains(net.Addr())
	})
}

// learned says whether verified logins before t made net a known source.
func learned(h *baseline.Store, user, net string, t time.Time) bool {
	flagged := false
	h.Each(user, histFlagged, func(n string, _ time.Time) { flagged = flagged || n == net })
	days, first := 0, t
	h.Each(user, histDays+net, func(_ string, at time.Time) {
		if at.Before(t) {
			days++
			if at.Before(first) {
				first = at
			}
		}
	})
	return !flagged && days >= knownDays && t.Sub(first) >= knownAge
}

// anyLearned says whether any source of the user is known at t, which tells
// whether there is a history to hold a new one against.
func anyLearned(h *baseline.Store, user string, t time.Time) bool {
	any := false
	h.Each(user, histNets, func(n string, _ time.Time) { any = any || learned(h, user, n, t) })
	return any
}

// unusual compares a job with the jobs of the user from before the login.
// judged is false without enough of them.
func unusual(h *baseline.Store, user string, before time.Time, j *accountJob) (why []string, judged bool) {
	var first, last time.Time
	n, near, sized, most := 0, 0, 0, 0.0
	for hour := range 24 {
		d := (hour - j.start.UTC().Hour() + 24) % 24
		h.Samples(user, histJobs+strconv.Itoa(hour), func(t time.Time, gpus float64) {
			if !t.Before(before) {
				return
			}
			if n == 0 || t.Before(first) {
				first = t
			}
			if t.After(last) {
				last = t
			}
			n, most = n+1, max(most, gpus)
			if gpus >= 0 {
				sized++
			}
			if min(d, 24-d) <= hourPad {
				near++
			}
		})
	}
	if n < profileJobs || last.Sub(first) < profileSpan {
		return nil, false
	}
	if float64(near) < rareShare*float64(n) {
		why = append(why, fmt.Sprintf("it was asked for at %02d:00 UTC; %d of %d earlier job hours are within %d hours of that",
			j.start.UTC().Hour(), near, n, hourPad))
	}
	// Earlier jobs of unknown size could have been large, so size needs
	// enough jobs that say it.
	if sized >= profileJobs && j.gpus > 0 && float64(j.gpus) >= max(2*most, 2) {
		why = append(why, fmt.Sprintf("it took %d GPUs, at least twice the largest earlier job (%d)", j.gpus, int(most)))
	}
	return why, true
}

// accountName is the name users are compared by: without "@" and one of the
// domains the operator gave. Two names that are equal this way are one person,
// because the operator said so. Findings show the names as written.
func accountName(user string, domains []string) string {
	i := strings.LastIndexByte(user, '@')
	if i > 0 && slices.ContainsFunc(domains, func(d string) bool { return strings.EqualFold(d, user[i+1:]) }) {
		return user[:i]
	}
	return user
}

// accountJobs returns the jobs, by the time they were asked for. Only records
// with an id are ever joined: the same user, id and second, as for the tasks
// of a Slurm array or the pods of a Job made at once. Without an id every
// record stands alone, since names come round again, and a new job merged into
// an old one would pass for it. A record that is there twice, field for field,
// is one.
func accountJobs(recs []AccountRecord, domains []string) []*accountJob {
	type key struct {
		user, id string
		at       int64
	}
	seen := map[key]*accountJob{}
	var out []*accountJob
	for _, r := range recs {
		if r.Kind != events.KindJob || r.Job == nil || r.User == "" {
			continue
		}
		at := jobAsked(r)
		if at == nil {
			continue
		}
		user := accountName(r.User, domains)
		var k key
		id := jobIdentity(r.JobID)
		if id != "" {
			k = key{user, id, at.Unix()}
		} else if same, err := json.Marshal(r.Event); err == nil {
			k = key{user, string(same), 0}
		}
		j := seen[k]
		if j == nil {
			name := id
			if name == "" || strings.HasPrefix(name, "k8s:") && r.Namespace != "" {
				name = r.Namespace + "/" + firstOf(r.Pod, r.Job.Name, "(unnamed)")
			}
			j = &accountJob{rec: r, user: user, written: r.User, id: name, start: *at, gpus: r.Job.GPUs}
			seen[k] = j
			out = append(out, j)
		}
		// Unknown is not none: a pod that does not say beside one that says
		// 0 leaves the size of the job unknown.
		if j.gpus < 0 || r.Job.GPUs < 0 {
			if j.gpus = max(j.gpus, r.Job.GPUs); j.gpus == 0 {
				j.gpus = -1
			}
		} else {
			j.gpus = max(j.gpus, r.Job.GPUs)
		}
		if id != "" && !slices.Contains(j.ids, id) {
			j.ids = append(j.ids, id)
		}
		if uid := "k8s:" + r.PodUID; r.PodUID != "" && !slices.Contains(j.ids, uid) {
			j.ids = append(j.ids, uid)
		}
	}
	slices.SortStableFunc(out, func(a, b *accountJob) int { return a.start.Compare(b.start) })
	return out
}

// jobIdentity is a job id as it is compared: the tasks of a Slurm array have
// the id of their array.
func jobIdentity(id string) string {
	if strings.HasPrefix(id, "slurm:") {
		id, _, _ = strings.Cut(id, "_")
	}
	return id
}

// jobAsked is when a job was asked for: what counts is that, not when the queue
// let it run.
func jobAsked(r AccountRecord) *time.Time {
	if r.Job.Submit != nil {
		return r.Job.Submit
	}
	return r.Job.Start
}

// accountGroup is what one finding reports: the unusual jobs of a user after
// logins from one new source, over groupSpan at most.
type accountGroup struct {
	login    accountLogin // the first
	why      []string     // of the first job
	first    *accountJob
	examples []*accountJob
	largest  *accountJob
	last     time.Time
	count    int // jobs
	records  int
	ids      []string
	counted  map[string]bool // jobs by their id
	also     []string        // other new sources with a login in the window
}

// groupKey keeps logins from a text log apart, so that such a line can add
// nothing to a finding about a verified login. It has no source for them:
// whoever writes the lines chooses it, and could ask for a finding per line.
type groupKey struct {
	user, net string
	verified  bool
}

const (
	groupSpan     = 24 * time.Hour
	groupExamples = 3
	// The new sources of one user that are kept at a time.
	maxNewSources = 8
	// From this many users on one network the rule says that they may all
	// come through one proxy.
	sharedUsers = 10
)

func ruleNewSource(ix *index) ruleOut {
	var out ruleOut
	h := ix.cfg.History
	if h == nil {
		h = baseline.New()
	}
	var logins []accountLogin
	for _, r := range ix.ds.Events {
		if r.Kind == events.KindLogin && r.Login != nil && r.Login.Outcome == "accepted" && r.User != "" && loginNet(r.Login) != "" {
			written := r.User
			r.User = accountName(r.User, ix.cfg.LoginDomains)
			logins = append(logins, accountLogin{rec: r, written: written, net: loginNet(r.Login), verified: !r.Login.Unverified})
		}
	}
	slices.SortStableFunc(logins, func(a, b accountLogin) int { return a.rec.Time.Compare(b.rec.Time) })
	jobs := accountJobs(ix.ds.Events, ix.cfg.LoginDomains)
	var known []KnownSource
	for _, k := range ix.cfg.KnownSources {
		known = append(known, KnownSource{accountName(k.User, ix.cfg.LoginDomains), k.Net})
	}

	// The logins from new sources: the latest of each network for a verified
	// one, so that a second new source does not hide the first, and the latest
	// one from a text log. The jobs and the logins are both in the order of
	// time, so no earlier one can be in the window when the latest is not.
	verified := map[string][]accountLogin{} // by user
	unverified := map[string]accountLogin{}
	dropped := 0
	flaggedAt := map[string]time.Time{} // by user: the login of the last finding
	noHistory := map[string]bool{}      // no known source at the last login
	hasKnown := map[string]bool{}       // by user and day
	next := 0
	judgeLogins := func(until time.Time) {
		for ; next < len(logins) && !logins[next].rec.Time.After(until); next++ {
			l := logins[next]
			user, t := l.rec.User, l.rec.Time
			if l.verified {
				h.ObserveMember(user, histNets, l.net, t)
				h.ObserveMember(user, histDays+l.net, t.UTC().Format(time.DateOnly), t)
			}
			if listed(known, user, l.rec.Login) || learned(h, user, l.net, t) {
				noHistory[user] = false
				continue
			}
			day := user + "\x00" + t.UTC().Format(time.DateOnly)
			any, done := hasKnown[day]
			if !done {
				any = anyLearned(h, user, t) || slices.ContainsFunc(known, func(k KnownSource) bool { return k.User == user || k.User == "*" })
				hasKnown[day] = any
			}
			noHistory[user] = !any
			if any {
				if !l.verified {
					unverified[user] = l
					continue
				}
				kept := slices.DeleteFunc(verified[user], func(k accountLogin) bool {
					return k.net == l.net || t.Sub(k.rec.Time) > accountWindow+ix.cfg.Skew
				})
				if len(kept) >= maxNewSources {
					// What is not kept cannot be flagged later, so it is now.
					h.ObserveMember(user, histFlagged, kept[0].net, t)
					kept = kept[1:]
					dropped++
				}
				if at, ok := flaggedAt[user]; ok && t.Sub(at) <= accountWindow {
					h.ObserveMember(user, histFlagged, l.net, t)
				}
				verified[user] = append(kept, l)
			}
		}
	}

	current := map[groupKey]*accountGroup{}
	var groups []*accountGroup
	noProfile, noGPUs := 0, 0
	for _, j := range jobs {
		judgeLogins(j.start.Add(ix.cfg.Skew))
		in := func(l accountLogin) bool {
			d := j.start.Sub(l.rec.Time)
			return d >= -ix.cfg.Skew && d <= accountWindow
		}
		// The login that fits best: a verified one before an unverified one,
		// then the latest.
		var best accountLogin
		var others []accountLogin
		for _, l := range verified[j.user] {
			if !in(l) {
				continue
			}
			if best.net != "" {
				others = append(others, best)
			}
			best = l
		}
		verifiedNew := best.net != ""
		found := verifiedNew
		if l, ok := unverified[j.user]; !found && ok && in(l) {
			best, found = l, true
		}
		if found {
			why, judged := unusual(h, j.user, best.rec.Time, j)
			if !judged {
				noProfile++
			}
			if j.gpus < 0 {
				noGPUs++
			}
			if len(why) > 0 {
				k := groupKey{user: j.user, verified: best.verified}
				if best.verified {
					k.net = best.net
				}
				g := current[k]
				if g == nil || j.start.Sub(g.login.rec.Time) > groupSpan+ix.cfg.Skew {
					g = &accountGroup{login: best, why: why, first: j, largest: j, counted: map[string]bool{}}
					current[k] = g
					groups = append(groups, g)
				}
				if j.gpus > g.largest.gpus {
					g.largest = j
				}
				// The records of one id are one job, as the tasks of an array.
				id := ""
				if len(j.ids) > 0 {
					id = j.ids[0]
				}
				if id == "" || !g.counted[id] {
					g.counted[id] = true
					g.count++
					if len(g.examples) < groupExamples && !slices.ContainsFunc(g.examples, func(x *accountJob) bool { return x.id == j.id }) {
						g.examples = append(g.examples, j)
					}
				}
				g.records, g.last = g.records+1, j.start
				g.ids = append(g.ids, j.ids...)
				if best.verified {
					h.ObserveMember(j.user, histFlagged, best.net, j.start)
					flaggedAt[j.user] = best.rec.Time
				}
				for _, l := range others {
					h.ObserveMember(j.user, histFlagged, l.net, j.start)
					if l.net != g.login.net && !slices.Contains(g.also, l.net) && len(g.also) < maxNewSources {
						g.also = append(g.also, l.net)
					}
				}
			}
		}
		// A job after a verified login from a source that is not known is not
		// part of what is usual, or an intruder would teach it.
		if !verifiedNew {
			// One entry per hour and size, by hour of the day: enough to
			// compare with, and a busy account does not push its own
			// history out.
			h.ObserveOnce(j.user, histJobs+strconv.Itoa(j.start.UTC().Hour()), j.start.UTC().Truncate(time.Hour), float64(max(j.gpus, -1)))
		}
	}
	judgeLogins(time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC))
	for _, g := range groups {
		out.findings = append(out.findings, newSourceFinding(ix, g))
	}
	if dropped > 0 {
		out.notes = append(out.notes, fmt.Sprintf("%d new source(s) were not kept and will not be learned: a user had more than %d within %d hours", dropped, maxNewSources, int(accountWindow.Hours())))
	}
	note, unmatched := otherNames(h, logins, jobs)
	switch {
	case unmatched:
		out.unjudged = append(out.unjudged, note)
	case note != "":
		out.notes = append(out.notes, note)
	}
	if note := sharedSource(logins); note != "" {
		out.notes = append(out.notes, note)
	}
	unknown := 0
	for _, no := range noHistory {
		if no {
			unknown++
		}
	}
	if unknown > 0 {
		out.notes = append(out.notes, fmt.Sprintf("%d user(s) have no known source yet (verified logins on %d days over %d days, or --known-sources), so their logins were not judged",
			unknown, knownDays, int(knownAge/(24*time.Hour))))
	}
	if noProfile > 0 {
		out.notes = append(out.notes, fmt.Sprintf("%d job(s) after a login from a new source were not judged: the user has jobs in fewer than %d earlier hours over %d days",
			noProfile, profileJobs, int(profileSpan/(24*time.Hour))))
	}
	if noGPUs > 0 {
		out.notes = append(out.notes, fmt.Sprintf("%d job(s) after a login from a new source have a size that is not known, so only their time was judged", noGPUs))
	}
	return out
}

// plainName is a user name without what a site puts around it: a domain
// before or after it, or a prefix such as "oidc:".
func plainName(user string) string {
	// A service account is not a person written another way.
	if strings.HasPrefix(user, "system:") {
		return user
	}
	user, _, _ = strings.Cut(user, "@")
	if i := strings.LastIndexAny(user, ":\\"); i >= 0 {
		user = user[i+1:]
	}
	return user
}

// otherNames says how many users with a login have no job, since a site that
// writes one person two ways would otherwise read as clean. That alone is an
// ordinary day: an administrator logs in while a cron job runs. unmatched is
// set only when a login user without a job would, without a domain or prefix
// on either side, be a user of the job records, and either that login is
// verified or no login at all matches as written. The second is for sites
// with text logs only, which would otherwise see nothing and read as clean.
func otherNames(h *baseline.Store, logins []accountLogin, jobs []*accountJob) (note string, unmatched bool) {
	has, plain := map[string]bool{}, map[string]bool{}
	for _, j := range jobs {
		has[j.user] = true
		plain[plainName(j.user)] = true
	}
	// Any local user can write a line, and must not make every run incomplete
	// with one: beside logins that match, only a verified one is evidence.
	verified := map[string]bool{}
	for _, l := range logins {
		verified[l.rec.User] = verified[l.rec.User] || l.verified
	}
	users := map[string]bool{}
	without, at, alike, sure := 0, 0, 0, 0
	for _, l := range logins {
		user := l.rec.User
		if users[user] {
			continue
		}
		users[user] = true
		found := has[user]
		for hour := 0; hour < 24 && !found; hour++ {
			h.Samples(user, histJobs+strconv.Itoa(hour), func(time.Time, float64) { found = true })
		}
		if found {
			continue
		}
		without++
		if strings.Contains(user, "@") {
			at++
		}
		if p := plainName(user); p != "" && plain[p] {
			alike++
			if verified[user] {
				sure++
			}
		}
	}
	switch {
	case without == 0:
		return "", false
	case len(jobs) == 0:
		note = fmt.Sprintf("the input holds no job records, so no job of the %d user(s) with a login was judged", len(users))
	default:
		note = fmt.Sprintf("%d of %d user(s) with a login have no job in the input or the history", without, len(users))
	}
	if at > 0 {
		note += fmt.Sprintf(", %d of them named with \"@\" (--login-domain removes a suffix from login names)", at)
	}
	if alike == 0 {
		return note, false
	}
	note += fmt.Sprintf("; %d of them look like users of the job records spelled differently, so their logins were not held against those jobs", alike)
	if sure > 0 || without == len(users) {
		return note, true
	}
	return note + " (only unverified lines say so; if a domain makes the difference, --login-domain removes it)", false
}

// sharedSource says when so many users come from one network that it may be a
// proxy, behind which a new source cannot be seen.
func sharedSource(logins []accountLogin) string {
	users := map[string]map[string]bool{}
	most, net := 0, ""
	for _, l := range logins {
		if !l.verified {
			continue
		}
		if users[l.net] == nil {
			users[l.net] = map[string]bool{}
		}
		users[l.net][l.rec.User] = true
		if n := len(users[l.net]); n > most || n == most && l.net < net {
			most, net = n, l.net
		}
	}
	if most < sharedUsers {
		return ""
	}
	return fmt.Sprintf("%d users log in from %s: if that is a load balancer, proxy or NAT, they share one source and a new one cannot be seen behind it", most, SafeText(net))
}

func newSourceFinding(ix *index, g *accountGroup) Finding {
	j, l := g.first, g.login
	e := j.rec.Event
	f := Finding{
		Entities:     Entities{User: SafeText(j.written), Job: SafeText(j.id), Tenant: SafeText(firstOf(e.Tenant, e.Account, e.Namespace)), Node: SafeText(e.Node)},
		Window:       Window{Start: l.rec.Time, End: g.last},
		DetectableAt: j.start,
		jobs:         g.ids,
		account:      j.user,
	}
	after := j.start.Sub(l.rec.Time).Round(time.Minute)
	f.Evidence = append(f.Evidence, Evidence{Layer: Host, Records: 1, Refs: []string{ix.ds.RefString(l.rec.Ref)},
		Reason: fmt.Sprintf("%s logged in from %s, a source not known for this user, %s before the job", SafeText(l.written), SafeText(l.net), max(after, 0))})
	reason := "job " + SafeText(j.id) + " is unusual for the user: " + strings.Join(g.why, "; ")
	if j.gpus < 0 {
		reason += "; its size is not known"
	}
	refs := []string{ix.ds.RefString(j.rec.Ref)}
	if len(g.also) > 0 {
		f.Evidence[0].Reason += "; there were also logins from " + SafeText(strings.Join(g.also, ", ")) + ", not known either"
	}
	if g.count > 1 {
		var names []string
		for _, x := range g.examples {
			names = append(names, SafeText(x.id))
		}
		reason += fmt.Sprintf("; %d jobs from %s to %s are unusual, first %s", g.count,
			j.start.UTC().Format(time.RFC3339), g.last.UTC().Format(time.RFC3339), strings.Join(names, ", "))
		for _, x := range g.examples[1:] {
			refs = append(refs, ix.ds.RefString(x.rec.Ref))
		}
		if g.largest != j {
			reason += fmt.Sprintf("; the largest is %s with %d GPUs", SafeText(g.largest.id), g.largest.gpus)
			if !slices.Contains(g.examples, g.largest) {
				refs = append(refs, ix.ds.RefString(g.largest.rec.Ref))
			}
		}
	}
	f.Evidence = append(f.Evidence, Evidence{Layer: Scheduler, Records: g.records, Refs: refs, Reason: reason})
	// Time and size are two sides of one record. A deadline week from a new
	// source shows both, so the rule alone never rates above low. See
	// corroborate.
	f.thin = true
	if !l.verified {
		f.unverified = true
		f.Notes = append(f.Notes, "the login is from a text log and unverified: any local user can write such a line")
	}
	return f
}

// corroborate raises an XLR-007 finding to medium when a rule that reads other
// evidence (XLR-001, 002 or 003, at any level) has a finding on one of its
// jobs, or on another job of the same user that starts within accountWindow of
// the login. A job is the same by its Slurm job id or by the uid of its pod or
// Job, never by a name. A login from a text log never counts.
func corroborate(ix *index, fs []Finding, skew time.Duration) {
	if !slices.ContainsFunc(fs, func(f Finding) bool { return f.ID == IDNewSource }) {
		return
	}
	// Who asked for the job of an id, and when. jobOfPod leads from a pod to
	// its Job.
	type owner struct {
		user string
		at   time.Time
	}
	owners := map[string][]owner{}
	jobOfPod := map[string]string{}
	owns := func(id, user string, at time.Time) {
		if id != "" && user != "" {
			owners[id] = append(owners[id], owner{accountName(user, ix.cfg.LoginDomains), at})
		}
	}
	for _, j := range ix.ds.Jobs {
		if j.Kind == "slurm" {
			owns(jobIdentity("slurm:"+j.ID), j.User, j.Start)
		}
	}
	for _, r := range ix.ds.Events {
		if r.Kind != events.KindJob || r.Job == nil {
			continue
		}
		at := jobAsked(r)
		if at == nil {
			continue
		}
		owns(jobIdentity(r.JobID), r.User, *at)
		if r.PodUID != "" {
			if r.JobID != "k8s:"+r.PodUID {
				owns("k8s:"+r.PodUID, r.User, *at)
			}
			if strings.HasPrefix(r.JobID, "k8s:") {
				jobOfPod["k8s:"+r.PodUID] = r.JobID
			}
		}
	}
	// ownedBy says whether the last to take the id before t was user, and
	// whether it was somebody else: Slurm ids come round again.
	ownedBy := func(id, user string, t time.Time) (mine, theirs bool) {
		var last time.Time
		for _, o := range owners[id] {
			switch {
			case o.at.After(t.Add(skew)) || o.at.Before(last):
			case o.at.After(last):
				last, mine, theirs = o.at, o.user == user, o.user != user
			default:
				mine, theirs = mine || o.user == user, theirs || o.user != user
			}
		}
		return mine, theirs && !mine
	}
	// The ids of what a finding is about.
	identities := func(g *Finding) []string {
		e := g.Entities
		if e.Job != "" && !strings.Contains(e.Job, "/") {
			return []string{jobIdentity("slurm:" + e.Job)}
		}
		var uids []string
		switch {
		case e.PodUID != "":
			uids = []string{e.PodUID}
		case e.Pod != "":
			// The pods of this name that the inventory had at that time.
			for _, p := range ix.podByName[[2]string{e.Namespace, e.Pod}] {
				if p.UID != "" && !p.End.Before(g.Window.Start.Add(-skew)) && !p.Start.After(g.Window.End.Add(skew)) {
					uids = append(uids, p.UID)
				}
			}
		}
		var out []string
		for _, uid := range uids {
			out = append(out, "k8s:"+uid)
			if job := jobOfPod["k8s:"+uid]; job != "" {
				out = append(out, job)
			}
		}
		return out
	}
	type other struct {
		rule string
		ids  []string
		f    *Finding
	}
	var others []other
	for i := range fs {
		g := &fs[i]
		if g.ID != IDOutsideJob && g.ID != IDHiddenMiner && g.ID != IDOutflow {
			continue
		}
		if ids := identities(g); len(ids) > 0 {
			others = append(others, other{g.ID, ids, g})
		}
	}
	for i := range fs {
		f := &fs[i]
		if f.ID != IDNewSource || f.unverified {
			continue
		}
		from, to := f.Window.Start.Add(-skew), f.Window.Start.Add(accountWindow)
		covered := map[string]bool{}
		for _, id := range f.jobs {
			covered[id] = true
		}
		for _, o := range others {
			which := ""
			for _, id := range o.ids {
				mine, theirs := ownedBy(id, f.account, o.f.Window.Start)
				// A Slurm id has to be from the time of the login or later,
				// and close to it.
				same := covered[id] && !theirs && !o.f.Window.End.Before(from) && !o.f.Window.Start.After(f.Window.End.Add(accountWindow))
				if same {
					which = "the same job"
					break
				}
				if mine && !o.f.Window.Start.Before(from) && !o.f.Window.Start.After(to) {
					which = "another job of the user, " + SafeText(id)
				}
			}
			if which == "" {
				continue
			}
			f.Severity, f.Confidence = anomaly.Medium, 0.6
			f.Notes = slices.DeleteFunc(f.Notes, func(n string) bool { return n == thinNote })
			f.Notes = append(f.Notes, fmt.Sprintf("medium because %s also has a finding on %s; without it the finding would be low", o.rule, which))
			break
		}
	}
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// PruneHistory drops what is older than keep. The age is counted from now, or
// from the newest record that can be trusted when that is earlier, so that old
// recordings can be replayed.
func (d *Dataset) PruneHistory(h *baseline.Store, keep time.Duration, now time.Time) {
	var newest time.Time
	for _, r := range d.Events {
		if r.Time.After(newest) && (r.Kind == events.KindJob || r.Login != nil && !r.Login.Unverified) {
			newest = r.Time
		}
	}
	if !newest.IsZero() && newest.Before(now) {
		now = newest
	}
	h.Prune(now.Add(-keep))
}
