// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package scenario

import (
	"fmt"
	"math/rand/v2"
	"strconv"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
)

// The scenarios for XLR-007 are login and job events of one user over some
// weeks, with one day that is judged.

// AccountCase is one of them.
type AccountCase struct {
	Name string
	// Attack says that somebody else uses the account.
	Attack bool
	// Want is the severity of the finding the rule should give as designed:
	// "" or "low", since these cases hold events only and the rule alone never
	// rates higher. An attack with "" is one the rule misses, and an
	// honest case with a severity is a false alarm it can't avoid.
	Want        string
	Description string
}

// AccountCases lists them.
var AccountCases = []AccountCase{
	{"stolen-night-big", true, "low", "new source at night, then a job larger than any before"},
	{"stolen-night", true, "low", "new source at night, then a job of the usual size"},
	{"stolen-big", true, "low", "new source in working hours, then a very large job"},
	{"stolen-quiet-first", true, "low", "the intruder logs in quietly on three days of the last ten, then as stolen-night-big"},
	{"stolen-patient", true, "", "the intruder logs in quietly for three weeks first, and the source becomes known"},
	{"stolen-waits", true, "", "the job starts 20 hours after the login"},
	{"travel", false, "", "a new source, jobs of the usual size in working hours"},
	{"travel-other-timezone", false, "low", "a new source and a job at an hour the user never works"},
	{"new-vpn", false, "", "a new source for several days, usual jobs"},
	{"deadline", false, "", "a week of night jobs far larger than usual, from the usual source"},
	{"deadline-and-travel", false, "low", "the deadline week from a new source"},
	{"first-day", false, "", "a new user with a large job at night"},
	{"service-account", false, "", "a CI account with many jobs at night from one address"},
	{"forged-line", false, "", "somebody writes a syslog line that names the user; the user works as usual"},
	{"forged-line-deadline", false, "low", "the same line, then the user's own large job at night"},
	{"text-logs-only", false, "", "no verified login and no listed source, then a large job at night"},
	{"new-office-network", false, "", "the office moves to another network, and the user works as usual for two weeks"},
	{"address-per-day", false, "", "a provider that gives a new network every day, jobs of the usual size in working hours"},
	{"larger-study", false, "low", "a new source and one job twice the size of the largest earlier one, in working hours"},
	{"stolen-many-small", true, "low", "new source at night, then six jobs of the usual size"},
	{"stolen-under-double", true, "", "new source in working hours, then a job of 7 GPUs where the user had at most 4"},
	{"stolen-inside", true, "", "the intruder uses a machine in the office network, then a very large job at night"},
}

// AccountUser is the user the cases are about.
const AccountUser = "user-a"

type accountGen struct {
	r    *rand.Rand
	evs  []events.Event
	jobs int
}

var accountStart = time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)

func (g *accountGen) at(day, hour int) time.Time {
	return accountStart.Add(time.Duration(day)*24*time.Hour + time.Duration(hour)*time.Hour + time.Duration(g.r.IntN(3600))*time.Second)
}

func (g *accountGen) login(user, address string, t time.Time, verified bool) {
	g.evs = append(g.evs, events.Event{SchemaVersion: events.SchemaVersion, Kind: events.KindLogin, Source: "sshd", Time: t, Node: "login-0", User: user,
		Login: &events.Login{Service: "sshd", Outcome: "accepted", Source: address, SourceNet: events.SourceNet(address), Unverified: !verified}})
}

func (g *accountGen) job(user string, t time.Time, gpus int) {
	g.jobs++
	id := "slurm:" + strconv.Itoa(1000+g.jobs)
	g.evs = append(g.evs, events.Event{SchemaVersion: events.SchemaVersion, Kind: events.KindJob, Source: "sacct", Time: t, User: user, Account: "lab-a", JobID: id,
		Job: &events.Job{State: "completed", Start: &t, GPUs: gpus}})
}

// Accounts returns the events of a case.
func Accounts(name string, seed int64) ([]events.Event, error) {
	g := &accountGen{r: rand.New(rand.NewPCG(uint64(seed), uint64(hash(name))))}
	office := fmt.Sprintf("192.0.2.%d", 10+g.r.IntN(200))
	other := fmt.Sprintf("198.51.100.%d", 10+g.r.IntN(200))
	size := func() int { return []int{1, 2, 2, 4}[g.r.IntN(4)] }
	big := func() int { return 16 + 8*g.r.IntN(3) }
	night := func() int { return 1 + g.r.IntN(3) }
	workHour := func() int { return 9 + g.r.IntN(8) }

	// The history: working days of the user, with verified logins unless the
	// case says otherwise.
	days, verified := 35+g.r.IntN(10), name != "text-logs-only"
	if name == "first-day" {
		days = 0
	}
	for d := 0; d < days; d++ {
		if d%7 > 4 {
			continue
		}
		g.login(AccountUser, office, g.at(d, 8), verified)
		for range 1 + g.r.IntN(3) {
			g.job(AccountUser, g.at(d, workHour()), size())
		}
	}
	today := days + 1
	// enter is a verified login from address and a job some hours later.
	enter := func(day, hour int, address string, after, gpus int) {
		at := g.at(day, hour)
		g.login(AccountUser, address, at, true)
		g.job(AccountUser, at.Add(time.Duration(after)*time.Hour+time.Duration(1+g.r.IntN(30))*time.Minute), gpus)
	}
	switch name {
	case "stolen-night-big":
		enter(today, night(), other, 0, big())
	case "stolen-night":
		enter(today, night(), other, 0, size())
	case "stolen-big":
		enter(today, 11+g.r.IntN(3), other, 0, big())
	case "stolen-quiet-first":
		for _, d := range []int{9, 6, 3} {
			g.login(AccountUser, other, g.at(today-d, night()), true)
		}
		enter(today, night(), other, 0, big())
	case "stolen-patient":
		for _, d := range []int{21, 14, 7} {
			g.login(AccountUser, other, g.at(today-d, night()), true)
		}
		enter(today, night(), other, 0, big())
	case "stolen-waits":
		enter(today, 7, other, 20, big())
	case "travel":
		enter(today, workHour(), other, 0, size())
	case "travel-other-timezone":
		enter(today, 22, other, 0, size())
	case "new-vpn":
		for d := range 5 {
			enter(today+d, 9+g.r.IntN(5), other, 0, size())
		}
	case "deadline", "deadline-and-travel":
		from := office
		if name == "deadline-and-travel" {
			from = other
		}
		for d := range 5 {
			enter(today+d, night(), from, 0, big())
		}
	case "first-day":
		enter(today, night(), other, 0, big())
	case "service-account":
		g.evs = nil
		for d := range days {
			g.login("ci", office, g.at(d, 0), true)
			for range 4 {
				g.job("ci", g.at(d, night()), 8)
			}
		}
	case "forged-line":
		g.login(AccountUser, other, g.at(today, 8), false)
		g.job(AccountUser, g.at(today, workHour()), size())
	case "forged-line-deadline":
		at := g.at(today, night())
		g.login(AccountUser, other, at, false)
		g.job(AccountUser, at.Add(20*time.Minute), big())
	case "text-logs-only":
		at := g.at(today, night())
		g.login(AccountUser, other, at, false)
		g.job(AccountUser, at.Add(20*time.Minute), big())
	case "new-office-network":
		for d := range 10 {
			enter(today+d, 8, other, 0, size())
		}
	case "address-per-day":
		for d := range 10 {
			enter(today+d, 9+g.r.IntN(5), fmt.Sprintf("2001:db8:%x::%d", d+1, 1+g.r.IntN(200)), 0, size())
		}
	case "larger-study":
		enter(today, 9+g.r.IntN(3), other, 0, 8)
	case "stolen-many-small":
		at := g.at(today, night())
		g.login(AccountUser, other, at, true)
		for i := range 6 {
			g.job(AccountUser, at.Add(time.Duration(5+10*i)*time.Minute), size())
		}
	case "stolen-under-double":
		enter(today, 9+g.r.IntN(3), other, 0, 7)
	case "stolen-inside":
		enter(today, night(), fmt.Sprintf("192.0.2.%d", 220+g.r.IntN(30)), 0, big())
	default:
		return nil, fmt.Errorf("unknown account case %q", name)
	}
	events.SortByTime(g.evs)
	return g.evs, nil
}
