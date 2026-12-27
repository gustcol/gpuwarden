// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// The rules about ssh logins on compute nodes. They run the account and session
// stacks of sshd the way Linux-PAM does, for a tenant: a user with an ordinary
// account (uid 1000 or higher, not root) who no admin list names.
//
// PAM: https://github.com/linux-pam/linux-pam/blob/master/libpam/pam_dispatch.c
// pam_slurm_adopt: https://slurm.schedmd.com/pam_slurm_adopt.html and
// contribs/pam_slurm_adopt/pam_slurm_adopt.c of Slurm 25.11.

var sshChecks = map[string]func(*model.SSHLogin) sshResult{
	"slurm-ssh-open":        checkSSHOpen,
	"slurm-ssh-outside-job": checkSSHOutsideJob,
	"slurm-ssh-fail-open":   checkSSHFailOpen,
}

func init() {
	for name, fn := range sshChecks {
		checks[name] = func(res model.Resource, _ []model.Resource, sc *scope) []string {
			login := sshLoginOf(res)
			if login == nil {
				return nil
			}
			var out []string
			for _, f := range fn(login).findings {
				out = append(out, sc.key(f.msg, f.key))
			}
			return out
		}
	}
}

func sshLoginOf(res model.Resource) *model.SSHLogin {
	if res.Kind() != model.KindSlurmSSH {
		return nil
	}
	login, _ := model.Map(res, "spec")["login"].(*model.SSHLogin)
	return login
}

type sshFinding struct{ msg, key string }

// sshResult is what a check found, what it could not judge, and what it left
// to trust.
type sshResult struct {
	findings       []sshFinding
	unread, trusts []string
}

func (r *sshResult) add(key, format string, args ...any) {
	r.findings = append(r.findings, sshFinding{fmt.Sprintf(format, args...), key})
}

// Return values of a module, as PAM names them.
const (
	pamSuccess = "success"
	pamDenied  = "perm_denied"
	pamFailed  = "auth_err"
	pamIgnore  = "ignore"
)

// sshUser is one kind of tenant: an account in /etc/passwd or one that only a
// directory has, with what the lists say about it.
type sshUser struct {
	local bool
	// member holds the users and groups of access.conf and pam_succeed_if, and
	// the files of pam_listfile, that the user is taken to match or not. A
	// name that is not in it does not match.
	member map[string]bool
}

// listfileName is the member name of the list file of pam_listfile. Its space
// keeps it apart from the names that access.conf can hold.
const listfileName = "listfile "

// What the user brings to the login.
const (
	withoutJob = iota // no job on the node
	withJob
	afterFailure // pam_slurm_adopt fails in a way it calls generic
)

type pamEval struct {
	login *model.SSHLogin
	user  sshUser
	job   int
	phase string // account or session
	// picks holds the result of each module whose result is not known, and
	// radix how many it has.
	picks, radix []int
	n            int
	unknown      []string
	trusts       []string
	// names collects what the lists asked about, admins left out, in the order
	// they were first asked.
	names *[]string
	ran   map[string]bool
}

type pamState struct {
	impression int // 0 undecided, 1 positive, -1 negative
	status     string
}

// run goes through lines and reports whether done or die ended the stack.
func (e *pamEval) run(lines []model.PAMLine, s *pamState) {
	start := *s
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if line.Module == "" {
			e.run(line.Sub, s) // done and die end a substack only
			continue
		}
		ret := e.result(line)
		action := pamAction(line, ret)
		switch action {
		case "ignore":
		case "reset":
			*s = start
		case "ok", "done":
			// On the first run through a stack libpam counts ignore too.
			if s.impression == 0 || s.impression == 1 && s.status == pamSuccess {
				s.impression, s.status = 1, ret
			}
			if action == "done" && s.impression == 1 {
				return
			}
		case "bad", "die":
			if s.impression != -1 {
				s.impression, s.status = -1, ret
				if ret == pamIgnore {
					s.status = pamDenied
				}
			}
			if action == "die" {
				return
			}
		default:
			n, _ := strconv.Atoi(action)
			if i+n >= len(lines) { // a jump past the end fails the stack
				s.impression, s.status = -1, pamDenied
				return
			}
			i += n
		}
	}
}

func pamAction(line model.PAMLine, ret string) string {
	if a, ok := line.Actions[ret]; ok {
		return a
	}
	if a := line.Actions["default"]; a != "" {
		return a
	}
	return "bad"
}

// oneOf is the result of a module that the files do not decide.
func (e *pamEval) oneOf(why string, results []string) string {
	i := e.n
	e.n++
	if i == len(e.picks) {
		e.picks, e.radix = append(e.picks, 0), append(e.radix, len(results))
	}
	if !slices.Contains(e.unknown, why) {
		e.unknown = append(e.unknown, why)
	}
	return results[min(e.picks[i], len(results)-1)]
}

// either is the result of a module that may return anything: every value the
// control of the line treats apart.
func (e *pamEval) either(line model.PAMLine) string {
	// system_err stands for a failure that the line does not name.
	values := []string{pamSuccess, pamDenied, pamFailed, pamIgnore, "system_err"}
	values = append(values, slices.Sorted(maps.Keys(line.Actions))...)
	seen := map[string]bool{}
	var results []string
	for _, v := range values {
		class := v
		if v != pamSuccess && v != pamIgnore {
			class = "failure"
		}
		if key := pamAction(line, v) + " " + class; v != "default" && !seen[key] {
			seen[key] = true
			results = append(results, v)
		}
	}
	return e.oneOf(line.Module, results)
}

func (e *pamEval) trust(s string) {
	if !slices.Contains(e.trusts, s) {
		e.trusts = append(e.trusts, s)
	}
}

func pamArg(args []string, key string) string {
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, key+"="); ok {
			return v
		}
	}
	return ""
}

// Modules that succeed for any ordinary account.
var (
	pamAccountOK = []string{"pam_permit.so", "pam_unix.so", "pam_faillock.so", "pam_tally2.so"}
	pamSessionOK = []string{"pam_permit.so", "pam_unix.so", "pam_sss.so", "pam_ldap.so", "pam_env.so",
		"pam_lastlog.so", "pam_limits.so", "pam_loginuid.so", "pam_keyinit.so", "pam_motd.so", "pam_mail.so",
		"pam_namespace.so", "pam_selinux.so", "pam_umask.so", "pam_mkhomedir.so", "pam_oddjob_mkhomedir.so",
		"pam_systemd.so", "pam_elogind.so", "pam_slurm_adopt.so"}
)

// result is what a module returns for the user.
func (e *pamEval) result(line model.PAMLine) string {
	module := line.Module
	e.ran[module] = true
	switch module {
	case "pam_listfile.so":
		return e.listfile(line)
	case "pam_access.so":
		return e.access(line)
	case "pam_succeed_if.so":
		return e.succeedIf(line)
	case "pam_localuser.so":
		if pamArg(line.Args, "file") != "" {
			return e.oneOf("pam_localuser with a file of its own", []string{pamSuccess, pamDenied})
		}
		if e.user.local {
			return pamSuccess
		}
		return pamDenied
	case "pam_usertype.so":
		regular := !slices.Contains(line.Args, "use_uid") // sshd runs as root
		op := ""
		for _, a := range line.Args {
			if a == "isregular" || a == "issystem" {
				op = a
			}
		}
		switch {
		case op == "":
			return pamFailed
		case (op == "isregular") == regular:
			return pamSuccess
		}
		return pamFailed
	}
	if e.phase == "session" {
		if module == "pam_deny.so" {
			return "session_err"
		}
		// Only a result that can end the stack or skip lines matters.
		steers := slices.ContainsFunc(slices.Collect(maps.Values(line.Actions)), func(a string) bool {
			return a != "ok" && a != "ignore" && a != "bad"
		})
		if !steers || slices.Contains(pamSessionOK, module) {
			return pamSuccess
		}
		return e.either(line)
	}
	switch module {
	case "pam_slurm_adopt.so":
		o := adoptOpts(line.Args)
		switch {
		case o.otherService:
			return pamIgnore
		case e.job == withJob:
			return pamSuccess
		case e.job == afterFailure:
			return o.generic
		case o.noJobsIgnored:
			return pamIgnore
		}
		return pamDenied
	case "pam_sss.so", "pam_ldap.so":
		// A directory does not know the accounts of /etc/passwd. pam_sss says
		// so, as measured on Debian 13. pam_ldap was not tried.
		unknown := "user_unknown"
		if slices.Contains(line.Args, "ignore_unknown_user") {
			unknown = pamIgnore
		}
		switch {
		case !e.user.local:
			return pamSuccess
		case module == "pam_ldap.so":
			return e.oneOf("pam_ldap for a user of /etc/passwd", []string{pamSuccess, unknown})
		}
		return unknown
	case "pam_env.so": // it has an account function that only fails
		return "service_err"
	case "pam_lastlog.so":
		// Success, or ignore without a lastlog file. It also refuses an
		// account that was not used for long, which an active tenant is not.
		return e.oneOf("pam_lastlog", []string{pamSuccess, pamIgnore})
	case "pam_slurm.so":
		if e.job == withJob {
			return pamSuccess
		}
		return pamDenied
	case "pam_deny.so": // its account and session functions return this too
		return pamFailed
	case "pam_nologin.so": // without /etc/nologin
		if slices.Contains(line.Args, "successok") {
			return pamSuccess
		}
		return pamIgnore
	case "pam_sepermit.so": // ignores a user that sepermit.conf does not name
		if pamArg(line.Args, "conf") == "" {
			e.trust("who sepermit.conf names was not checked")
			return pamIgnore
		}
	}
	if slices.Contains(pamAccountOK, module) {
		return pamSuccess
	}
	return e.either(line)
}

// listfile follows pam_listfile for a user who the list does not name. Its
// files are not read.
func (e *pamEval) listfile(line model.PAMLine) string {
	item, sense, file := pamArg(line.Args, "item"), pamArg(line.Args, "sense"), pamArg(line.Args, "file")
	plain := !slices.ContainsFunc(line.Args, func(a string) bool {
		k, v, _ := strings.Cut(a, "=")
		return a != "quiet" && k != "item" && k != "sense" && k != "file" && a != "onerr=fail" && (k != "onerr" || v != "fail")
	})
	// With onerr=succeed a missing file lets everybody in.
	if !plain || file == "" || item != "user" && item != "group" || sense != "allow" && sense != "deny" {
		return e.either(line)
	}
	e.trust("who " + shortWord(file) + " names was not checked: pam_listfile treats them apart")
	if e.member(listfileName+item+" "+file) == (sense == "allow") {
		return pamSuccess
	}
	return pamFailed
}

// member says whether the user matches a name, and notes that it was asked.
func (e *pamEval) member(name string) bool {
	if !slices.Contains(*e.names, name) {
		*e.names = append(*e.names, name)
	}
	return e.user.member[name]
}

// named says whether the user is one a list means by token, a user or group
// name.
func (e *pamEval) named(token, list string) bool {
	name := strings.TrimSuffix(strings.TrimPrefix(token, "("), ")")
	if name == "root" { // a tenant is never root
		return false
	}
	e.trust("who " + list + " names was not checked")
	if slices.Contains(e.login.Admins, name) {
		return false
	}
	return e.member(name)
}

// succeedIf follows pam_succeed_if: every condition has to hold.
// https://github.com/linux-pam/linux-pam/blob/v1.7.0/modules/pam_succeed_if/pam_succeed_if.c
func (e *pamEval) succeedIf(line model.PAMLine) string {
	var words []string
	useUID := false
	for _, a := range line.Args {
		switch a {
		case "use_uid":
			useUID = true
		case "debug", "quiet", "quiet_fail", "quiet_success", "audit":
		default:
			words = append(words, a)
		}
	}
	if len(words)%3 != 0 {
		return "service_err"
	}
	open := false
	for i := 0; i < len(words); i += 3 {
		holds, known := e.condition(strings.ToLower(words[i]), strings.ToLower(words[i+1]), words[i+2], useUID)
		switch {
		case !known:
			open = true
		case !holds:
			return pamFailed
		}
	}
	if open {
		return e.oneOf("pam_succeed_if", []string{pamSuccess, pamFailed})
	}
	return pamSuccess
}

func (e *pamEval) condition(left, op, right string, useUID bool) (holds, known bool) {
	switch left {
	case "uid":
		n, err := strconv.Atoi(right)
		if err != nil {
			return false, false
		}
		// The uid is 0 with use_uid and otherwise 1000 or higher.
		low, exact := 1000, false
		if useUID {
			low, exact = 0, true
		}
		switch op {
		case "<", "lt":
			return exact && low < n, exact || n <= low
		case "<=", "le":
			return exact && low <= n, exact || n < low
		case ">=", "ge":
			return low >= n, exact || n <= low
		case ">", "gt":
			return low > n, exact || n < low
		case "eq":
			return exact && low == n, exact || n < low
		case "ne":
			return !exact || low != n, exact || n < low
		}
	case "service":
		switch op {
		case "=", "!=":
			return (right == "sshd") == (op == "="), true
		case "in", "notin":
			return slices.Contains(strings.Split(right, ":"), "sshd") == (op == "in"), true
		}
	case "user", "name", "login":
		if useUID && (op == "ingroup" || op == "notingroup") {
			return false, false
		}
		var names []string
		switch op {
		case "=", "!=":
			names = []string{right}
		case "in", "notin", "ingroup", "notingroup":
			names = strings.Split(right, ":")
		default:
			return false, false
		}
		match := false
		for _, n := range names {
			match = e.named(n, "pam_succeed_if") || match
		}
		return match == (op == "=" || op == "in" || op == "ingroup"), true
	}
	return false, false
}

// cutToken is strtok_r: the next word of s and what follows the delimiter.
func cutToken(s, delims string) (token, rest string) {
	s = strings.TrimLeft(s, delims)
	if i := strings.IndexAny(s, delims); i >= 0 {
		return s[:i], s[i+1:]
	}
	return s, ""
}

// listMatch is list_match of pam_access: ALL, EXCEPT and LOCAL count in any
// case.
func listMatch(tokens []string, match func(string) bool) bool {
	i, matched := 0, false
	for ; i < len(tokens) && !strings.EqualFold(tokens[i], "EXCEPT"); i++ {
		if match(tokens[i]) {
			matched = true
			break
		}
	}
	if !matched {
		return false
	}
	for i++; i < len(tokens); i++ {
		if strings.EqualFold(tokens[i], "EXCEPT") {
			return !listMatch(tokens[i+1:], match)
		}
	}
	return true
}

// access applies access.conf to the user, who logs in from another host: the
// first line that matches decides, and without one pam_access lets the user in.
// https://github.com/linux-pam/linux-pam/blob/v1.7.0/modules/pam_access/pam_access.c
func (e *pamEval) access(line model.PAMLine) string {
	open := func(why string) string {
		return e.oneOf("pam_access "+why, []string{pamSuccess, pamDenied})
	}
	for _, a := range line.Args {
		for _, p := range []string{"fieldsep=", "listsep=", "accessfile="} {
			if strings.HasPrefix(a, p) {
				return open("with " + p)
			}
		}
	}
	if e.login.Access == nil {
		return open("without a readable access.conf in the input")
	}
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
	}
	for _, file := range e.login.Access {
		for _, rule := range file {
			perm, rest := cutToken(rule, ":")
			users, rest := cutToken(rest, ":")
			if perm == "" || users == "" || rest == "" || perm[0] != '+' && perm[0] != '-' {
				continue // pam_access skips the line
			}
			other := false
			if !listMatch(split(users), func(token string) bool {
				switch {
				case strings.EqualFold(token, "ALL"):
					return true
				case strings.Contains(token, "@"): // netgroups and hosts
					other = true
					return false
				}
				return e.named(token, "access.conf")
			}) {
				if other {
					return open("with netgroups or hosts in access.conf")
				}
				continue
			}
			// The user logs in from a host that is not known, and never from
			// a terminal or from cron.
			if !listMatch(split(rest), func(token string) bool {
				switch strings.ToLower(token) {
				case "all":
					return true
				case "local", "cron", "crond", "atd":
					return false
				}
				other = true
				return false
			}) && !other {
				continue
			}
			if other {
				return open("with origins in access.conf other than ALL and LOCAL")
			}
			if perm[0] == '+' {
				return pamSuccess
			}
			return pamDenied
		}
	}
	return pamSuccess
}

func shortWord(s string) string {
	if len(s) > 80 {
		s = s[:80]
	}
	return strconv.Quote(s)
}

// Bounds on the combinations that are tried.
const (
	pamMaxRuns   = 4096  // for one user
	pamMaxSearch = 20000 // over the users that the lists tell apart
)

type pamOutcome struct {
	// allowed counts the combinations that let the user in, of total.
	allowed, total int
	// allowedWithout counts those that let in without running module.
	allowedWithout int
	ran, always    bool // module ran in some, and in all
	unknown        []string
	trusts         []string
	names          []string
}

// sshEvaluate runs a stack with every result the unknown modules can have.
func sshEvaluate(login *model.SSHLogin, phase string, user sshUser, job int, module string) pamOutcome {
	lines := login.Account
	if phase == "session" {
		lines = login.Session
	}
	out := pamOutcome{always: true}
	var names []string
	var picks, radix []int
	for {
		e := &pamEval{login: login, user: user, job: job, phase: phase, picks: picks, radix: radix,
			names: &names, ran: map[string]bool{}}
		s := pamState{status: pamDenied}
		e.run(lines, &s)
		out.total++
		ran := e.ran[module]
		out.ran = out.ran || ran
		out.always = out.always && ran
		if s.impression == 1 && s.status == pamSuccess {
			out.allowed++
			if !ran {
				out.allowedWithout++
			}
		}
		for _, u := range e.unknown {
			if !slices.Contains(out.unknown, u) {
				out.unknown = append(out.unknown, u)
			}
		}
		for _, u := range e.trusts {
			if !slices.Contains(out.trusts, u) {
				out.trusts = append(out.trusts, u)
			}
		}
		// The next combination.
		picks, radix = e.picks[:e.n], e.radix[:e.n]
		i := e.n - 1
		for i >= 0 && picks[i]+1 >= radix[i] {
			i--
		}
		if i < 0 {
			break
		}
		if out.total >= pamMaxRuns {
			return pamOutcome{total: pamMaxRuns, allowed: 1, unknown: []string{"too many modules whose result is not known"}}
		}
		picks, radix = picks[:i+1], radix[:i+1]
		picks[i]++
	}
	slices.Sort(out.unknown)
	out.names = names
	return out
}

// adoptOptions reads the options as _parse_opts of the module does: a prefix
// of the value counts, and an unknown value leaves the default.
type adoptOptions struct {
	noJobsIgnored, unknownAllowed, adoptDenies bool
	generic                                    string // pam result
	otherService                               bool
}

func adoptOpts(args []string) adoptOptions {
	o := adoptOptions{generic: pamIgnore}
	for _, a := range args {
		k, v, _ := strings.Cut(strings.ToLower(a), "=")
		switch k {
		case "action_no_jobs":
			switch {
			case strings.HasPrefix(v, "deny"):
				o.noJobsIgnored = false
			case strings.HasPrefix(v, "ignore"):
				o.noJobsIgnored = true
			}
		case "action_unknown":
			switch {
			case strings.HasPrefix(v, "allow"):
				o.unknownAllowed = true
			case strings.HasPrefix(v, "newest"), strings.HasPrefix(v, "deny"):
				o.unknownAllowed = false
			}
		case "action_adopt_failure":
			switch {
			case strings.HasPrefix(v, "allow"):
				o.adoptDenies = false
			case strings.HasPrefix(v, "deny"):
				o.adoptDenies = true
			}
		case "action_generic_failure":
			switch {
			case strings.HasPrefix(v, "allow"):
				o.generic = pamSuccess
			case strings.HasPrefix(v, "ignore"):
				o.generic = pamIgnore
			case strings.HasPrefix(v, "deny"):
				o.generic = pamDenied
			}
		case "service":
			_, value, _ := strings.Cut(a, "=")
			o.otherService = value != "sshd" && value != "*"
		}
	}
	return o
}

// adoptLines returns the options of every pam_slurm_adopt line.
func adoptLines(lines []model.PAMLine) []adoptOptions {
	var out []adoptOptions
	for _, l := range lines {
		if l.Module == "pam_slurm_adopt.so" {
			out = append(out, adoptOpts(l.Args))
		}
		out = append(out, adoptLines(l.Sub)...)
	}
	return out
}

// sshStack is what the pam_slurm_adopt lines of the account stack say.
type sshStack struct {
	lines []adoptOptions // those that act for sshd
	other bool           // there are lines for another service only
}

func readStack(login *model.SSHLogin) sshStack {
	var s sshStack
	all := adoptLines(login.Account)
	for _, o := range all {
		if !o.otherService {
			s.lines = append(s.lines, o)
		}
	}
	s.other = len(all) > 0 && len(s.lines) == 0
	return s
}

func unreadStack(r *sshResult, login *model.SSHLogin) bool {
	r.unread = append(r.unread, login.SSHDProblems...)
	r.unread = append(r.unread, login.AccountProblems...)
	return len(r.unread) > 0
}

// The tenants that no list names.
var unnamed = []sshUser{{local: true}, {local: false}}

// entry is what one kind of user gets.
type entry struct {
	user sshUser
	o    pamOutcome
}

// enter runs the account stack for the tenants that no list names and returns
// those who get in. A user for whom that depends on what is not known is noted.
func (r *sshResult) enter(login *model.SSHLogin, job int) (in, maybe []entry) {
	for _, u := range unnamed {
		o := sshEvaluate(login, "account", u, job, "pam_slurm_adopt.so")
		r.trusts = append(r.trusts, o.trusts...)
		switch {
		case o.allowed == o.total:
			in = append(in, entry{u, o})
		case o.allowed > 0:
			maybe = append(maybe, entry{u, o})
		}
	}
	return in, maybe
}

// search looks for what a tenant has to match in the lists to get in. A login
// can ask for more than one group, so it branches on every name the stack asks
// about. listfile holds a way in that needs a list of pam_listfile.
func (r *sshResult) search(login *model.SSHLogin, local bool, job int, budget *int) (in, listfile, maybe *entry) {
	todo := []map[string]bool{{}}
	for len(todo) > 0 {
		u := sshUser{local: local, member: todo[len(todo)-1]}
		todo = todo[:len(todo)-1]
		o := sshEvaluate(login, "account", u, job, "pam_slurm_adopt.so")
		r.trusts = append(r.trusts, o.trusts...)
		*budget -= o.total
		needsFile := false
		for name, yes := range u.member {
			needsFile = needsFile || yes && strings.HasPrefix(name, listfileName)
		}
		switch {
		case o.allowed == o.total && needsFile:
			listfile = &entry{u, o}
		case o.allowed == o.total:
			return &entry{u, o}, listfile, maybe
		case o.allowed > 0:
			maybe = &entry{u, o}
		}
		i := slices.IndexFunc(o.names, func(n string) bool { _, set := u.member[n]; return !set })
		if i < 0 {
			continue
		}
		if *budget <= 0 {
			r.unread = append(r.unread, "the lists of users and groups have too many combinations to judge")
			break
		}
		for _, yes := range []bool{false, true} { // the last one is tried first
			m := maps.Clone(u.member)
			m[o.names[i]] = yes
			todo = append(todo, m)
		}
	}
	return nil, listfile, maybe
}

// tenants runs the account stack for the tenants that no list names. Where
// none of them gets in, it asks what the lists are: if a user with a job and
// on no list gets in, they name admins; if not, they are the gate, and a
// tenant can be on them.
func (r *sshResult) tenants(login *model.SSHLogin, job int) (in, maybe []entry, listed bool) {
	in, maybe = r.enter(login, job)
	if len(in) > 0 {
		return in, maybe, false
	}
	var open []entry // whether the lists are the gate depends on these
	if job != withJob {
		withIn, withMaybe := r.enter(login, withJob)
		if len(withIn) > 0 {
			return nil, maybe, false
		}
		open = withMaybe
	}
	budget := pamMaxSearch
	for _, local := range []bool{true, false} {
		found, file, unsure := r.search(login, local, job, &budget)
		switch {
		case found != nil && len(open) > 0:
			maybe = append(maybe, open...)
		case found != nil:
			in = append(in, *found)
		case file != nil && job == withoutJob:
			r.unread = append(r.unread, "who gets in depends on the lists of pam_listfile, which are not read")
		case file != nil:
			file.o.unknown = append(slices.Clone(file.o.unknown), "the lists of pam_listfile, which are not read")
			maybe = append(maybe, *file)
		case unsure != nil:
			maybe = append(maybe, *unsure)
		}
	}
	return in, maybe, len(in) > 0
}

// depends says what it depends on whether these users get in.
func depends(maybe []entry, what string) string {
	var why []string
	for _, e := range maybe {
		why = append(why, e.o.unknown...)
	}
	slices.Sort(why)
	return fmt.Sprintf("whether %s gets in depends on %s", what, strings.Join(slices.Compact(why), " and "))
}

// who names the kind of account that gets in, when only one kind does.
func who(in []entry) string {
	local := slices.ContainsFunc(in, func(e entry) bool { return e.user.local })
	directory := slices.ContainsFunc(in, func(e entry) bool { return !e.user.local })
	switch {
	case local && !directory:
		return "a user of /etc/passwd"
	case directory && !local:
		return "a user from a directory (not in /etc/passwd)"
	}
	return "a user"
}

func checkSSHOpen(login *model.SSHLogin) (r sshResult) {
	if login.UsePAM == "no" {
		r.add("usepam", "sshd_config does not set UsePAM yes, so sshd runs no PAM account module and a user with no job on the node can log in")
		return r
	}
	if unreadStack(&r, login) {
		return r
	}
	s := readStack(login)
	in, maybe, listed := r.tenants(login, withoutJob)
	if len(in) == 0 {
		if len(maybe) > 0 {
			r.unread = append(r.unread, depends(maybe, "a user with no job on the node"))
		}
		return r
	}
	o := in[0].o
	why, key := "no line of the account stack of sshd runs pam_slurm_adopt", "absent"
	switch {
	case s.other:
		why, key = "pam_slurm_adopt has a service= option that is not sshd, so it does nothing for ssh", "service"
	case len(s.lines) == 0:
	case !o.ran:
		why, key = "an earlier line of the account stack ends it before pam_slurm_adopt", "skipped"
	case o.allowedWithout > 0:
		why, key = "an earlier line of the account stack can end it before pam_slurm_adopt", "skipped"
	case slices.ContainsFunc(s.lines, func(o adoptOptions) bool { return o.noJobsIgnored }):
		why, key = "pam_slurm_adopt has action_no_jobs=ignore and no later line refuses the user", "no-jobs"
	default:
		why, key = "the control value of pam_slurm_adopt, or a later line, discards its refusal", "discarded"
	}
	if listed {
		why, key = why+", and access.conf or pam_succeed_if lets users or groups in that are not named with --ssh-admins", "listed"
	}
	r.add(key, "%s with no job on the node can log in over ssh: %s", who(in), why)
	return r
}

func checkSSHOutsideJob(login *model.SSHLogin) (r sshResult) {
	if login.UsePAM == "no" {
		return r // GPW-120 reports it, and nothing adopts anything
	}
	if unreadStack(&r, login) {
		return r
	}
	s := readStack(login)
	in, maybe, _ := r.tenants(login, withJob)
	sure := len(in) > 0
	if !sure {
		in = maybe
	}
	if len(in) == 0 { // nobody gets in, so there is no session
		return r
	}
	// Without a user who gets in for sure, nothing is a finding.
	defer func() {
		if !sure && len(r.findings) > 0 {
			r.findings = nil
			r.unread = append(r.unread, depends(in, "a user with a job"))
		}
	}()
	interactive := func(m string) bool { return strings.Contains(m, "keyboard-interactive") }
	switch {
	case slices.ContainsFunc(login.AuthMethods, interactive):
		r.add("keyboard-interactive", "AuthenticationMethods has keyboard-interactive, with which Slurm says process adoption breaks and sessions outlive the job")
	case slices.ContainsFunc(login.MatchAuthMethods, interactive):
		r.unread = append(r.unread, "a Match block of sshd_config sets AuthenticationMethods with keyboard-interactive for some users, and who they are is not judged")
	}
	// A module that lets everybody in is one finding, GPW-120.
	open := checkSSHOpen(login)
	switch {
	case len(s.lines) == 0:
		if len(open.findings) == 0 {
			r.add("not-adopted", "a user with a job can log in over ssh and no line of the account stack adopts the session into the job")
		}
		return r
	case len(open.findings) > 0:
	case slices.ContainsFunc(in, func(e entry) bool { return e.o.allowedWithout == e.o.allowed }):
		r.add("skipped", "a line of the account stack lets a user with a job in before pam_slurm_adopt adopts the session")
	default:
		for _, e := range in {
			if e.o.allowedWithout > 0 {
				r.unread = append(r.unread, fmt.Sprintf("whether pam_slurm_adopt is reached depends on %s", strings.Join(e.o.unknown, " and ")))
			}
		}
	}
	if slices.ContainsFunc(s.lines, func(o adoptOptions) bool { return o.unknownAllowed }) {
		r.add("action-unknown", "pam_slurm_adopt has action_unknown=allow, so a login whose job is not found starts outside every job")
	}
	if len(login.SessionProblems) > 0 {
		r.unread = append(r.unread, login.SessionProblems...)
		return r
	}
	for _, m := range []string{"pam_systemd.so", "pam_elogind.so"} {
		always := false
		var depends []string
		for _, e := range in {
			o := sshEvaluate(login, "session", e.user, withJob, m)
			r.trusts = append(r.trusts, o.trusts...)
			always = always || o.always
			if !o.always && o.ran {
				depends = append(depends, o.unknown...)
				if len(o.unknown) == 0 {
					always = true // it runs for this kind of user
				}
			}
		}
		switch {
		case always:
			r.add(m, "the session stack of sshd runs %s, which moves the session out of the job's cgroup into one of its own", strings.TrimSuffix(m, ".so"))
		case len(depends) > 0:
			slices.Sort(depends)
			r.unread = append(r.unread, fmt.Sprintf("whether %s runs depends on %s", strings.TrimSuffix(m, ".so"), strings.Join(slices.Compact(depends), " and ")))
		}
	}
	return r
}

func checkSSHFailOpen(login *model.SSHLogin) (r sshResult) {
	if login.UsePAM == "no" {
		return r
	}
	if unreadStack(&r, login) {
		return r
	}
	s := readStack(login)
	if len(s.lines) == 0 {
		return r // GPW-120 or 121 report it
	}
	var set []string
	adopt, maybe, _ := r.tenants(login, withJob)
	adopt = append(adopt, maybe...)
	if slices.ContainsFunc(s.lines, func(o adoptOptions) bool { return !o.adoptDenies }) &&
		slices.ContainsFunc(adopt, func(e entry) bool { return e.o.ran }) {
		set = append(set, "action_adopt_failure is allow, the default")
	}
	// With a generic failure the module has not looked for a job yet, so this
	// matters where the stack then lets the user in.
	if slices.ContainsFunc(s.lines, func(o adoptOptions) bool { return o.generic != pamDenied }) {
		generic, maybe, _ := r.tenants(login, afterFailure)
		generic = append(generic, maybe...)
		if slices.ContainsFunc(generic, func(e entry) bool { return e.o.ran }) {
			set = append(set, "action_generic_failure is not deny, the default is ignore")
		}
	}
	if len(set) > 0 {
		r.add("fail-open", "pam_slurm_adopt is set to let a login in when it fails (%s). Not reproduced in a test", strings.Join(set, "; "))
	}
	return r
}

// SSHNotes says which of these rules had nothing to read, and what they could
// not judge. Without sshd_config and pam.d the rules do not apply.
func SSHNotes(rs []Rule, resources []model.Resource, o Options) []Skip {
	var out []Skip
	for _, r := range rs {
		fn, ok := sshChecks[r.Check]
		if !ok {
			continue
		}
		if s, skipped := o.skip(r); skipped && !s.Partial {
			continue
		}
		i := slices.IndexFunc(resources, func(res model.Resource) bool { return sshLoginOf(res) != nil })
		if i < 0 {
			out = append(out, Skip{RuleID: r.ID, Reason: SkipPlatform, Explain: true,
				Detail: "no sshd_config or pam.d of a compute node in the input (see --slurm-dir)"})
			continue
		}
		login := sshLoginOf(resources[i])
		res := fn(login)
		if login.UsePAM == "yes" {
			res.trusts = append(res.trusts, login.SSHDNotes...)
		}
		for _, g := range []struct {
			reason, lead string
			gaps         []string
		}{
			{SkipSetting, "not judged: ", res.unread},
			{SkipNotCovered, "not covered: ", res.trusts},
		} {
			if len(g.gaps) > 0 {
				gaps := slices.Sorted(maps.Keys(setOf(g.gaps)))
				out = append(out, Skip{RuleID: r.ID, Reason: g.reason, Partial: true, Detail: g.lead + strings.Join(gaps, "; ")})
			}
		}
	}
	return out
}

func setOf(list []string) map[string]bool {
	out := map[string]bool{}
	for _, s := range list {
		out[s] = true
	}
	return out
}
