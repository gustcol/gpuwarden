// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// The files of one compute node that decide what an ssh login gets.
const (
	SlurmDirPAM     = "pam.d"         // a copy of /etc/pam.d, links followed
	SlurmFileSSHD   = "sshd_config"   // /etc/ssh/sshd_config
	SlurmDirSSHD    = "sshd_config.d" // its drop-ins
	SlurmFileAccess = "access.conf"   // /etc/security/access.conf
	SlurmDirAccess  = "access.d"      // its drop-ins
)

const (
	pamMaxLines = 2000 // of a stack after includes
	pamMaxDepth = 8
)

// sshLogin returns the resource for the ssh files of a compute node, or nil
// when the folder holds neither sshd_config nor pam.d.
func sshLogin(dir string) []model.Resource {
	has := func(name string) bool {
		_, err := os.Lstat(filepath.Join(dir, name))
		return !errors.Is(err, fs.ErrNotExist)
	}
	if !has(SlurmFileSSHD) && !has(SlurmDirPAM) && !has(SlurmDirSSHD) {
		return nil
	}
	login := &model.SSHLogin{}
	readSSHD(dir, login)
	login.Account, login.AccountProblems = pamStack(dir, "account")
	login.Session, login.SessionProblems = pamStack(dir, "session")
	readAccess(dir, login)
	return []model.Resource{model.NewSlurm(model.KindSlurmSSH, "sshd", map[string]any{"login": login})}
}

// SetSSHAdmins names the users and groups that the operator takes as admins of
// the compute nodes.
func SetSSHAdmins(res *Result, admins []string) {
	for _, r := range res.Resources {
		if login, ok := model.Map(r, "spec")["login"].(*model.SSHLogin); ok {
			login.Admins = admins
		}
	}
}

// savedInside reads a file of the folder and refuses a link that leads out of
// it: an absolute link would read a file of the machine that runs the scan.
func savedInside(dir, name string) (data []byte, present bool, problem string) {
	p := filepath.Join(dir, name)
	if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
		return nil, false, ""
	}
	root, err1 := filepath.EvalSymlinks(dir)
	real, err2 := filepath.EvalSymlinks(p)
	if err1 != nil || err2 != nil {
		return nil, true, name + " is a link that leads nowhere (copy with cp -rL)"
	}
	if rel, err := filepath.Rel(root, real); err != nil || !filepath.IsLocal(rel) {
		return nil, true, name + " is a link that leads out of the folder (copy with cp -rL)"
	}
	if st, err := os.Stat(real); err != nil || !st.Mode().IsRegular() {
		return nil, true, name + " is not a regular file"
	}
	f, _, problem := readSaved(dir, name)
	return f.data, true, problem
}

// confLines returns the lines of a config file without comments and blank
// lines, with lines ending in a backslash joined to the next one.
func confLines(data []byte) []string {
	var out []string
	joined := ""
	for line := range strings.Lines(string(data)) {
		line = strings.TrimRight(line, "\r\n")
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if rest, ok := strings.CutSuffix(line, `\`); ok && len(joined) < 4096 {
			joined += rest + " "
			continue
		}
		if line = strings.TrimSpace(joined + line); line != "" {
			out = append(out, line)
		}
		joined = ""
	}
	if joined = strings.TrimSpace(joined); joined != "" {
		out = append(out, joined)
	}
	return out
}

// cryptoPolicyInclude is the Include of the stock sshd_config of RHEL. The file
// is written by update-crypto-policies and sets algorithms only.
const cryptoPolicyInclude = "/etc/crypto-policies/back-ends/opensshserver.config"

// pamReturns are the names libpam knows for what a module returns.
var pamReturns = strings.Fields("success open_err symbol_err service_err system_err buf_err perm_denied " +
	"auth_err cred_insufficient authinfo_unavail user_unknown maxtries new_authtok_reqd acct_expired " +
	"session_err cred_unavail cred_expired cred_err no_module_data conv_err authtok_err " +
	"authtok_recover_err authtok_lock_busy authtok_disable_aging try_again ignore abort " +
	"authtok_expired module_unknown bad_item conv_again incomplete default")

// pamControls spells out the control words, as pam.conf(5) does.
var pamControls = map[string]string{
	"required":   "success=ok new_authtok_reqd=ok ignore=ignore default=bad",
	"requisite":  "success=ok new_authtok_reqd=ok ignore=ignore default=die",
	"sufficient": "success=done new_authtok_reqd=done default=ignore",
	"optional":   "success=ok new_authtok_reqd=ok default=ignore",
}

func pamActions(control string) map[string]string {
	if words, ok := pamControls[strings.ToLower(control)]; ok {
		control = words
	} else if rest, ok := strings.CutPrefix(control, "["); ok {
		control = strings.TrimSuffix(rest, "]")
	} else {
		return nil
	}
	out := map[string]string{}
	for _, f := range strings.Fields(control) {
		// libpam reads these with case: any other spelling is an error.
		value, action, ok := strings.Cut(f, "=")
		switch action {
		case "ignore", "bad", "die", "ok", "done", "reset":
		default:
			if n, err := strconv.Atoi(action); err != nil || n <= 0 || n > pamMaxLines {
				ok = false
			}
		}
		if !ok || !slices.Contains(pamReturns, value) {
			return nil
		}
		// default only fills what is not set yet, so the first one counts.
		if _, set := out[value]; set && value == "default" {
			continue
		}
		out[value] = action
	}
	return out
}

// printable keeps control characters of a file out of what is shown.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}

// pamArgs takes the [] off arguments, as libpam does.
func pamArgs(words []string) []string {
	out := make([]string, 0, len(words))
	for _, w := range words {
		if rest, ok := strings.CutPrefix(w, "["); ok {
			w = strings.TrimSuffix(rest, "]")
		}
		out = append(out, printable(w))
	}
	return out
}

// pamFields splits a line into words; a word in [] may hold spaces.
func pamFields(line string) []string {
	var out []string
	for line = strings.TrimSpace(line); line != ""; line = strings.TrimSpace(line) {
		end := strings.IndexAny(line, " \t")
		if line[0] == '[' {
			if i := strings.IndexByte(line, ']'); i >= 0 {
				end = i + 1
			}
		}
		if end < 0 || end > len(line) {
			end = len(line)
		}
		out, line = append(out, line[:end]), line[end:]
	}
	return out
}

type pamReader struct {
	dir, kind string
	lines     int
	problems  []string
}

// read returns the lines of one kind in a file of pam.d, included files in
// their place.
func (r *pamReader) read(name string, depth int) []model.PAMLine {
	fail := func(why string) []model.PAMLine {
		r.problems = append(r.problems, why)
		return nil
	}
	if depth > pamMaxDepth {
		return fail("pam.d includes go too deep")
	}
	if name != path.Base(name) || name == "." || name == ".." {
		return fail("pam.d includes a file outside pam.d")
	}
	data, present, problem := savedInside(r.dir, path.Join(SlurmDirPAM, name))
	switch {
	case problem != "":
		return fail(problem)
	case !present:
		return fail(SlurmDirPAM + "/" + shortName(name) + " is not in the input")
	}
	var out []model.PAMLine
	for _, line := range confLines(data) {
		if r.lines++; r.lines > pamMaxLines {
			return fail("the PAM stack is too long")
		}
		f := pamFields(line)
		if len(f) == 2 && f[0] == "@include" {
			out = append(out, r.read(f[1], depth+1)...)
			continue
		}
		if len(f) < 3 {
			return fail(SlurmDirPAM + "/" + shortName(name) + " has a line that is not understood")
		}
		switch strings.ToLower(strings.TrimPrefix(f[0], "-")) {
		case r.kind:
		case "account", "auth", "password", "session":
			continue
		default:
			return fail(SlurmDirPAM + "/" + shortName(name) + " has a line that is not understood")
		}
		switch strings.ToLower(f[1]) {
		case "include":
			out = append(out, r.read(f[2], depth+1)...)
		case "substack":
			actions := map[string]string{}
			out = append(out, model.PAMLine{Actions: actions, Sub: r.read(f[2], depth+1)})
		default:
			actions := pamActions(f[1])
			if actions == nil {
				return fail(SlurmDirPAM + "/" + shortName(name) + " has a control value that is not understood")
			}
			out = append(out, model.PAMLine{Actions: actions, Module: printable(path.Base(f[2])), Args: pamArgs(f[3:])})
		}
	}
	return out
}

// shortName keeps a name from a file short enough to show.
func shortName(s string) string {
	if len(s) > 60 {
		s = s[:60]
	}
	return printable(s)
}

// pamStack is the stack of one kind that sshd runs. Without a line of that
// kind for sshd, PAM uses the one of "other".
func pamStack(dir, kind string) ([]model.PAMLine, []string) {
	r := &pamReader{dir: dir, kind: kind}
	lines := r.read("sshd", 0)
	if len(lines) == 0 && len(r.problems) == 0 {
		lines = r.read("other", 0)
	}
	if len(r.problems) > 0 {
		return nil, r.problems
	}
	if lines == nil {
		lines = []model.PAMLine{}
	}
	return lines, nil
}

// readSSHD reads UsePAM and AuthenticationMethods. The first value of a
// keyword wins, and Include reads the drop-ins where it stands.
func readSSHD(dir string, login *model.SSHLogin) {
	problem := func(why string) { login.SSHDProblems = append(login.SSHDProblems, why) }
	data, present, why := savedInside(dir, SlurmFileSSHD)
	switch {
	case why != "":
		problem(why)
		return
	case !present:
		problem(SlurmFileSSHD + " is not in the input")
		return
	}
	usePAM, match := "", false
	var parse func(data []byte, depth int)
	parse = func(data []byte, depth int) {
		for _, line := range confLines(data) {
			i := strings.IndexAny(line, " \t=")
			if i < 0 {
				continue
			}
			key := strings.ToLower(line[:i])
			value := strings.Trim(strings.TrimLeft(line[i:], " \t="), `"`)
			switch key {
			case "match":
				match = !strings.EqualFold(value, "all")
			case "include":
				if value == cryptoPolicyInclude {
					login.SSHDNotes = append(login.SSHDNotes, cryptoPolicyInclude+" is taken to set algorithms only and was not read")
					continue
				}
				if depth > 0 || value != "/etc/ssh/sshd_config.d/*.conf" && value != "sshd_config.d/*.conf" {
					problem("sshd_config includes files that are not read")
					continue
				}
				files, problems := readDir(dir, SlurmDirSSHD, isConf)
				for _, why := range problems {
					problem(why)
				}
				if len(files) == 0 && len(problems) == 0 {
					if _, err := os.Lstat(filepath.Join(dir, SlurmDirSSHD)); err != nil {
						problem("sshd_config includes sshd_config.d, which is not in the input")
					}
				}
				for _, f := range files {
					_, _, why := savedInside(dir, f.name)
					if why != "" {
						problem(why)
						continue
					}
					saved := match
					parse(f.data, depth+1)
					match = saved
				}
			case "usepam":
				if usePAM == "" && !match {
					usePAM = strings.ToLower(value)
				}
			case "authenticationmethods":
				switch {
				case match:
					login.MatchAuthMethods = append(login.MatchAuthMethods, strings.ToLower(value))
				case len(login.AuthMethods) == 0:
					login.AuthMethods = []string{strings.ToLower(value)}
				}
			case "pamservicename":
				if value != "sshd" {
					problem("sshd_config sets PAMServiceName, and only the sshd service is read")
				}
			}
		}
	}
	parse(data, 0)
	switch usePAM {
	case "yes":
		login.UsePAM = "yes"
	case "", "no": // the default of sshd is no
		login.UsePAM = "no"
	default:
		problem("sshd_config has a value of UsePAM that is not yes or no")
	}
	if len(login.SSHDProblems) > 0 {
		login.UsePAM = ""
	}
}

// accessLines returns the lines of an access.conf that pam_access reads: it
// skips a line without a line break at its end and a line that starts with #,
// and it knows no continuation lines and no comments behind a rule.
// https://github.com/linux-pam/linux-pam/blob/v1.7.0/modules/pam_access/pam_access.c
func accessLines(data []byte) (lines []string, ok bool) {
	lines = []string{}
	for line := range strings.Lines(string(data)) {
		if !strings.HasSuffix(line, "\n") || strings.HasPrefix(line, "#") {
			continue
		}
		if line = strings.TrimRight(line, " \t\n\v\f\r"); line != "" {
			// Longer lines are cut differently by each release.
			if len(line) > 1000 || len(lines) >= pamMaxLines {
				return nil, false
			}
			lines = append(lines, printable(strings.ReplaceAll(line, "\t", " ")))
		}
	}
	return lines, true
}

func readAccess(dir string, login *model.SSHLogin) {
	data, present, why := savedInside(dir, SlurmFileAccess)
	if !present || why != "" {
		return
	}
	files, problems := readDir(dir, SlurmDirAccess, isConf)
	if len(problems) > 0 {
		return
	}
	all := [][]byte{data}
	for _, f := range files {
		all = append(all, f.data)
	}
	var out [][]string
	for _, data := range all {
		lines, ok := accessLines(data)
		if !ok {
			return
		}
		out = append(out, lines)
	}
	login.Access = out
}
