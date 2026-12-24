// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// The rules about the container tools of Slurm nodes read their config files,
// which only a saved directory holds. The settings and their defaults are
// those of Apptainer 1.6.1, SingularityCE 4.6.0, Enroot 4.2.1 and Pyxis
// 0.24.0, and older releases where they differ; see docs/GUIDE.md.

// containerFiles lists, for each of these checks, the files it judges.
var containerFiles = map[string][]string{
	"apptainer-kernel-extfs":    {"apptainer.conf", "singularity.conf"},
	"apptainer-kernel-squashfs": {"apptainer.conf", "singularity.conf"},
	"enroot-shared-data":        {"enroot.conf"},
	"enroot-shared-cache":       {"enroot.conf"},
	"pyxis-runtime-path":        {"plugstack.conf"},
}

func init() {
	checks["apptainer-kernel-extfs"] = containerCheck("apptainer-kernel-extfs", checkKernelExtfs)
	checks["apptainer-kernel-squashfs"] = containerCheck("apptainer-kernel-squashfs", checkKernelSquashfs)
	checks["enroot-shared-data"] = containerCheck("enroot-shared-data", checkEnrootData)
	checks["enroot-shared-cache"] = containerCheck("enroot-shared-cache", checkEnrootCache)
	checks["pyxis-runtime-path"] = containerCheck("pyxis-runtime-path", checkPyxisRuntime)
}

// containerCheck runs fn on the config files the check judges.
func containerCheck(name string, fn func(res model.Resource, all []model.Resource, sc *scope) []string) checkFunc {
	return func(res model.Resource, all []model.Resource, sc *scope) []string {
		if res.Kind() != model.KindSlurmContainerConf || !slices.Contains(containerFiles[name], res.Name()) {
			return nil
		}
		return fn(res, all, sc)
	}
}

// setuidStarter is the condition under which the kernel mounts happen.
const setuidStarter = "This only matters where the setuid starter is installed (apptainer-suid in Apptainer's packages), which the config files do not show. There, a flaw in that kernel driver can give any user root on a node that others share"

// Whether the kernel mounts what a user wrote.
const (
	mountOff = iota
	mountOn
	mountUnknown // the file does not show a release that reads its setting
)

// mount is what a config file says about one kind of image.
type mount struct {
	state int
	said  string // the setting, or why it is not known
	key   string
}

// kernelMount judges the kernel mounts of a file system (extfs or squashfs) in
// setuid mode.
func kernelMount(res model.Resource, fsName string) mount {
	// A file that was not parsed says nothing, not even a default.
	if res.Setting("unparsed") != "" || res.Setting("allow setuid") == "no" {
		return mount{}
	}
	limited := res.Setting("limit container owners") != "" || res.Setting("limit container groups") != "" || res.Setting("limit container paths") != ""
	if res.Name() == "singularity.conf" {
		key := "allow kernel " + fsName
		switch {
		case res.Setting(key) != "no":
			return mount{mountOn, fmt.Sprintf("%s is %s in singularity.conf (the default is yes)", key, shown(res.Setting(key))), key}
		case res.Setting("reads kernel") != "":
			return mount{}
		}
		return mount{mountUnknown, fmt.Sprintf("%s = no is read by SingularityCE 3.11.2 and newer, and the comments of singularity.conf do not show the release", key), key}
	}
	key := "allow setuid-mount " + fsName
	v := res.Setting(key)
	old := mount{mountUnknown, fmt.Sprintf("%s %s in apptainer.conf, and its comments do not show a release that reads it that way (up to 1.1.7 the kernel always mounted)", key, map[bool]string{true: "is unset", false: "is " + v}[v == ""]), key}
	on := func(said string) mount { return mount{mountOn, said, key} }
	reads := res.Setting("reads setuid-mount") != ""
	if fsName == "extfs" {
		switch {
		case v == "yes":
			return on(key + " is yes in apptainer.conf (the default is no)")
		case reads:
			return mount{}
		}
		return old
	}
	switch {
	case v == "yes":
		return on(key + " is yes in apptainer.conf")
	case v == "no" && reads:
		return mount{}
	case v == "no":
		return old
	// iflimited, the default since 1.3, turns into yes when a limit is set.
	case limited:
		return on(key + " is not no in apptainer.conf, which counts as yes because a limit is set")
	case v == "iflimited" || res.Setting("squashfs default") == "iflimited":
		return mount{}
	case res.Setting("squashfs default") == "yes":
		return on(key + " is unset in apptainer.conf, which means yes from 1.1.8 to 1.2")
	}
	return old
}

// encryptedMount judges the squashfs inside an encrypted SIF, which Apptainer
// mounts with the kernel through device-mapper. That path has its own option,
// which is on by default and does not follow the squashfs one.
func encryptedMount(res model.Resource) mount {
	const key = "allow setuid-mount encrypted"
	v := res.Setting(key)
	switch {
	case res.Name() != "apptainer.conf" || res.Setting("unparsed") != "" || res.Setting("allow setuid") == "no" || res.Setting("allow container encrypted") == "no":
		return mount{}
	case v == "no" && res.Setting("reads setuid-mount") != "":
		return mount{}
	case v == "no":
		return mount{mountUnknown, key + " is no in apptainer.conf, and its comments do not show a release that reads it (up to 1.1.7 the kernel always mounted)", key}
	case v == "":
		v = "unset, which means yes,"
	}
	return mount{mountOn, key + " is " + v + " in apptainer.conf", key}
}

// What the limit container settings say about images that users wrote.
const (
	limitNone    = iota // no limit: users run their own images
	limitHolds          // users cannot bring images of their own
	limitOpen           // a listed directory is one any user can write in
	limitUnknown        // the files do not tell who passes the limit
)

// containerLimit judges the limit container settings, which apply to every
// image the tool loads, overlays and bound images included. Every limit that
// is set has to pass, so one that holds is enough. why describes limitOpen and
// limitUnknown.
func containerLimit(res model.Resource) (state int, why string) {
	groups := res.Setting("limit container groups")
	onlyRoot := groups != "" && !slices.ContainsFunc(strings.Split(groups, ","), func(g string) bool { return strings.TrimSpace(g) != "root" })
	if res.Setting("limit container owners") != "" || onlyRoot {
		return limitHolds, ""
	}
	paths := res.Setting("limit container paths")
	if paths != "" {
		state, why = limitOpen, ""
		for _, p := range strings.Split(paths, ",") {
			if c := path.Clean(strings.TrimSpace(p)); c == "/" || c == "/home" || inWorldWritable(c) {
				why = "limit container paths includes " + c + ", where users can write"
			}
		}
		if why == "" {
			state, why = limitUnknown, "limit container paths lists "+paths+", and the scan does not see who can write there"
		}
	}
	if groups != "" {
		return limitUnknown, "limit container groups lists " + groups + ", and the scan does not see who is in them"
	}
	return state, why
}

var limitNames = map[int]string{limitNone: "none", limitOpen: "open", limitUnknown: "unknown"}

func checkKernelExtfs(res model.Resource, _ []model.Resource, sc *scope) []string {
	m := kernelMount(res, "extfs")
	state, why := containerLimit(res)
	if m.state != mountOn || state == limitHolds {
		return nil
	}
	if why != "" {
		why = " (" + why + ")"
	}
	// The limit state is in the key, so that accepting one finding does not
	// hide a later, worse one.
	return []string{sc.key(m.said+" and setuid mode is allowed, so the kernel ext4 driver mounts file system images that users wrote"+why+". "+setuidStarter, m.key+", limit "+limitNames[state])}
}

func checkKernelSquashfs(res model.Resource, _ []model.Resource, sc *scope) []string {
	state, why := containerLimit(res)
	if state == limitHolds || state == limitUnknown { // limitUnknown is in ContainerNotes
		return nil
	}
	if why != "" {
		why = " (" + why + ")"
	}
	if m := kernelMount(res, "squashfs"); m.state == mountOn {
		return []string{sc.key(m.said+" and setuid mode is allowed, so the kernel squashfs driver mounts images that users wrote"+why+". "+setuidStarter, m.key)}
	}
	if m := encryptedMount(res); m.state == mountOn {
		msg := sc.key(m.said+" and setuid mode is allowed, so the kernel squashfs driver mounts the file system inside an encrypted SIF image that a user wrote, whatever the squashfs option says"+why+". The scan does not read ecl.toml. "+setuidStarter, m.key)
		// The packaged default, and it takes the starter, which is not known.
		return []string{sc.severity(msg, "low")}
	}
	return nil
}

// inWorldWritable reports whether a path is in a directory that every local
// user can create files in.
func inWorldWritable(p string) bool {
	p = path.Clean(p)
	for _, dir := range []string{"/tmp", "/var/tmp", "/dev/shm"} {
		if p == dir || strings.HasPrefix(p, dir+"/") {
			return true
		}
	}
	return false
}

// How an Enroot path value relates to the user it is used by.
const (
	pathPerUser  = iota // its own directory, where nobody else can get first
	pathShared          // the same directory for everybody
	pathUnknown         // holds something this cannot expand
	pathExposed         // per user, under a directory every user can write
	pathUnowned         // per user, under a directory whose writers are not known
	pathPerGroup        // one directory for the members of a group
)

const userVars = `UID|EUID|USER|LOGNAME|HOME|SLURM_JOB_UID|SLURM_JOB_USER|SLURM_JOB_ID|SLURM_JOBID|XDG_RUNTIME_DIR|XDG_CACHE_HOME|XDG_DATA_HOME|XDG_CONFIG_HOME`

const groupVars = `GID|SLURM_JOB_GID|SLURM_JOB_ACCOUNT`

// Only these exact forms count: ${USER:-x} or $(id -u root) can give every
// user the same value.
var (
	enrootPerUser = regexp.MustCompile(`\$(?:(?:` + userVars + `)\b|\{(?:` + userVars + `)\}|\((?:id -u|id -un|whoami)\))|` + "`(?:id -u|id -un|whoami)`")
	// A group is taken for the tenant: who shares it is not in these files.
	enrootPerGroup = regexp.MustCompile(`\$(?:(?:` + groupVars + `)\b|\{(?:` + groupVars + `)\}|\((?:id -g|id -gn)\))|` + "`(?:id -g|id -gn)`")
	// A variable that stops the value when it is not set: Enroot runs with
	// "set -u" and then takes the next value.
	enrootVar = regexp.MustCompile(`\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})`)
	// Where only the user, or only root, can create the directory.
	enrootOwned = regexp.MustCompile(`^(~(/|$)|\$\{?(HOME|XDG_[A-Z_]+)\b|/(run|var/lib|opt|usr|etc)/)`)
)

// enrootWord splits a value of enroot.conf as "eval echo" does: shown is the
// value without quotes and comment, expanded has x for what stays literal.
func enrootWord(value string) (shown, expanded string) {
	var plain, exp strings.Builder
	quote, escaped := rune(0), false
	prev := ' '
	for _, c := range value {
		switch {
		case escaped:
			escaped = false
			plain.WriteRune(c)
			exp.WriteByte('x')
		case c == '\\' && quote != '\'':
			escaped = true
		case quote == 0 && c == '#' && (prev == ' ' || prev == '\t'):
			return strings.TrimSpace(plain.String()), strings.TrimSpace(exp.String())
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
		case c == quote:
			quote = 0
		default:
			plain.WriteRune(c)
			if quote == '\'' {
				exp.WriteByte('x')
			} else {
				exp.WriteRune(c)
			}
		}
		prev = c
	}
	return strings.TrimSpace(plain.String()), strings.TrimSpace(exp.String())
}

// enrootPath classifies a value of enroot.conf.
func enrootPath(value string) (kind int, shown string) {
	shown, e := enrootWord(value)
	perUser := enrootPerUser.MatchString(e)
	perGroup := enrootPerGroup.MatchString(e)
	rest := enrootPerGroup.ReplaceAllString(enrootPerUser.ReplaceAllString(e, "x"), "x")
	tilde := shown == "~" || strings.HasPrefix(shown, "~/")
	switch {
	case shown == "":
		return pathPerUser, shown
	case strings.ContainsAny(rest, "$`"):
		return pathUnknown, shown
	case tilde && strings.HasPrefix(value, "~"):
		return pathPerUser, shown
	case tilde || !strings.HasPrefix(shown, "/") && !strings.HasPrefix(shown, "~") && !strings.HasPrefix(shown, "$"):
		return pathUnknown, shown
	case (perUser || perGroup) && inWorldWritable(shown):
		return pathExposed, shown
	case perUser && enrootOwned.MatchString(shown):
		return pathPerUser, shown
	case perUser:
		return pathUnowned, shown
	case perGroup:
		return pathPerGroup, shown
	case strings.HasPrefix(shown, "$"):
		return pathUnknown, shown
	}
	return pathShared, shown
}

// enrootValue is one value that can take effect for a setting.
type enrootValue struct {
	kind        int
	shown, file string
}

// enrootValues lists the values of a setting that can take effect: Enroot
// takes the first one that does not come out empty, so a value that may be
// empty leaves the next one in play.
func enrootValues(res model.Resource, key string) []enrootValue {
	list, _ := model.Map(res, "spec")[key].([]any)
	var out []enrootValue
	for _, item := range list {
		m, _ := item.(map[string]any)
		value, _ := m["value"].(string)
		word, expanded := enrootWord(value)
		if word == "" {
			continue
		}
		kind, v := enrootPath(value)
		file, _ := m["file"].(string)
		out = append(out, enrootValue{kind, v, file})
		certain := true
		for _, match := range enrootVar.FindAllStringSubmatch(expanded, -1) {
			if name := match[1] + match[2]; name != "UID" && name != "EUID" && name != "HOME" {
				certain = false
			}
		}
		if certain {
			break
		}
	}
	return out
}

// rootTree reports whether a path is in a tree of the system, which root owns.
func rootTree(p string) bool {
	p = path.Clean(p) + "/"
	return strings.HasPrefix(p, "/etc/") || strings.HasPrefix(p, "/usr/") || strings.HasPrefix(p, "/opt/")
}

// enrootShared returns the message for a path setting that gives every user
// the same directory, or "". Enroot only reads the config path, so a fixed one
// is a finding only where users can write.
func enrootShared(res model.Resource, key, then string, sc *scope) string {
	for _, c := range enrootValues(res, key) {
		if c.kind != pathShared || key == "ENROOT_CONFIG_PATH" && !inWorldWritable(c.shown) {
			continue
		}
		msg := fmt.Sprintf("%s is %s in %s, with no user in it, so every user of a node gets the same directory. %s. The scan does not see its permissions",
			key, c.shown, c.file, then)
		if inWorldWritable(c.shown) {
			msg += ", nor whether a job container gives each job its own copy of it"
		}
		return sc.key(msg, key)
	}
	return ""
}

func checkEnrootData(res model.Resource, _ []model.Resource, sc *scope) []string {
	if msg := enrootShared(res, "ENROOT_DATA_PATH",
		"Container file systems are unpacked there, so where permissions allow it one user can read or change another's container, a named Pyxis container included", sc); msg != "" {
		return []string{msg}
	}
	return nil
}

func checkEnrootCache(res model.Resource, _ []model.Resource, sc *scope) []string {
	var out []string
	for _, c := range []struct{ key, then string }{
		{"ENROOT_CACHE_PATH", "Enroot uses a layer that is already in the cache without checking it again, so a user who can write there can put content into the next user's image"},
		{"ENROOT_CONFIG_PATH", "Enroot runs the scripts in hooks.d there when a container starts, so a user who can write there can run code as the next user"},
	} {
		if msg := enrootShared(res, c.key, c.then, sc); msg != "" {
			out = append(out, msg)
		}
	}
	return out
}

func checkPyxisRuntime(res model.Resource, _ []model.Resource, sc *scope) []string {
	v := res.Setting("runtime_path")
	if v == "" || !inWorldWritable(v) {
		return nil
	}
	// slurmd creates runtime_path when it starts. When that is below the
	// shared directory, the attack needs it to be missing later.
	when := ""
	if c := path.Clean(v); c != "/tmp" && c != "/var/tmp" && c != "/dev/shm" {
		when = " (before slurmd does, or after a cleanup removed them)"
	}
	return []string{sc.key(fmt.Sprintf(
		"the Pyxis line in %s sets runtime_path=%s, under a directory every user can write. Pyxis accepts that directory, and the one per user inside it, when they already exist, whoever owns them, so a user who creates them first%s controls the image files of another user's job",
		res.Setting("file"), v, when), "runtime_path")}
}

// ownedPath reports whether only root can be expected to create a directory
// there.
func ownedPath(p string) bool {
	p = path.Clean(p) + "/"
	return rootTree(p) || strings.HasPrefix(p, "/run/") || strings.HasPrefix(p, "/var/lib/")
}

// containerGaps returns what a rule could not judge in one file: what the file
// or a value does not tell, whose permissions are not seen, and what the rule
// does not read at all.
func containerGaps(check string, res model.Resource) (unread, unseen, uncovered []string) {
	list, _ := model.Map(res, "spec")["unread"].([]any)
	for _, u := range list {
		unread = append(unread, fmt.Sprint(u))
	}
	var keys []string
	switch check {
	case "apptainer-kernel-extfs":
		if m := kernelMount(res, "extfs"); m.state == mountUnknown {
			unread = append(unread, m.said)
		}
	case "apptainer-kernel-squashfs":
		state, why := containerLimit(res)
		if state == limitHolds {
			break
		}
		squash, encrypted := kernelMount(res, "squashfs"), encryptedMount(res)
		switch {
		case squash.state != mountOn && encrypted.state != mountOn:
			for _, m := range []mount{squash, encrypted} {
				if m.state == mountUnknown {
					unread = append(unread, m.said)
				}
			}
		case state == limitUnknown:
			unseen = append(unseen, res.Name()+": "+why)
		}
		if state == limitNone && squash.state == mountOff && res.Name() == "apptainer.conf" && res.Setting("unparsed") == "" && res.Setting("allow setuid") != "no" &&
			(res.Setting("allow setuid-mount squashfs") == "" || res.Setting("allow setuid-mount squashfs") == "iflimited") {
			uncovered = append(uncovered, "ecl.toml is not read: with the Execution Control List on, iflimited counts as yes")
		}
	case "enroot-shared-data":
		keys = []string{"ENROOT_DATA_PATH"}
	case "enroot-shared-cache":
		keys = []string{"ENROOT_CACHE_PATH", "ENROOT_CONFIG_PATH"}
	case "pyxis-runtime-path":
		if v := res.Setting("runtime_path"); v != "" && !inWorldWritable(v) && !ownedPath(v) {
			unseen = append(unseen, fmt.Sprintf("runtime_path is %s, and whether a user can create it first is not seen", v))
		}
	}
	for _, k := range keys {
		for _, c := range enrootValues(res, k) {
			switch {
			case c.kind == pathUnknown:
				unread = append(unread, fmt.Sprintf("%s is %s, and it is not known whether that differs between users", k, c.shown))
			case c.kind == pathExposed:
				unread = append(unread, fmt.Sprintf("%s is %s, under a directory every user can write, so another user can create it first unless a prolog does or each job has its own copy, which the scan does not see", k, c.shown))
			case c.kind == pathUnowned:
				unseen = append(unseen, fmt.Sprintf("%s is %s: who can create the directories above the user's own is not seen", k, c.shown))
			case c.kind == pathPerGroup:
				unseen = append(unseen, fmt.Sprintf("%s is %s, which the members of a group share: who they are is not seen", k, c.shown))
			case c.kind == pathShared && k == "ENROOT_CONFIG_PATH" && !inWorldWritable(c.shown) && !rootTree(c.shown):
				unseen = append(unseen, fmt.Sprintf("%s is %s for every user: who can write hooks there is not seen", k, c.shown))
			}
		}
	}
	return unread, unseen, uncovered
}

// ContainerNotes says which of these rules had nothing to read, and what they
// could not judge. Without a file, and with nothing that shows the tool is
// there, the rule does not apply. A file or a value that cannot be judged
// makes the scan incomplete; permissions, which no config file holds, and
// what a rule does not read are only noted.
func ContainerNotes(rs []Rule, resources []model.Resource, o Options) []Skip {
	var out []Skip
	for _, r := range rs {
		files, ok := containerFiles[r.Check]
		if !ok {
			continue
		}
		if s, skipped := o.skip(r); skipped && !s.Partial {
			continue
		}
		found := false
		var unread, unseen, uncovered []string
		for _, res := range resources {
			if res.Kind() != model.KindSlurmContainerConf || !slices.Contains(files, res.Name()) {
				continue
			}
			found = true
			a, b, c := containerGaps(r.Check, res)
			unread, unseen, uncovered = append(unread, a...), append(unseen, b...), append(uncovered, c...)
		}
		if !found {
			out = append(out, Skip{RuleID: r.ID, Reason: SkipPlatform, Explain: true,
				Detail: "no " + strings.Join(files, " or ") + " in the input, and nothing shows the tool is in use (see --slurm-dir)"})
			continue
		}
		for _, g := range []struct {
			reason, lead string
			gaps         []string
		}{
			{SkipSetting, "not judged: ", unread},
			{SkipNotJudged, "not judged: ", unseen},
			{SkipNotCovered, "not covered: ", uncovered},
		} {
			if len(g.gaps) > 0 {
				out = append(out, Skip{RuleID: r.ID, Reason: g.reason, Partial: true, Detail: g.lead + strings.Join(g.gaps, "; ")})
			}
		}
	}
	return out
}
