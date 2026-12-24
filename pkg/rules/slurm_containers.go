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
// 0.24.0; see docs/GUIDE.md.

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
const setuidStarter = "Where the setuid starter is installed, a flaw in that kernel driver can then give any user root on a node that others share"

// kernelMount reports whether the file lets the kernel mount an image of the
// file system (extfs or squashfs) in setuid mode. said quotes the setting and
// key names it.
func kernelMount(res model.Resource, fsName string) (on bool, said, key string) {
	if res.Setting("allow setuid") == "no" {
		return false, "", ""
	}
	if res.Name() == "singularity.conf" {
		key = "allow kernel " + fsName
		if res.Setting(key) == "no" {
			return false, "", ""
		}
		return true, fmt.Sprintf("%s is %s in singularity.conf (the default is yes)", key, shown(res.Setting(key))), key
	}
	key = "allow setuid-mount " + fsName
	def := "no"
	if fsName == "squashfs" {
		def = "iflimited"
	}
	limited := res.Setting("limit container owners") != "" || res.Setting("limit container groups") != "" || res.Setting("limit container paths") != ""
	switch v := res.Setting(key); {
	case v == "yes":
		return true, fmt.Sprintf("%s is yes in apptainer.conf (the default is %s)", key, def), key
	// iflimited, the default of squashfs, turns into yes when a limit is set.
	case fsName == "squashfs" && (v == "" || v == "iflimited") && limited:
		return true, key + " is iflimited in apptainer.conf, which counts as yes because a limit is set", key
	}
	return false, "", ""
}

// What the limit container settings say about images that users wrote.
const (
	limitNone    = iota // no limit: users run their own images
	limitHolds          // users cannot bring images of their own
	limitOpen           // a listed directory is one any user can write in
	limitUnknown        // only directories whose writers the files do not tell
)

// containerLimit judges the limit container settings, which apply to every
// image the tool loads, overlays and bound images included. Every limit that
// is set has to pass, so one that holds is enough. dir names the directory
// behind limitOpen and limitUnknown.
func containerLimit(res model.Resource) (state int, dir string) {
	if res.Setting("limit container owners") != "" || res.Setting("limit container groups") != "" {
		return limitHolds, ""
	}
	v := res.Setting("limit container paths")
	if v == "" {
		return limitNone, ""
	}
	state = limitHolds
	for _, p := range strings.Split(v, ",") {
		c := path.Clean(strings.TrimSpace(p))
		switch {
		case c == "/" || c == "/home" || inWorldWritable(c):
			return limitOpen, c
		// Trees of the operating system and its packages, which root owns.
		case !strings.HasPrefix(c, "/opt/") && c != "/opt" && !strings.HasPrefix(c, "/usr/") && c != "/usr":
			state, dir = limitUnknown, c
		}
	}
	return state, dir
}

func checkKernelExtfs(res model.Resource, _ []model.Resource, sc *scope) []string {
	on, said, key := kernelMount(res, "extfs")
	if !on {
		return nil
	}
	note := ""
	switch state, dir := containerLimit(res); state {
	case limitHolds:
		return nil
	case limitOpen:
		note = fmt.Sprintf(" (limit container paths includes %s, where users can write)", dir)
	case limitUnknown:
		// This option is off by default because of the risk, so turning it on
		// is reported even when the listed directory may be safe.
		note = fmt.Sprintf(" (limit container paths includes %s, and the scan does not see who can write there)", dir)
	}
	return []string{sc.key(said+" and setuid mode is allowed, so the kernel ext4 driver mounts file system images that users wrote"+note+". "+setuidStarter, key)}
}

func checkKernelSquashfs(res model.Resource, _ []model.Resource, sc *scope) []string {
	on, said, key := kernelMount(res, "squashfs")
	if !on {
		return nil
	}
	note := ""
	switch state, dir := containerLimit(res); state {
	case limitHolds, limitUnknown: // limitUnknown is in ContainerNotes
		return nil
	case limitOpen:
		note = fmt.Sprintf(" (limit container paths includes %s, where users can write)", dir)
	}
	return []string{sc.key(said+" and setuid mode is allowed, so the kernel squashfs driver mounts images that users wrote"+note+". "+setuidStarter, key)}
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
	pathPerUser = iota // unset, or with something of the user or job in it
	pathShared         // the same directory for everybody
	pathUnknown        // holds something this cannot expand
	pathExposed        // per user, under a directory every user can write
)

var (
	enrootPerUser = regexp.MustCompile(`\$\{?(UID|EUID|USER|LOGNAME|HOME|SLURM_JOB_UID|SLURM_JOB_USER|SLURM_JOB_ID|SLURM_JOBID|XDG_RUNTIME_DIR|XDG_CACHE_HOME|XDG_DATA_HOME|XDG_CONFIG_HOME)\b` +
		"|(\\$\\(|`)\\s*(whoami|id\\s+(-[nr]*u[nr]*|--user))\\b")
	// A group is taken for the tenant: who shares it is not in these files.
	enrootPerGroup = regexp.MustCompile(`\$\{?(GID|SLURM_JOB_GID|SLURM_JOB_ACCOUNT)\b` +
		"|(\\$\\(|`)\\s*id\\s+(-[nr]*g[nr]*|--group)\\b")
)

// enrootPath classifies a value of enroot.conf, which Enroot expands with
// `eval echo`. shown is the value without quotes and comment.
func enrootPath(value string) (kind int, shown string) {
	var plain, expanded strings.Builder // expanded leaves out what single quotes keep literal
	quote := rune(0)
	prev := ' '
	for _, c := range value {
		switch {
		case quote == 0 && c == '#' && (prev == ' ' || prev == '\t'):
			goto done
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
		case c == quote:
			quote = 0
		default:
			plain.WriteRune(c)
			if quote == '\'' {
				expanded.WriteByte('x')
			} else {
				expanded.WriteRune(c)
			}
		}
		prev = c
	}
done:
	shown = strings.TrimSpace(plain.String())
	e := strings.TrimSpace(expanded.String())
	switch {
	case shown == "":
		return pathPerUser, shown
	case enrootPerUser.MatchString(e) || enrootPerGroup.MatchString(e):
		// A name another user can predict, under a directory every user can
		// write, can be created by that user first.
		if inWorldWritable(shown) {
			return pathExposed, shown
		}
		return pathPerUser, shown
	case strings.ContainsAny(e, "$`"):
		return pathUnknown, shown
	case strings.HasPrefix(value, "~") && (e == "~" || strings.HasPrefix(e, "~/")):
		return pathPerUser, shown
	case !strings.HasPrefix(shown, "/"):
		return pathUnknown, shown
	}
	return pathShared, shown
}

// enrootShared returns the message for a path setting that gives every user
// the same directory, or "".
func enrootShared(res model.Resource, key, then string, sc *scope) string {
	kind, v := enrootPath(res.Setting(key))
	if kind != pathShared {
		return ""
	}
	msg := fmt.Sprintf("%s is %s in %s, with no user in it, so every user of a node gets the same directory. %s. The scan does not see its permissions",
		key, v, res.Setting("from "+key), then)
	if inWorldWritable(v) {
		msg += ", nor whether a job container gives each job its own copy of it"
	}
	return sc.key(msg, key)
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

// ContainerNotes says which of these rules had nothing to read, and which
// could not judge a file or a value. Without a file, and with nothing that
// shows the tool is there, the rule does not apply. A file that is there, or
// missing although the tool is in use, is judged or makes the scan incomplete.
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
		var gaps []string
		for _, res := range resources {
			if res.Kind() != model.KindSlurmContainerConf || !slices.Contains(files, res.Name()) {
				continue
			}
			found = true
			unread, _ := model.Map(res, "spec")["unread"].([]any)
			for _, u := range unread {
				gaps = append(gaps, fmt.Sprint(u))
			}
			var keys []string
			switch r.Check {
			case "apptainer-kernel-squashfs":
				on, _, _ := kernelMount(res, "squashfs")
				if state, dir := containerLimit(res); on && state == limitUnknown {
					gaps = append(gaps, fmt.Sprintf("%s limits images to directories such as %s, and the scan does not see who can write there", res.Name(), dir))
				}
			case "enroot-shared-data":
				keys = []string{"ENROOT_DATA_PATH"}
			case "enroot-shared-cache":
				keys = []string{"ENROOT_CACHE_PATH", "ENROOT_CONFIG_PATH"}
			}
			for _, k := range keys {
				switch kind, v := enrootPath(res.Setting(k)); kind {
				case pathUnknown:
					gaps = append(gaps, fmt.Sprintf("%s is %s, and it is not known whether that differs between users", k, v))
				case pathExposed:
					gaps = append(gaps, fmt.Sprintf("%s is %s, under a directory every user can write, so another user can create it first unless a prolog does or each job has its own copy, which the scan does not see", k, v))
				}
			}
		}
		switch {
		case !found:
			out = append(out, Skip{RuleID: r.ID, Reason: SkipPlatform, Explain: true,
				Detail: "no " + strings.Join(files, " or ") + " in the input, and nothing shows the tool is in use (see --slurm-dir)"})
		case len(gaps) > 0:
			out = append(out, Skip{RuleID: r.ID, Reason: SkipSetting, Partial: true, Detail: "not judged: " + strings.Join(gaps, "; ")})
		}
	}
	return out
}
