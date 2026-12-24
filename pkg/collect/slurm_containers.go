// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// Optional config files of the container tools inside a --slurm-dir
// directory, under the names they have in /etc.
const (
	SlurmFileApptainer   = "apptainer.conf"
	SlurmFileSingularity = "singularity.conf"
	SlurmFileEnroot      = "enroot.conf"
	SlurmDirEnroot       = "enroot.conf.d"
	SlurmFilePlugstack   = "plugstack.conf"
	SlurmDirPlugstack    = "plugstack.conf.d"

	// maxDropIns bounds how many files of a .d directory are read.
	maxDropIns = 256
	// pyxisDefaultRuntime is the runtime_path of the Pyxis plugin when the
	// plugstack line does not set one.
	pyxisDefaultRuntime = "/run/pyxis"
)

// savedFile is one config file of a saved directory.
type savedFile struct {
	name string // path inside the directory
	data []byte
}

// readSaved reads an optional file. present is false only when there is no
// such file: a file that is there and cannot be used gives a problem.
func readSaved(dir, name string) (f savedFile, present bool, problem string) {
	data, err := readLimited(filepath.Join(dir, name), slurmMaxFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return f, false, ""
	case errors.Is(err, errTooLarge):
		return f, true, fmt.Sprintf("%s is larger than %d MiB and was not parsed", name, slurmMaxFile>>20)
	case err != nil:
		return f, true, name + " could not be read"
	}
	return savedFile{name, bytes.TrimPrefix(data, []byte("\ufeff"))}, true, ""
}

// readDropIns reads the *.conf files of a directory in name order, leaving out
// hidden ones, as the shell and Slurm globs do.
func readDropIns(dir, sub string) (files []savedFile, problems []string) {
	entries, err := os.ReadDir(filepath.Join(dir, sub))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, []string{sub + " could not be listed"}
	}
	var names []string
	for _, e := range entries {
		if n := e.Name(); strings.HasSuffix(n, ".conf") && !strings.HasPrefix(n, ".") {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	if len(names) > maxDropIns {
		names = names[:maxDropIns]
		problems = append(problems, fmt.Sprintf("%s has more than %d files and the rest were not read", sub, maxDropIns))
	}
	for _, n := range names {
		f, present, problem := readSaved(dir, path.Join(sub, n))
		switch {
		case problem != "":
			problems = append(problems, problem)
		case present:
			files = append(files, f)
		}
	}
	return files, problems
}

// containerConfigs returns one resource for every container tool the saved
// directory says something about. spec["unread"] lists what could not be read,
// so that it never looks like a safe setting.
func containerConfigs(dir string) []model.Resource {
	var out []model.Resource
	add := func(name string, spec map[string]any, unread []string) {
		if len(unread) > 0 {
			list := make([]any, len(unread))
			for i, u := range unread {
				list[i] = u
			}
			spec["unread"] = list
		}
		out = append(out, model.NewSlurm(model.KindSlurmContainerConf, name, spec))
	}

	for _, name := range []string{SlurmFileApptainer, SlurmFileSingularity} {
		f, present, problem := readSaved(dir, name)
		if !present {
			continue
		}
		spec := map[string]any{}
		if problem == "" {
			spec, problem = parseApptainerConf(name, f.data)
		}
		if problem != "" {
			add(name, map[string]any{}, []string{problem})
			continue
		}
		add(name, spec, nil)
	}

	plugstack, includes, pyxisUnread, pyxisSeen := readPlugstack(dir)
	enroot := enrootConf{spec: map[string]any{}}
	main, present, problem := readSaved(dir, SlurmFileEnroot)
	dropIns, dropInProblems := readDropIns(dir, SlurmDirEnroot)
	inUse := present || len(dropIns) > 0 || len(dropInProblems) > 0 || plugstack != nil
	if inUse {
		var unread []string
		switch {
		case !present:
			unread = append(unread, SlurmFileEnroot+" is not in the input, although Enroot is in use")
		case problem != "":
			unread = append(unread, problem)
		case !enroot.read(main):
			unread = append(unread, SlurmFileEnroot+" holds no setting and no comment, so it does not look like the file")
		}
		// The first value of a setting wins, so without enroot.conf the
		// drop-ins do not say what is in effect.
		if len(unread) == 0 {
			for _, f := range dropIns {
				enroot.read(f)
			}
			unread = dropInProblems
		}
		add(SlurmFileEnroot, enroot.spec, unread)
	}

	switch {
	case plugstack != nil:
		add(SlurmFilePlugstack, plugstack, pyxisUnread)
	case len(pyxisUnread) > 0:
		add(SlurmFilePlugstack, map[string]any{}, pyxisUnread)
	case pyxisSeen && includes:
		add(SlurmFilePlugstack, map[string]any{}, []string{"plugstack.conf includes files that are not in " + SlurmDirPlugstack + ", so whether Pyxis is loaded is not known"})
	case pyxisSeen:
		add(SlurmFilePlugstack, map[string]any{}, nil)
	}
	return out
}

// readPlugstack looks for the Pyxis line. conf is nil when there is none.
// seen says that a plugstack file is in the input, includes that it includes
// files of which none were saved.
func readPlugstack(dir string) (conf map[string]any, includes bool, unread []string, seen bool) {
	var files []savedFile
	f, present, problem := readSaved(dir, SlurmFilePlugstack)
	if problem != "" {
		unread = append(unread, problem)
	} else if present {
		files = append(files, f)
	}
	dropIns, problems := readDropIns(dir, SlurmDirPlugstack)
	files = append(files, dropIns...)
	unread = append(unread, problems...)
	for _, f := range files {
		seen = true
		for _, line := range strings.Split(string(f.data), "\n") {
			line, _, _ = strings.Cut(line, "#")
			words := strings.Fields(line)
			if len(words) < 2 {
				continue
			}
			if words[0] == "include" {
				// Only the .d directory is part of the input.
				includes = includes || len(dropIns) == 0 || path.Base(path.Dir(words[1])) != SlurmDirPlugstack
				continue
			}
			if path.Base(words[1]) != "spank_pyxis.so" || conf != nil {
				continue // Slurm loads a plugin once, the first time it is named
			}
			runtime := pyxisDefaultRuntime
			for _, arg := range words[2:] {
				if v, ok := strings.CutPrefix(arg, "runtime_path="); ok {
					runtime = v
				}
			}
			conf = map[string]any{"runtime_path": runtime, "file": f.name}
		}
	}
	return conf, includes && conf == nil, unread, seen
}

// apptainerLine is the expression Apptainer and SingularityCE read their
// configuration with.
var apptainerLine = regexp.MustCompile(`(?m)^\s*([a-zA-Z _-]+)[[:blank:]]*=[[:blank:]]*(.*)$`)

// apptainerValues are the directives the rules read and what the tools accept
// for them. Any other value stops the tool, so the file says nothing.
var apptainerValues = map[string][]string{
	"allow setuid":                {"yes", "no"},
	"allow setuid-mount extfs":    {"yes", "no"},
	"allow setuid-mount squashfs": {"yes", "no", "iflimited"},
	"allow kernel extfs":          {"yes", "no"},
	"allow kernel squashfs":       {"yes", "no"},
}

var apptainerLists = []string{"limit container owners", "limit container groups", "limit container paths"}

// apptainerKnown are directives that show the text is such a config file.
var apptainerKnown = []string{"max loop devices", "allow pid ns", "allow user ns", "mount proc", "mount dev", "mount home", "user bind control", "bind path", "enable overlay", "allow container sif", "sessiondir max size"}

// parseApptainerConf keeps the directives the rules read. As the tools do, it
// takes the first value of a directive and every value of a list.
func parseApptainerConf(name string, data []byte) (spec map[string]any, problem string) {
	spec = map[string]any{}
	known := false
	lists := map[string][]string{}
	for _, m := range apptainerLine.FindAllSubmatch(data, -1) {
		key, val := strings.TrimSpace(string(m[1])), strings.TrimSpace(string(m[2]))
		_, scalar := apptainerValues[key]
		list := slices.Contains(apptainerLists, key)
		known = known || scalar || list || slices.Contains(apptainerKnown, key)
		if val == "" {
			continue
		}
		if list {
			for _, v := range strings.Split(val, ",") {
				lists[key] = append(lists[key], strings.TrimSpace(v))
			}
			continue
		}
		if !scalar {
			continue
		}
		if _, set := spec[key]; set {
			continue
		}
		first, _, _ := strings.Cut(val, ",")
		if !slices.Contains(apptainerValues[key], first) {
			return nil, fmt.Sprintf("%s sets %q to a value the tool refuses", name, key)
		}
		spec[key] = first
	}
	if !known {
		return nil, name + " holds no directive of the tool, so it does not look like the file"
	}
	for k, v := range lists {
		spec[k] = strings.Join(v, ",")
	}
	return spec, ""
}

// enrootConf merges enroot.conf and its drop-ins as Enroot does: the first
// value of a setting that is not empty wins.
type enrootConf struct{ spec map[string]any }

// read adds the settings of one file and reports whether it looks like an
// enroot.conf at all.
func (c enrootConf) read(f savedFile) bool {
	looks := false
	for _, line := range strings.Split(strings.ReplaceAll(string(f.data), "\r", ""), "\n") {
		line = strings.TrimLeft(line, " \t")
		if strings.HasPrefix(line, "#") {
			looks = true
			continue
		}
		key, val := line, ""
		if i := strings.IndexAny(line, " \t="); i >= 0 {
			key, val = line[:i], strings.TrimLeft(line[i:], " \t")
			val = strings.TrimRight(strings.TrimLeft(strings.TrimPrefix(val, "="), " \t"), " \t")
		}
		if !strings.HasPrefix(key, "ENROOT_") {
			continue
		}
		looks = true
		if _, set := c.spec[key]; !set && val != "" {
			c.spec[key] = val
			c.spec["from "+key] = f.name
		}
	}
	return looks
}
