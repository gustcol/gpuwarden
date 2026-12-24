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
	SlurmDirApptainer    = "conf.d"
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
// such entry: one that is there and cannot be used, a dangling link included,
// gives a problem.
func readSaved(dir, name string) (f savedFile, present bool, problem string) {
	p := filepath.Join(dir, name)
	if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
		return f, false, ""
	}
	data, err := readLimited(p, slurmMaxFile)
	switch {
	case errors.Is(err, errTooLarge):
		return f, true, fmt.Sprintf("%s is larger than %d MiB and was not parsed", name, slurmMaxFile>>20)
	case err != nil:
		return f, true, name + " could not be read"
	}
	return savedFile{name, bytes.TrimPrefix(data, []byte("\ufeff"))}, true, ""
}

// readDir reads the files of a directory whose names match keeps, in name
// order.
func readDir(dir, sub string, match func(string) bool) (files []savedFile, problems []string) {
	p := filepath.Join(dir, sub)
	if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	entries, err := os.ReadDir(p)
	if err != nil {
		return nil, []string{sub + " could not be listed"}
	}
	var names []string
	for _, e := range entries {
		if match(e.Name()) {
			names = append(names, e.Name())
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

// isConf matches what the glob *.conf of a shell matches.
func isConf(n string) bool { return strings.HasSuffix(n, ".conf") && !strings.HasPrefix(n, ".") }

// apptainerDropIns says that the saved conf.d, which Apptainer 1.7 reads after
// apptainer.conf, sets something. The rules do not read it.
func apptainerDropIns(dir string) []string {
	files, problems := readDir(dir, SlurmDirApptainer, isConf)
	for _, f := range files {
		if apptainerLine.Match(uncommented(f.data)) {
			return append(problems, SlurmDirApptainer+" holds settings, which Apptainer 1.7 reads after apptainer.conf and the scan does not read")
		}
	}
	return problems
}

func uncommented(data []byte) []byte {
	var out [][]byte
	for _, line := range bytes.Split(data, []byte("\n")) {
		if !bytes.HasPrefix(bytes.TrimSpace(line), []byte("#")) {
			out = append(out, line)
		}
	}
	return bytes.Join(out, []byte("\n"))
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
		var unread []string
		if name == SlurmFileApptainer {
			unread = apptainerDropIns(dir)
		}
		if !present && len(unread) == 0 {
			continue
		}
		spec := map[string]any{}
		switch {
		case !present:
			spec, unread = map[string]any{"unparsed": "yes"}, append(unread, name+" is not in the input")
		case problem == "":
			spec, problem = parseApptainerConf(name, f.data)
		}
		if problem != "" {
			spec, unread = map[string]any{"unparsed": "yes"}, append(unread, problem)
		}
		add(name, spec, unread)
	}

	plugstack, pyxisUnread, pyxisSeen := readPlugstack(dir)
	enroot := enrootConf{spec: map[string]any{}}
	main, present, problem := readSaved(dir, SlurmFileEnroot)
	dropIns, dropInProblems := readDir(dir, SlurmDirEnroot, isConf)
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
	case pyxisSeen:
		add(SlurmFilePlugstack, map[string]any{}, nil)
	}
	return out
}

// maxIncludeDepth bounds includes inside included files.
const maxIncludeDepth = 8

// readPlugstack looks for the Pyxis line as Slurm reads the stack: line by
// line, with an include loaded where it stands. Of the included files only
// those of plugstack.conf.d are part of the input. Every Pyxis line is kept:
// Slurm 25.11.9 means to load a plugin once, but compares pointers to the
// names, so a second line loads too. conf is nil when there is no Pyxis line,
// seen says that a plugstack file is in the input.
func readPlugstack(dir string) (conf map[string]any, unread []string, seen bool) {
	main, present, problem := readSaved(dir, SlurmFilePlugstack)
	files, problems := readDir(dir, SlurmDirPlugstack, func(string) bool { return true })
	unread = problems
	switch {
	case problem != "":
		return nil, append(unread, problem), true
	case !present && len(files)+len(problems) > 0:
		return nil, append(unread, SlurmFilePlugstack+" is not in the input, although "+SlurmDirPlugstack+" is"), true
	case !present:
		return nil, nil, false
	}
	_, err := os.Lstat(filepath.Join(dir, SlurmDirPlugstack))
	saved := err == nil
	var lines []any
	missing, loads := false, 0
	var walk func(savedFile, int)
	walk = func(f savedFile, depth int) {
		for _, line := range strings.Split(string(f.data), "\n") {
			line, _, _ = strings.Cut(line, "#")
			words := strings.Fields(line)
			if len(words) < 2 {
				continue
			}
			if words[0] == "include" {
				sub, pattern := path.Split(words[1])
				// A saved directory is whole, so no match there is no file.
				found := false
				if path.Base(sub) == SlurmDirPlugstack && depth < maxIncludeDepth {
					found = saved
					for _, in := range files {
						n := path.Base(in.name)
						ok, err := path.Match(pattern, n)
						if err == nil && ok && (!strings.HasPrefix(n, ".") || strings.HasPrefix(pattern, ".")) && loads < maxDropIns {
							found, loads = true, loads+1
							walk(in, depth+1)
						}
					}
				}
				missing = missing || !found
				continue
			}
			if (words[0] != "required" && words[0] != "optional") || path.Base(words[1]) != "spank_pyxis.so" {
				continue
			}
			runtime := pyxisDefaultRuntime
			for _, arg := range words[2:] {
				if v, ok := strings.CutPrefix(arg, "runtime_path="); ok {
					runtime = v
				}
			}
			if len(lines) < maxValues {
				lines = append(lines, map[string]any{"runtime_path": runtime, "file": f.name})
			}
		}
	}
	walk(main, 0)
	if lines != nil {
		conf = map[string]any{"lines": lines}
	}
	if missing {
		unread = append(unread, "plugstack.conf includes files that are not in the input, so whether Pyxis is loaded, and with which runtime_path, is not known")
	}
	return conf, unread, true
}

// apptainerLine is the expression Apptainer and SingularityCE read their
// configuration with.
var apptainerLine = regexp.MustCompile(`(?m)^\s*([a-zA-Z _-]+)[[:blank:]]*=[[:blank:]]*(.*)$`)

// apptainerValues are the directives the rules read and what the tools accept
// for them. Any other value stops the tool, so the file says nothing.
var apptainerValues = map[string][]string{
	"allow setuid":                 {"yes", "no"},
	"allow setuid-mount extfs":     {"yes", "no"},
	"allow setuid-mount squashfs":  {"yes", "no", "iflimited"},
	"allow setuid-mount encrypted": {"yes", "no"},
	"allow container encrypted":    {"yes", "no"},
	"allow kernel extfs":           {"yes", "no"},
	"allow kernel squashfs":        {"yes", "no"},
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
	// The comments of the packaged file are what shows its release: a setting
	// an older release does not read changes nothing there.
	text := string(data)
	switch {
	case name == SlurmFileSingularity:
		if strings.Contains(text, "ALLOW KERNEL") {
			spec["reads kernel"] = "yes"
		}
	case strings.Contains(text, "ALLOW SETUID-MOUNT"):
		spec["reads setuid-mount"] = "yes"
	}
	if strings.Contains(text, "iflimited") {
		spec["squashfs default"] = "iflimited"
	} else if strings.Contains(text, "DEFAULT: yes, except no for extfs") {
		spec["squashfs default"] = "yes"
	}
	return spec, ""
}

// maxValues bounds the values kept for one Enroot setting.
const maxValues = 64

// enrootConf collects the values of enroot.conf and its drop-ins in the order
// Enroot reads them. Which of them takes effect depends on whether a value
// comes out empty, which the rules judge.
type enrootConf struct{ spec map[string]any }

// read adds the settings of one file and reports whether it looks like an
// enroot.conf at all.
func (c enrootConf) read(f savedFile) bool {
	looks := false
	lines := strings.Split(strings.ReplaceAll(string(f.data), "\r", ""), "\n")
	for n, line := range lines {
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
		// Enroot reads with "read", which drops a last line with no newline.
		values, _ := c.spec[key].([]any)
		if n == len(lines)-1 || val == "" || len(values) >= maxValues {
			continue
		}
		c.spec[key] = append(values, map[string]any{"value": val, "file": f.name})
	}
	return looks
}
