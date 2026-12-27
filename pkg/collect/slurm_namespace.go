// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"bytes"
	"errors"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// namespace.yaml, the file of the namespace/linux plugin. It says which
// directories a job gets a private view of. The keys and how the entry of a
// node is laid over the defaults follow Slurm 26.11.1,
// src/plugins/namespace/linux/read_nsconf.c and the NAMESPACE parsers of
// src/plugins/data_parser: https://slurm.schedmd.com/namespace.yaml.html
const slurmMaxNamespaceNodes = 100_000

type nsDir struct {
	Path     string `yaml:"path"`
	BasePath any    `yaml:"base_path"`
	Options  any    `yaml:"options"`
	Tmpfs    any    `yaml:"tmpfs"`
}

type nsOptions struct {
	AutoBasePath     any      `yaml:"auto_base_path"`
	BasePath         string   `yaml:"base_path"`
	CloneNSScript    string   `yaml:"clone_ns_script"`
	CloneNSScriptW   any      `yaml:"clone_ns_script_wait"`
	CloneNSEpilog    any      `yaml:"clone_ns_epilog"`
	CloneNSEpilogW   any      `yaml:"clone_ns_epilog_wait"`
	CloneNSFlags     any      `yaml:"clone_ns_flags"`
	Dirs             string   `yaml:"dirs"`
	DirConfs         *[]nsDir `yaml:"dir_confs"`
	DisableBPFToken  any      `yaml:"disable_bpf_token"`
	InitScript       string   `yaml:"init_script"`
	Shared           any      `yaml:"shared"`
	UserNamespaceMap any      `yaml:"user_ns_script"`
}

type nsFile struct {
	Defaults  *nsOptions `yaml:"defaults"`
	NodeConfs []struct {
		Nodes   any        `yaml:"nodes"`
		Options *nsOptions `yaml:"options"`
	} `yaml:"node_confs"`
}

var yamlLine = regexp.MustCompile(`\bline ([0-9]{1,9}):`)

var nsNodeName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

func linuxNamespaceType(config []byte) bool {
	v := strings.ToLower(parseSlurmConfig(config).setting("namespacetype"))
	return strings.TrimPrefix(v, "namespace/") == "linux"
}

// parseSlurmNamespaces turns namespace.yaml into what each node gets. The spec
// has "problem" when the file cannot be read, and otherwise "default" and
// "nodes", for the nodes with an entry of their own. No path of the file is
// kept.
func parseSlurmNamespaces(data []byte) (spec map[string]any) {
	bad := func(why string) map[string]any { return map[string]any{"problem": why} }
	defer func() {
		if recover() != nil {
			spec = bad("it cannot be parsed")
		}
	}()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var file nsFile
	if err := dec.Decode(&file); err != nil {
		if errors.Is(err, io.EOF) {
			return bad("it is empty")
		}
		why := "it is not YAML with the keys that the rules know"
		// Only the number: the error text of the parser repeats the file.
		if m := yamlLine.FindStringSubmatch(err.Error()); m != nil {
			why += " (line " + m[1] + ")"
		}
		return bad(why)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return bad("it has more than one document")
	}
	var def nsOptions
	if file.Defaults != nil {
		def = *file.Defaults
	}
	nodes := map[string]any{}
	for _, entry := range file.NodeConfs {
		var lists []string
		switch v := entry.Nodes.(type) {
		case string:
			lists = []string{v}
		case []any:
			for _, item := range v {
				s, ok := item.(string)
				if !ok {
					return bad("a node_confs entry has nodes that are not names")
				}
				lists = append(lists, s)
			}
		}
		if len(lists) == 0 || entry.Options == nil {
			return bad("a node_confs entry lacks nodes or options")
		}
		verdict := nsVerdict(def, *entry.Options)
		for _, list := range lists {
			names, ok := model.ExpandHostlistChecked(list)
			if !ok {
				return bad("a node list of node_confs cannot be read")
			}
			for _, name := range names {
				if !nsNodeName.MatchString(name) {
					return bad("a node list of node_confs cannot be read")
				}
				// slurmd takes the first entry that names the node.
				if _, seen := nodes[name]; !seen {
					nodes[name] = verdict
				}
			}
			if len(nodes) > slurmMaxNamespaceNodes {
				return bad("node_confs names too many nodes")
			}
		}
	}
	return map[string]any{"default": nsVerdict(def, nsOptions{}), "nodes": nodes}
}

// nsVerdict lays the entry of a node over the defaults. "why" is empty when
// jobs get a private /tmp and /dev/shm.
func nsVerdict(def, node nsOptions) map[string]any {
	first := func(a, b string) string {
		if a != "" {
			return a
		}
		return b
	}
	confs := node.DirConfs
	if confs == nil {
		confs = def.DirConfs
	}
	var dirs []string
	if confs != nil {
		for _, d := range *confs {
			dirs = append(dirs, d.Path)
		}
	} else {
		dirs = strings.Split(first(node.Dirs, first(def.Dirs, "/tmp,/dev/shm")), ",")
	}
	for i, d := range dirs {
		if d != "" {
			dirs[i] = path.Clean(d)
		}
	}
	why, off := "", false
	base := first(node.BasePath, def.BasePath)
	if base == "" || len(base) >= 4 && strings.EqualFold(base[:4], "none") {
		off = true
		why = "the plugin is off (no base_path, or base_path none), so jobs share /tmp and /dev/shm"
	} else {
		var shared []string
		for _, d := range []string{"/tmp", "/dev/shm"} {
			if !slices.Contains(dirs, d) {
				shared = append(shared, d)
			}
		}
		if len(shared) > 0 {
			why = "the private directories leave out " + strings.Join(shared, " and ") + ", so jobs share it"
		}
	}
	return map[string]any{
		"why":      why,
		"off":      off,
		"script":   first(node.InitScript, def.InitScript) != "" || first(node.CloneNSScript, def.CloneNSScript) != "",
		"dirconfs": confs != nil,
	}
}
