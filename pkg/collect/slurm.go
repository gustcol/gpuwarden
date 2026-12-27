// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// File names inside a --slurm-dir directory. Each holds the text the matching
// command or file prints. A file that is not there counts as a source that
// could not be read. The optional files of the container tools are in
// slurm_containers.go.
const (
	SlurmFileConfig    = "scontrol-show-config.txt"    // scontrol show config
	SlurmFilePartition = "scontrol-show-partition.txt" // scontrol show partition -a -o
	SlurmFileNode      = "scontrol-show-node.txt"      // scontrol show node -a -o
	SlurmFileCgroup    = "cgroup.conf"
	SlurmFileGres      = "gres.conf"
	SlurmFileNamespace = "namespace.yaml"
)

const (
	slurmCallTimeout = 30 * time.Second
	slurmMaxFile     = 4 << 20  // cgroup.conf, gres.conf
	slurmMaxOutput   = 64 << 20 // scontrol output; big clusters have long node lists
	defaultSlurmDir  = "/etc/slurm"
	cgroupSection    = "cgroup support configuration"
)

// SlurmOptions configure a live Slurm collection.
type SlurmOptions struct {
	Run      Runner                       // defaults to running the real command
	ReadFile func(string) ([]byte, error) // defaults to a size limited os read (errors with errTooLarge past the limit)
	Warn     io.Writer                    // defaults to stderr
	Timeout  time.Duration                // per command
}

// SlurmFromDir reads saved command output and config files from dir. See the
// SlurmFile* names.
func SlurmFromDir(dir string) (*Result, error) {
	st, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	in := map[string][]byte{}
	problems := map[string]string{}
	cut := map[string]string{}
	for key, name := range map[string]string{
		"config": SlurmFileConfig, "partition": SlurmFilePartition, "node": SlurmFileNode,
		"cgroup": SlurmFileCgroup, "gres": SlurmFileGres, "namespace": SlurmFileNamespace,
	} {
		data, err := readLimited(filepath.Join(dir, name), sourceLimit(key))
		switch {
		case err == nil:
			// scontrol ends every line with a line break. A last line without
			// one may be cut and is not used. cgroup.conf and gres.conf are
			// files people edit, where that is normal.
			if key != "cgroup" && key != "gres" && key != "namespace" && len(data) > 0 && data[len(data)-1] != '\n' {
				data = data[:bytes.LastIndexByte(data, '\n')+1]
				cut[key] = fmt.Sprintf("the last line of %s has no end, so it may be cut off and was not used", name)
			}
			in[key] = data
		case errors.Is(err, errTooLarge):
			problems[key] = fmt.Sprintf("%s is larger than %d MiB and was not parsed", name, sourceLimit(key)>>20)
		}
	}
	res := buildSlurm(in, problems)
	markCut(res, cut)
	res.Resources = append(res.Resources, containerConfigs(dir)...)
	res.Resources = append(res.Resources, sshLogin(dir)...)
	return res, nil
}

// markCut marks the kinds of the outputs whose last line was left out: partly
// read, or not collected when nothing else was there.
func markCut(res *Result, cut map[string]string) {
	kinds := map[string][]string{"config": {model.KindSlurmConfig}, "partition": {model.KindSlurmPartition}, "node": {model.KindSlurmNode}}
	// Without cgroup.conf the settings come from the running config.
	for _, r := range res.Resources {
		if r.Kind() == model.KindSlurmCgroup && r.Setting("source") == "scontrol show config" {
			kinds["config"] = append(kinds["config"], model.KindSlurmCgroup)
		}
	}
	for key, why := range cut {
		for _, kind := range kinds[key] {
			if !res.NotCollected[kind] {
				if res.PartlyRead == nil {
					res.PartlyRead = map[string]bool{}
				}
				res.PartlyRead[kind] = true
			}
			res.Details[kind] = why
		}
	}
}

var errTooLarge = errors.New("file is over the size limit")

// sourceLimit is the largest input accepted for a source key.
func sourceLimit(key string) int64 {
	if key == "cgroup" || key == "gres" || key == "namespace" {
		return slurmMaxFile
	}
	return slurmMaxOutput
}

// readLimited reads a file but never returns a truncated one: it reads one
// byte past the limit, and a longer file is an error.
func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errTooLarge
	}
	return data, nil
}

// Slurm runs the read-only scontrol commands and reads cgroup.conf and
// gres.conf from the directory the configuration reports. Every source is
// independent: one that fails is listed in NotCollected and costs only the
// rules that need it.
func Slurm(o SlurmOptions) (*Result, error) {
	if o.Run == nil {
		o.Run = execRunner
	}
	if o.ReadFile == nil {
		o.ReadFile = func(p string) ([]byte, error) { return readLimited(p, slurmMaxFile) }
	}
	if o.Warn == nil {
		o.Warn = os.Stderr
	}
	if o.Timeout == 0 {
		o.Timeout = slurmCallTimeout
	}
	in := map[string][]byte{}
	problems := map[string]string{}
	cmds := []struct {
		key  string
		args []string
	}{
		{"config", []string{"show", "config"}},
		// -a: without it, hidden partitions and those closed to the caller's
		// groups are left out for anyone who is not a Slurm operator.
		{"partition", []string{"show", "partition", "-a", "-o"}},
		{"node", []string{"show", "node", "-a", "-o"}},
	}
	failed := 0
	for _, c := range cmds {
		ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
		out, stderr, err := o.Run(ctx, "scontrol", c.args...)
		cancel()
		if err != nil {
			if errors.Is(err, exec.ErrNotFound) {
				return nil, errors.New("scontrol not found in PATH")
			}
			failed++
			fmt.Fprintf(o.Warn, "warning: scontrol %s failed (%s); rules that need it are skipped\n",
				strings.Join(c.args, " "), firstLine(string(stderr)+" "+err.Error()))
			continue
		}
		if int64(len(out)) > slurmMaxOutput {
			problems[c.key] = fmt.Sprintf("scontrol %s printed more than %d MiB and was not parsed", strings.Join(c.args, " "), slurmMaxOutput>>20)
			fmt.Fprintf(o.Warn, "warning: %s; rules that need it are skipped\n", problems[c.key])
			continue
		}
		in[c.key] = out
	}
	if failed == len(cmds) {
		return nil, errors.New("every scontrol command failed; is this a Slurm host that can reach the controller?")
	}
	dir := defaultSlurmDir
	if cfg, ok := in["config"]; ok {
		if conf := parseSlurmConfig(cfg).setting("slurm_conf"); conf != "" {
			dir = filepath.Dir(conf)
		}
	}
	for key, name := range map[string]string{"cgroup": SlurmFileCgroup, "gres": SlurmFileGres, "namespace": SlurmFileNamespace} {
		// Only namespace/linux has namespace.yaml.
		if key == "namespace" && !linuxNamespaceType(in["config"]) {
			continue
		}
		path := filepath.Join(dir, name)
		data, err := o.ReadFile(path)
		if errors.Is(err, errTooLarge) {
			problems[key] = fmt.Sprintf("%s is larger than %d MiB and was not parsed", path, slurmMaxFile>>20)
		}
		if err != nil {
			fmt.Fprintf(o.Warn, "warning: could not read %s (%s)\n", path, firstLine(err.Error()))
			continue
		}
		in[key] = data
	}
	return buildSlurm(in, problems), nil
}

// BuildSlurm turns raw text into resources. in holds the sources by key
// (config, partition, node, cgroup, gres,
// namespace); a missing key is a source that
// could not be read. When cgroup.conf is missing but the running config
// printed its cgroup section, that section stands in for the file.
func BuildSlurm(in map[string][]byte) *Result { return buildSlurm(in, nil) }

// quoteFirst quotes the first line of an output for a detail message.
func quoteFirst(data []byte) string {
	line := strings.TrimSpace(firstLine(string(data)))
	if line == "" {
		return "empty input"
	}
	if len(line) > 120 {
		line = line[:120] + "..."
	}
	return fmt.Sprintf("first line: %q", line)
}

// buildSlurm is BuildSlurm plus problems: sources that were read but are not
// usable (too large), keyed like in. A source that parses to nothing is also
// not collected: an empty file or an error message must never read as "the
// cluster has no partitions or nodes".
func buildSlurm(in map[string][]byte, problems map[string]string) *Result {
	// Some editors and shells put a byte order mark at the start of a file.
	text := make(map[string][]byte, len(in))
	for key, data := range in {
		text[key] = bytes.TrimPrefix(data, []byte("\ufeff"))
	}
	in = text
	res := &Result{NotCollected: map[string]bool{}, Details: map[string]string{}}
	missing := func(kind, key, why string) {
		res.NotCollected[kind] = true
		if d := problems[key]; d != "" {
			why = d
		}
		if why != "" {
			res.Details[kind] = why
		}
	}
	var cfg *slurmConfig
	if data, ok := in["config"]; ok {
		if c := parseSlurmConfig(data); len(c.main) > 0 {
			cfg = c
			res.Resources = append(res.Resources, model.NewSlurm(model.KindSlurmConfig, "slurm", asAny(c.main)))
		}
	}
	if cfg == nil {
		why := ""
		if data, ok := in["config"]; ok {
			why = "no key = value lines in the output; " + quoteFirst(data)
		}
		missing(model.KindSlurmConfig, "config", why)
	}
	records := func(kind, key, nameKey string) {
		data, ok := in[key]
		if !ok {
			missing(kind, key, "")
			return
		}
		n := 0
		var headerless []model.Resource
		for _, rec := range ParseSlurmRecords(string(data)) {
			if name := rec[nameKey]; name != "" {
				res.Resources = append(res.Resources, model.NewSlurm(kind, name, asAny(rec)))
				n++
			} else if _, ok := rec["nodes"]; ok && kind == model.KindSlurmPartition {
				// Kept without a name, so the rules can say they could not
				// judge it.
				headerless = append(headerless, model.NewSlurm(kind, HeaderlessPartition, asAny(rec)))
			}
		}
		if n > 0 {
			res.Resources = append(res.Resources, headerless...)
		}
		if n == 0 {
			missing(kind, key, "no records in the output; "+quoteFirst(data))
		}
	}
	records(model.KindSlurmPartition, "partition", "partitionname")
	records(model.KindSlurmNode, "node", "nodename")
	switch data, ok := in["cgroup"]; {
	case ok:
		settings, included := cgroupSettings(string(data))
		if included && cfg != nil {
			// The running config was built with the included files.
			for k, v := range cfg.sections[cgroupSection] {
				if _, ok := settings[k]; !ok {
					settings[k] = v
				}
			}
		}
		spec := asAny(settings)
		spec["source"] = SlurmFileCgroup
		if included {
			spec[model.SlurmIncludeKey] = true
		}
		res.Resources = append(res.Resources, model.NewSlurm(model.KindSlurmCgroup, SlurmFileCgroup, spec))
	case cfg != nil && len(cfg.sections[cgroupSection]) > 0:
		spec := asAny(cfg.sections[cgroupSection])
		spec["source"] = "scontrol show config"
		res.Resources = append(res.Resources, model.NewSlurm(model.KindSlurmCgroup, SlurmFileCgroup, spec))
	default:
		missing(model.KindSlurmCgroup, "cgroup", "")
	}
	// gres.conf is an extra GPU signal, not something a rule needs on its own
	// (it often lives only on the compute nodes), so a missing file is not
	// recorded as a gap.
	if data, ok := in["gres"]; ok {
		var entries []any
		for _, line := range slurmLogicalLines(string(data)) {
			if rec := ParseSlurmPairs(line); len(rec) > 0 {
				entries = append(entries, asAny(rec))
			}
		}
		spec := map[string]any{"entries": entries}
		if _, included := cgroupSettings(string(data)); included {
			spec[model.SlurmIncludeKey] = true
		}
		res.Resources = append(res.Resources, model.NewSlurm(model.KindSlurmGres, SlurmFileGres, spec))
	}
	switch data, ok := in["namespace"]; {
	case ok:
		res.Resources = append(res.Resources, model.NewSlurm(model.KindSlurmNamespaceConf, SlurmFileNamespace, parseSlurmNamespaces(data)))
	case problems["namespace"] != "":
		res.Resources = append(res.Resources, model.NewSlurm(model.KindSlurmNamespaceConf, SlurmFileNamespace,
			map[string]any{"problem": "it is over the size limit"}))
	}
	return res
}

func asAny(m map[string]string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

type slurmConfig struct {
	main     map[string]string
	sections map[string]map[string]string
}

func (c *slurmConfig) setting(key string) string {
	if v := c.main[key]; v != "(null)" {
		return v
	}
	return ""
}

// parseSlurmConfig reads `scontrol show config`: "Key = value" lines, a
// header, and sections that start with a line ending in a colon ("Cgroup
// Support Configuration:"). Keys are lowercased. Values keep any further '='.
func parseSlurmConfig(data []byte) *slurmConfig {
	c := &slurmConfig{main: map[string]string{}, sections: map[string]map[string]string{}}
	section := ""
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r", ""), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		if !ok || key == "" || strings.Contains(key, " ") {
			if strings.HasSuffix(line, ":") && !strings.Contains(line, "=") {
				section = strings.ToLower(strings.TrimSuffix(line, ":"))
			}
			continue // otherwise prose such as "Configuration data as of ..."
		}
		val = strings.TrimSpace(val)
		if section == "" {
			c.main[key] = val
			continue
		}
		if c.sections[section] == nil {
			c.sections[section] = map[string]string{}
		}
		c.sections[section][key] = val
	}
	return c
}

var pairKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// HeaderlessPartition is the name given to a partition line that lost its
// PartitionName= header. It has no partitionname key.
const HeaderlessPartition = "(no PartitionName)"

// ParseSlurmPairs reads one line of space separated Key=Value pairs, the
// format of `scontrol show ... -o` and of gres.conf. A word that is not a
// Key=Value pair belongs to the value before it, because some values hold
// spaces (OS=Linux 5.14.0 #1 SMP). Keys are lowercased.
//
// Free text must not be able to rewrite real fields. The first occurrence of a
// key wins, and Reason=, Comment=, Extra= and KV= (all printed after the fields
// the rules read) swallow the rest of the line, so text in them such as
// "Gres=(null)" is never read as a key. If a
// key still repeats, a Gres value that lists a GPU is kept: the more severe
// reading.
func ParseSlurmPairs(line string) map[string]string {
	out := map[string]string{}
	last := ""
	free := false // inside a free text field, everything is text
	// The value of last is built here: adding to the map entry word by word
	// takes quadratic time on a long reason.
	var value strings.Builder
	flush := func() {
		if last != "" {
			out[last] = value.String()
		}
	}
	for _, tok := range strings.Fields(line) {
		if k, v, ok := strings.Cut(tok, "="); ok && !free && pairKey.MatchString(k) {
			flush()
			k = strings.ToLower(k)
			if old, seen := out[k]; seen {
				if k == "gres" && !strings.Contains(old, "gpu") && strings.Contains(v, "gpu") {
					out[k] = v
				}
				last = "" // a repeated key is text of whatever came before
				continue
			}
			last = k
			out[k] = v
			value.Reset()
			value.WriteString(v)
			free = k == "reason" || k == "comment" || k == "extra" || k == "kv"
			continue
		}
		if last != "" {
			value.WriteByte(' ')
			value.WriteString(tok)
		}
	}
	flush()
	return out
}

// ParseSlurmRecords reads `scontrol show partition|node` output, saved with or
// without -o. A record starts with a line that begins with PartitionName= or
// NodeName=, however far it is indented, and every other line belongs to the
// record above it, after all its real fields. Text a user wrote can then add a
// record, but never hide one.
//
// A line with Nodes= that no header can own, before the first one or after a
// partition that already has its Nodes, is a partition that lost its header.
// It is returned without a name.
func ParseSlurmRecords(text string) []map[string]string {
	var out []map[string]string
	var record []string
	open := false                       // inside a record
	partition, hasNodes := false, false // about that record
	flush := func() {
		if rec := ParseSlurmPairs(strings.Join(record, " ")); len(rec) > 0 {
			out = append(out, rec)
		}
		record = record[:0]
	}
	for _, line := range strings.Split(text, "\n") {
		key, _, _ := strings.Cut(strings.TrimLeft(line, " \t"), "=")
		isPartition := strings.EqualFold(key, "PartitionName")
		header := isPartition || strings.EqualFold(key, "NodeName")
		_, nodes := ParseSlurmPairs(line)["nodes"]
		if header || (nodes && (!open || (partition && hasNodes))) {
			flush()
			open, partition, hasNodes = true, isPartition || !header, false
		}
		hasNodes = hasNodes || nodes
		record = append(record, line)
		if !open {
			flush() // nothing to belong to
		}
	}
	flush()
	return out
}

var spacedEquals = regexp.MustCompile(`\s*=\s*`)

// ParseSlurmConf reads cgroup.conf style files: # comments, optional spaces
// around '=', backslash line continuation, and one or more Key=Value pairs per
// line, with "quoted values". Keys are lowercased; the last value of a repeated
// key wins across the whole file, as in Slurm.
func ParseSlurmConf(text string) map[string]string {
	out := map[string]string{}
	for _, line := range slurmLogicalLines(text) {
		for _, tok := range splitQuoted(line) {
			if k, v, ok := strings.Cut(tok, "="); ok && pairKey.MatchString(k) {
				out[strings.ToLower(k)] = strings.Trim(v, `"`)
			}
		}
	}
	return out
}

// splitQuoted splits on white space outside double quotes.
func splitQuoted(line string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for _, c := range line {
		switch {
		case c == '"':
			inQuote = !inQuote
			cur.WriteRune(c)
		case (c == ' ' || c == '\t') && !inQuote:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// cgroupSettings reads cgroup.conf. Included files are not read, and the last
// value of a setting wins, so of a file with Include lines it returns only what
// is set after the last one: anything else an included file can change.
func cgroupSettings(text string) (settings map[string]string, included bool) {
	settings = map[string]string{}
	for _, line := range slurmLogicalLines(text) {
		if f := strings.Fields(line); len(f) > 1 && strings.EqualFold(f[0], "include") {
			clear(settings)
			included = true
			continue
		}
		maps.Copy(settings, ParseSlurmConf(line))
	}
	return settings, included
}

// slurmLogicalLines strips comments, joins continued lines and tightens
// "Key = Value" to "Key=Value".
func slurmLogicalLines(text string) []string {
	var out []string
	cur := ""
	flush := func() {
		if cur = strings.TrimSpace(cur); cur != "" {
			out = append(out, spacedEquals.ReplaceAllString(cur, "="))
		}
		cur = ""
	}
	for _, raw := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		if i := strings.Index(raw, "#"); i >= 0 {
			raw = raw[:i]
		}
		raw = strings.TrimSpace(raw)
		if strings.HasSuffix(raw, `\`) {
			cur += strings.TrimSuffix(raw, `\`) + " "
			continue
		}
		cur += raw
		flush()
	}
	flush()
	return out
}
