// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"net"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// Facts behind GPW-064. Sources:
// https://docs.vllm.ai/en/latest/usage/security/ (VLLM_SERVER_DEV_MODE, and
// runtime LoRA loading with --enable-lora) and vllm/envs.py for how the two
// values are read.
// https://docs.nvidia.com/dynamo/latest/security/secure-deployment-guidelines
// (the frontend admin API has no authentication and listens on loopback unless
// DYN_FRONTEND_ADMIN_HOST widens it).
// https://docs.nvidia.com/deeplearning/triton-inference-server/user-guide/docs/customization_guide/deploy.html
// (--model-control-mode, default none) and inference_protocols.html (the
// restricted API options).

// literalEnv returns the value of a variable set as plain text. A value from a
// reference reads as empty and is not judged. The last entry wins.
func literalEnv(c map[string]any, name string) string {
	v := ""
	for _, e := range model.Slice(c, "env") {
		if model.Str(e, "name") == name {
			v = model.Str(e, "value")
		}
	}
	return v
}

// pyInteger is what Python's int() takes in base 10: blanks around, a sign,
// and single underscores between digits.
var pyInteger = regexp.MustCompile(`^[+-]?[0-9](_?[0-9])*$`)

// devMode reads VLLM_SERVER_DEV_MODE as vLLM does, bool(int(value))
// (vllm/envs.py). unread means a value int() would refuse, or one the scan
// cannot see.
func devMode(c map[string]any) (on, unread bool) {
	e := envEntry(c, "VLLM_SERVER_DEV_MODE")
	if e == nil {
		return false, false
	}
	v := strings.TrimSpace(model.Str(e, "value"))
	if !literal(e) || !pyInteger.MatchString(v) {
		return false, true
	}
	return strings.ContainsAny(v, "123456789"), false
}

// Limits on reading a command, so that a hostile pod cannot hold up a scan.
// Both end in "not judged".
const (
	// maxShellDepth bounds how many quoted shell commands are read inside
	// the container's own.
	maxShellDepth   = 3
	maxCommandWords = 20000
)

var (
	shellNames = []string{"sh", "bash", "dash", "ash", "zsh", "ksh"}
	// The short shell flags that are followed, alone or together. A trailing o
	// takes pipefail.
	shellFlags = regexp.MustCompile(`^-(o|[eluxic]+o?)$`)
)

// commandReader reads a container command in one forward pass.
type commandReader struct {
	words  []string
	left   int // words that may still be looked at
	unread bool
}

// commandWords splits command and args into words, so a server started from a
// shell line is read too. unread means a part of the command was not read: a
// way of starting a shell that is not followed here, a limit reached, or a
// quote that is never closed.
func commandWords(c map[string]any) (words []string, unread bool) {
	argv := append(model.Strings(c, "command"), model.Strings(c, "args")...)
	r := &commandReader{left: maxCommandWords}
	if len(argv) == 1 && strings.ContainsAny(argv[0], " \t\n;&|()`") {
		// One string with blanks is a command line for the image's entrypoint.
		r.line(argv[0], 0)
	} else {
		r.command(argv, 0)
	}
	return r.words, r.unread
}

// line reads a command line the way a shell would.
func (r *commandReader) line(s string, depth int) {
	commands, ok := shellCommands(s)
	r.unread = r.unread || !ok
	for _, c := range commands {
		r.command(c, depth+1)
	}
}

// add keeps one word. The container's own strings (depth 0) are split, since
// an image entrypoint may hand them to a shell.
func (r *commandReader) add(w string, depth int) {
	if depth > 0 {
		r.words = append(r.words, w)
		return
	}
	commands, _ := shellCommands(w)
	for _, c := range commands {
		r.words = append(r.words, c...)
	}
}

// command reads one command, as the program gets it. A shell name counts
// wherever it stands, and only the script of a plain -c is read again. su,
// eval and env with other options than -i and -u are not followed.
func (r *commandReader) command(argv []string, depth int) {
	if len(argv) > r.left {
		argv, r.unread = argv[:r.left], true
	}
	r.left -= len(argv)
	// lastOption is the last option other than the two that only ask su for a
	// login shell.
	lastOption := -1
	for i, w := range argv {
		if strings.HasPrefix(w, "-") && w != "-" && w != "-l" {
			lastOption = i
		}
	}
	for i := 0; i < len(argv); i++ {
		w := argv[i]
		name := ""
		if !strings.ContainsAny(w, "= \t\n") {
			name = path.Base(w)
		}
		switch {
		case name == "su" || name == "runuser":
			r.unread = r.unread || lastOption > i
		case name == "eval":
			r.unread = r.unread || depth > 0 || i == 0
		case name == "env":
			r.unread = r.unread || !plainEnv(argv[i+1:])
		case slices.Contains(shellNames, name) && !lookedUp(argv[:i]):
			at, bare, other := shellScript(argv[i+1:])
			// In script text a shell that names no script and no file takes
			// its commands from somewhere else, such as a pipe.
			r.unread = r.unread || other || (bare && depth > 0)
			if at < 0 {
				break
			}
			script := i + 1 + at
			for _, o := range argv[i:script] {
				r.add(o, depth)
			}
			if depth > maxShellDepth {
				r.unread = true
				r.add(argv[script], depth)
			} else {
				r.line(argv[script], depth)
			}
			i = script
			continue
		}
		r.add(w, depth)
	}
}

// lookedUp reports that the word after before is a name being looked up, not
// a program being run.
func lookedUp(before []string) bool {
	n := len(before)
	return n > 0 && (before[n-1] == "which" || before[n-1] == "type" ||
		(n > 1 && before[n-2] == "command" && before[n-1] == "-v"))
}

// shellScript reads what follows a shell name. at is where the script of -c
// stands, -1 when there is none. bare means no script file is named either.
// other means a form that is not followed, a redirection among them.
func shellScript(args []string) (at int, bare, other bool) {
	command := false
	i := 0
	for ; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		if !shellFlags.MatchString(a) {
			if a != "" && strings.ContainsRune("-+<", rune(a[0])) {
				return -1, false, true
			}
			break
		}
		command = command || strings.Contains(a, "c")
		if strings.HasSuffix(a, "o") {
			if i+1 >= len(args) || args[i+1] != "pipefail" {
				return -1, false, true
			}
			i++
		}
	}
	switch {
	case i >= len(args):
		return -1, true, false
	// A script with blanks may well redirect. One word with < or > is taken
	// for a redirection of the shell.
	case strings.ContainsAny(args[i], "<>") && !strings.ContainsAny(args[i], " \t\n"):
		return -1, false, true
	case !command:
		return -1, false, false
	}
	return i, false, false
}

// plainEnv reports that env is given only -i, -u NAME and assignments before
// the program it runs.
func plainEnv(args []string) bool {
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-i":
		case a == "-u":
			i++
		case strings.HasPrefix(a, "-"):
			return false
		case !strings.Contains(a, "="):
			return true
		}
	}
	return true
}

// shellCommands splits a string far enough like a shell to read options: into
// commands at ; & | ( ) backquotes and line ends, and into words at blanks. Quotes are removed
// wherever they stand, a backslash takes the next character and # at the start
// of a word starts a comment. Nothing is expanded. ok is false when a quote is
// never closed.
func shellCommands(s string) (out [][]string, ok bool) {
	var words []string
	var word strings.Builder
	var quote byte
	started := false
	endWord := func() {
		if started {
			words = append(words, word.String())
		}
		word.Reset()
		started = false
	}
	endCommand := func() {
		endWord()
		if len(words) > 0 {
			out = append(out, words)
		}
		words = nil
	}
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case quote != 0 && ch == quote:
			quote = 0
		case ch == '\\' && quote != '\'' && i+1 < len(s):
			i++
			if s[i] != '\n' {
				word.WriteByte(s[i])
				started = true
			}
		case quote != 0:
			word.WriteByte(ch)
		case ch == '\'' || ch == '"':
			quote, started = ch, true
		case ch == ' ' || ch == '\t' || ch == '\r':
			endWord()
		case strings.IndexByte(";&|()`\n", ch) >= 0:
			endCommand()
		case ch == '#' && !started:
			for i+1 < len(s) && s[i+1] != '\n' {
				i++
			}
		default:
			word.WriteByte(ch)
			started = true
		}
	}
	endCommand()
	return out, quote == 0
}

// flagValue finds a long option. Underscores count as dashes, as vLLM and
// others accept both. shortest, when set, is the shortest abbreviation the
// program takes. An option without "=" takes the next word.
func flagValue(words []string, name, shortest string) (values []string) {
	for i, w := range words {
		f, v, hasValue := strings.Cut(w, "=")
		if !strings.HasPrefix(f, "--") {
			continue
		}
		f = strings.ReplaceAll(f, "_", "-")
		if f != name && (shortest == "" || len(f) < len(shortest) || !strings.HasPrefix(name, f)) {
			continue
		}
		if !hasValue && i+1 < len(words) && !strings.HasPrefix(words[i+1], "--") {
			v = words[i+1]
		}
		values = append(values, v)
	}
	return values
}

// tritonOpen names the protocols on which Triton lets any caller load and
// unload models. Triton reads its options with getopt_long, which takes any
// unambiguous abbreviation, the control mode in any case and false, off or 0
// for no (src/command_line_parser.cc).
func tritonOpen(c map[string]any, words []string) []string {
	repo, _, _ := strings.Cut(model.Str(c, "image"), "@")
	if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
		repo = repo[:i]
	}
	isTriton := strings.HasSuffix(repo, "nvidia/tritonserver") ||
		slices.ContainsFunc(words, func(w string) bool { return path.Base(w) == "tritonserver" })
	mode := flagValue(words, "--model-control-mode", "--model-cont")
	if !isTriton || len(mode) == 0 || !strings.EqualFold(mode[len(mode)-1], "explicit") {
		return nil
	}
	var open []string
	for _, p := range []struct{ name, allow, shortAllow, restrict, shortRestrict string }{
		{"HTTP", "--allow-http", "--allow-h", "--http-restricted-api", "--http-r"},
		{"gRPC", "--allow-grpc", "--allow-gr", "--grpc-restricted-protocol", "--grpc-re"},
	} {
		if v := flagValue(words, p.allow, p.shortAllow); len(v) > 0 &&
			slices.Contains([]string{"false", "off", "0"}, strings.ToLower(v[len(v)-1])) {
			continue
		}
		restricted := slices.ContainsFunc(flagValue(words, p.restrict, p.shortRestrict), func(v string) bool {
			apis, _, _ := strings.Cut(v, ":")
			return slices.Contains(strings.Split(apis, ","), "model-repository")
		})
		if !restricted {
			open = append(open, p.name)
		}
	}
	return open
}

var variableRef = regexp.MustCompile(`^\$\(([A-Za-z_][A-Za-z0-9_]*)\)$`)

// envEntry returns the last entry of a variable, or nil.
func envEntry(c map[string]any, name string) (out map[string]any) {
	for _, e := range model.Slice(c, "env") {
		if model.Str(e, "name") == name {
			out = e
		}
	}
	return out
}

// adminHost judges DYN_FRONTEND_ADMIN_HOST. open is what widens the admin API
// beyond loopback: an address, or the field of the pod status that gives one.
// unread means the value comes from somewhere the scan cannot read.
func adminHost(c map[string]any) (open string, unread bool) {
	const name = "DYN_FRONTEND_ADMIN_HOST"
	e := envEntry(c, name)
	value := model.Str(e, "value")
	if m := variableRef.FindStringSubmatch(value); m != nil {
		e, value = envEntry(c, m[1]), ""
		if model.Map(e, "valueFrom") == nil {
			return "", true
		}
	}
	switch field := model.Str(e, "valueFrom", "fieldRef", "fieldPath"); {
	case field == "status.podIP" || field == "status.hostIP":
		return name + " from " + field, false
	case model.Map(e, "valueFrom") != nil || strings.Contains(value, "$("):
		return "", true
	case value != "" && !loopbackHost(value):
		return name + "=" + value, false
	}
	return "", false
}

// adminAPI reports that the Dynamo frontend admin API is on.
func adminAPI(c map[string]any) bool {
	v := strings.ToLower(strings.TrimSpace(literalEnv(c, "DYN_ENABLE_FRONTEND_ADMIN_API")))
	return slices.Contains([]string{"1", "true", "on", "yes"}, v)
}

func loopbackHost(h string) bool {
	ip := net.ParseIP(strings.Trim(h, "[]"))
	return h == "localhost" || (ip != nil && ip.IsLoopback())
}

// checkInferenceSwitch (GPW-064) flags a tenant's inference server that turns
// on an interface its own documentation says is for trusted callers only. It
// says what the switch opens, not that anyone can reach it.
func checkInferenceSwitch(res model.Resource, _ []model.Resource, sc *scope) []string {
	spec, ok := model.PodSpec(res)
	ns := res.Namespace()
	if !ok || !sc.workload(ns) {
		return nil
	}
	var out []string
	// The key names the switch: hosts and protocols can change around it.
	add := func(c map[string]any, key, format string, args ...any) {
		msg := "container " + cname(c) + " " + fmt.Sprintf(format, args...)
		out = append(out, sc.affects(sc.key(msg, "container "+cname(c)+" "+key), ns))
	}
	for _, c := range model.Containers(spec) {
		if on, _ := devMode(c); on {
			add(c, "VLLM_SERVER_DEV_MODE", "sets VLLM_SERVER_DEV_MODE: vLLM adds development endpoints on its serving port that run engine calls, reset caches and change model weights")
		}
		lora := strings.ToLower(strings.TrimSpace(literalEnv(c, "VLLM_ALLOW_RUNTIME_LORA_UPDATING")))
		words, _ := commandWords(c)
		if (lora == "1" || lora == "true") && len(flagValue(words, "--enable-lora", "")) > 0 {
			add(c, "VLLM_ALLOW_RUNTIME_LORA_UPDATING", "sets VLLM_ALLOW_RUNTIME_LORA_UPDATING with --enable-lora: callers of the serving port can load and unload LoRA adapters while the server runs")
		}
		if host, _ := adminHost(c); adminAPI(c) && host != "" {
			add(c, "DYN_ENABLE_FRONTEND_ADMIN_API", "enables the Dynamo frontend admin API and sets %s: the API has no authentication and changes routing for every client", host)
		}
		if open := tritonOpen(c, words); len(open) > 0 {
			add(c, "Triton model-repository API", "runs Triton with --model-control-mode=explicit and does not restrict the model-repository API on %s: callers can load and unload models, which NVIDIA says can lead to code execution",
				strings.Join(open, " and "))
		}
	}
	return out
}

// InferenceNotes lists the containers whose command or admin address GPW-064
// could not read. The rule still ran, so the entries are Partial.
func InferenceNotes(rs []Rule, resources []model.Resource, o Options) []Skip {
	id := o.noteRule(rs, "inference-admin-switch")
	if id == "" {
		return nil
	}
	var commands, hosts, modes, lora, admin []string
	o.tenantPods(resources, func(_ model.Resource, spec map[string]any, place string) {
		for _, c := range model.Containers(spec) {
			if _, unread := commandWords(c); unread {
				commands = append(commands, place+" container "+cname(c))
			}
			if _, unread := devMode(c); unread || devModeFromSource(c) {
				modes = append(modes, place+" container "+cname(c))
			}
			if _, unread := adminHost(c); adminAPI(c) && unread {
				hosts = append(hosts, place+" container "+cname(c))
			}
			if loraUnread(c) {
				lora = append(lora, place+" container "+cname(c))
			}
			if adminUnread(c) {
				admin = append(admin, place+" container "+cname(c))
			}
		}
	})
	var out []Skip
	add := func(format string, places []string) {
		if len(places) == 0 {
			return
		}
		sort.Strings(places)
		out = append(out, Skip{RuleID: id, Reason: SkipNotJudged, Partial: true,
			Detail: fmt.Sprintf(format, shortList(slices.Compact(places)))})
	}
	add("command not judged (%s): it starts a shell in a form that is not read, is too long or nested too deep, or leaves a quote open", commands)
	add("VLLM_SERVER_DEV_MODE not judged (%s): it is not a number vLLM accepts, or comes from a reference or envFrom that is not read", modes)
	add("DYN_FRONTEND_ADMIN_HOST not judged (%s): it comes from a reference or a variable the scan cannot read", hosts)
	add("VLLM_ALLOW_RUNTIME_LORA_UPDATING not judged (%s): it may come from envFrom or a reference that is not read", lora)
	add("Dynamo frontend admin API not judged (%s): DYN_ENABLE_FRONTEND_ADMIN_API or DYN_FRONTEND_ADMIN_HOST may come from envFrom or a reference that is not read", admin)
	return out
}

// devModeFromSource reports that envFrom may turn on the development mode of a
// vLLM server.
func devModeFromSource(c map[string]any) bool {
	const name = "VLLM_SERVER_DEV_MODE"
	if envEntry(c, name) != nil || !envFromMay(c, name) {
		return false
	}
	image, _ := serverImage(model.Str(c, "image"))
	found, _, _ := readContainer(c).launches(image)
	return image == serverVLLM || slices.ContainsFunc(found, func(l launched) bool { return l.server == serverVLLM })
}

// hiddenSwitch reports a variable whose value the scan cannot see: it comes
// from a reference, or envFrom may set it.
func hiddenSwitch(c map[string]any, name string) bool {
	e := envEntry(c, name)
	if e == nil {
		return envFromMay(c, name)
	}
	return !literal(e)
}

// loraUnread reports that GPW-064 cannot tell whether runtime LoRA loading is on.
func loraUnread(c map[string]any) bool {
	words, _ := commandWords(c)
	return len(flagValue(words, "--enable-lora", "")) > 0 && hiddenSwitch(c, "VLLM_ALLOW_RUNTIME_LORA_UPDATING")
}

// adminUnread reports that the Dynamo admin API may be on and reachable, and
// the scan cannot tell. Without a reference, envFrom counts only on a
// container that runs the frontend.
func adminUnread(c map[string]any) bool {
	const enable, address = "DYN_ENABLE_FRONTEND_ADMIN_API", "DYN_FRONTEND_ADMIN_HOST"
	host, unread := adminHost(c)
	hostFromSource := envEntry(c, address) == nil && envFromMay(c, address)
	if adminAPI(c) {
		return host == "" && !unread && hostFromSource
	}
	if !hiddenSwitch(c, enable) {
		return false
	}
	image, _ := serverImage(model.Str(c, "image"))
	found, _, _ := readContainer(c).launches(image)
	frontend := image == serverDynamo || slices.ContainsFunc(found, func(l launched) bool { return l.server == serverDynamo })
	if envEntry(c, enable) == nil && !frontend {
		return false
	}
	return host != "" || unread || hostFromSource
}
