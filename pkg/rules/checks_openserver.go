// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"net"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/advisory"
	"github.com/gustcol/gpuwarden/pkg/model"
)

// Facts behind GPW-066. Sources:
// vLLM: vllm/entrypoints/serve/middleware/authenticate.py and register.py,
// entrypoints/cli/serve.py and launchers/grpc_server.py and
// rust/src/server/src/lib.rs (neither gRPC server checks the API key; --headless
// starts no frontend),
// https://docs.vllm.ai/en/latest/usage/security/ (--api-key or VLLM_API_KEY
// covers only /v1, /v2, /inference and /cohere; no --host means all
// interfaces; --uds replaces host and port).
// SGLang: python/sglang/srt/arg_groups/fields/serving.py (--host defaults to
// 127.0.0.1, --port to 30000) and srt/utils/auth.py (--api-key covers every
// route but health and metrics; --admin-api-key alone leaves them open).
// SGLang also: entrypoints/http_server.py (only node rank 0 serves HTTP).
// TGI: launcher/src/main.rs (--hostname/HOSTNAME, --port/PORT,
// --api-key/API_KEY), router/src/server.rs (the key covers the generation
// routes, not /info or /metrics) and Dockerfile (PORT=80).
// Google's TGI containers (huggingface/Google-Cloud-Containers) set PORT=8080
// and pass the arguments to the launcher.
// Ollama: envconfig/config.go (OLLAMA_HOST, loopback by default), Dockerfile
// (OLLAMA_HOST=0.0.0.0:11434) and server/routes.go (no API authentication).
// Dynamo: components/src/dynamo/frontend/frontend_args.py and
// https://docs.nvidia.com/dynamo/latest/security/secure-deployment-guidelines
// (no client authentication but client certificates).
// Triton: src/command_line_parser.cc (the SageMaker and Vertex AI ports default
// to 8080) and
// docs/customization_guide/inference_protocols.md (no authentication unless
// gRPC asks for client certificates or an API group needs a shared secret).

const (
	serverVLLM   = "vLLM"
	serverSGLang = "SGLang"
	serverTGI    = "Text Generation Inference"
	serverOllama = "Ollama"
	serverDynamo = "the Dynamo frontend"
	serverTriton = "Triton"

	tgiImage    = "huggingface/text-generation-inference"
	ollamaImage = "ollama/ollama"
	dynamoImage = "ai-dynamo/dynamo-frontend"
)

// adminPolicyKinds are cluster policies that are not evaluated here.
var adminPolicyKinds = []string{"AdminNetworkPolicy", "BaselineAdminNetworkPolicy", "ClusterNetworkPolicy", "GlobalNetworkPolicy"}

// controllerLabels are added to pods by their controllers, so a template does
// not show them.
var controllerLabels = []string{"pod-template-hash", "pod-template-generation", "controller-revision-hash",
	"statefulset.kubernetes.io/pod-name", "apps.kubernetes.io/pod-index", "job-name", "controller-uid",
	"batch.kubernetes.io/job-name", "batch.kubernetes.io/controller-uid", "deployment", "deploymentconfig"}

// serverImage says which of the six servers an image is.
func serverImage(image string) (server, repo string) {
	repo, tag, _ := advisory.SplitImage(image)
	is := func(name string) bool { return repo == name || strings.HasSuffix(repo, "/"+name) }
	switch component, _ := officialImage(repo, tag); {
	case component == advisory.VLLM:
		return serverVLLM, repo
	case component == advisory.SGLang:
		return serverSGLang, repo
	case component == advisory.Triton:
		return serverTriton, repo
	case component == advisory.Dynamo && (is(dynamoImage) || is(dynamoImage+"-enterprise")):
		return serverDynamo, repo
	case is(tgiImage) || is("huggingface/tgi-gaudi") || googleTGI(repo):
		return serverTGI, repo
	case is(ollamaImage):
		return serverOllama, repo
	}
	return "", repo
}

// googleTGI reports the TGI container that Google publishes for GPUs.
func googleTGI(repo string) bool {
	return strings.Contains(repo, "deeplearning-platform-release/") &&
		strings.HasPrefix(path.Base(repo), "huggingface-text-generation-inference-cu")
}

// serverLaunch says which server the word at i starts.
func serverLaunch(words []string, i int) string {
	at := func(n int) string {
		if i+n < len(words) {
			return words[i+n]
		}
		return ""
	}
	switch base := path.Base(words[i]); {
	case words[i] == "-m":
		switch at(1) {
		case "vllm.entrypoints.openai.api_server", "vllm.entrypoints.api_server":
			return serverVLLM
		case "vllm.entrypoints.cli.main":
			if at(2) == "serve" {
				return serverVLLM
			}
		case "sglang.launch_server":
			return serverSGLang
		case "dynamo.frontend":
			return serverDynamo
		}
	case base == "vllm" && at(1) == "serve":
		return serverVLLM
	case base == "sglang" && at(1) == "serve":
		return serverSGLang
	case base == "ollama" && (at(1) == "serve" || at(1) == "start"):
		return serverOllama
	case base == "tritonserver":
		return serverTriton
	case base == "text-generation-launcher":
		return serverTGI
	}
	return ""
}

// outputVar stands for the output of one command, pipedVar for the output of
// anything more, where the words may not be what they seem. Neither can be the
// name of a variable.
const (
	outputVar = "\x01output"
	pipedVar  = "\x01piped"
)

var variableName = regexp.MustCompile(`^[A-Za-z_]\w*$`)

// maskSubstitutions puts a variable where a script has $(...) or backquotes,
// so that splitting it does not break an option from its value, and drops the
// & or | of a redirection such as 2>&1, &> or >|, which is not the end of a
// command. $(NAME) is how
// Kubernetes writes a variable. ok is false when the end of one is not found.
func maskSubstitutions(s string) (string, bool) {
	var out strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case quote == '\'':
			if ch == quote {
				quote = 0
			}
		case quote == 0 && (ch == '&' && (i > 0 && (s[i-1] == '>' || s[i-1] == '<') ||
			i+1 < len(s) && s[i+1] == '>' && (i == 0 || s[i-1] != '&')) || ch == '|' && i > 0 && s[i-1] == '>'):
			continue
		case ch == '\\' && i+1 < len(s):
			out.WriteString(s[i : i+2])
			i++
			continue
		case ch == '`' || ch == '$' && i+1 < len(s) && s[i+1] == '(':
			from := i + 1
			if ch == '$' {
				from++
			}
			end := substitutionEnd(s, from, ch == '`')
			if end < 0 {
				out.WriteString(s[i:])
				return out.String(), false
			}
			inner := s[from:end]
			switch {
			case ch == '$' && variableName.MatchString(inner):
				out.WriteString("${" + inner + "}")
			case strings.ContainsAny(inner, "|;&\n`("):
				out.WriteString("${" + pipedVar + "}")
			default:
				out.WriteString("${" + outputVar + "}")
			}
			i = end
			continue
		case quote != 0:
			if ch == quote {
				quote = 0
			}
		case ch == '\'' || ch == '"':
			quote = ch
		case ch == '#' && (i == 0 || strings.IndexByte(" \t\n;&|()", s[i-1]) >= 0):
			for i+1 < len(s) && s[i+1] != '\n' {
				out.WriteByte(s[i])
				i++
			}
			ch = s[i]
		}
		out.WriteByte(ch)
	}
	return out.String(), true
}

// substitutionEnd finds what closes a substitution that starts at from, or -1.
func substitutionEnd(s string, from int, backquote bool) int {
	depth := 1
	var quote byte
	for i := from; i < len(s); i++ {
		switch ch := s[i]; {
		case ch == '\\' && quote != '\'':
			i++
		case backquote:
			if ch == '`' {
				return i
			}
		case quote != 0:
			if ch == quote {
				quote = 0
			}
		case ch == '\'' || ch == '"':
			quote = ch
		case ch == '(':
			depth++
		case ch == ')':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

// shellSegment is one command of a container: words[from:to].
type shellSegment struct{ from, to int }

// commandSegments tells where each command of a container ends, which the flat
// words of commandReader do not. It splits with the same shellCommands, and
// only the strings a shell reads as a script. ok is false when a substitution
// does not end.
func commandSegments(c map[string]any) (words []string, segments []shellSegment, ok bool) {
	argv := append(model.Strings(c, "command"), model.Strings(c, "args")...)
	if len(argv) > maxCommandWords {
		argv = argv[:maxCommandWords]
	}
	ok = true
	split := func(s string) [][]string {
		masked, ends := maskSubstitutions(s)
		ok = ok && ends
		commands, _ := shellCommands(masked)
		return commands
	}
	start := 0
	end := func() {
		if len(words) > start {
			segments = append(segments, shellSegment{start, len(words)})
		}
		start = len(words)
	}
	var script func(s string, depth int)
	// put adds the words of one command. A shell with -c has a script.
	put := func(command []string, depth int) {
		for i := 0; i < len(command); i++ {
			w := command[i]
			words = append(words, w)
			if !slices.Contains(shellNames, path.Base(w)) || lookedUp(command[:i]) || depth > maxShellDepth {
				continue
			}
			if at, _, _ := shellScript(command[i+1:]); at >= 0 {
				words = append(words, command[i+1:i+1+at]...)
				i += 1 + at
				script(command[i], depth+1)
				// What follows are the parameters of the script.
				end()
			}
		}
	}
	script = func(s string, depth int) {
		for k, command := range split(s) {
			// The first command goes on from the shell that reads it.
			if k > 0 {
				end()
			}
			put(command, depth)
		}
	}
	if len(argv) == 1 && strings.ContainsAny(argv[0], " \t\n;&|()`") {
		script(argv[0], 0)
		end()
		return words, segments, ok
	}
	// shell and flags follow the words so far: a shell, then its options.
	var one []string
	shell, command := false, false
	for _, w := range argv {
		isScript := shell && command && !strings.HasPrefix(w, "-") && w != "pipefail"
		switch {
		case slices.Contains(shellNames, path.Base(w)):
			shell, command = true, false
		case shell && strings.HasPrefix(w, "-"):
			command = command || shellFlags.MatchString(w) && strings.Contains(w, "c")
		case w != "pipefail":
			shell = false
		}
		// An argument with blanks may be handed to a shell by the image.
		if !isScript && strings.ContainsAny(w, " \t\n") {
			for _, parts := range split(w) {
				one = append(one, parts...)
			}
			continue
		}
		one = append(one, w)
	}
	put(one, 0)
	end()
	return words, segments, ok
}

// containerCommand is what one container runs.
type containerCommand struct {
	c        map[string]any
	env      map[string]map[string]any
	words    []string
	segments []shellSegment
	// unread says the command was not read to the end.
	unread bool
	// hidden is a server that only the flat words show.
	hidden string
}

func readContainer(c map[string]any) *containerCommand {
	cc := &containerCommand{c: c, env: map[string]map[string]any{}}
	for _, e := range model.Slice(c, "env") {
		cc.env[model.Str(e, "name")] = e
	}
	var flat []string
	var ends bool
	flat, cc.unread = commandWords(c)
	cc.words, cc.segments, ends = commandSegments(c)
	// A launch that the reader sees and the segments do not is not judged.
	cc.hidden = ""
	if launchCount(flat) > launchCount(cc.words) {
		cc.unread = true
		for i := range flat {
			cc.hidden = first(cc.hidden, serverLaunch(flat, i))
		}
	}
	cc.unread = cc.unread || !ends
	return cc
}

func launchCount(words []string) (n int) {
	for i := range words {
		if serverLaunch(words, i) != "" {
			n++
		}
	}
	return n
}

// launched is one command that starts a server.
type launched struct {
	server string
	// args are the words of that command from the launch on, prefix the ones
	// before it, and words everything up to the end of it.
	args, prefix, words []string
	// starts are the commands up to this one.
	starts []shellSegment
	// official is set when the image is the server's own.
	official bool
}

// maxLaunches bounds the work on one container.
const maxLaunches = 32

// impliedHarmless reports arguments of the image's entrypoint that serve
// nothing.
func (cc *containerCommand) impliedHarmless(image string) bool {
	args := model.Strings(cc.c, "args")
	return image == serverOllama && len(model.Strings(cc.c, "command")) == 0 && len(args) > 0 &&
		harmless(append([]string{"ollama"}, args...))
}

// launches finds the commands that start a server, one for each command.
// unknown reports a command that is neither a launch nor known to be harmless.
func (cc *containerCommand) launches(image string) (found []launched, unknown, more bool) {
	if cc.impliedHarmless(image) {
		return nil, false, false
	}
	for k, s := range cc.segments {
		one := cc.words[s.from:s.to]
		at := -1
		for i := range one {
			if serverLaunch(one, i) != "" {
				at = i
				break
			}
		}
		// A command that names a server is never taken for harmless, unless
		// it asks for help. One that only prints or looks up is not judged.
		switch {
		case at < 0:
			unknown = unknown || !harmless(one)
		case slices.Contains(one[at:], "--help") || slices.Contains(one[at:], "--version"):
		case prints(one[:at]):
			unknown = true
		case len(found) == maxLaunches:
			return found, unknown, true
		default:
			server := serverLaunch(one, at)
			found = append(found, launched{server: server, args: one[at:], prefix: one[:at], words: cc.words[:s.to],
				starts: cc.segments[:k+1], official: server == image})
		}
	}
	if len(found) == 0 && len(model.Strings(cc.c, "command")) == 0 && cc.entrypoint(image) {
		end := 0
		if len(cc.segments) > 0 {
			end = cc.segments[0].to
		}
		return []launched{{server: image, args: cc.words[:end], words: cc.words[:end], official: true}}, len(cc.segments) > 1, false
	}
	return found, unknown, false
}

// entrypoint reports that the image's own entrypoint starts the server with
// these arguments.
func (cc *containerCommand) entrypoint(image string) bool {
	args := model.Strings(cc.c, "args")
	first := ""
	if len(args) > 0 {
		first = args[0]
	}
	flags := first == "" || strings.HasPrefix(first, "-")
	// A variable stands for a model or an option.
	flags = flags || strings.HasPrefix(first, "$")
	switch image {
	case serverOllama:
		return first == "" || first == "serve" || first == "start"
	case serverTGI:
		return flags
	case serverVLLM:
		// A model may stand first.
		model := !strings.ContainsAny(first, " \t\n") && !strings.HasPrefix(first, "/") && !strings.HasPrefix(first, ".") &&
			strings.Contains(first, "/") && !strings.HasSuffix(first, ".sh") && !strings.HasSuffix(first, ".py")
		return flags || model
	}
	return false
}

// prints reports words before a launch that only print it or look it up.
func prints(before []string) bool {
	return slices.ContainsFunc(before, func(w string) bool {
		return slices.Contains([]string{"echo", "printf", "which", "pgrep", "pkill", "grep", "test", "[", "[["}, path.Base(w))
	})
}

// harmlessCommands serve nothing.
var harmlessCommands = []string{"sleep", "true", "false", "echo", "printf", "cat", "ls", "mkdir", "cd", "export", "set",
	"unset", "wait", "trap", "ulimit", "sysctl", "nvidia-smi", "tail", "pgrep", "pkill", "which", "test", "[", "umask",
	"ln", "cp", "mv", "rm", "chmod", "chown", "date", "tee", "exit", "[[", "grep", "touch", "tr", "done", "fi",
	// What these fetch is harmless until another command runs it.
	"curl", "wget", "text-generation-benchmark"}

// harmless reports a command that is known to start no server.
func harmless(words []string) bool {
	shell, set := false, false
	for len(words) > 0 {
		w := words[0]
		switch base := path.Base(w); {
		case slices.Contains(shellNames, base):
			shell = true
		case shell && strings.HasPrefix(w, "-"):
		case slices.Contains([]string{"exec", "nohup", "env", "time", "command", "if", "then", "else", "elif", "while", "until", "do", "{", "}", "!"}, w):
		case strings.Contains(w, "=") && !strings.HasPrefix(w, "-"):
			set = true
		case strings.HasPrefix(w, ">"):
			words = words[min(2, len(words)):]
			continue
		default:
			next := ""
			if len(words) > 1 {
				next = words[1]
			}
			switch base {
			case "source", ".":
				// Only activating a Python environment is known to do nothing.
				return path.Base(next) == "activate"
			case "vllm":
				return slices.Contains([]string{"bench", "run-batch", "chat", "complete", "collect-env", "--version", "--help"}, next) ||
					(next == "serve" && slices.Contains(words, "--help"))
			case "ollama":
				return slices.Contains([]string{"pull", "create", "list", "show", "run", "rm", "cp", "stop", "ps", "--version", "-v", "--help"}, next)
			case "hf", "huggingface-cli":
				return next == "download"
			case "pip", "pip3":
				return next == "install"
			case "uv":
				return next == "pip" && len(words) > 2 && words[2] == "install"
			case "text-generation-server":
				return next == "download-weights"
			}
			return slices.Contains(harmlessCommands, w) || (base != w && slices.Contains(harmlessCommands, base))
		}
		words = words[1:]
	}
	// A shell that is given nothing takes its commands from elsewhere.
	return !shell || set
}

// unreadScript reports a script that may change the command of the launch: one
// that wraps it, or one that is sourced before it.
func unreadScript(l launched) bool {
	for _, w := range l.prefix {
		if strings.HasSuffix(w, ".sh") || strings.HasSuffix(w, ".py") {
			return true
		}
	}
	sources := func(i int) bool {
		// Activating a Python environment sets no option of a server.
		return i+1 < len(l.words) && (l.words[i] == "source" || l.words[i] == ".") && path.Base(l.words[i+1]) != "activate"
	}
	for _, s := range l.starts {
		if sources(s.from) {
			return true
		}
	}
	// The first command of a script stands after the flags of its shell.
	for i := 1; i < len(l.words); i++ {
		if shellFlags.MatchString(l.words[i-1]) && strings.Contains(l.words[i-1], "c") && sources(i) {
			return true
		}
	}
	return false
}

// isOption reports an option that may take the next word.
func isOption(w string) bool { return strings.HasPrefix(w, "-") && !strings.Contains(w, "=") }

// hiddenOptions reports a variable that may hold options the scan cannot see.
func (cc *containerCommand) hiddenOptions(words []string) bool {
	plain := map[string]bool{}
	for i, w := range words {
		if !strings.HasPrefix(w, "$") {
			continue
		}
		name := strings.Trim(w, "${}")
		if name == "@" || name == "*" {
			return true
		}
		// As the value of an option it is one word, unless its name says
		// that it holds more.
		upper := strings.ToUpper(name)
		if i > 0 && isOption(words[i-1]) && !strings.Contains(upper, "ARG") && !strings.Contains(upper, "OPT") &&
			!strings.Contains(upper, "FLAG") && !strings.Contains(upper, "EXTRA") {
			continue
		}
		ok, seen := plain[name]
		if !seen {
			e := cc.env[name]
			ok = e != nil && (literal(e) && !strings.Contains(model.Str(e, "value"), "-"+"-") ||
				model.Map(e, "valueFrom", "fieldRef") != nil || model.Map(e, "valueFrom", "resourceFieldRef") != nil)
			plain[name] = ok
		}
		if !ok {
			return true
		}
	}
	return false
}

// envFromMay reports that an envFrom source may set the variable.
func envFromMay(c map[string]any, name string) bool {
	return slices.ContainsFunc(model.Slice(c, "envFrom"), func(e map[string]any) bool {
		return strings.HasPrefix(name, model.Str(e, "prefix"))
	})
}

// setting is a value a server reads. unknown, when not empty, says why the
// scan cannot tell what it is, from where it was found. given marks a
// reference that always gives a value.
type setting struct {
	value, from, unknown string
	set, given           bool
}

var wholeRef = regexp.MustCompile(`^\$(?:\(([A-Za-z_]\w*)\)|\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))$`)

// entry reads a variable as the spec declares it.
func (cc *containerCommand) entry(name string, e map[string]any) setting {
	from := model.Map(e, "valueFrom")
	if from == nil {
		v := model.Str(e, "value")
		return setting{value: v, from: name, set: v != ""}
	}
	if f := model.Str(e, "valueFrom", "fieldRef", "fieldPath"); f != "" {
		return setting{value: f, from: name, set: true, given: true}
	}
	for _, key := range []string{"secretKeyRef", "configMapKeyRef"} {
		if ref := model.Map(e, "valueFrom", key); ref != nil && !model.Bool(ref, "optional") {
			return setting{from: name, set: true, given: true, unknown: name + " is given by reference and not read"}
		}
	}
	return setting{from: name, unknown: name + " comes from an optional reference and may be unset"}
}

// resolve follows a value that names a variable.
func (cc *containerCommand) resolve(s setting) setting {
	s.set = s.value != ""
	if !strings.Contains(s.value, "$") {
		return s
	}
	// The output of a command counts as given, as a reference does.
	if strings.Contains(s.value, pipedVar) {
		s.unknown = s.from + " holds the output of a pipe or of several commands"
		return s
	}
	if strings.Contains(s.value, outputVar) {
		s.given, s.unknown = true, s.from+" is the output of a command"
		return s
	}
	m := wholeRef.FindStringSubmatch(s.value)
	if m == nil {
		// Text next to a reference is not empty.
		s.unknown = s.from + " is built from a variable"
		s.given = !strings.HasPrefix(s.value, "$")
		return s
	}
	name := m[1] + m[2] + m[3]
	e := cc.env[name]
	if e == nil {
		return setting{from: s.from, set: true, unknown: s.from + " uses " + name + ", a command or a variable that the spec does not set"}
	}
	out := cc.entry(name, e)
	if strings.Contains(out.value, "$") {
		out.unknown = name + " is built from a variable"
	}
	out.from = s.from
	return out
}

// keywords stand before a command in a script.
var keywords = []string{"if", "then", "else", "elif", "while", "until", "do", "{", "!"}

// assigned reads what the script does to a variable before a launch. A value
// before a command holds for that command only, and one set on its own reaches
// the server when the script exports it.
func (cc *containerCommand) assigned(l launched, name string) (s setting, found bool) {
	value := func(w string) (string, bool) { return strings.CutPrefix(w, name+"=") }
	// An expansion may name any variable.
	read := setting{from: name, unknown: "the script exports variables that are not read, " + name + " among them perhaps"}
	expands := func(w string) bool { return strings.HasPrefix(w, "$") }
	env := slices.Index(l.prefix, "env")
	for i := len(l.prefix) - 1; i >= 0; i-- {
		if env >= 0 && env < i && expands(l.prefix[i]) {
			return read, true
		}
		if v, ok := value(l.prefix[i]); ok {
			return cc.resolve(setting{value: v, from: name}), true
		}
		if l.prefix[i] == name && i > 0 && l.prefix[i-1] == "-u" {
			return setting{from: name, unknown: "the script unsets " + name}, true
		}
	}
	// Of the earlier commands, the last one that names the variable decides.
	var bare string
	exported, isBare := false, false
	for _, at := range l.starts[:max(0, len(l.starts)-1)] {
		words := cc.words[at.from:at.to]
		for len(words) > 0 && (slices.Contains(keywords, words[0]) || slices.Contains(shellNames, path.Base(words[0])) ||
			shellFlags.MatchString(words[0])) {
			words = words[1:]
		}
		if len(words) == 0 {
			continue
		}
		switch words[0] {
		case "unset":
			if slices.Contains(words, name) {
				s, found, isBare = setting{from: name, unknown: "the script unsets " + name}, true, false
			}
		case "export":
			exported = exported || slices.Contains(words, name)
			if slices.ContainsFunc(words[1:], expands) {
				s, found, isBare = read, true, false
			}
			for _, w := range words[1:] {
				if v, ok := value(w); ok {
					s, found, isBare, exported = cc.resolve(setting{value: v, from: name}), true, false, true
				}
			}
			if isBare && exported {
				s, found, isBare = cc.resolve(setting{value: bare, from: name}), true, false
			}
		default:
			if slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(w, "=") }) {
				continue
			}
			for _, w := range words {
				v, ok := value(w)
				switch {
				case !ok:
				case exported:
					s, found = cc.resolve(setting{value: v, from: name}), true
				default:
					bare, isBare = v, true
				}
			}
		}
	}
	if isBare {
		return setting{from: name, unknown: "the script sets " + name + " without export"}, true
	}
	return s, found
}

// envSetting reads a variable as the server of a launch gets it.
func (cc *containerCommand) envSetting(l launched, name string) setting {
	if s, ok := cc.assigned(l, name); ok {
		return s
	}
	e := cc.env[name]
	if e == nil {
		if envFromMay(cc.c, name) {
			return setting{from: name, unknown: name + " may come from envFrom"}
		}
		return setting{}
	}
	out := cc.entry(name, e)
	if model.Map(e, "valueFrom") == nil && strings.Contains(out.value, "$") {
		return cc.resolve(out)
	}
	return out
}

// option reads an option of the server, then the variable that stands in for it.
func (cc *containerCommand) option(l launched, flag, shortest, env string) setting {
	if v := flagValue(l.args, flag, shortest); len(v) > 0 {
		return cc.resolve(setting{value: v[len(v)-1], from: flag})
	}
	if env == "" {
		return setting{}
	}
	return cc.envSetting(l, env)
}

// listener is one port a server answers on. port 0 is one the scan cannot
// read, auth says what was looked for and not found.
type listener struct {
	protocol string
	port     int
	auth     string
}

// verdict is what the spec shows about one launch. Exactly one of notServer,
// limited, loopback and listeners is set; unread may come with the last two.
type verdict struct {
	notServer, limited string
	loopback           bool
	listeners          []listener
	// unread is why the server cannot be judged.
	unread string
}

// loopback reports an address that is read and only reachable in the pod.
func local(s setting) bool { return s.set && s.unknown == "" && loopbackHost(s.value) }

// portNumber is 0 when the port is not known.
func portNumber(s setting, fallback int) int {
	if s.unknown != "" {
		return 0
	}
	if !s.set {
		return fallback
	}
	n, err := strconv.Atoi(strings.TrimSpace(s.value))
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}

func first(reasons ...string) string {
	for _, r := range reasons {
		if r != "" {
			return r
		}
	}
	return ""
}

// commandUnread says why the words of a launch may not be all the server gets.
func (cc *containerCommand) commandUnread(l launched) string {
	switch {
	case unreadScript(l):
		return "it runs a script that is not read"
	case cc.unread:
		return "the command is not read to the end"
	case l.server != serverOllama && cc.hiddenOptions(l.args):
		return "a variable in the command may add options"
	}
	return ""
}

// judgeLaunch reads the address, port and authentication of one launch.
func (cc *containerCommand) judgeLaunch(l launched) verdict {
	switch l.server {
	case serverVLLM:
		return cc.judgeVLLM(l)
	case serverSGLang:
		return cc.judgeSGLang(l)
	case serverTGI:
		return cc.judgeTGI(l)
	case serverOllama:
		return cc.judgeOllama(l)
	case serverDynamo:
		return cc.judgeDynamo(l)
	}
	return cc.judgeTriton(l)
}

// judged puts the parts of a verdict together: a key that is set ends it, and
// what is not read comes before a loopback address.
func judged(key setting, host setting, unread string, listeners ...listener) verdict {
	if key.set && (key.unknown == "" || key.given) {
		return verdict{limited: "an API key is set"}
	}
	if key.unknown != "" {
		unread = first(unread, "the API key is not known: "+key.unknown)
	}
	if host.unknown != "" {
		unread = first(unread, "the listen address is not read: "+host.unknown)
	}
	if local(host) && unread == "" {
		return verdict{loopback: true}
	}
	return verdict{listeners: listeners, unread: unread}
}

func (cc *containerCommand) judgeVLLM(l launched) verdict {
	has := func(flag string) bool { return len(flagValue(l.args, flag, "")) > 0 }
	if count := cc.option(l, "--api-server-count", "", ""); !has("--grpc") && (has("--headless") || count.value == "0") {
		return verdict{notServer: "a headless vLLM starts no API server"}
	}
	if cc.option(l, "--uds", "", "").set && !has("--grpc") {
		return verdict{limited: "it listens on a Unix socket"}
	}
	host := cc.option(l, "--host", "", "")
	port := portNumber(cc.option(l, "--port", "", ""), 8000)
	unread := cc.commandUnread(l)
	if cc.option(l, "--config", "", "").set {
		unread = first(unread, "--config names a file that may set the key or the address")
	}
	mutual := cc.option(l, "--ssl-cert-reqs", "", "").value == "2" && cc.option(l, "--ssl-ca-certs", "", "").set
	if has("--grpc") {
		// The Python gRPC server has no authentication and no TLS.
		return judged(setting{}, host, unread, listener{"gRPC", port, "no authentication (the gRPC server does not check --api-key)"})
	}
	if mutual {
		return verdict{limited: "client certificates are required"}
	}
	if has("--middleware") {
		unread = first(unread, "--middleware adds code that may require authentication")
	}
	key := cc.option(l, "--api-key", "--api-k", "VLLM_API_KEY")
	if v := flagValue(l.args, "--api-key", "--api-k"); len(v) > 0 && v[len(v)-1] == "" {
		if env := cc.envSetting(l, "VLLM_API_KEY"); env.set || env.unknown != "" {
			unread = first(unread, "--api-key is empty, and it is not certain that vLLM then reads VLLM_API_KEY")
		}
	}
	out := judged(key, host, unread, listener{"", port, "no --api-key or VLLM_API_KEY"})
	// The gRPC services next to HTTP check no key.
	if grpc := cc.option(l, "--grpc-port", "", ""); grpc.set && !local(host) {
		extra := listener{"gRPC", portNumber(grpc, 0), "no authentication (the gRPC services do not check --api-key)"}
		if out.limited != "" {
			return verdict{listeners: []listener{extra}, unread: unread}
		}
		out.listeners = append(out.listeners, extra)
	}
	return out
}

func (cc *containerCommand) judgeSGLang(l launched) verdict {
	unread := cc.commandUnread(l)
	if rank := cc.option(l, "--node-rank", "", ""); rank.set {
		if n, err := strconv.Atoi(rank.value); err == nil && n > 0 && rank.unknown == "" {
			return verdict{notServer: "only node rank 0 of SGLang serves"}
		} else if err != nil || rank.unknown != "" {
			unread = first(unread, "--node-rank is not read, and only rank 0 serves")
		}
	}
	host := cc.option(l, "--host", "", "")
	if host.from == "" {
		host.value, host.set = "127.0.0.1", true
	}
	if cc.option(l, "--config", "", "").set {
		unread = first(unread, "--config names a file that may set the key or the address")
	}
	return judged(cc.option(l, "--api-key", "--api-k", ""), host, unread,
		listener{"", portNumber(cc.option(l, "--port", "", ""), 30000), "no --api-key"})
}

func (cc *containerCommand) judgeTGI(l launched) verdict {
	port := cc.option(l, "--port", "", "PORT")
	if i := slices.Index(l.args, "-p"); i >= 0 && i+1 < len(l.args) {
		port = cc.resolve(setting{value: l.args[i+1], from: "-p"})
	}
	fallback := 3000
	if l.official {
		fallback = 80
		if _, repo := serverImage(model.Str(cc.c, "image")); googleTGI(repo) {
			fallback = 8080
		}
	}
	return judged(cc.option(l, "--api-key", "", "API_KEY"), cc.option(l, "--hostname", "", "HOSTNAME"), cc.commandUnread(l),
		listener{"", portNumber(port, fallback), "no --api-key or API_KEY"})
}

func (cc *containerCommand) judgeOllama(l launched) verdict {
	host := cc.envSetting(l, "OLLAMA_HOST")
	auth, port, unread := "no API key to set", 11434, cc.commandUnread(l)
	switch {
	case host.unknown != "":
	case host.from == "" && !l.official:
		unread = first(unread, "OLLAMA_HOST is not set, and what the image sets is not known")
	case host.from == "":
		auth += " (the image sets OLLAMA_HOST=0.0.0.0:11434)"
	default:
		// Ollama trims blanks and quotes.
		address := strings.Trim(strings.TrimSpace(host.value), `"'`)
		if address == "" {
			// Its loopback default.
			address = "127.0.0.1"
		} else {
			auth += " (OLLAMA_HOST=" + address + ")"
		}
		if scheme, rest, ok := strings.Cut(address, "://"); ok {
			address = rest
			switch scheme {
			case "http":
				port = 80
			case "https":
				port = 443
			}
		}
		address, _, _ = strings.Cut(address, "/")
		h, p, err := net.SplitHostPort(address)
		if err != nil {
			h = address
		} else {
			port = portNumber(setting{value: p, set: p != ""}, port)
		}
		// A port alone listens on every address.
		host.value, host.set = h, h != ""
	}
	return judged(setting{}, host, unread, listener{"", port, auth})
}

func (cc *containerCommand) judgeDynamo(l launched) verdict {
	ca := cc.option(l, "--tls-client-ca-cert-path", "", "DYN_TLS_CLIENT_CA_CERT_PATH")
	if ca.set && (ca.unknown == "" || ca.given) {
		return verdict{limited: "client certificates are required"}
	}
	return judged(setting{}, cc.option(l, "--http-host", "", "DYN_HTTP_HOST"), first(cc.commandUnread(l), ca.unknown),
		listener{"", portNumber(cc.option(l, "--http-port", "", "DYN_HTTP_PORT"), 8000), "no client certificate required (--tls-client-ca-cert-path)"})
}

// judgeTriton reads the protocols of Triton, which takes options with
// getopt_long: any unambiguous abbreviation.
func (cc *containerCommand) judgeTriton(l launched) verdict {
	const auth = "no client certificate or restricted inference API"
	on := func(s setting) bool { return slices.Contains([]string{"true", "on", "1"}, strings.ToLower(s.value)) }
	off := func(s setting) bool { return slices.Contains([]string{"false", "off", "0"}, strings.ToLower(s.value)) }
	var open []listener
	loopback := false
	for _, p := range []struct {
		name, allow, shortAllow, address, shortAddress, port, shortPort, restrict, shortRestrict string
		fallback                                                                                 int
	}{
		{"HTTP", "--allow-http", "--allow-h", "--http-address", "--http-a", "--http-port", "--http-p", "--http-restricted-api", "--http-r", 8000},
		{"gRPC", "--allow-grpc", "--allow-gr", "--grpc-address", "--grpc-a", "--grpc-port", "--grpc-p", "--grpc-restricted-protocol", "--grpc-re", 8001},
	} {
		if off(cc.option(l, p.allow, p.shortAllow, "")) {
			continue
		}
		if slices.ContainsFunc(flagValue(l.args, p.restrict, p.shortRestrict), func(s string) bool {
			apis, _, _ := strings.Cut(s, ":")
			return slices.Contains(strings.Split(apis, ","), "inference")
		}) {
			continue
		}
		if p.name == "gRPC" && on(cc.option(l, "--grpc-use-ssl-mutual", "--grpc-use-ssl-m", "")) {
			continue
		}
		if local(cc.option(l, p.address, p.shortAddress, "")) {
			loopback = true
			continue
		}
		open = append(open, listener{p.name, portNumber(cc.option(l, p.port, p.shortPort, ""), p.fallback), auth})
	}
	for _, p := range []struct{ name, allow, port string }{
		{"SageMaker", "--allow-sagemaker", "--sagemaker-port"},
		{"Vertex AI", "--allow-vertex-ai", "--vertex-ai-port"},
	} {
		if len(flagValue(l.args, p.allow, "")) > 0 && !off(cc.option(l, p.allow, "", "")) {
			open = append(open, listener{p.name, portNumber(cc.option(l, p.port, "", ""), 8080), auth})
		}
	}
	unread := cc.commandUnread(l)
	switch {
	case len(open) > 0:
		return verdict{listeners: open, unread: unread}
	case unread != "":
		return verdict{listeners: []listener{{"HTTP", 0, auth}}, unread: unread}
	case loopback:
		return verdict{loopback: true}
	}
	return verdict{limited: "every protocol is off, restricted or asks for a client certificate"}
}
