// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"net"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/advisory"
	"github.com/gustcol/gpuwarden/pkg/model"
)

// Facts behind GPW-066. Sources:
// vLLM: vllm/entrypoints/serve/middleware/authenticate.py and register.py, and
// https://docs.vllm.ai/en/latest/usage/security/ (--api-key or VLLM_API_KEY
// covers only /v1, /v2, /inference and /cohere; no --host means all
// interfaces; --uds replaces host and port).
// SGLang: python/sglang/srt/arg_groups/fields/serving.py (--host defaults to
// 127.0.0.1, --port to 30000) and srt/utils/auth.py (--api-key covers every
// route but health and metrics; --admin-api-key alone leaves them open).
// TGI: launcher/src/main.rs (--hostname/HOSTNAME, --port/PORT,
// --api-key/API_KEY), router/src/server.rs (the key covers the generation
// routes, not /info or /metrics) and Dockerfile (PORT=80).
// Ollama: envconfig/config.go (OLLAMA_HOST, loopback by default), Dockerfile
// (OLLAMA_HOST=0.0.0.0:11434) and server/routes.go (no API authentication).
// Dynamo: components/src/dynamo/frontend/frontend_args.py and
// https://docs.nvidia.com/dynamo/latest/security/secure-deployment-guidelines
// (no client authentication but client certificates).
// Triton: src/command_line_parser.cc and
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

// serverImage says which of the six servers an image is, and whether it is
// known to start it when the container names no command.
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
	case component == advisory.Dynamo && is(dynamoImage):
		return serverDynamo, repo
	case is(tgiImage):
		return serverTGI, repo
	case is(ollamaImage):
		return serverOllama, repo
	}
	return "", repo
}

// serverLaunch says which server the word at i starts.
func serverLaunch(words []string, i int) string {
	next := ""
	if i+1 < len(words) {
		next = words[i+1]
	}
	switch base := path.Base(words[i]); {
	case words[i] == "-m":
		switch next {
		case "vllm.entrypoints.openai.api_server", "vllm.entrypoints.api_server":
			return serverVLLM
		case "sglang.launch_server":
			return serverSGLang
		case "dynamo.frontend":
			return serverDynamo
		}
	case base == "vllm" && next == "serve":
		return serverVLLM
	case base == "sglang" && next == "serve":
		return serverSGLang
	case base == "ollama" && next == "serve":
		return serverOllama
	case base == "tritonserver":
		return serverTriton
	case base == "text-generation-launcher":
		return serverTGI
	}
	return ""
}

// launched is a server found in a container.
type launched struct {
	server string
	// args are the words from the launch on, words the whole command.
	args, words []string
	// unread says the command was not read to the end.
	unread bool
	// official is set when the image is the server's own.
	official bool
}

// servers finds the servers a container starts. script is the server whose
// image runs something the scan cannot follow instead.
func servers(c map[string]any) (found []launched, script string) {
	words, unread := commandWords(c)
	// The reader splits $(NAME) at the parenthesis. Put it back together.
	var joined []string
	for i := 0; i < len(words); i++ {
		w := words[i]
		if strings.HasSuffix(w, "$") && i+1 < len(words) {
			i++
			w += words[i]
		}
		joined = append(joined, w)
	}
	image, _ := serverImage(model.Str(c, "image"))
	for i := range joined {
		s := serverLaunch(joined, i)
		if s == "" || slices.ContainsFunc(found, func(l launched) bool { return l.server == s }) {
			continue
		}
		found = append(found, launched{server: s, args: joined[i:], words: joined, unread: unread, official: s == image})
	}
	if len(found) > 0 || image == "" {
		return found, ""
	}
	command, args := model.Strings(c, "command"), model.Strings(c, "args")
	if len(command) == 0 {
		entry := len(args) == 0 || !slices.Contains(shellNames, path.Base(args[0]))
		switch {
		case image == serverOllama && len(args) > 0 && args[0] != "serve":
			return nil, ""
		case entry && (image == serverVLLM || image == serverTGI || image == serverOllama):
			return []launched{{server: image, args: joined, words: joined, unread: unread, official: true}}, ""
		case image == serverDynamo:
			return nil, image
		}
	}
	if unread || scriptWord(joined) != "" || inlineProgram(joined) {
		return nil, image
	}
	return nil, ""
}

// scriptWord returns a script the command runs or sources, or "".
func scriptWord(words []string) string {
	for i, w := range words {
		if i > 0 && isOption(words[i-1]) && words[i-1] != "-c" {
			continue
		}
		if w == "source" || w == "." || strings.HasSuffix(w, ".sh") || strings.HasSuffix(w, ".py") {
			return w
		}
	}
	return ""
}

func inlineProgram(words []string) bool {
	for i, w := range words {
		if i > 0 && w == "-c" && strings.HasPrefix(path.Base(words[i-1]), "python") {
			return true
		}
	}
	return false
}

// isOption reports an option that may take the next word.
func isOption(w string) bool { return strings.HasPrefix(w, "-") && !strings.Contains(w, "=") }

// hiddenOptions reports a variable that may hold options the scan cannot see.
func hiddenOptions(c map[string]any, words []string) bool {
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
		e := envEntry(c, name)
		switch {
		case e == nil:
			return true
		case literal(e) && !strings.Contains(model.Str(e, "value"), "-"+"-"):
		case model.Map(e, "valueFrom", "fieldRef") != nil || model.Map(e, "valueFrom", "resourceFieldRef") != nil:
		default:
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

// setting is a value a server reads. unknown means the scan cannot read it,
// from says where it was found.
type setting struct {
	value, from  string
	set, unknown bool
}

// resolve follows a value that names a variable of the container.
func resolve(c map[string]any, s setting) setting {
	if !strings.Contains(s.value, "$") {
		return s
	}
	name := strings.Trim(s.value, "$(){}")
	e := envEntry(c, name)
	switch field := model.Str(e, "valueFrom", "fieldRef", "fieldPath"); {
	case field == "status.podIP" || field == "status.hostIP":
		s.value = field
	case e != nil && literal(e) && !strings.Contains(model.Str(e, "value"), "$"):
		s.value = model.Str(e, "value")
	default:
		s.unknown = true
	}
	return s
}

// envSetting reads a variable as the container gets it, or as the command
// assigns it.
func envSetting(c map[string]any, words []string, name string) setting {
	for i := len(words) - 1; i >= 0; i-- {
		if v, ok := strings.CutPrefix(words[i], name+"="); ok {
			return resolve(c, setting{value: v, from: name, set: v != ""})
		}
	}
	e := envEntry(c, name)
	if e == nil {
		return setting{unknown: envFromMay(c, name)}
	}
	if model.Map(e, "valueFrom") == nil {
		v := model.Str(e, "value")
		return resolve(c, setting{value: v, from: name, set: v != ""})
	}
	if f := model.Str(e, "valueFrom", "fieldRef", "fieldPath"); f == "status.podIP" || f == "status.hostIP" {
		return setting{value: f, from: name, set: true}
	}
	return setting{from: name, set: true, unknown: true}
}

// option reads an option of the server, then the variable that stands in for it.
func option(c map[string]any, l launched, flag, shortest, env string) setting {
	if v := flagValue(l.args, flag, shortest); len(v) > 0 {
		return resolve(c, setting{value: v[len(v)-1], from: flag, set: v[len(v)-1] != ""})
	}
	if env == "" {
		return setting{}
	}
	return envSetting(c, l.words, env)
}

// listener is one port a server answers on. port 0 is one the scan cannot read.
type listener struct {
	protocol string
	port     int
}

// verdict is what the spec shows about one server.
type verdict struct {
	listeners []listener
	// auth says what was looked for and not found.
	auth string
	// limited: callers need a key or a certificate, or cannot reach it.
	limited, loopback bool
	// unread is why the server cannot be judged.
	unread string
}

func portNumber(s setting, fallback int) int {
	if s.unknown {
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

// judgeServer reads the address, port and authentication of a server.
func judgeServer(c map[string]any, l launched) verdict {
	var v verdict
	var key, host, port setting
	switch l.server {
	case serverVLLM:
		if s := option(c, l, "--uds", "", ""); s.set {
			return verdict{limited: true}
		}
		key = option(c, l, "--api-key", "--api-k", "VLLM_API_KEY")
		host = option(c, l, "--host", "", "")
		port = option(c, l, "--port", "", "")
		v.auth = "no --api-key or VLLM_API_KEY"
		reqs := option(c, l, "--ssl-cert-reqs", "", "")
		if reqs.value == "2" && option(c, l, "--ssl-ca-certs", "", "").set {
			return verdict{limited: true}
		}
		v.listeners = []listener{{"", portNumber(port, 8000)}}
		if option(c, l, "--config", "", "").set {
			v.unread = "--config names a file that may set the key or the address"
		} else if option(c, l, "--middleware", "", "").set {
			v.unread = "--middleware adds code that may require authentication"
		}
	case serverSGLang:
		key = option(c, l, "--api-key", "--api-k", "")
		host = option(c, l, "--host", "", "")
		if host.from == "" && !host.unknown {
			host.value, host.set = "127.0.0.1", true
		}
		v.auth = "no --api-key"
		v.listeners = []listener{{"", portNumber(option(c, l, "--port", "", ""), 30000)}}
		if option(c, l, "--config", "", "").set {
			v.unread = "--config names a file that may set the key or the address"
		}
	case serverTGI:
		key = option(c, l, "--api-key", "", "API_KEY")
		host = option(c, l, "--hostname", "", "HOSTNAME")
		port = option(c, l, "--port", "", "PORT")
		if i := slices.Index(l.args, "-p"); i >= 0 && i+1 < len(l.args) {
			port = resolve(c, setting{value: l.args[i+1], set: true})
		}
		v.auth = "no --api-key or API_KEY"
		fallback := 3000
		if l.official {
			fallback = 80
		}
		v.listeners = []listener{{"", portNumber(port, fallback)}}
	case serverOllama:
		host = envSetting(c, l.words, "OLLAMA_HOST")
		v.auth = "no API key to set"
		p := 11434
		switch {
		case host.unknown:
			v.unread = "OLLAMA_HOST comes from a reference or a source that is not read"
		case host.from == "" && !l.official:
			v.unread = "OLLAMA_HOST is not set, and what the image sets is not known"
		case host.from == "":
			v.auth += " (the image sets OLLAMA_HOST=0.0.0.0:11434)"
		case !host.set:
			// Set to nothing, which Ollama reads as its loopback default.
			host.value, host.set = "127.0.0.1", true
		default:
			v.auth += " (OLLAMA_HOST=" + host.value + ")"
			address := host.value
			if _, rest, ok := strings.Cut(address, "://"); ok {
				address = rest
			}
			address, _, _ = strings.Cut(address, "/")
			h, hp, err := net.SplitHostPort(address)
			if err != nil {
				h = address
			} else {
				p = portNumber(setting{value: hp, set: true}, p)
			}
			// A port alone listens on every address.
			if h == "" && err == nil {
				h = "0.0.0.0"
			}
			host.value = h
		}
		v.listeners = []listener{{"", p}}
	case serverDynamo:
		host = option(c, l, "--http-host", "", "DYN_HTTP_HOST")
		v.listeners = []listener{{"", portNumber(option(c, l, "--http-port", "", "DYN_HTTP_PORT"), 8000)}}
		v.auth = "no client certificate required (--tls-client-ca-cert-path)"
		ca := option(c, l, "--tls-client-ca-cert-path", "", "DYN_TLS_CLIENT_CA_CERT_PATH")
		if ca.set {
			return verdict{limited: true}
		}
		if ca.unknown {
			v.unread = "DYN_TLS_CLIENT_CA_CERT_PATH may come from envFrom"
		}
	case serverTriton:
		return judgeTriton(c, l)
	}
	if key.set {
		return verdict{limited: true}
	}
	switch {
	case host.set && !host.unknown && loopbackHost(host.value):
		v.loopback = true
		return v
	case v.unread != "":
	case key.unknown:
		v.unread = "the API key may come from envFrom"
	case host.unknown:
		v.unread = "the listen address is set by a value that is not read"
	case scriptWord(l.words) != "":
		v.unread = "it runs a script that is not read"
	case l.unread:
		v.unread = "the command is not read to the end"
	case l.server != serverOllama && hiddenOptions(c, l.args):
		v.unread = "a variable in the command may add options"
	}
	return v
}

// judgeTriton reads the two protocols of Triton, which takes options with
// getopt_long: any unambiguous abbreviation.
func judgeTriton(c map[string]any, l launched) verdict {
	v := verdict{auth: "no client certificate or restricted inference API"}
	var open []listener
	loopback := false
	for _, p := range []struct {
		name, allow, shortAllow, address, shortAddress, port, shortPort, restrict, shortRestrict string
		fallback                                                                                 int
	}{
		{"HTTP", "--allow-http", "--allow-h", "--http-address", "--http-a", "--http-port", "--http-p", "--http-restricted-api", "--http-r", 8000},
		{"gRPC", "--allow-grpc", "--allow-gr", "--grpc-address", "--grpc-a", "--grpc-port", "--grpc-p", "--grpc-restricted-protocol", "--grpc-re", 8001},
	} {
		allow := option(c, l, p.allow, p.shortAllow, "")
		if slices.Contains([]string{"false", "off", "0"}, strings.ToLower(allow.value)) {
			continue
		}
		if slices.ContainsFunc(flagValue(l.args, p.restrict, p.shortRestrict), func(s string) bool {
			apis, _, _ := strings.Cut(s, ":")
			return slices.Contains(strings.Split(apis, ","), "inference")
		}) {
			continue
		}
		if p.name == "gRPC" {
			mutual := strings.ToLower(option(c, l, "--grpc-use-ssl-mutual", "--grpc-use-ssl-m", "").value)
			if slices.Contains([]string{"true", "on", "1"}, mutual) {
				continue
			}
		}
		if a := option(c, l, p.address, p.shortAddress, ""); a.set && !a.unknown && loopbackHost(a.value) {
			loopback = true
			continue
		}
		open = append(open, listener{p.name, portNumber(option(c, l, p.port, p.shortPort, ""), p.fallback)})
	}
	switch {
	case len(open) == 0 && loopback:
		v.loopback = true
	case len(open) == 0:
		v.limited = true
	case scriptWord(l.words) != "":
		v.unread = "it runs a script that is not read"
	case l.unread:
		v.unread = "the command is not read to the end"
	case hiddenOptions(c, l.args):
		v.unread = "a variable in the command may add options"
	}
	v.listeners = open
	return v
}
