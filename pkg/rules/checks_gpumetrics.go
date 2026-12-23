// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"net"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/gustcol/gpuwarden/pkg/advisory"
	"github.com/gustcol/gpuwarden/pkg/model"
)

// Facts behind GPW-067. Sources:
// dcgm-exporter 4.10.0: internal/pkg/appconfig/defaults.go (:9400, Kubernetes
// mapping off, no web config, pod-resources socket), pkg/cmd/app.go (flags and
// DCGM_EXPORTER_LISTEN, _KUBERNETES, _WEB_CONFIG_FILE, _CONFIG_FILE; flags and
// variables win over the file), internal/pkg/appconfig/file.go and
// enrichment.go (a metric entry without a switch means auto), etc/config.yaml
// and docker/Dockerfile (the image's own config file has the mapping off),
// internal/pkg/transformation (pod, namespace and container attributes) and
// deployment/ (the chart: ClusterIP on 9400, kubernetes auto, no
// NetworkPolicy unless networkPolicy.enabled).
// GPU Operator v26.7.3: assets/state-dcgm-exporter (DaemonSet with
// DCGM_EXPORTER_KUBERNETES=true and DCGM_EXPORTER_LISTEN=:9400, ClusterIP
// Service, no NetworkPolicy) and deployments/gpu-operator/values.yaml (on by
// default, hostNetwork off).
// AMD device-metrics-exporter v1.5.4: cmd/exporter/main.go (--bind defaults to
// 0.0.0.0, -enable-k8s-scl), pkg/exporter/exporter.go (plain HTTP, no
// authentication), pkg/exporter/config/config.go (METRICS_EXPORTER_PORT),
// docs/configuration/configmap.md (POD, NAMESPACE and CONTAINER labels cannot
// be removed). AMD GPU Operator v1.5.1: internal/metricsexporter (port 5000,
// kube-rbac-proxy only when rbacConfig enables it).
// Intel XPU Manager V1.2.38: rest/xpum_rest_main.py (basic auth unless
// XPUM_EXPORTER_NO_AUTH=1), rest/views/exporter.py (pod names only with
// XPUM_EXPORTER_POD=1), rest/prometheus_exporter (kube_pod,
// kube_namespace, kube_container) and deployment/kubernetes/daemonset/base
// (gunicorn on 29999, no authentication). The xpumd of XPU Manager 2.x puts no
// pod names on its metrics and is not judged.

const (
	exporterDCGM = "dcgm-exporter"
	exporterAMD  = "AMD device-metrics-exporter"
	exporterXPU  = "Intel XPU Manager"

	dcgmImageConfig = "/etc/dcgm-exporter/config.yaml"
	amdMetricsDir   = "/etc/metrics"
	maxConfigBytes  = 64 << 10
)

// metricsCache keeps what GPW-067 reads once. The counters tell a test how
// much work was done.
type metricsCache struct {
	services                  map[string][]serviceInfo
	configs                   map[string]*exporterConfig
	servicesRead, configsRead int
}

func (s *scope) metricsCache() *metricsCache {
	if s.metrics == nil {
		s.metrics = &metricsCache{services: map[string][]serviceInfo{}, configs: map[string]*exporterConfig{}}
	}
	return s.metrics
}

// exporterImage says which metrics exporter an image is.
func exporterImage(image string) string {
	repo, _, _ := advisory.SplitImage(image)
	switch {
	case strings.HasSuffix(path.Base(repo), "dcgm-exporter"):
		return exporterDCGM
	case strings.HasSuffix(path.Base(repo), "device-metrics-exporter"):
		return exporterAMD
	case strings.HasSuffix(path.Base(repo), "xpumanager"):
		return exporterXPU
	}
	return ""
}

// runsExporter says which exporter the word starts.
func runsExporter(word, image string) string {
	switch base := path.Base(word); {
	case base == "dcgm-exporter" || base == "dcgm-exporter-entrypoint.sh":
		return exporterDCGM
	case image == exporterAMD && (base == "amd-metrics-exporter" || word == "/home/amd/bin/server" || word == "/home/amd/tools/entrypoint.sh"):
		return exporterAMD
	case strings.Contains(word, "xpum_rest_main"):
		return exporterXPU
	}
	return ""
}

// exporterLaunch finds the command of a container that starts an exporter.
func (cc *containerCommand) exporterLaunch(image string) (exporter string, l launched, found bool) {
	for k, s := range cc.segments {
		one := cc.words[s.from:s.to]
		for i := range one {
			name := runsExporter(one[i], image)
			if name == "" || prints(one[:i]) {
				continue
			}
			from := i
			if name == exporterXPU {
				// The options of gunicorn stand before the module.
				from = 0
			}
			return name, launched{args: one[from:], prefix: one[:from], words: cc.words[:s.to], starts: cc.segments[:k+1]}, true
		}
	}
	return "", launched{}, false
}

// dcgmSettings are the variables that dcgm-exporter 4.10.0 reads its flags from
// (pkg/cmd/app.go), without the DCGM_EXPORTER_ prefix. Others with that prefix
// also configure whatever deploys the exporter.
var dcgmSettings = strings.Fields(`
	CLOCK_EVENTS_COUNT_WINDOW_SIZE COLLECTORS CONFIGMAP_DATA CONFIG_FILE CONTAINER_LABELS
	CPU_DEVICES_STR DCGM_HOSTENGINE_UNREACHABLE_TIMEOUT DCGM_LOG_LEVEL DEBUG DEVICES_STR
	DUMP_COMPRESSION DUMP_DIRECTORY DUMP_ENABLED DUMP_MAX_FILES DUMP_MAX_FILE_BYTES
	DUMP_MAX_TOTAL_BYTES DUMP_MIN_INTERVAL DUMP_RETENTION ENABLE_DCGM_LOG
	ENABLE_EXPORTER_METRICS ENABLE_GPU_BIND_UNBIND_WATCH ENABLE_MIG_CHANGE_WATCH
	ENABLE_PPROF GPU_BIND_UNBIND_POLL_INTERVAL INTERVAL KUBERNETES
	KUBERNETES_ENABLE_POD_LABELS KUBERNETES_ENABLE_POD_UID KUBERNETES_GPU_ID_TYPE
	KUBERNETES_POD_LABEL_ALLOWLIST_REGEX LISTEN LOG_FORMAT MAX_CONCURRENT_SCRAPES
	MIG_CHANGE_POLL_INTERVAL NO_HOSTNAME OTHER_DEVICES_STR REPLACE_BLANKS_IN_MODEL_NAME
	SYSTEMD_SOCKET USE_FAKE_GPUS USE_OLD_NAMESPACE WATCH_MAX_KEEP_AGE WATCH_MAX_KEEP_SAMPLES
	WEB_CONFIG_FILE WEB_READ_TIMEOUT WEB_WRITE_TIMEOUT XID_COUNT_WINDOW_SIZE`)

// dcgmVariables reports a container that sets a variable dcgm-exporter reads.
func dcgmVariables(c map[string]any) string {
	if slices.ContainsFunc(model.Slice(c, "env"), func(e map[string]any) bool {
		name, ours := strings.CutPrefix(model.Str(e, "name"), "DCGM_EXPORTER_")
		return ours && slices.Contains(dcgmSettings, name)
	}) {
		return exporterDCGM
	}
	return ""
}

// recognized says which exporter a container is, by its image, variables or
// command.
func recognized(c map[string]any) string {
	if e := first(exporterImage(model.Str(c, "image")), dcgmVariables(c)); e != "" {
		return e
	}
	// Reading a command costs far more than looking for the two names in it.
	named := func(w string) bool {
		return strings.Contains(w, "dcgm-exporter") || strings.Contains(w, "xpum_rest_main")
	}
	if len(model.Strings(c, "command")) == 0 || commandBytes(c) > maxCommandBytes ||
		!slices.ContainsFunc(model.Strings(c, "command"), named) && !slices.ContainsFunc(model.Strings(c, "args"), named) {
		return ""
	}
	name, _, _ := readContainer(c).exporterLaunch("")
	return name
}

// dashFlag finds an option written with one dash or two, under any of the
// names. A value follows "=" or is the next word.
func dashFlag(words []string, names ...string) (value string, found bool) {
	for i, w := range words {
		name, v, has := strings.Cut(w, "=")
		trimmed := strings.TrimPrefix(strings.TrimPrefix(name, "-"), "-")
		if trimmed == name || !slices.Contains(names, trimmed) {
			continue
		}
		if !has && i+1 < len(words) && !strings.HasPrefix(words[i+1], "-") {
			v = words[i+1]
		}
		value, found = v, true
	}
	return value, found
}

// flagOrEnv reads an option, then the variable that stands in for it.
func (cc *containerCommand) flagOrEnv(l launched, env string, names ...string) (s setting, flagged bool) {
	if v, ok := dashFlag(l.args, names...); ok {
		return cc.resolve(setting{value: v, from: "--" + names[0]}), true
	}
	if env == "" {
		return setting{}, false
	}
	return cc.envSetting(l, env), false
}

// off reports a value that turns a switch off.
func switchedOff(v string) bool {
	b, err := strconv.ParseBool(strings.ToLower(strings.TrimSpace(v)))
	return err == nil && !b
}

// metricsShape names the first value of the wrong type among those read.
func metricsShape(spec, c map[string]any) string {
	wrong := ""
	note := func(ok bool, where string) {
		if !ok && wrong == "" {
			wrong = where
		}
	}
	is := func(v any, kind string) bool {
		switch v.(type) {
		case nil:
			return true
		case string:
			return kind == "string"
		case bool:
			return kind == "bool"
		case int, int64, uint64, float64:
			return kind == "number"
		case []any:
			return kind == "list"
		case map[string]any:
			return kind == "object"
		}
		return false
	}
	objects := func(v any, where string) []map[string]any {
		note(is(v, "list"), where)
		list, _ := v.([]any)
		var out []map[string]any
		for _, item := range list {
			note(is(item, "object"), where+"[]")
			m, _ := item.(map[string]any)
			out = append(out, m)
		}
		return out
	}
	note(is(spec["hostNetwork"], "bool"), "hostNetwork")
	for _, field := range []string{"command", "args"} {
		note(is(c[field], "list"), field)
		list, _ := c[field].([]any)
		for _, w := range list {
			note(is(w, "string"), field+"[]")
		}
	}
	for _, e := range objects(c["env"], "env") {
		note(is(e["name"], "string"), "env[].name")
		note(is(e["value"], "string"), "env[].value")
		note(is(e["valueFrom"], "object"), "env[].valueFrom")
	}
	objects(c["envFrom"], "envFrom")
	for _, p := range objects(c["ports"], "ports") {
		note(is(p["name"], "string"), "ports[].name")
		note(is(p["containerPort"], "number"), "ports[].containerPort")
		note(is(p["hostPort"], "number"), "ports[].hostPort")
		note(is(p["hostIP"], "string"), "ports[].hostIP")
	}
	for _, m := range objects(c["volumeMounts"], "volumeMounts") {
		for _, field := range []string{"name", "mountPath", "subPath"} {
			note(is(m[field], "string"), "volumeMounts[]."+field)
		}
	}
	for _, v := range objects(spec["volumes"], "volumes") {
		note(is(v["name"], "string"), "volumes[].name")
		note(is(v["configMap"], "object"), "volumes[].configMap")
		cm, _ := v["configMap"].(map[string]any)
		note(is(cm["name"], "string"), "volumes[].configMap.name")
		for _, item := range objects(cm["items"], "volumes[].configMap.items") {
			note(is(item["key"], "string"), "volumes[].configMap.items[].key")
			note(is(item["path"], "string"), "volumes[].configMap.items[].path")
		}
	}
	return wrong
}

// mountOf is the mount that holds a file, the deepest one.
func mountOf(c map[string]any, file string) (mount map[string]any, rest string) {
	best := -1
	for _, m := range model.Slice(c, "volumeMounts") {
		at := path.Clean(model.Str(m, "mountPath"))
		after, under := strings.CutPrefix(file, strings.TrimSuffix(at, "/")+"/")
		if file == at {
			after, under = "", true
		}
		if under && len(at) > best {
			mount, rest, best = m, after, len(at)
		}
	}
	return mount, rest
}

// podResourcesDir is where the kubelet serves the socket that names the pod
// which uses each GPU.
const podResourcesDir = "/var/lib/kubelet/pod-resources"

// holdsSocket reports a node path that is the socket's directory, lies under it
// or holds it.
func holdsSocket(host string) bool {
	if host == "" {
		return false
	}
	host = strings.TrimSuffix(path.Clean(host), "/")
	return strings.HasPrefix(podResourcesDir+"/", host+"/") || strings.HasPrefix(host, podResourcesDir+"/")
}

// podResources reports a mount that can hold the kubelet socket.
func podResources(spec, c map[string]any) bool {
	named := func(s string) bool { return strings.Contains(s, "kubelet") || strings.Contains(s, "pod-resources") }
	paths, empty := map[string]string{}, map[string]bool{}
	for _, v := range model.Slice(spec, "volumes") {
		name := model.Str(v, "name")
		paths[name] = model.Str(v, "hostPath", "path")
		_, empty[name] = v["emptyDir"]
	}
	return slices.ContainsFunc(model.Slice(c, "volumeMounts"), func(m map[string]any) bool {
		name := model.Str(m, "name")
		// An emptyDir starts empty, whatever path it is mounted at.
		return !empty[name] && (named(model.Str(m, "mountPath")) || named(paths[name]) || holdsSocket(paths[name]))
	})
}

// exporterConfig is what a dcgm-exporter config file says about its metrics
// listener. unread and wrongType say why it is not known.
type exporterConfig struct {
	listen, webConfig string
	mapping, socket   bool
	unread, wrongType string
}

func parseExporterConfig(data string) *exporterConfig {
	out := &exporterConfig{}
	var file map[string]any
	if len(data) > maxConfigBytes || yaml.Unmarshal([]byte(data), &file) != nil {
		out.unread = "it does not parse or is too large"
		return out
	}
	if v, ok := model.Num(file, "version"); !ok || v != 2 {
		out.unread = "only version 2 of the format is read"
		return out
	}
	bad := func() *exporterConfig {
		out.unread = "a setting in it is not of the expected form"
		return out
	}
	outputs, ok := file["outputs"].(map[string]any)
	if !ok && file["outputs"] != nil {
		return bad()
	}
	served := len(outputs) == 0
	for name, v := range outputs {
		output, _ := v.(map[string]any)
		if kind := model.Str(output, "type"); kind != "prometheus" && !(kind == "" && name == "prometheus") {
			continue
		}
		served = true
		if output["listen"] != nil {
			if out.listen, ok = output["listen"].(string); !ok {
				return bad()
			}
		}
	}
	if !served {
		out.unread = "it names no Prometheus output"
		return out
	}
	// A metric entry without the switch means auto.
	out.mapping = true
	if entries := model.Slice(file, "metrics"); len(entries) > 0 {
		if v := model.Map(entries[0], "enrichment")["kubernetes"]; v != nil {
			out.mapping = !switchedOff(fmt.Sprint(v))
		}
	}
	server := model.Map(file, "server")
	if v := server["web_config_file"]; v != nil {
		if out.webConfig, ok = v.(string); !ok {
			return bad()
		}
	}
	out.socket = model.Bool(server, "systemd_socket")
	return out
}

// dcgmConfig reads the config file the exporter is started with.
func (cc *containerCommand) dcgmConfig(all []model.Resource, ns string, spec map[string]any, l launched, sc *scope) *exporterConfig {
	// The image's own file: port 9400, mapping off, no web config.
	builtin := &exporterConfig{}
	unread := func(why string) *exporterConfig { return &exporterConfig{unread: why} }
	file, _ := cc.flagOrEnv(l, "DCGM_EXPORTER_CONFIG_FILE", "config-file")
	switch {
	case file.unknown != "":
		return unread(file.unknown)
	case !file.set:
		file.value = dcgmImageConfig
	}
	mount, rest := mountOf(cc.c, path.Clean(file.value))
	if mount == nil {
		if path.Clean(file.value) == dcgmImageConfig {
			return builtin
		}
		return unread(file.value + " is not in a volume")
	}
	if sub := model.Str(mount, "subPath"); sub != "" {
		rest = path.Join(sub, rest)
	}
	var source map[string]any
	for _, v := range model.Slice(spec, "volumes") {
		if model.Str(v, "name") == model.Str(mount, "name") {
			source = model.Map(v, "configMap")
		}
	}
	name := model.Str(source, "name")
	if name == "" {
		return unread(file.value + " is not from a ConfigMap")
	}
	key := rest
	if items := model.Slice(source, "items"); len(items) > 0 {
		key = ""
		for _, item := range items {
			if model.Str(item, "path") == rest {
				key = model.Str(item, "key")
			}
		}
	}
	cache := sc.metricsCache()
	id := ns + "/" + name + "/" + key
	if out, ok := cache.configs[id]; ok {
		return out
	}
	out := unread("ConfigMap " + name + " with " + file.value + " is not in the input")
	for _, r := range sc.index(all).byKindName["ConfigMap"][name] {
		if r.Namespace() != ns {
			continue
		}
		cache.configsRead++
		data, ok := r["data"].(map[string]any)
		if !ok && r["data"] != nil {
			out = &exporterConfig{wrongType: "ConfigMap " + ns + "/" + name + " data"}
			break
		}
		switch text := data[key].(type) {
		case string:
			out = parseExporterConfig(text)
		case nil:
			out = unread("ConfigMap " + name + " has no key for " + file.value)
		default:
			out = &exporterConfig{wrongType: "ConfigMap " + ns + "/" + name + " data." + key}
		}
		break
	}
	cache.configs[id] = out
	return out
}

// exporterVerdict is what the spec shows about one exporter. At most one of
// notServer and limited is set.
type exporterVerdict struct {
	notServer, limited string
	// host is the listen address, empty for every address. port is 0 when it
	// is not known.
	host string
	port int
	// unread says why it is not known whether callers get the metrics.
	unread, wrongType string
}

// listen splits an address such as ":9400".
func (v *exporterVerdict) listen(address string) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		v.unread = first(v.unread, "the listen address is not understood")
		return
	}
	v.host, v.port = host, portNumber(setting{value: port, set: true}, 0)
}

const noPodNames = "it mounts no pod-resources socket, so its metrics name no pods"

func (cc *containerCommand) judgeDCGM(all []model.Resource, ns string, spec map[string]any, l launched, sc *scope) exporterVerdict {
	cfg := cc.dcgmConfig(all, ns, spec, l, sc)
	if cfg.wrongType != "" {
		return exporterVerdict{wrongType: cfg.wrongType}
	}
	var v exporterVerdict
	if cfg.unread != "" {
		v.unread = "the config file is not read: " + cfg.unread
	}
	// Flags and variables win over the file.
	mapping, flagged := cc.flagOrEnv(l, "DCGM_EXPORTER_KUBERNETES", "kubernetes", "k")
	on := cfg.mapping
	switch {
	case mapping.unknown != "":
		on = true
		v.unread = first(v.unread, "whether metrics name pods is not read: "+mapping.unknown)
	case flagged:
		on = !switchedOff(mapping.value)
	case mapping.set:
		on = !switchedOff(mapping.value)
	}
	if !on && v.unread == "" {
		return exporterVerdict{limited: "its Kubernetes mapping is off, so its metrics name no pods"}
	}
	if !podResources(spec, cc.c) {
		return exporterVerdict{limited: noPodNames}
	}
	address, _ := cc.flagOrEnv(l, "DCGM_EXPORTER_LISTEN", "address", "a")
	switch {
	case address.unknown != "":
		v.unread = first(v.unread, "the listen address is not read: "+address.unknown)
	case address.set:
		v.listen(address.value)
	default:
		v.listen(first(cfg.listen, ":9400"))
	}
	const web = "a web config file that is not read may ask for a password or a client certificate"
	file, _ := cc.flagOrEnv(l, "DCGM_EXPORTER_WEB_CONFIG_FILE", "web-config-file")
	switch {
	case file.unknown != "":
		v.unread = first(v.unread, web+": "+file.unknown)
	case file.set || cfg.webConfig != "":
		v.unread = first(v.unread, web)
	}
	socket, asFlag := cc.flagOrEnv(l, "DCGM_EXPORTER_SYSTEMD_SOCKET", "web-systemd-socket")
	if cfg.socket || (asFlag || socket.set) && !switchedOff(socket.value) {
		v.unread = first(v.unread, "it listens on a socket from systemd")
	}
	return v
}

func (cc *containerCommand) judgeAMD(spec map[string]any, l launched) exporterVerdict {
	if s, ok := dashFlag(l.args, "enable-k8s-scl"); ok && switchedOff(s) {
		return exporterVerdict{limited: "its scheduler client is off, so its metrics name no pods"}
	}
	if !podResources(spec, cc.c) {
		return exporterVerdict{limited: noPodNames}
	}
	var v exporterVerdict
	bind, _ := cc.flagOrEnv(l, "", "bind")
	if bind.unknown != "" {
		v.unread = "the listen address is not read: " + bind.unknown
	}
	v.host = bind.value
	port := cc.envSetting(l, "METRICS_EXPORTER_PORT")
	fallback := 5000
	if mount, _ := mountOf(cc.c, amdMetricsDir+"/config.json"); mount != nil {
		// The ServerPort of the file is not read.
		fallback = 0
	}
	v.port = portNumber(port, fallback)
	return v
}

func (cc *containerCommand) judgeXPU(spec map[string]any, l launched) exporterVerdict {
	auth := cc.envSetting(l, "XPUM_EXPORTER_NO_AUTH")
	if auth.unknown == "" && auth.value != "1" {
		return exporterVerdict{limited: "it asks for a password"}
	}
	if !podResources(spec, cc.c) {
		return exporterVerdict{limited: noPodNames}
	}
	// kube_pod and the like are added only when this is 1.
	named := cc.envSetting(l, "XPUM_EXPORTER_POD")
	if named.unknown == "" && named.value != "1" {
		return exporterVerdict{limited: "XPUM_EXPORTER_POD is not 1, so its metrics name no pods"}
	}
	var v exporterVerdict
	if auth.unknown != "" {
		v.unread = "whether it asks for a password is not read: " + auth.unknown
	}
	if named.unknown != "" {
		v.unread = first(v.unread, "whether metrics name pods is not read: "+named.unknown)
	}
	bind, ok := dashFlag(l.args, "bind", "b")
	if !ok {
		v.unread = first(v.unread, "the command does not say where gunicorn listens")
		return v
	}
	v.listen(cc.resolve(setting{value: bind, from: "--bind"}).value)
	return v
}

// judgeExporter reads what one container serves. ok is false for a container
// that is no exporter.
func judgeExporter(all []model.Resource, ns string, spec, c map[string]any, sc *scope) (exporter string, v exporterVerdict, ok bool) {
	image := exporterImage(model.Str(c, "image"))
	if commandBytes(c) > maxCommandBytes {
		known := first(image, dcgmVariables(c))
		return known, exporterVerdict{unread: overBudget}, known != ""
	}
	cc := readContainer(c)
	exporter, l, found := cc.exporterLaunch(image)
	exporter = first(exporter, image, dcgmVariables(c))
	if exporter == "" {
		return "", v, false
	}
	if wrong := metricsShape(spec, c); wrong != "" {
		return exporter, exporterVerdict{wrongType: wrong}, true
	}
	notServing := func(why string) (string, exporterVerdict, bool) {
		return exporter, exporterVerdict{notServer: why}, true
	}
	harmlessAll := len(cc.segments) > 0 && !slices.ContainsFunc(cc.segments, func(s shellSegment) bool {
		words := cc.words[s.from:s.to]
		return !harmless(words) && path.Base(words[0]) != "xpumd"
	})
	unread := ""
	switch command := len(model.Strings(c, "command")) > 0; {
	case found:
	case harmlessAll && !cc.unread:
		return notServing("its command starts no exporter")
	case !command && exporter != exporterXPU:
		// The image's entrypoint starts the exporter with these arguments.
		l = launched{args: cc.words, words: cc.words, starts: cc.segments}
	default:
		l = launched{args: cc.words, words: cc.words, starts: cc.segments}
		unread = "what the " + exporter + " image runs here is not in the command, or is a script or program that is not read"
	}
	if slices.ContainsFunc(l.args, func(w string) bool { return w == "--help" || w == "--version" || w == "-version" }) {
		return notServing("it only prints and ends")
	}
	switch {
	case unread != "":
	case unreadScript(l):
		unread = "it runs a script that is not read"
	case cc.unread:
		unread = "the command is not read to the end"
	case cc.hiddenOptions(l.args):
		unread = "a variable in the command may add options"
	}
	switch exporter {
	case exporterDCGM:
		v = cc.judgeDCGM(all, ns, spec, l, sc)
	case exporterAMD:
		v = cc.judgeAMD(spec, l)
	default:
		v = cc.judgeXPU(spec, l)
	}
	if unread != "" && v.wrongType == "" {
		// What the command may change makes a quiet answer uncertain too.
		v = exporterVerdict{unread: unread, port: v.port}
	}
	return exporter, v, true
}

// serviceInfo is a Service that publishes pods outside the cluster.
type serviceInfo struct {
	name, kind string
	selector   map[string]string
	ports      []map[string]any
}

// publishing lists the Services of a namespace that open pods beyond their pod
// address, and the values of the wrong type found on the way.
func (s *scope) publishing(all []model.Resource, ns string) []serviceInfo {
	cache := s.metricsCache()
	if out, ok := cache.services[ns]; ok {
		return out
	}
	var out []serviceInfo
	for _, r := range s.ofKindIn(all, "Service", ns) {
		if r.APIVersion() != "v1" {
			continue
		}
		cache.servicesRead++
		spec, ok := r["spec"].(map[string]any)
		wrong := !ok && r["spec"] != nil
		kind, ok := spec["type"].(string)
		wrong = wrong || !ok && spec["type"] != nil
		selector, ok := spec["selector"].(map[string]any)
		wrong = wrong || !ok && spec["selector"] != nil
		ports, ok := spec["ports"].([]any)
		wrong = wrong || !ok && spec["ports"] != nil
		info := serviceInfo{name: r.Name(), kind: kind, selector: map[string]string{}}
		for k, v := range selector {
			text, ok := v.(string)
			wrong = wrong || !ok && v != nil
			info.selector[k] = text
		}
		for _, p := range ports {
			port, ok := p.(map[string]any)
			wrong = wrong || !ok
			info.ports = append(info.ports, port)
		}
		external, _ := spec["externalIPs"].([]any)
		switch {
		case wrong:
			out = append(out, serviceInfo{name: r.Name()})
		case len(info.selector) == 0:
		case kind == "NodePort" || kind == "LoadBalancer":
			out = append(out, info)
		case len(external) > 0:
			info.kind = "ClusterIP with externalIPs"
			out = append(out, info)
		}
	}
	cache.services[ns] = out
	return out
}

// published says how a port of the pod is opened on node or outside addresses.
// wrong names a Service that could not be read.
func published(all []model.Resource, ns string, pod *podView, c map[string]any, port int, sc *scope) (how, wrong string) {
	for _, p := range model.Slice(c, "ports") {
		n, _ := model.Num(p, "containerPort")
		host, ok := model.Num(p, "hostPort")
		if ok && host > 0 && (port == 0 || int(n) == port) && !loopbackHost(model.Str(p, "hostIP")) {
			how = "hostPort " + strconv.Itoa(int(host)) + " puts it on the node's address"
		}
	}
	for _, s := range sc.publishing(all, ns) {
		if s.selector == nil {
			wrong = "Service " + ns + "/" + s.name + " spec"
			continue
		}
		if !pod.spend(sc, ns, 1+len(s.selector)+len(s.ports)) {
			break
		}
		if how != "" || !selects(s.selector, pod.labels) || !slices.ContainsFunc(s.ports, func(p map[string]any) bool {
			target := p["targetPort"]
			if target == nil {
				target = p["port"]
			}
			if name, ok := target.(string); ok {
				return port == 0 || slices.Contains(pod.named[name], port)
			}
			n, _ := model.Num(map[string]any{"p": target}, "p")
			return port == 0 || int(n) == port
		}) {
			continue
		}
		how = "Service " + s.name + " of type " + s.kind + " opens it on node or outside addresses"
	}
	return how, wrong
}

func selects(selector, labels map[string]string) bool {
	for k, v := range selector {
		if got, ok := labels[k]; !ok || got != v {
			return false
		}
	}
	return true
}

// protectedProxy reports a kube-rbac-proxy that lets no path through without a
// token or a client certificate.
func protectedProxy(c map[string]any) bool {
	repo, _, _ := advisory.SplitImage(model.Str(c, "image"))
	if path.Base(repo) != "kube-rbac-proxy" {
		return false
	}
	words := append(model.Strings(c, "command"), model.Strings(c, "args")...)
	_, ignored := dashFlag(words, "ignore-paths")
	return !ignored
}

// passesOn lists the ports of the other containers that serve while the pod
// runs and may hand the exporter's metrics to a caller: all of them but a
// protected proxy.
func passesOn(spec map[string]any, exporter string) (ports []int, others bool) {
	var kept []any
	for _, c := range model.Slice(spec, "containers") {
		if cname(c) == exporter || !protectedProxy(c) {
			kept = append(kept, map[string]any(c))
		}
	}
	rest := map[string]any{"containers": kept, "initContainers": spec["initContainers"]}
	return otherPorts(rest, exporter)
}

// besides puts the declared ports of the other containers together.
func besides(spec map[string]any, exporter string) map[string]any {
	var ports []any
	for _, c := range model.Containers(spec) {
		if cname(c) != exporter {
			for _, p := range model.Slice(c, "ports") {
				ports = append(ports, map[string]any(p))
			}
		}
	}
	return map[string]any{"ports": ports}
}

// metricsOutcomes answers for every exporter of a pod.
func metricsOutcomes(res model.Resource, spec map[string]any, all []model.Resource, sc *scope) []outcome {
	ns := res.Namespace()
	ends := endingContainers(spec)
	var out []outcome
	var pod *podView
	for _, c := range model.Containers(spec) {
		if recognized(c) == "" {
			continue
		}
		name := cname(c)
		add := func(o outcome) {
			o.container = name
			out = append(out, o)
		}
		if ends[name] {
			add(outcome{kind: outcomeNotServer, reason: "an init container ends before the pod serves"})
			continue
		}
		exporter, v, ok := judgeExporter(all, ns, spec, c, sc)
		if !ok {
			continue
		}
		one := func(kind outcomeKind, reason string) { add(outcome{kind: kind, server: exporter, reason: reason}) }
		switch {
		case v.wrongType != "":
			add(outcome{kind: outcomeNote, server: exporter, wrongType: v.wrongType})
			continue
		case v.notServer != "":
			one(outcomeNotServer, v.notServer)
			continue
		case v.limited != "":
			one(outcomeLimited, v.limited)
			continue
		}
		if pod == nil {
			pod = sharedView(res, spec, sc)
		}
		ports := []int{v.port}
		local := loopbackHost(v.host)
		if local && v.unread == "" {
			others, any := passesOn(spec, name)
			if !any {
				one(outcomeLimited, "it listens on loopback")
				continue
			}
			ports = others
			v.unread = exporter + " listens on loopback, and what the other container that serves in front of it requires is not read"
		}
		if sc.fromCluster && len(sc.namespaces) > 0 && !slices.Contains(sc.namespaces, ns) && !pod.hostNetwork {
			one(outcomeNote, "its namespace is outside --namespace, so its NetworkPolicies and Services were not read")
			continue
		}
		// besideOpen says why the exporter is not out of reach although its
		// own port is.
		besideOpen := func() string {
			others, any := passesOn(spec, name)
			if !any || local {
				return ""
			}
			for _, port := range others {
				if r := reachable(all, ns, pod, port, sc); r.open || r.notJudged != "" {
					return "NetworkPolicy keeps other namespaces from the exporter's port, but another container of the pod serves " +
						"on a port that it may not, and whether that one passes the metrics on is not read"
				}
			}
			return ""
		}
		var note, wrongType, how string
		var found *reach
		closed := true
		for _, port := range ports {
			r := reachable(all, ns, pod, port, sc)
			note, wrongType = first(r.notJudged, note), first(r.wrongType, wrongType)
			if !pod.hostNetwork {
				// Behind loopback the way in is another container's port.
				serving := c
				if local {
					serving = besides(spec, name)
				}
				h, wrong := published(all, ns, pod, serving, port, sc)
				how = first(how, h)
				if wrong != "" {
					add(outcome{kind: outcomeNote, server: exporter, wrongType: wrong})
				}
			}
			if r.open {
				found = &r
			}
			closed = closed && !r.open && r.notJudged == "" && r.wrongType == ""
		}
		switch {
		case found != nil && v.unread == "":
			text := "a port that is not read"
			if ports[0] != 0 {
				text = "port " + strconv.Itoa(ports[0])
			}
			why := found.why
			if how != "" {
				why += ", and " + how
			}
			add(outcome{kind: outcomeFinding, server: exporter, ports: []string{text}, why: why,
				absent: found.absent, unconfirmed: found.unconfirmed})
		case !closed:
			add(outcome{kind: outcomeNote, server: exporter, reason: first(v.unread, note), wrongType: wrongType})
		case how != "":
			one(outcomeNote, "NetworkPolicy keeps other namespaces from the pod, but "+how+
				", and whether NetworkPolicy limits that traffic depends on the network plugin")
		default:
			if why := besideOpen(); why != "" {
				one(outcomeNote, why)
				continue
			}
			one(outcomeLimited, "NetworkPolicy lets no other namespace reach it")
		}
	}
	return out
}

// checkGPUMetrics (GPW-067) flags a GPU metrics exporter that names the pods
// which use each GPU, asks no caller for anything and that no NetworkPolicy
// keeps other namespaces from.
func checkGPUMetrics(res model.Resource, all []model.Resource, sc *scope) []string {
	spec, ok := model.PodSpec(res)
	if !ok || sc.finished(res) {
		return nil
	}
	var out []string
	for _, o := range metricsOutcomes(res, spec, all, sc) {
		if o.kind != outcomeFinding {
			continue
		}
		text := fmt.Sprintf("container %s serves %s metrics with namespace, pod and container names on %s with no authentication, and %s",
			o.container, o.server, strings.Join(o.ports, " and "), o.why)
		if o.unconfirmed {
			text += ". Unconfirmed: a Cilium or other policy that is not evaluated might block those callers"
		}
		msg := sc.key(text, "container "+o.container+" gpu metrics")
		if o.absent {
			msg = sc.absent(msg, append(slices.Clone(policyKinds), adminPolicyKinds...)...)
		}
		out = append(out, msg)
	}
	return out
}

// metricsAnchors are the exporters in platform namespaces, which no other
// rule would look at.
func metricsAnchors(resources []model.Resource, o Options) []model.Resource {
	isSystem := systemFilter(resources, o)
	var out []model.Resource
	for _, r := range resources {
		spec, ok := model.PodSpec(r)
		if ok && isSystem(r.Namespace()) && slices.ContainsFunc(model.Containers(spec), func(c map[string]any) bool { return recognized(c) != "" }) {
			out = append(out, r)
		}
	}
	return out
}

// GPUMetricsNotes lists what GPW-067 could not judge. A value of the wrong type
// leaves the scan incomplete.
func GPUMetricsNotes(rs []Rule, resources []model.Resource, o Options) []Skip {
	id := o.noteRule(rs, "gpu-metrics-open")
	if id == "" {
		return nil
	}
	sc := newScope(resources, o)
	notJudged, wrong := map[string][]string{}, map[string][]string{}
	for _, res := range resources {
		spec, ok := model.PodSpec(res)
		if !ok || sc.finished(res) {
			continue
		}
		for _, s := range metricsOutcomes(res, spec, resources, sc) {
			if s.kind != outcomeNote {
				continue
			}
			where := res.Namespace() + "/" + res.Kind() + "/" + res.Name() + " container " + s.container
			if s.reason != "" {
				notJudged[s.reason] = append(notJudged[s.reason], where)
			}
			if s.wrongType != "" {
				wrong[s.wrongType] = append(wrong[s.wrongType], where)
			}
		}
	}
	var out []Skip
	add := func(reason, format string, by map[string][]string) {
		causes := make([]string, 0, len(by))
		for cause := range by {
			causes = append(causes, cause)
		}
		sort.Strings(causes)
		for _, cause := range causes {
			places := by[cause]
			sort.Strings(places)
			out = append(out, Skip{RuleID: id, Reason: reason, Partial: true,
				Detail: fmt.Sprintf(format, shortList(slices.Compact(places)), cause)})
		}
	}
	add(SkipNotJudged, "GPU metrics exporter not judged (%s): %s", notJudged)
	add(SkipSetting, "not judged (%s): %s is of the wrong type", wrong)
	return out
}
