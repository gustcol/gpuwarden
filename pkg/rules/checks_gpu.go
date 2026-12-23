// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/gustcol/gpuwarden/pkg/kubeyaml"
	"github.com/gustcol/gpuwarden/pkg/model"
)

// sharingEntry is one resource of a device plugin config, normally one that
// is split into several replicas, by time-slicing or by MPS.
type sharingEntry struct {
	source   string // where the config comes from, for the message
	key      string // the same without notes, see scope.key
	strategy string // "timeSlicing" or "mps"
	resource string
	replicas int
	// renamed is true when the shared GPUs are advertised under another
	// resource name, so a pod asking for nvidia.com/gpu never lands on one.
	renamed bool
	// advertised is the resource name the plugin publishes the GPUs under.
	advertised string
	// unparsed marks a config that mentions sharing but could not be read.
	// It is assumed to share GPUs, in any way and without renaming.
	unparsed bool
	// mentions lists the strategies (timeSlicing, mps) an unparsed text names.
	mentions []string
	// names are the values in an unparsed text that can be a resource name.
	names []string
}

// shared reports whether the entry really splits GPUs.
func (e sharingEntry) shared() bool { return e.unparsed || e.replicas > 1 }

// dedupeKeys keeps the last of any repeated key in every mapping, which is
// what the NVIDIA plugin does when it reads its config. yaml.v3 refuses a
// document with a repeated key, and treating that refusal as "no sharing"
// would let a config hide behind a repeated key.
func dedupeKeys(n *yaml.Node) {
	if n == nil {
		return
	}
	if n.Kind == yaml.MappingNode {
		last := map[string]int{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			last[repeatable(n, i)] = i
		}
		kept := make([]*yaml.Node, 0, len(n.Content))
		for i := 0; i+1 < len(n.Content); i += 2 {
			if last[repeatable(n, i)] == i {
				kept = append(kept, n.Content[i], n.Content[i+1])
			}
		}
		n.Content = kept
	}
	for _, c := range n.Content {
		dedupeKeys(c)
	}
}

// repeatable identifies key i of a mapping for dedupeKeys. Merge keys and
// aliases never count as a repeat: the text of an alias is the name of its
// anchor, and two merges both apply. kubeyaml judges those.
func repeatable(n *yaml.Node, i int) string {
	if k := n.Content[i]; k.Kind == yaml.ScalarNode && k.ShortTag() != "!!merge" {
		return k.Value
	}
	return fmt.Sprintf("\x00%d", i)
}

// maxConfigKeys bounds one map in a device plugin config. The YAML decoder
// compares every key with every other one, so a map with 100,000 keys would
// take a minute. A real config has a dozen.
const maxConfigKeys = 1000

func largestMap(n *yaml.Node) int {
	size := 0
	if n.Kind == yaml.MappingNode {
		size = len(n.Content) / 2
	}
	for _, c := range n.Content {
		size = max(size, largestMap(c))
	}
	return size
}

// parsePluginConfig decodes a device plugin config. With an error it returns
// the single values of the text, as far as they could be told apart.
func parsePluginConfig(text string) (cfg map[string]any, values []string, err error) {
	var node yaml.Node
	if err := yaml.Unmarshal([]byte(text), &node); err != nil {
		return nil, strings.FieldsFunc(text, func(r rune) bool {
			return unicode.IsSpace(r) || strings.ContainsRune(`"'{}[],:`, r)
		}), err
	}
	values = scalars(&node, nil)
	dedupeKeys(&node)
	if largestMap(&node) > maxConfigKeys {
		return nil, values, errors.New("a map has too many keys")
	}
	cfg, err = kubeyaml.Decode(&node)
	return cfg, values, err
}

// scalars appends every single value below n. Aliases are left out, since what
// they point at is in the same text.
func scalars(n *yaml.Node, out []string) []string {
	if n.Kind == yaml.ScalarNode {
		v := n.Value
		if n.ShortTag() == "!!binary" {
			_ = n.Decode(&v) // keeps the text when it is not base64
		}
		return append(out, v)
	}
	for _, c := range n.Content {
		out = scalars(c, out)
	}
	return out
}

// unparsedSharing stands for a config that could not be read. Any value in it
// that has the form of a resource name may be one the GPUs are published under.
func unparsedSharing(source, text string, values []string) []sharingEntry {
	e := sharingEntry{source: source, unparsed: true}
	mentioned := func(word string) bool {
		return strings.Contains(text, word) || slices.Contains(values, word)
	}
	for _, w := range []string{"timeSlicing", "mps"} {
		if mentioned(w) {
			e.mentions = append(e.mentions, w)
		}
	}
	if len(e.mentions) == 0 && !mentioned("sharing") {
		return nil
	}
	for _, v := range values {
		if domain, name, ok := strings.Cut(v, "/"); ok && domain != "" && name != "" && !strings.Contains(name, "/") {
			e.names = append(e.names, v)
		}
	}
	return []sharingEntry{e}
}

// pluginConfigSharing reads the sharing section of one device plugin config
// file (the value of one ConfigMap key). A text that parses but has no sharing
// section configures nothing. A text that does not parse and still mentions
// sharing is assumed to share GPUs: it must not hide a config.
func pluginConfigSharing(source, text string) []sharingEntry {
	cfg, values, err := parsePluginConfig(text)
	if err != nil {
		return unparsedSharing(source, text, values)
	}
	var out []sharingEntry
	for _, strategy := range []string{"timeSlicing", "mps"} {
		section := model.Map(cfg, "sharing", strategy)
		renameAll := model.Bool(section, "renameByDefault")
		for _, r := range model.Slice(section, "resources") {
			n, _ := model.Num(r, "replicas")
			name, rename := model.Str(r, "name"), model.Str(r, "rename")
			// An explicit rename wins over renameByDefault, and a rename to
			// the same name renames nothing.
			advertised, renamed := name, false
			switch {
			case rename != "":
				advertised, renamed = rename, rename != name
			case renameAll:
				advertised, renamed = name+".shared", true
			}
			out = append(out, sharingEntry{
				source: source, strategy: strategy,
				resource: name, replicas: int(n),
				renamed: renamed, advertised: advertised,
			})
		}
	}
	return out
}

// configKeysInForce picks the keys of a device plugin ConfigMap that are in
// force. A node uses the key named by its nvidia.com/device-plugin.config
// label, and the ClusterPolicy default (devicePlugin.config.default, or
// DEFAULT_CONFIG on a standalone plugin) when it has no label. A key that
// nobody selects configures nothing.
//
// named holds the keys the node labels name (see nodeConfigKeys). The result is
// the default plus every key a node label names, which is
// slightly wider than the truth when every GPU node is labelled. When neither
// selects a key that exists, there is no way to tell, so every key is returned
// and the note says so.
func configKeysInForce(cm model.Resource, defaultKey string, named map[string]bool) (map[string]bool, string) {
	data := model.Map(cm, "data")
	picked := map[string]bool{}
	if _, ok := data[defaultKey]; ok && defaultKey != "" {
		picked[defaultKey] = true
	}
	for k := range data {
		if named[k] {
			picked[k] = true
		}
	}
	if len(picked) > 0 {
		return picked, ""
	}
	note := ""
	if len(data) > 1 {
		note = "; no default key or node label picks one, so every key is assumed in force"
	}
	return nil, note
}

// nodeConfigKeys returns the plugin config keys that node labels name.
func (sc *scope) nodeConfigKeys(all []model.Resource) map[string]bool {
	if sc.nodeConfigs == nil {
		sc.nodeConfigs = map[string]bool{}
		for _, n := range sc.ofKind(all, "Node") {
			if k, _ := model.Map(n, "metadata", "labels")[model.LabelDevicePluginConfig].(string); k != "" {
				sc.nodeConfigs[k] = true
			}
		}
	}
	return sc.nodeConfigs
}

// configMapSharing returns the sharing entries of the keys of a ConfigMap that
// are in force (only, nil means every key).
func configMapSharing(cm model.Resource, only map[string]bool) []sharingEntry {
	data := model.Map(cm, "data")
	keys := make([]string, 0, len(data))
	for k := range data {
		if only == nil || only[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var out []sharingEntry
	for _, k := range keys {
		text, _ := data[k].(string)
		src := fmt.Sprintf("ConfigMap %s/%s key %s", cm.Namespace(), cm.Name(), k)
		out = append(out, pluginConfigSharing(src, text)...)
	}
	return out
}

// isStandalonePlugin reports whether res is a device plugin DaemonSet that is
// not managed by the GPU operator (a helm or manifest install). The name is
// matched anywhere, because helm prefixes it with the release name.
func isStandalonePlugin(res model.Resource) bool {
	return res.Kind() == "DaemonSet" && strings.Contains(res.Name(), "nvidia-device-plugin") && !ownedByClusterPolicy(res)
}

// sharingAnchors returns the standalone device plugin DaemonSets that sit in
// a platform namespace. They are platform configuration and not a target, so
// the scope filter drops them, but the sharing rules must still read the
// config they mount: the finding is reported on the DaemonSet and names the
// tenant namespaces it affects.
func sharingAnchors(resources []model.Resource, o Options) []model.Resource {
	isSystem := systemFilter(resources, o)
	var out []model.Resource
	for _, r := range resources {
		if isStandalonePlugin(r) && isSystem(r.Namespace()) {
			out = append(out, r)
		}
	}
	return out
}

func ownedByClusterPolicy(res model.Resource) bool {
	refs, _ := model.Map(res, "metadata")["ownerReferences"].([]any)
	for _, o := range refs {
		if ref, _ := o.(map[string]any); ref != nil && ref["kind"] == "ClusterPolicy" {
			return true
		}
	}
	return false
}

// sharingConfigsOf finds the device plugin sharing config the object points
// at. There are two anchors, both set by whoever runs the platform:
//
//   - a GPU operator ClusterPolicy, whose devicePlugin.config.name names a
//     ConfigMap in the operator namespace;
//   - a device plugin DaemonSet that mounts a ConfigMap (a standalone
//     install). The operator's own DaemonSet is left to its ClusterPolicy.
//
// A ConfigMap only counts when it is in a platform namespace, or for the
// DaemonSet in the DaemonSet's own namespace. A tenant who creates a ConfigMap
// of the same name in their own namespace changes nothing.
func sharingConfigsOf(res model.Resource, all []model.Resource, sc *scope) []sharingEntry {
	at, want, via := pluginConfigOf(res)
	entries := sc.sharingEntries(at, want, all)
	out := make([]sharingEntry, len(entries))
	for i, e := range entries {
		e.source = e.key + via + e.source
		out[i] = e
	}
	return out
}

// pluginConfig is what an anchor says about its config. Many anchors can point
// at the same one, so it is the cache key of scope.configs.
type pluginConfig struct {
	names      string // of the ConfigMaps, sorted and quoted
	platform   bool   // they may be in any platform namespace
	namespace  string // otherwise the only namespace they may be in
	defaultKey string // the key a node without the label uses
}

// pluginConfigOf reads the anchor: the ConfigMap names it wants, none when it is
// not an anchor or names none, and how messages call it.
func pluginConfigOf(res model.Resource) (at pluginConfig, want map[string]bool, via string) {
	want = map[string]bool{}
	switch {
	case res.Kind() == "ClusterPolicy":
		if name := model.Str(res, "spec", "devicePlugin", "config", "name"); name != "" {
			want[name] = true
		}
		at.platform = true
		at.defaultKey = model.Str(res, "spec", "devicePlugin", "config", "default")
		via = fmt.Sprintf(" (ClusterPolicy %s)", res.Name())
	case isStandalonePlugin(res):
		spec, _ := model.PodSpec(res)
		for _, v := range model.Slice(spec, "volumes") {
			if n := model.Str(v, "configMap", "name"); n != "" {
				want[n] = true
			}
		}
		for _, c := range model.Containers(spec) {
			for _, e := range model.Slice(c, "env") {
				if model.Str(e, "name") == "DEFAULT_CONFIG" && at.defaultKey == "" {
					at.defaultKey = model.Str(e, "value")
				}
			}
		}
		at.namespace = res.Namespace()
		via = fmt.Sprintf(" (DaemonSet %s)", res.Name())
	}
	at.names = fmt.Sprintf("%q", sortedKeys(want))
	return at, want, via
}

// sharingEntries reads the configs once per scan. key says where an entry comes
// from and source holds only the note to add after the anchor.
func (sc *scope) sharingEntries(at pluginConfig, want map[string]bool, all []model.Resource) []sharingEntry {
	if len(want) == 0 {
		return nil
	}
	if out, ok := sc.configs[at]; ok {
		return out
	}
	// The operator may live in a namespace of any name: the system filter
	// knows it through the ClusterPolicy, and the operator can declare it.
	inNS := func(ns string) bool {
		if at.platform {
			return sc.looksPlatform(ns) || sc.declared[ns] || model.IsGPUOperatorNamespace(ns)
		}
		return ns == at.namespace
	}
	var out []sharingEntry
	for _, cm := range sc.ofKind(all, "ConfigMap") {
		if sc.stopped() {
			break
		}
		if want[cm.Name()] && inNS(cm.Namespace()) {
			only, note := configKeysInForce(cm, at.defaultKey, sc.nodeConfigKeys(all))
			for _, e := range configMapSharing(cm, only) {
				e.key, e.source = e.source, note
				out = append(out, e)
			}
		}
	}
	if sc.configs == nil {
		sc.configs = map[pluginConfig][]sharingEntry{}
	}
	sc.configs[at] = out
	return out
}

// gpuResources returns the extra resource names the device plugin configs in
// force advertise GPUs under: every rename, and name.shared for each shared
// resource. A config that could not be read counts with every name in it.
// Names under nvidia.com/ and the other vendors are recognized by
// prefix, see isGPUResource.
func (sc *scope) gpuResources(all []model.Resource) map[string]bool {
	if sc.gpuNames != nil {
		return sc.gpuNames
	}
	names := map[string]bool{}
	seen := map[pluginConfig]bool{}
	for _, res := range all {
		at, want, _ := pluginConfigOf(res)
		if len(want) == 0 || seen[at] {
			continue
		}
		if sc.stopped() {
			break
		}
		seen[at] = true
		for _, e := range sc.sharingEntries(at, want, all) {
			if e.unparsed {
				for _, n := range e.names {
					names[n], names[n+".shared"] = true, true
				}
				continue
			}
			names[e.advertised] = true
			names[e.resource+".shared"] = true
		}
	}
	sc.gpuNames = names
	return names
}

// isGPUResource says whether a resource name is a GPU, see model.IsGPUResource.
func isGPUResource(key string, extra map[string]bool) bool { return model.IsGPUResource(key, extra) }

// gpuTenantNamespaces lists the tenant namespaces that run, or define,
// workloads asking for NVIDIA resources.
func gpuTenantNamespaces(all []model.Resource, sc *scope) []string {
	if sc.gpuTenants != nil {
		return sc.gpuTenants
	}
	set := map[string]bool{}
	names := sc.gpuResources(all)
	dra := sc.draIndex(all)
	for _, r := range all {
		spec, ok := model.PodSpec(r)
		if !ok || !sc.workload(r.Namespace()) {
			continue
		}
		if sc.finished(r) {
			continue
		}
		if dra.PodUsesGPU(r.Namespace(), spec) {
			set[r.Namespace()] = true
			continue
		}
		for _, c := range model.Containers(spec) {
			if requestsGPUOrUnreadable(c, names) {
				set[r.Namespace()] = true
				break
			}
		}
	}
	sc.gpuTenants = sortedKeys(set)
	return sc.gpuTenants
}

// checkGPUSharing flags a GPU sharing config that is in force while more than
// one tenant namespace uses GPUs. With a single tenant there is nobody to
// share with, so there is nothing to report.
func checkGPUSharing(strategy, name string) checkFunc {
	return func(res model.Resource, all []model.Resource, sc *scope) []string {
		if _, want, _ := pluginConfigOf(res); len(want) == 0 {
			return nil
		}
		tenants := gpuTenantNamespaces(all, sc)
		if sc.tenantCount(tenants) < 2 {
			return nil
		}
		var entries []sharingEntry
		for _, e := range sharingConfigsOf(res, all, sc) {
			switch {
			case e.unparsed:
				if len(e.mentions) == 0 || hasAny(e.mentions, strategy) {
					entries = append(entries, e)
				}
			case e.strategy == strategy && e.shared():
				entries = append(entries, e)
			}
		}
		var out []string
		for _, e := range entries {
			if e.unparsed {
				out = append(out, sc.affects(sc.key(fmt.Sprintf("%s: sharing config could not be parsed; assumed shared (%s), and %d tenant namespaces use GPUs",
					e.source, name, len(tenants)), e.key+" not parsed"), tenants...))
				continue
			}
			out = append(out, sc.affects(sc.key(fmt.Sprintf("%s configures %s for %s with %d replicas per GPU, and %d tenant namespaces use GPUs",
				e.source, name, e.resource, e.replicas, len(tenants)), e.key+" shares "+e.resource), tenants...))
		}
		return out
	}
}

// checkSharedGPUNotRenamed flags shared GPUs that are advertised as the plain
// resource. A pod that asks for nvidia.com/gpu then may get a slice of a GPU
// and not know it, and it cannot ask for a whole one.
func checkSharedGPUNotRenamed(res model.Resource, all []model.Resource, sc *scope) []string {
	if _, want, _ := pluginConfigOf(res); len(want) == 0 {
		return nil
	}
	tenants := gpuTenantNamespaces(all, sc)
	if sc.tenantCount(tenants) < 2 {
		return nil
	}
	var entries []sharingEntry
	for _, e := range sharingConfigsOf(res, all, sc) {
		if e.shared() && !e.renamed {
			entries = append(entries, e)
		}
	}
	var out []string
	for _, e := range entries {
		if e.unparsed {
			out = append(out, sc.affects(sc.key(fmt.Sprintf("%s: sharing config could not be parsed; assumed shared and not renamed",
				e.source), e.key+" not parsed"), tenants...))
			continue
		}
		out = append(out, sc.affects(sc.key(fmt.Sprintf("%s shares %s (%d replicas per GPU) without renaming it, so tenants cannot tell a shared GPU from a whole one",
			e.source, e.resource, e.replicas), e.key+" shares "+e.resource), tenants...))
	}
	return out
}

// isGPUNode reports whether the node advertises GPUs: any allocatable GPU
// resource (see isGPUResource) with a positive quantity. Allocatable is
// written by the kubelet, not by tenants.
func isGPUNode(node model.Resource, extra map[string]bool) bool {
	for key, v := range model.Map(node, "status", "allocatable") {
		if isGPUResource(key, extra) && model.QuantityPositive(v) {
			return true
		}
	}
	return false
}

// dedicatingTaint reports whether the node carries a taint that keeps pods
// off unless they tolerate it, other than the ones every node or every GPU
// node has.
func dedicatingTaint(node model.Resource) bool {
	for _, t := range model.Slice(model.Map(node, "spec"), "taints") {
		key, effect := model.Str(t, "key"), model.Str(t, "effect")
		if effect != "NoSchedule" && effect != "NoExecute" {
			continue
		}
		if key == "nvidia.com/gpu" || strings.HasPrefix(key, "node.kubernetes.io/") || strings.HasPrefix(key, "node-role.kubernetes.io/") {
			continue
		}
		return true
	}
	return false
}

// checkSharedGPUNode flags a GPU node that runs pods of more than one tenant
// namespace. What counts is where the pods run (spec.nodeName), the one fact
// the scheduler's decision leaves behind. Tolerations, node selectors and
// affinity on the pods say what a tenant asked for, and the tenant writes
// them, so they never make the finding go away. A taint on the node is
// reported in the message, because it shows the node was meant to be
// dedicated and the separation did not hold.
func checkSharedGPUNode(res model.Resource, all []model.Resource, sc *scope) []string {
	if res.Kind() != "Node" || !(isGPUNode(res, sc.gpuResources(all)) || sc.draIndex(all).GPUNode(res.Name())) {
		return nil
	}
	set := map[string]bool{}
	for _, p := range sc.index(all).podsOnNode[res.Name()] {
		if !sc.workload(p.Namespace()) {
			continue
		}
		if sc.finished(p) {
			continue
		}
		set[p.Namespace()] = true
	}
	tenants := sortedKeys(set)
	if sc.tenantCount(tenants) < 2 {
		return nil
	}
	note := "nothing on the node keeps tenants apart"
	if dedicatingTaint(res) {
		note = "the node has a dedicating taint, but pods of several tenants run on it anyway"
	}
	return []string{sc.affects(sc.key(fmt.Sprintf("GPU node runs pods of %d tenant namespaces (%s); %s",
		len(tenants), strings.Join(tenants, ", "), note), "GPU node shared by tenants"), tenants...)}
}
