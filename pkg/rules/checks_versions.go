// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/advisory"
	"github.com/gustcol/gpuwarden/pkg/model"
)

// Where versions are read from. Confirm on lab cluster: the labels are the
// ones GPU Feature Discovery writes, the image names the ones the NVIDIA
// charts use.
const (
	labelDriverVersion = "nvidia.com/cuda.driver-version.full"
	labelGPUPresent    = "nvidia.com/gpu.present"
	// kaiNamespace is where the KAI Scheduler chart installs by default.
	kaiNamespace = "kai-scheduler"
)

// driverPartLabels are the older spellings of the driver version, one label
// per number.
var driverPartLabels = [][]string{
	{"nvidia.com/cuda.driver-version.major", "nvidia.com/cuda.driver-version.minor", "nvidia.com/cuda.driver-version.revision"},
	{"nvidia.com/cuda.driver.major", "nvidia.com/cuda.driver.minor", "nvidia.com/cuda.driver.rev"},
}

// SkipVersion marks a rule that ran but could not judge the version of a
// component. It is a note: not a finding, and the scan stays complete.
const SkipVersion = "version-unknown"

var componentNames = map[string]string{
	advisory.ContainerToolkit: "NVIDIA Container Toolkit",
	advisory.GPUOperator:      "NVIDIA GPU Operator",
	advisory.GPUDriver:        "NVIDIA GPU driver",
	advisory.VGPUManager:      "NVIDIA vGPU Manager",
	vgpuHostBelow:             "NVIDIA vGPU Manager of the host below",
	advisory.KAIScheduler:     "KAI Scheduler",
	advisory.Slurm:            "Slurm",
	advisory.VLLM:             "vLLM",
	advisory.SGLang:           "SGLang",
	advisory.Triton:           "NVIDIA Triton Inference Server",
	advisory.Dynamo:           "NVIDIA Dynamo",
	advisory.YuniKorn:         "Apache YuniKorn",
	advisory.Volcano:          "Volcano",
	advisory.ArgoWorkflows:    "Argo Workflows",

	advisory.Containerd:        "containerd",
	advisory.CRIO:              "CRI-O",
	advisory.DCGM:              "NVIDIA DCGM",
	advisory.DCGMExporter:      "NVIDIA DCGM Exporter",
	advisory.Ray:               "Ray",
	advisory.KubeflowPipelines: "Kubeflow Pipelines",
	advisory.ModelRegistry:     "Kubeflow Model Registry",
	advisory.KubeVirt:          "KubeVirt",
	advisory.NVSentinel:        "NVSentinel",
	otherRuntime:               "Container runtime",
}

// officialImages are the image repositories of schedulers, inference servers
// and platform services, under any registry mirror. Their tag is the version. They are read
// in every namespace, since these run outside platform namespaces; a tenant
// that names its own image after one of them only adds a finding about itself.
// Sources: each project's install manifests and docs; confirm on lab cluster.
var officialImages = map[string]string{
	"vllm/vllm-openai":              advisory.VLLM,
	"vllm/vllm-openai-rocm":         advisory.VLLM,
	"vllm/vllm-openai-cpu":          advisory.VLLM,
	"vllm/vllm-openai-xpu":          advisory.VLLM,
	"vllm/vllm":                     advisory.VLLM,
	"vllm/vllm-rocm":                advisory.VLLM,
	"vllm/vllm-xpu":                 advisory.VLLM,
	"lmsysorg/sglang":               advisory.SGLang,
	"lmsysorg/sglang-runtime":       advisory.SGLang,
	"lmsysorg/sglang-nightly":       advisory.SGLang,
	"lmsysorg/sglang-cpu":           advisory.SGLang,
	"lmsysorg/sglang-rocm":          advisory.SGLang,
	"lmsysorg/sglang-rocm-nightly":  advisory.SGLang,
	"lmsysorg/sglang-npu":           advisory.SGLang,
	"lmsysorg/sglang-npu-nightly":   advisory.SGLang,
	"lmsysorg/sglang-xpu":           advisory.SGLang,
	"nvidia/tritonserver":           advisory.Triton,
	"ai-dynamo/vllm-runtime":        advisory.Dynamo,
	"ai-dynamo/sglang-runtime":      advisory.Dynamo,
	"ai-dynamo/trtllm-runtime":      advisory.Dynamo,
	"ai-dynamo/tensorrtllm-runtime": advisory.Dynamo,
	"ai-dynamo/dynamo-frontend":     advisory.Dynamo,
	"ai-dynamo/kubernetes-operator": advisory.Dynamo,
	// The enterprise builds of the same releases.
	"ai-dynamo/vllm-runtime-enterprise":          advisory.Dynamo,
	"ai-dynamo/sglang-runtime-enterprise":        advisory.Dynamo,
	"ai-dynamo/tensorrtllm-runtime-enterprise":   advisory.Dynamo,
	"ai-dynamo/dynamo-frontend-enterprise":       advisory.Dynamo,
	"ai-dynamo/kubernetes-operator-enterprise":   advisory.Dynamo,
	"apache/yunikorn":                            advisory.YuniKorn,
	"volcanosh/vc-scheduler":                     advisory.Volcano,
	"volcanosh/vc-controller-manager":            advisory.Volcano,
	"volcanosh/vc-webhook-manager":               advisory.Volcano,
	"argoproj/workflow-controller":               advisory.ArgoWorkflows,
	"argoproj/argocli":                           advisory.ArgoWorkflows,
	"rayproject/ray":                             advisory.Ray,
	"rayproject/ray-ml":                          advisory.Ray,
	"rayproject/ray-llm":                         advisory.Ray,
	"nvidia/k8s/dcgm-exporter":                   advisory.DCGMExporter,
	"nvidia/dcgm-exporter":                       advisory.DCGMExporter,
	"nvidia/cloud-native/dcgm":                   advisory.DCGM,
	"kubeflow/hub/server":                        advisory.ModelRegistry,
	"kubeflow/model-registry/server":             advisory.ModelRegistry,
	"nvidia/nvsentinel/platform-connectors":      advisory.NVSentinel,
	"kubeflow/kfp-api-server":                    advisory.KubeflowPipelines,
	"kubeflow/kfp-frontend":                      advisory.KubeflowPipelines,
	"kubeflow/kfp-persistence-agent":             advisory.KubeflowPipelines,
	"kubeflow/kfp-scheduled-workflow-controller": advisory.KubeflowPipelines,
	"kubeflow/kfp-viewer-crd-controller":         advisory.KubeflowPipelines,
	"kubeflow/kfp-visualization-server":          advisory.KubeflowPipelines,
	"kubeflow/kfp-cache-server":                  advisory.KubeflowPipelines,
	"ml-pipeline/api-server":                     advisory.KubeflowPipelines,
	"ml-pipeline/frontend":                       advisory.KubeflowPipelines,
	"ml-pipeline/persistenceagent":               advisory.KubeflowPipelines,
	"ml-pipeline/scheduledworkflow":              advisory.KubeflowPipelines,
	"ml-pipeline/viewer-crd-controller":          advisory.KubeflowPipelines,
	"ml-pipeline/visualization-server":           advisory.KubeflowPipelines,
	"ml-pipeline/cache-server":                   advisory.KubeflowPipelines,
	"kubevirt/virt-operator":                     advisory.KubeVirt,
	"kubevirt/virt-api":                          advisory.KubeVirt,
	"kubevirt/virt-controller":                   advisory.KubeVirt,
	"kubevirt/virt-handler":                      advisory.KubeVirt,
}

// inferenceServers are the components a tenant runs for itself: they are
// reported per namespace.
var inferenceServers = map[string]bool{
	advisory.VLLM: true, advisory.SGLang: true, advisory.Triton: true, advisory.Dynamo: true,
	advisory.Ray: true,
}

// schedulers decide for the whole cluster when the platform runs them.
var schedulers = map[string]bool{advisory.YuniKorn: true, advisory.Volcano: true, advisory.ArgoWorkflows: true}

// platformServices are like schedulers: they serve the whole cluster when the
// platform runs them.
var platformServices = map[string]bool{
	advisory.DCGM: true, advisory.DCGMExporter: true, advisory.KubeflowPipelines: true,
	advisory.ModelRegistry: true, advisory.KubeVirt: true, advisory.NVSentinel: true,
}

// officialImage says which of these components an image is, and its
// version tag. YuniKorn publishes every part under one repository and names it
// in the tag (scheduler-1.10.0); its web UI is not judged.
func officialImage(repo, tag string) (component, version string) {
	for name, c := range officialImages {
		if repo != name && !strings.HasSuffix(repo, "/"+name) {
			continue
		}
		if c == advisory.YuniKorn && tag != "" {
			if strings.HasPrefix(tag, "web-") {
				return "", ""
			}
			for _, p := range []string{"scheduler-plugin-", "scheduler-", "admission-"} {
				if rest, ok := strings.CutPrefix(tag, p); ok {
					return c, rest
				}
			}
		}
		// DCGM Exporter tags are "<DCGM>-<exporter>[-distro]" or the
		// exporter version alone.
		if c == advisory.DCGMExporter {
			if _, rest, ok := strings.Cut(tag, "-"); ok {
				second, _, _ := strings.Cut(rest, "-")
				if v, ok := advisory.ParseVersion(second); ok && len(v.Parts) == 3 {
					return c, rest
				}
			}
		}
		return c, tag
	}
	return "", ""
}

// otherRuntime stands for a runtime the advisory list does not know.
const otherRuntime = "container-runtime"

var (
	// distroMark is a version written by a distribution's packaging.
	distroMark = regexp.MustCompile(`(?i)ubuntu|[+~]deb\d|[+~]ds|dfsg|rhaos|\.el\d|amzn|\.fc\d|-\d+$`)
	// distroContainerd is a system that ships containerd builds of its own,
	// which report the bare upstream number. Ubuntu and Debian packaging sets
	// exactly that and adds fixes as patches.
	distroContainerd = regexp.MustCompile(`(?i)ubuntu|debian|amazon linux|azure linux|mariner|container-optimized|bottlerocket`)
)

// distroBuild reports whether a runtime version may carry fixes that its
// number does not show. Upstream's own build writes a "v" prefix, but so does
// SUSE's package (containerd.spec sets VERSION="v%{version}"), and k3s and
// RKE2 follow upstream releases.
func distroBuild(component, version, osImage string) bool {
	switch {
	case distroMark.MatchString(version):
		return true
	case component == advisory.Containerd && strings.Contains(strings.ToLower(osImage), "suse") &&
		!strings.Contains(version, "-k3s") && !strings.Contains(version, "+k3s"):
		return true
	case strings.HasPrefix(version, "v") || strings.Contains(version, "-k3s") || strings.Contains(version, "+k3s"):
		return false
	}
	return component == advisory.Containerd && distroContainerd.MatchString(osImage)
}

// runtimeSighting reads the container runtime of a node, which the kubelet
// writes into its status.
func runtimeSighting(n model.Resource) sighting {
	info := model.Map(n, "status", "nodeInfo")
	raw := model.Str(info, "containerRuntimeVersion")
	s := sighting{component: otherRuntime, res: n}
	scheme, version, ok := strings.Cut(raw, "://")
	switch {
	case raw == "":
		s.why = "no containerRuntimeVersion in the node status"
	case !ok || scheme != advisory.Containerd && scheme != advisory.CRIO:
		s.why = fmt.Sprintf("runtime %q is not containerd or CRI-O", raw)
	case version == "":
		s.component, s.why = scheme, "version \"\": not a readable version"
	default:
		s.component, s.version = scheme, version
		s.distro = distroBuild(scheme, version, model.Str(info, "osImage"))
	}
	return s
}

// The list is embedded and validated by its tests, so a failure to load it is
// a broken build.
var advisories = func() *advisory.DB {
	db, err := advisory.Default()
	if err != nil {
		panic(err)
	}
	return db
}()

func init() {
	checks["gpu-vulnerable-version"] = checkGPUVersions
	checks["slurm-vulnerable-version"] = slurmScopedCheck(checkSlurmVersion)
	// The rule runs on whatever it can see; a list that was refused leaves
	// the scan incomplete.
	checkPartial["gpu-vulnerable-version"] = []string{"ClusterPolicy", "Node", "Pod", "DaemonSet", "Deployment"}
	slurmNeeds["slurm-vulnerable-version"] = []string{model.KindSlurmConfig}
	checkNeeds["slurm-vulnerable-version"] = slurmNeeds["slurm-vulnerable-version"]
}

// sighting is one place that says which version of a component is in use.
type sighting struct {
	component string
	version   string // as written; "" when the place does not say
	why       string // why there is no version
	res       model.Resource
	// distro marks a version that may hide backported fixes.
	distro bool
	// vgpuNode names the node of a driver version that is labeled for vGPU,
	// claimedNode one with a manager pod that does not prove it.
	vgpuNode, claimedNode string
}

func (s sighting) where() string {
	if ns := s.res.Namespace(); ns != "" {
		return s.res.Kind() + " " + ns + "/" + s.res.Name()
	}
	return s.res.Kind() + " " + s.res.Name()
}

// imageVersion turns an image reference, or the version field of a
// ClusterPolicy, into a sighting's version or the reason there is none.
func imageVersion(tag, digest string) (version, why string) {
	switch {
	case tag != "" && !strings.HasPrefix(tag, "sha256:"):
		return tag, ""
	case digest != "" || tag != "":
		return "", "pinned by digest, with no version tag"
	}
	return "", "no version tag"
}

// imageComponent says which component an image belongs to.
func imageComponent(repo string) string {
	segs := strings.Split(repo, "/")
	switch last := segs[len(segs)-1]; {
	case last == "container-toolkit":
		return advisory.ContainerToolkit
	case last == "gpu-operator" || last == "gpu-operator-validator":
		return advisory.GPUOperator
	case slices.Contains(segs[:len(segs)-1], kaiNamespace):
		return advisory.KAIScheduler
	}
	return ""
}

// gpuSightings collects what the cluster says about the GPU stack. Images are
// read from platform namespaces only: a tenant can name an image anything.
func gpuSightings(all []model.Resource, system, proven func(string) bool, declared map[string]bool) []sighting {
	var out []sighting
	var policies, nodes, gpuNodes, runtimeNodes []model.Resource
	seen := map[string]bool{}
	add := func(component, version, why string, res model.Resource) {
		seen[component] = true
		out = append(out, sighting{component: component, version: version, why: why, res: res})
	}
	for _, r := range all {
		switch r.Kind() {
		case "ClusterPolicy":
			policies = append(policies, r)
		case "Node":
			nodes = append(nodes, r)
			if nvidiaNode(r) {
				gpuNodes = append(gpuNodes, r)
			}
			if nvidiaNode(r) || isGPUNode(r, nil) {
				runtimeNodes = append(runtimeNodes, r)
			}
		}
		spec, ok := model.PodSpec(r)
		if !ok {
			continue
		}
		ns := r.Namespace()
		platform := system(ns) || declared[ns]
		for _, c := range model.Containers(spec) {
			repo, tag, digest := advisory.SplitImage(model.Str(c, "image"))
			if server, version := officialImage(repo, tag); server != "" {
				v, why := imageVersion(version, digest)
				add(server, v, why, r)
				continue
			}
			component := imageComponent(repo)
			switch {
			case component == "":
				continue
			case component == advisory.KAIScheduler && !platform && ns != kaiNamespace:
				add(component, "", "its image runs in namespace "+ns+", which is not a platform namespace (see --platform-namespaces)", r)
				continue
			case component != advisory.KAIScheduler && !platform:
				continue
			}
			version, why := imageVersion(tag, digest)
			add(component, version, why, r)
		}
	}

	for _, n := range runtimeNodes {
		out = append(out, runtimeSighting(n))
	}

	managers := managerWorkloads(all, policies, system, proven, declared)
	out = append(out, managers.sightings...)
	// A node labeled for vGPU with no manager pod that is proven to be on it.
	// What other nodes run says nothing about this one.
	unnamed := func(n model.Resource) bool { return !managers.nodes[n.Name()] && labeledForVGPU(n) }
	for _, n := range nodes {
		if s, ok := hostBelow(n); ok {
			out = append(out, s)
		}
		switch {
		case !unnamed(n):
		case managers.claimed[n.Name()]:
			add(advisory.VGPUManager, "", vgpuClaimed, n)
		default:
			add(advisory.VGPUManager, "", vgpuNotSeen, n)
		}
	}

	driverOnNodes := false
	var silentNodes []model.Resource
	for _, n := range gpuNodes {
		v := nodeDriverVersion(n)
		exempt := managers.nodes[n.Name()]
		// An exempt node's number is the manager's, so it does not stand in
		// for the drivers of other nodes either.
		driverOnNodes = driverOnNodes || v != "" && !exempt
		switch {
		case exempt:
			add(advisory.GPUDriver, "", vgpuExempt, n)
		case v != "":
			add(advisory.GPUDriver, v, "", n)
			switch {
			case labeledForVGPU(n):
				out[len(out)-1].vgpuNode = n.Name()
			case managers.claimed[n.Name()]:
				out[len(out)-1].claimedNode = n.Name()
			}
		case !unnamed(n):
			silentNodes = append(silentNodes, n)
		}
	}
	for _, p := range policies {
		if model.Map(p, "spec", "toolkit")["enabled"] == false {
			add(advisory.ContainerToolkit, "", "toolkit.enabled is false, so it is installed on the hosts", p)
		} else if v, why, ok := policyVersion(p, "toolkit"); ok {
			add(advisory.ContainerToolkit, v, why, p)
		}
		if !driverOnNodes && model.Map(p, "spec", "driver")["enabled"] != false {
			if v, why, ok := policyVersion(p, "driver"); ok {
				add(advisory.GPUDriver, v, why, p)
			}
		}
	}
	for _, n := range silentNodes {
		add(advisory.GPUDriver, "", "no driver version label", n)
	}
	// What should be there and was not seen anywhere.
	if len(policies) > 0 && !seen[advisory.GPUOperator] {
		add(advisory.GPUOperator, "", "no operator image was seen", policies[0])
	}
	if !seen[advisory.ContainerToolkit] {
		var anchor []model.Resource
		anchor = append(append(anchor, policies...), gpuNodes...)
		if len(anchor) > 0 {
			add(advisory.ContainerToolkit, "", "no toolkit image or version was seen (it may be installed on the hosts)", anchor[0])
		}
	}
	return out
}

// policyVersion reads the version a ClusterPolicy asks for: the version field,
// or a full image reference in the image field. ok is false when the section
// says nothing at all.
func policyVersion(p model.Resource, section string) (version, why string, ok bool) {
	spec := model.Map(p, "spec", section)
	v, image := model.Str(spec, "version"), model.Str(spec, "image")
	_, tag, digest := advisory.SplitImage(image)
	switch {
	case strings.HasPrefix(v, "sha256:"):
		version, why = imageVersion("", v)
	case v != "":
		version = v
	case tag != "" || digest != "":
		version, why = imageVersion(tag, digest)
	default:
		return "", "", false
	}
	return version, why, true
}

func nvidiaNode(n model.Resource) bool {
	labels := model.Map(n, "metadata", "labels")
	if labels[labelGPUPresent] == "true" || nodeDriverVersion(n) != "" {
		return true
	}
	for key, v := range model.Map(n, "status", "allocatable") {
		if (strings.HasPrefix(key, "nvidia.com/gpu") || strings.HasPrefix(key, model.MIGResourcePrefix)) && model.QuantityPositive(v) {
			return true
		}
	}
	return false
}

// nodeDriverVersion is the driver GPU Feature Discovery found on the node.
func nodeDriverVersion(n model.Resource) string {
	labels := model.Map(n, "metadata", "labels")
	if v, _ := labels[labelDriverVersion].(string); v != "" {
		return v
	}
	for _, keys := range driverPartLabels {
		var parts []string
		for _, k := range keys {
			if v, _ := labels[k].(string); v != "" {
				parts = append(parts, v)
			} else {
				break
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, ".")
		}
	}
	return ""
}

// versionReport is what GPW-056 says about one scan: findings by the object
// they are reported on, and the notes.
type versionReport struct {
	// messages are keyed by the anchor itself, not by its name: files can hold
	// one object at two versions, and each finding belongs to its own file.
	messages map[uintptr][]versionMessage
	anchors  []model.Resource
	notes    []string
}

type versionMessage struct {
	text, severity, key string
	// server is set on a finding about an inference server and scheduler on
	// one about a scheduler; namespace is where it runs.
	server    bool
	scheduler bool
	service   bool // a platform service, see platformServices
	namespace string
}

// anchorRank picks the object a cluster wide finding is reported on: the
// ClusterPolicy, then a Node, then a workload.
func anchorRank(r model.Resource) int {
	switch r.Kind() {
	case "ClusterPolicy":
		return 0
	case "Node":
		return 1
	case "Deployment", "DaemonSet":
		return 2
	}
	return 3
}

const maxPlaces = 5

func shortList(items []string) string {
	sort.Strings(items)
	items = slices.Compact(items)
	if len(items) > maxPlaces {
		return fmt.Sprintf("%s and %d more", strings.Join(items[:maxPlaces], ", "), len(items)-maxPlaces)
	}
	return strings.Join(items, ", ")
}

// flawMessage is the text of a finding for one component and version. The
// sources are written without their scheme: the HTML report holds no links.
func flawMessage(component, version, places string, r advisory.Result) versionMessage {
	msg := fmt.Sprintf("%s %s%s has known isolation flaws: %s; fixed in %s. Source: %s (checked %s)",
		componentNames[component], version, places, strings.Join(r.CVEs(), ", "), r.Fixed(),
		strings.ReplaceAll(shortList(r.Sources()), "https://", ""), r.Checked())
	if c := r.Conditions(); len(c) > 0 {
		msg += ". Note: " + strings.Join(c, "; ")
	}
	sev := ""
	for _, a := range r.Matches {
		if SeverityRank(a.Severity) > SeverityRank(sev) {
			sev = a.Severity
		}
	}
	// The text above changes with the advisory list, and the places with the
	// cluster. Only the component and its version say which problem this is.
	key := component + " " + version
	if v, ok := advisory.ParseVersion(version); ok {
		key = component + " " + v.Numbers()
		if v.Pre {
			key += " pre-release"
		}
	}
	return versionMessage{text: msg, severity: sev, key: key}
}

func buildVersionReport(all []model.Resource, system, proven func(string) bool, declared map[string]bool) *versionReport {
	rep := &versionReport{messages: map[uintptr][]versionMessage{}}
	sightings := gpuSightings(all, system, proven, declared)
	sort.SliceStable(sightings, func(i, j int) bool {
		a, b := sightings[i], sightings[j]
		if ra, rb := anchorRank(a.res), anchorRank(b.res); ra != rb {
			return ra < rb
		}
		return a.where() < b.where()
	})
	type group struct {
		component, version string
		result             advisory.Result
		anchor             model.Resource
		namespace          string
		places             []string
		vgpuNodes, claimed []string
	}
	var order []string
	groups := map[string]*group{}
	unread := map[string][]string{} // "component|why" -> places
	for _, s := range sightings {
		why := s.why
		if s.version != "" {
			component := s.component
			if component == vgpuHostBelow {
				component = advisory.VGPUManager
			}
			result := advisories.Match(component, s.version)
			release := advisory.WithoutCommit(s.component, s.version)
			v, ok := advisory.ParseVersion(release)
			switch result.Status {
			case advisory.NoKnownFlaw:
				continue
			case advisory.Vulnerable:
				if s.distro {
					why = fmt.Sprintf("version %q may be fixed by your distribution, which can patch without a new upstream number; upstream releases before %s have %s; check the package changelog",
						s.version, result.Fixed(), strings.Join(result.CVEs(), ", "))
					break
				}
				shown, _, _ := strings.Cut(strings.TrimPrefix(release, "v"), "-")
				if !ok || v.Pre {
					shown = s.version
				}
				// Servers and schedulers are read in every namespace, so they are
				// grouped per namespace and never merged across them.
				ns := ""
				if inferenceServers[s.component] || schedulers[s.component] || platformServices[s.component] {
					ns = s.res.Namespace()
				}
				numbers := v.Numbers()
				if !ok { // four numbers, which Match can read for vLLM
					numbers = strings.TrimPrefix(s.version, "v")
				}
				key := fmt.Sprintf("%s|%s|%v|%s", s.component, numbers, v.Pre, ns)
				g := groups[key]
				if g == nil {
					g = &group{component: s.component, version: shown, result: result, anchor: s.res, namespace: ns}
					groups[key] = g
					order = append(order, key)
				}
				g.places = append(g.places, s.where())
				if s.vgpuNode != "" {
					g.vgpuNodes = append(g.vgpuNodes, s.vgpuNode)
				}
				if s.claimedNode != "" {
					g.claimed = append(g.claimed, s.claimedNode)
				}
				continue
			}
			if result.Status == advisory.Unknown {
				why = fmt.Sprintf("version %q: %s", s.version, result.Reason)
			}
		}
		key := s.component + "|" + why
		unread[key] = append(unread[key], s.where())
	}
	for _, key := range order {
		g := groups[key]
		id := reflect.ValueOf(g.anchor).Pointer()
		if _, ok := rep.messages[id]; !ok {
			rep.anchors = append(rep.anchors, g.anchor)
		}
		m := flawMessage(g.component, g.version, " ("+shortList(g.places)+")", g.result)
		m.server, m.scheduler, m.namespace = inferenceServers[g.component], schedulers[g.component], g.namespace
		m.service = platformServices[g.component]
		m.text += vgpuDriverDoubt(g.vgpuNodes, g.claimed)
		if g.component == vgpuHostBelow {
			m.text += ". The version comes from a node label and belongs to the machine that runs these nodes as virtual machines. Whoever runs that machine has to upgrade it"
		}
		rep.messages[id] = append(rep.messages[id], m)
	}
	for key, places := range unread {
		component, why, _ := strings.Cut(key, "|")
		rep.notes = append(rep.notes, fmt.Sprintf("%s not judged (%s): %s", componentNames[component], shortList(places), why))
	}
	sort.Strings(rep.notes)
	return rep
}

// checkGPUVersions (GPW-056) reports the findings anchored on the object. The
// report is built once per scan, see EvaluateWith.
func checkGPUVersions(res model.Resource, _ []model.Resource, sc *scope) []string {
	if sc.versions == nil {
		return nil
	}
	var out []string
	for _, m := range sc.versions.messages[reflect.ValueOf(res).Pointer()] {
		sev := m.severity
		// Anyone can run a scheduler's image. It is the cluster's scheduler
		// only where the platform or the user says so.
		elsewhere := (m.scheduler || m.service) && !sc.system(m.namespace) && !sc.declared[m.namespace]
		if elsewhere {
			what := "scheduler"
			if m.service {
				what = "installation"
			}
			m.text += ". If this is the cluster's own " + what + ", name its namespace with --platform-namespaces"
		}
		if m.server || elsewhere {
			// A flaw in one tenant's own server stays with that server and its
			// users, so it is not ranked with a flaw of the node's GPU stack.
			if sc.workload(m.namespace) {
				sc.affects(m.text, m.namespace)
				if sev == "critical" {
					sev = "high"
				}
			}
			if sc.local == nil {
				sc.local = map[string]bool{}
			}
			sc.local[m.text] = true
		}
		if sev != "" {
			sc.severity(m.text, sev)
		}
		// The fingerprint leaves the object of this rule out, so a finding
		// that stays in one namespace has to say which.
		if m.server || elsewhere {
			m.key += " in " + m.namespace
		}
		out = append(out, sc.key(m.text, m.key))
	}
	return out
}

// checkSlurmVersion (GPW-113) judges the version of `scontrol show config`.
func checkSlurmVersion(cfg model.Resource, _ []model.Resource, sc *scope) []string {
	r := advisories.Match(advisory.Slurm, cfg.Setting("slurm_version"))
	if r.Status != advisory.Vulnerable {
		return nil
	}
	m := flawMessage(advisory.Slurm, cfg.Setting("slurm_version"), "", r)
	return []string{sc.key(m.text, m.key)}
}

func slurmVersionNote(all []model.Resource) []string {
	for _, res := range all {
		if res.Kind() != model.KindSlurmConfig {
			continue
		}
		v := res.Setting("slurm_version")
		if v == "" {
			return []string{"Slurm not judged: scontrol show config has no SLURM_VERSION"}
		}
		if r := advisories.Match(advisory.Slurm, v); r.Status == advisory.Unknown {
			return []string{fmt.Sprintf("Slurm not judged: version %q: %s", v, r.Reason)}
		}
	}
	return nil
}

// VersionNotes lists the components whose version GPW-056 or GPW-113 could not
// judge. The rules still ran, so the entries are Partial and the scan is not
// incomplete for them. It also carries what GPW-054 could not judge without
// the Kubernetes version, what GPW-114 could not judge, or why it
// does not apply to this Slurm release.
func VersionNotes(rs []Rule, resources []model.Resource, o Options) []Skip {
	var out []Skip
	for _, r := range rs {
		var notes []string
		var own []Skip // entries with their own reason
		switch r.Check {
		case "gpu-vulnerable-version":
			declared := map[string]bool{}
			for _, ns := range o.PlatformNamespaces {
				declared[ns] = true
			}
			sc := newScope(resources, o)
			notes = buildVersionReport(resources, sc.looksPlatform, sc.provenPlatform(resources), declared).notes
		case "dra-write":
			notes = draStatusNote(resources, o)
		case "slurm-vulnerable-version":
			notes = slurmVersionNote(resources)
		case "slurm-open-metrics":
			own = slurmMetricsNotes(r.ID, resources)
		case "slurm-tls":
			if why := slurmTLSTooOld(resources); why != "" {
				own = []Skip{{RuleID: r.ID, Reason: SkipPlatform, Detail: why, Explain: true}}
			}
		}
		if s, skipped := o.skip(r); skipped && !s.Partial {
			continue
		}
		for _, n := range notes {
			out = append(out, Skip{RuleID: r.ID, Reason: SkipVersion, Partial: true, Detail: n})
		}
		out = append(out, own...)
	}
	return out
}
