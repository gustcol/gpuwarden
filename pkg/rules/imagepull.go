// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/advisory"
	"github.com/gustcol/gpuwarden/pkg/model"
)

// GPW-091. An image that was pulled with one tenant's secret stays on the
// node. A kubelet that does not check credentials again starts it for any pod
// that names it with imagePullPolicy IfNotPresent or Never. The pull policy of
// the owner changes nothing, because it is the other pod that decides.
//
// AlwaysPullImages makes the API server set Always on every pod:
// https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/#alwayspullimages
// The kubelet checks credentials from 1.35 on by default, and from 1.33 with
// the gate KubeletEnsureSecretPulledImages:
// https://kubernetes.io/docs/concepts/containers/images/#ensureimagepullcredentialverification
// Images that are on a node when the check is first turned on have no pull
// record, count as pre-pulled, and are open to everyone under the default
// policy NeverVerifyPreloadedImages. Only AlwaysVerify checks them.
func init() {
	scanChecks["image-reuse"] = scanCheck{run: checkImageReuse}
	checkNeeds["image-reuse"] = []string{"Pod", "Node"}
	checkPartial["image-reuse"] = append([]string{"Namespace", "ServiceAccount"}, workloadKinds...)
}

// maxImagesNamed bounds the image names in one message.
const maxImagesNamed = 3

// clipped bounds a name from the input.
func clipped(s string) string {
	if len(s) > 100 {
		return strings.ToValidUTF8(s[:100], "") + "..."
	}
	return s
}

// privateImages are, by tenant namespace, the repositories of the images of
// pods that have a pull secret. first is one such workload of each, the one
// with the smallest kind and name, and workloads are the tenant namespaces
// that run anything.
func (c *scanInput) privateImages() (private map[string][]string, firsts map[string]model.Resource, workloads map[string]bool) {
	firsts = map[string]model.Resource{}
	accounts := map[[2]string][]map[string]any{}
	for _, r := range c.all {
		if r.Kind() == "ServiceAccount" {
			accounts[[2]string{r.Namespace(), r.Name()}] = model.Slice(r, "imagePullSecrets")
		}
	}
	private, workloads = map[string][]string{}, map[string]bool{}
	for _, r := range c.all {
		ns := r.Namespace()
		spec, ok := model.PodSpec(r)
		if !ok || !c.sc.workload(ns) {
			continue
		}
		workloads[ns] = true
		account := first(model.Str(spec, "serviceAccountName"), model.Str(spec, "serviceAccount"), "default")
		secrets := model.Slice(spec, "imagePullSecrets")
		// The API server copies the secrets of the service account into a
		// pod. A file has not been through it.
		if len(secrets) == 0 && !(c.sc.fromCluster && r.Kind() == "Pod") {
			secrets = accounts[[2]string{ns, account}]
		}
		if len(secrets) == 0 {
			continue
		}
		// The secret that OpenShift makes for an account only opens its own
		// registry, so it says nothing about an image of another one.
		onlyGenerated := c.sc.platform == PlatformOpenShift && !slices.ContainsFunc(secrets, func(s map[string]any) bool {
			return !generatedPullSecret(account, model.Str(s, "name"))
		})
		var repos []string
		for _, image := range podImages(spec) {
			if repo := imageRepository(image); repo != "" && (!onlyGenerated || internalRegistry(repo)) {
				repos = append(repos, repo)
			}
		}
		if len(repos) == 0 {
			continue
		}
		if f, ok := firsts[ns]; !ok || r.Kind()+"/"+r.Name() < f.Kind()+"/"+f.Name() {
			firsts[ns] = r
		}
		private[ns] = append(private[ns], repos...)
	}
	for ns, repos := range private {
		slices.Sort(repos)
		private[ns] = slices.Compact(repos)
	}
	return private, firsts, workloads
}

// generatedPullSecret reports the name of the pull secret that OpenShift
// makes for a service account: <account>-dockercfg- and five characters, cut
// like every generated name.
func generatedPullSecret(account, name string) bool {
	prefix := account + "-dockercfg-"
	if len(prefix) > 58 {
		prefix = prefix[:58]
	}
	suffix, ok := strings.CutPrefix(name, prefix)
	return ok && len(suffix) == 5 && !strings.ContainsFunc(suffix, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
}

// internalRegistry reports an image of the registry inside OpenShift.
func internalRegistry(repo string) bool {
	host, _, _ := strings.Cut(repo, "/")
	host, _, _ = strings.Cut(host, ":")
	return strings.HasPrefix(host, "image-registry.openshift-image-registry.") ||
		strings.HasPrefix(host, "default-route-openshift-image-registry.") || strings.HasPrefix(host, "docker-registry.default.")
}

// podImages are the images a pod pulls, those of its image volumes too.
func podImages(spec map[string]any) (out []string) {
	for _, ctr := range model.Containers(spec) {
		out = append(out, model.Str(ctr, "image"))
	}
	for _, v := range model.Slice(spec, "volumes") {
		out = append(out, model.Str(v, "image", "reference"))
	}
	return out
}

// imageRepository is an image reference without its tag and digest.
func imageRepository(image string) string {
	image, _, _ = strings.Cut(image, "@")
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		image = image[:i]
	}
	return image
}

// alwaysPull says how many of the API server pods that can be seen run
// AlwaysPullImages.
func (c *scanInput) alwaysPull() (servers, on int) {
	for _, p := range c.sc.ofKindIn(c.all, "Pod", "kube-system") {
		if model.Str(p, "metadata", "labels", "component") != "kube-apiserver" {
			continue
		}
		servers++
		listed := func(flag string) bool {
			return slices.Contains(flagList(p, flag), "AlwaysPullImages")
		}
		if listed("--enable-admission-plugins") && !listed("--disable-admission-plugins") {
			on++
		}
	}
	return servers, on
}

// flagList is every value a container of the pod is started with for a flag
// that takes a list: the API server adds them up.
func flagList(pod model.Resource, flag string) (out []string) {
	for _, ctr := range model.Containers(model.Map(pod, "spec")) {
		for _, v := range flagValue(append(model.Strings(ctr, "command"), model.Strings(ctr, "args")...), flag, "") {
			out = append(out, strings.Split(v, ",")...)
		}
	}
	return out
}

type nodePull int

const (
	pullNotJudged nodePull = iota
	pullChecked
	// pullCheckedByDefault is a kubelet whose settings were not read and whose
	// release checks unless somebody changed that.
	pullCheckedByDefault
	// pullCheckedButList checks all but the images of an allow list.
	pullCheckedButList
	// pullCheckedSince checks the images pulled since the check was turned on.
	pullCheckedSince
	pullNotChecked
)

// judgeNode says whether the kubelet of a node checks credentials, and if not,
// why. config is nil when no file was given for the node.
func judgeNode(node model.Resource, config *model.KubeletPull) (nodePull, string) {
	release := model.Str(node, "status", "nodeInfo", "kubeletVersion")
	major, minor := -1, -1
	if v, ok := advisory.ParseVersion(release); ok && len(v.Parts) >= 2 {
		major, minor = v.Parts[0], v.Parts[1]
	}
	before := func(m int) bool { return major == 1 && minor < m }
	known := major >= 1
	old := "kubelet " + clipped(release)
	switch {
	// No setting of a release before 1.33 checks, whatever a file says.
	case known && before(33):
		return pullNotChecked, old
	case config != nil && config.Bad:
		return pullNotJudged, ""
	case config != nil && config.Policy == "NeverVerify":
		return pullNotChecked, "NeverVerify"
	case config == nil && !known:
		return pullNotJudged, ""
	case config == nil && before(35):
		return pullNotChecked, old
	case config == nil:
		return pullCheckedByDefault, ""
	}
	stage := "AllBeta"
	if before(35) {
		stage = "AllAlpha"
	}
	gate, set := config.Gates["KubeletEnsureSecretPulledImages"]
	if !set {
		gate, set = config.Gates[stage]
	}
	switch {
	case set && !gate:
		return pullNotChecked, "feature gate off"
	case !known:
		return pullNotJudged, ""
	case !set && before(35):
		return pullNotChecked, old + " without the feature gate"
	case config.Policy == "NeverVerifyAllowlistedImages":
		return pullCheckedButList, ""
	case config.Policy == "AlwaysVerify":
		return pullChecked, ""
	}
	return pullCheckedSince, ""
}

func checkImageReuse(c *scanInput) []hit {
	var saved map[string]model.KubeletPull
	if configs := c.sc.kubelet; configs != nil {
		saved = configs.Nodes
		for _, why := range configs.Problems {
			c.sc.wrongType("--kubelet-config: %s", why)
		}
	}
	private, firsts, workloads := c.privateImages()
	// Only a tenant with another one next to it has something to lose.
	var owners []string
	for _, ns := range sortedKeys(workloads) {
		others := slices.ContainsFunc(sortedKeys(workloads), func(o string) bool { return c.sc.tenantOf(o) != c.sc.tenantOf(ns) })
		if len(private[ns]) > 0 && others {
			owners = append(owners, ns)
		}
	}
	if len(owners) == 0 {
		return nil
	}
	nodes := c.sc.ofKind(c.all, "Node")
	servers, on := c.alwaysPull()
	if servers > 0 && on == servers {
		planes := 0
		for _, node := range nodes {
			labels := model.Map(node, "metadata", "labels")
			if labels["node-role.kubernetes.io/control-plane"] != nil || labels["node-role.kubernetes.io/master"] != nil {
				planes++
			}
		}
		if planes > servers {
			c.sc.unknown("AlwaysPullImages is on in the %d API server pods that were read, and there are %d control-plane nodes, so it is not known for all API servers", servers, planes)
		}
		return nil
	}

	if len(nodes) == 0 {
		c.sc.unknown("no Node objects were read, so it is not known whether the kubelets check who may use an image on the node")
		return nil
	}
	var open []string
	unjudged, byDefault, listed, since, fromFile := 0, 0, 0, 0, 0
	used := map[string]bool{}
	for _, node := range nodes {
		var config *model.KubeletPull
		if found, ok := saved[node.Name()]; ok {
			config, used[node.Name()] = &found, true
		}
		verdict, why := judgeNode(node, config)
		// What a config.yaml closes, a flag may open again.
		if config != nil && config.FromFile && verdict != pullNotChecked && verdict != pullNotJudged {
			fromFile++
		}
		// A file that could not be read is a gap, also where the release
		// alone gives the answer.
		switch verdict {
		case pullNotChecked:
			open = append(open, fmt.Sprintf("%s (%s)", printable(clipped(node.Name())), why))
		case pullNotJudged:
			unjudged++
		case pullCheckedByDefault:
			byDefault++
		case pullCheckedButList:
			listed++
		case pullCheckedSince:
			since++
		}
	}
	for _, name := range slices.Sorted(maps.Keys(saved)) {
		if !used[name] {
			c.sc.unknown("--kubelet-config has a file for %s, and no node has that name", printable(clipped(name)))
		}
	}
	if unjudged > 0 {
		c.sc.unknown("%d of %d nodes have no readable kubelet version or configuration, so they were not judged", unjudged, len(nodes))
	}
	if byDefault > 0 {
		c.sc.uncovered("%d of %d nodes run a kubelet that checks image credentials by default, and images that were on a node before the check was turned on are open to everyone; their settings were not read (--kubelet-config)", byDefault, len(nodes))
	}
	if since > 0 {
		c.sc.uncovered("%d of %d nodes check the images pulled since the check was turned on; images that were on a node before are open to everyone (remove them, or set AlwaysVerify)", since, len(nodes))
	}
	if fromFile > 0 {
		c.sc.uncovered("%d of %d nodes look closed in their config.yaml, which does not show kubelet flags or the files of --config-dir (save the answer of configz instead)", fromFile, len(nodes))
	}
	if listed > 0 {
		c.sc.uncovered("%d of %d nodes do not check the images of preloadedImagesVerificationAllowlist, which was not compared with the tenants' images", listed, len(nodes))
	}
	if len(open) == 0 {
		return nil
	}

	control := "AlwaysPullImages is not on"
	switch {
	case servers == 0:
		control = "whether AlwaysPullImages is on could not be seen, because the API server is not a pod the scan read " +
			"(check its --enable-admission-plugins, or the settings of your provider)"
	case on > 0:
		control = fmt.Sprintf("AlwaysPullImages is on in only %d of %d API servers", on, servers)
	}
	count := len(open)
	where := shortList(open)
	var out []hit
	for _, ns := range owners {
		var named []string
		for _, repo := range private[ns][:min(len(private[ns]), maxImagesNamed)] {
			named = append(named, printable(clipped(repo)))
		}
		images := strings.Join(named, ", ")
		if n := len(private[ns]) - len(named); n > 0 {
			images += fmt.Sprintf(" and %d more", n)
		}
		// The finding is about the namespace. The object it is shown on, the
		// Namespace or else a workload, stays out of the fingerprint.
		res := firsts[ns]
		for _, r := range c.all {
			if r.Kind() == "Namespace" && r.Name() == ns {
				res = r
				break
			}
		}
		out = append(out, hit{
			res:      res,
			noObject: true,
			affected: ns,
			key:      "images pulled in " + ns + " open to other tenants: " + strings.Join(private[ns], " "),
			message: fmt.Sprintf("pods here use imagePullSecrets (%s), and on %d of %d nodes the kubelet does not check who may use "+
				"an image that is already there, so another tenant's pod can start it: %s; %s", images, count, len(nodes), where, control),
		})
	}
	return out
}
