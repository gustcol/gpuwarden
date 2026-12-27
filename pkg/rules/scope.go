// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/model"
)

// Options tune one evaluation run.
type Options struct {
	// FromCluster says the resources were read from the API server by the
	// scanner itself. Only then do they prove anything about the platform: a
	// tenant cannot write the status of a ClusterPolicy, but whoever opens a
	// pull request can write it into a file. Leave it false for files and for
	// input you did not collect. Then every namespace is checked unless
	// SystemNamespaces names it, and no object exempts another by saying that
	// the platform put it there.
	FromCluster bool
	// Platform is kubernetes, openshift, or "" when it is not known (a --dir
	// scan without --platform). It decides which rules apply and which
	// namespace names are reserved: openshift and openshift-* are system
	// namespaces only on OpenShift, because on plain Kubernetes anyone can
	// create them. The same value drives both, so they cannot disagree. For
	// files it must come from the user, never from the files.
	Platform string
	// IncludeSystem also evaluates objects in system namespaces
	// (kube-system, openshift-*, the GPU operator namespaces, ...).
	IncludeSystem bool
	// SystemNamespaces are names or path.Match globs the user declared to be
	// system namespaces (--system-namespaces). They are skipped like
	// kube-system in a live scan, and their service accounts are not tenants.
	SystemNamespaces []string
	// NotCollected holds the kinds the collector could not read. Rules that
	// need one of them are skipped, because "I could not look" must not turn
	// into "there is no NetworkPolicy".
	NotCollected map[string]bool
	// PartlyRead holds the kinds of which only some objects could be read.
	// The rules that use one run on what there is and are partial.
	PartlyRead map[string]bool
	// Unread says that some input was not read and could hold any kind, such as
	// a file that does not parse. It only decides Finding.Unconfirmed.
	Unread bool
	// Details optionally says why a kind is in NotCollected; it only adds
	// text to the skip detail.
	Details map[string]string
	// Namespaces are the namespaces the user named with --namespace. They are
	// evaluated even if they would otherwise count as system namespaces, and
	// Run keeps only the findings that reach one of them.
	Namespaces []string
	// PlatformNamespaces are namespaces the operator declared (--platform-namespaces)
	// to be platform components: a policy engine, cert-manager. The rules that
	// compare or judge tenants do not count them (see scope.workload), and the
	// GPU sharing and Multus configs in them are read as the platform's. They
	// are still scanned like any other namespace. The list comes from the
	// scanner's own input, which tenants cannot write.
	PlatformNamespaces []string
	// ServerVersion is the API server gitVersion, such as v1.36.0, from a live
	// scan. It says what a grant on ResourceClaim status is worth (GPW-054).
	// Leave it empty when it was not read from the cluster.
	ServerVersion string
	// PlatformSubjects are users and groups the operator declared
	// (--platform-subjects) to belong to the platform, as "User:name" or
	// "Group:name", see ValidPlatformSubject. Only the tenant label check reads
	// them: their grants don't count as a tenant's way to write the label.
	PlatformSubjects []string
	// SlurmNamespaces are namespaces the operator declared (--slurm-namespaces)
	// to hold a Slurm cluster and no Kubernetes tenant. A webhook served from
	// one is not a tenant's (GPW-034), policy webhooks need not cover it
	// (GPW-039), Slurm shares it out instead of a ResourceQuota (GPW-011, 045),
	// and a privileged container in it is reported by GPW-004 without GPW-012
	// and 013. Every other rule judges it like a tenant namespace. A namespace
	// that holds no Slurm cluster of SlurmClusters is not exempted at all.
	SlurmNamespaces []string
	// SlurmClusters are the Slurm clusters found in the input, see
	// collect.SlurmClusters and WithSlurmClusters.
	SlurmClusters []model.SlurmCluster
	// TenantNamespaces, when not empty, limits who counts as a tenant to the
	// namespaces that match one of these names or path.Match globs.
	TenantNamespaces []string
	// TenantLabel is a namespace label key whose value names the tenant of the
	// namespace, and TenantMap names it by namespace. Both come from the
	// operator. The rules that compare tenants then count tenants, not
	// namespaces, see tenants.go.
	TenantLabel string
	TenantMap   map[string]string
	// GPUDrivers are the DRA driver names from the scan config. They count as
	// GPU drivers next to the built-in NVIDIA one.
	GPUDrivers []string
	// ConfidentialNamespaces are the namespaces (names or path.Match globs)
	// the operator says run confidential workloads. They are one way to claim
	// confidential computing, and the rules for it fire only under a claim.
	ConfidentialNamespaces []string
	// KubeletConfigs are the saved kubelet configurations of
	// --kubelet-config, nil when none were given. GPW-091 reads them.
	KubeletConfigs *model.KubeletConfigs
	// ConfidentialHandlers are RuntimeClass handlers that count as
	// confidential next to the built-in ones.
	ConfidentialHandlers []string
	// OrdinaryHandlers are RuntimeClass handlers the scan config declares not
	// confidential, so they do not leave a claim in doubt.
	OrdinaryHandlers []string
	// MaxFindings and MaxMessageBytes bound what Run may hold in memory: the
	// number of findings and the size of their messages. Zero means no limit.
	MaxFindings     int
	MaxMessageBytes int
}

func (o Options) tooMany(findings, messageBytes int) bool {
	return o.MaxFindings > 0 && findings > o.MaxFindings || o.MaxMessageBytes > 0 && messageBytes > o.MaxMessageBytes
}

func (o Options) openshift() bool { return o.Platform == PlatformOpenShift }

// checkNeeds lists the kinds a check cannot work without. Most checks only
// look at the object they are given and need nothing else. The RBAC checks
// resolve who may use what through bindings and roles, so a kind they cannot
// see would turn into "nobody can".
var checkNeeds = map[string][]string{
	"ns-no-networkpolicy":  {"Namespace", "NetworkPolicy", kindCiliumPolicy, kindCiliumClusterPol},
	"netpol-ingress":       {"Namespace", "NetworkPolicy", kindCiliumPolicy, kindCiliumClusterPol},
	"netpol-egress":        {"Namespace", "NetworkPolicy", kindCiliumPolicy, kindCiliumClusterPol},
	"gpu-no-quota":         {"Namespace", "ResourceQuota", "Pod"},
	"ns-no-quota":          {"Namespace", "ResourceQuota"},
	"broad-admin-binding":  {"RoleBinding", "ClusterRoleBinding"},
	"tenant-cluster-grant": {"ClusterRoleBinding", "ClusterRole", "RoleBinding", "Role"},
	"scc-dangerous":        sccGrantKinds,
	"scc-runasany":         sccGrantKinds,
	"scc-grant-tenant":     sccGrantKinds,
	"scc-broad-groups":     {"SecurityContextConstraints"},
	"scc-restricted-loose": {"SecurityContextConstraints"},

	"webhook-val-fail-open":  {"ValidatingWebhookConfiguration"},
	"webhook-mut-fail-open":  {"MutatingWebhookConfiguration"},
	"webhook-object-sel":     {"ValidatingWebhookConfiguration"},
	"webhook-mut-object-sel": {"MutatingWebhookConfiguration"},
	"webhook-ns-sel":         {"ValidatingWebhookConfiguration"},
	"webhook-ns-coverage":    {"ValidatingWebhookConfiguration", "Namespace"},
	"gpu-time-slicing":       gpuSharingKinds,
	"gpu-mps":                gpuSharingKinds,
	"gpu-share-not-renamed":  gpuSharingKinds,
	"gpu-node-shared":        {"Node", "Pod"},
	"gpu-toolkit-envvar":     {"ClusterPolicy"},
	"gpu-nvidia-runtime":     {"RuntimeClass"},
	"gpu-queue-bypass":       {"ResourceQuota"},
	"gpu-node-replicas":      {"Node", "Pod"},
	"gpu-node-mig-state":     {"Node", "Pod"},
	"dra-no-quota":           {"Namespace", "ResourceQuota", "Pod"},
	"ray-no-auth":            {kindRayCluster, "Pod"},
	"dra-write":              {"ClusterRoleBinding", "ClusterRole", "RoleBinding", "Role"},
	"batch-for-all":          {"ClusterRoleBinding", "ClusterRole"},
	"secnet-shared-segment":  {kindNetDef, "Pod"},
	"secnet-vf":              {kindNetDef, "Pod"},
	"secnet-no-policy":       {kindNetDef, kindMultiNetPolicy, "Pod"},
	"gpu-share-tenants":      {"Pod"},
	"inference-open-server":  {"NetworkPolicy", kindCiliumPolicy, kindCiliumClusterPol},
	"inference-shared-cache": {"NetworkPolicy"},
	"gpu-metrics-open":       {"NetworkPolicy", kindCiliumPolicy, kindCiliumClusterPol},
}

// gpuSharingKinds are what the sharing rules read: the ClusterPolicy or
// device plugin DaemonSet that points at a config, and the ConfigMap itself.
var gpuSharingKinds = []string{"ClusterPolicy", "ConfigMap", "DaemonSet", "Pod"}

// sharingChecks are the checks that read a device plugin config through its
// anchor and may need the standalone plugin DaemonSet of a platform namespace.
var sharingChecks = map[string]bool{"gpu-time-slicing": true, "gpu-mps": true, "gpu-share-not-renamed": true}

// NeedsClusterView reports whether the catalogue has a rule that judges
// pods, DaemonSets and nodes across namespaces (the GPU sharing and node
// rules), so a --namespace scan has to read them cluster-wide.
func NeedsClusterView(rs []Rule) bool {
	for _, r := range rs {
		if sharingChecks[r.Check] || r.Check == "gpu-node-shared" || r.Check == "gpu-node-replicas" ||
			r.Check == "gpu-node-mig-state" || r.Check == "dra-no-quota" || r.Check == "gpu-vulnerable-version" ||
			secnetChecks[r.Check] ||
			r.Check == "gpu-share-tenants" || r.Check == checkTwoSchedulers {
			return true
		}
	}
	return false
}

// checkPartial lists the kinds a check can do without: it still runs, on what
// it has, but the scan is incomplete and says so (reason not-collected, exit 3).
var checkPartial = map[string][]string{
	"automount-token": {"ServiceAccount"},
	// One check covers both kinds of webhook configuration. It runs on the
	// kind it has, and the scan says it is incomplete.
	"webhook-tenant-svc": {"ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"},
	"webhook-ip-url":     {"ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"},
	// A queueing API that is not installed is not collected and not an
	// error. One that is installed but refused leaves the scan incomplete.
	"gpu-queue-bypass": {"ClusterQueue", "LocalQueue", "Queue"},
	// Claims are checked on their own; the namespace label needs Namespaces.
	"dra-admin-access": {"Namespace"},
	// Without nodes it still judges the pods that request a MIG device.
	"mig-capability": {"Node"},
	// Without nodes it cannot tell that HAMi serves a request that names no
	// memory or core share.
	"vgpu-limits-off": {"Node"},
	// The Namespace object says that a file holds the namespace's policies,
	// and admin policies turn a finding into a note.
	"inference-open-server": {"Namespace", "AdminNetworkPolicy", "BaselineAdminNetworkPolicy", "ClusterNetworkPolicy"},
	// Its labels say which namespaces a policy admits.
	"inference-shared-cache": {"Namespace", "AdminNetworkPolicy", "BaselineAdminNetworkPolicy", "ClusterNetworkPolicy"},
	// Services publish an exporter beyond its pod, and the exporter's config
	// file is in a ConfigMap.
	"gpu-metrics-open": {"Namespace", "AdminNetworkPolicy", "BaselineAdminNetworkPolicy", "ClusterNetworkPolicy", "Service", "ConfigMap"},
}

var sccGrantKinds = []string{"SecurityContextConstraints", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"}

// Why a rule did not run.
const (
	SkipPlatform     = "platform"      // the rule is for another platform: informational
	SkipNotCollected = "not-collected" // an input could not be read: the scan is incomplete
	// SkipNotJudged marks what an encryption, secondary network, volume or
	// inference rule could not judge, or that it is not known whether
	// confidential computing is claimed. It does not make the scan incomplete.
	// A value of the wrong type in a file is SkipSetting instead, which does.
	// The confidential rules also report their gaps under a claim that way.
	SkipNotJudged = "not-judged"
)

// Skip says that a rule did not run, and why.
type Skip struct {
	RuleID string
	Reason string // SkipPlatform or SkipNotCollected
	Detail string
	// Partial means the rule still ran, on the input it had.
	Partial bool
	// Explain asks the text output to print Detail for a platform skip.
	Explain bool
}

// skip reports whether the rule does not run with these options.
func (o Options) skip(r Rule) (Skip, bool) {
	if !r.AppliesTo(o.Platform) {
		return Skip{RuleID: r.ID, Reason: SkipPlatform,
			Detail: "applies to " + strings.Join(r.Platforms, ", ") + " only, scan is " + o.Platform}, true
	}
	var missing []string
	for _, kind := range checkNeeds[r.Check] {
		if o.NotCollected[kind] {
			if d := o.Details[kind]; d != "" {
				kind += " (" + d + ")"
			}
			missing = append(missing, kind)
		}
	}
	if len(missing) > 0 {
		detail := "could not read " + strings.Join(missing, ", ")
		// A scanner role made before these rules cannot list these kinds.
		if o.FromCluster && (o.NotCollected[kindPersistentVolume] && r.Check == "shared-volume-dir" ||
			o.NotCollected[kindCSIDriver] && r.Check == "inline-fs-driver") {
			detail += "; if the scanner role is from an earlier release, apply the current deploy/scanner-rbac.yaml again"
		}
		return Skip{RuleID: r.ID, Reason: SkipNotCollected, Detail: detail}, true
	}
	for _, kind := range checkPartial[r.Check] {
		if o.NotCollected[kind] {
			if d := o.Details[kind]; d != "" {
				kind += " (" + d + ")"
			}
			missing = append(missing, kind)
		}
	}
	var partly []string
	for _, kind := range slices.Concat(checkNeeds[r.Check], checkPartial[r.Check]) {
		if o.PartlyRead[kind] {
			if d := o.Details[kind]; d != "" {
				kind += " (" + d + ")"
			}
			partly = append(partly, kind)
		}
	}
	var detail []string
	if len(missing) > 0 {
		detail = append(detail, "could not read "+strings.Join(missing, ", ")+"; the rule ran without them")
	}
	if len(partly) > 0 {
		detail = append(detail, "read only part of "+strings.Join(partly, ", "))
	}
	// A scanner role made before this rule cannot list Services.
	if r.Check == "gpu-metrics-open" && o.FromCluster && o.NotCollected["Service"] {
		detail = append(detail, "if the scanner role is from an earlier release, apply the current deploy/scanner-rbac.yaml again")
	}
	if len(detail) > 0 {
		return Skip{RuleID: r.ID, Reason: SkipNotCollected, Partial: true, Detail: strings.Join(detail, "; ")}, true
	}
	return Skip{}, false
}

// Skips lists every rule that does not run, in catalogue order.
func Skips(rs []Rule, o Options) []Skip {
	var out []Skip
	for _, r := range rs {
		if s, ok := o.skip(r); ok {
			out = append(out, s)
		}
	}
	return out
}

// Incomplete reports whether any skip means an input was not read, or a
// setting a rule needs could not be judged. Platform
// skips do not count: a rule that does not apply is not a gap.
func Incomplete(skips []Skip) bool {
	for _, s := range skips {
		if s.Reason == SkipNotCollected || s.Reason == SkipSetting {
			return true
		}
	}
	return false
}

// scope is what checks get besides the object: who counts as a tenant, the
// platform, and the owner index.
type scope struct {
	kubelet *model.KubeletConfigs
	// openRule says that GPW-066 is among the rules of the scan.
	openRule bool
	platform string
	owners   *ownerIndex
	// fromCluster mirrors Options.FromCluster.
	fromCluster bool
	// looksPlatform is system plus what the input claims about itself. In a
	// file scan that proves nothing, so use it only where it can add a finding
	// or raise a severity, never to exempt anything.
	looksPlatform func(ns string) bool
	// notCollected mirrors Options.NotCollected.
	notCollected map[string]bool
	// noted holds, during one check call, the tenant namespaces a message is
	// about. See affects.
	noted map[string][]string
	// sevs holds, during one check call, severities that replace the rule's
	// own for single messages. See severity.
	sevs map[string]string
	// local marks, during one check call, messages about one tenant's own
	// object under a rule whose findings are otherwise cluster wide.
	local map[string]bool
	// fractions caches the tenants that ask for GPU shares, per product.
	fractions map[string][]string
	// system tells platform namespaces apart. It ignores --include-system
	// and --namespace: those choose what to report on, not who is a tenant.
	system func(ns string) bool
	// declared holds Options.PlatformNamespaces, declaredSubjects
	// Options.PlatformSubjects.
	declared         map[string]bool
	declaredSubjects map[string]bool
	// slurm holds Options.SlurmNamespaces, clusters Options.SlurmClusters.
	slurm    map[string]bool
	clusters []model.SlurmCluster
	// tenantPatterns holds Options.TenantNamespaces. Empty means every
	// non-system namespace is a tenant.
	tenantPatterns []string
	// grouped holds the tenant of each namespace that was grouped.
	grouped map[string]string
	// gpuNames caches the resource names the sharing configs advertise.
	gpuNames map[string]bool
	// claimedBy caches the namespaces of the claims that name each volume.
	claimedBy map[string][]string
	// trusted caches trustedResources, and unjudged holds what the running
	// check could not judge, see GPURequestNotes.
	trusted map[string]bool
	// namedPlatform tells the platform namespaces that need no look at the
	// objects, and configMapsKnown that a ConfigMap not in the input does not
	// exist.
	namedPlatform   func(string) bool
	configMapsKnown bool
	unjudged        []string
	// nodeOffers and offered cache what the nodes have allocatable, see
	// scope.allocatable.
	nodeOffers map[string]map[string]any
	offered    map[string]bool
	// dra caches the DRA index of the scan.
	dra *model.DRAIndex
	// gpuDrivers holds Options.GPUDrivers.
	gpuDrivers []string
	// confidentialPatterns, confidentialHandlers and includeSystem hold the
	// options of the same names.
	confidentialPatterns []string
	confidentialHandlers []string
	includeSystem        bool
	// namespaces holds Options.Namespaces.
	namespaces []string
	// draStatus is what Options.ServerVersion says about claim status.
	draStatus draStatusModel
	// draGateSeen caches draGateFlag.
	draGateSeen *[2]bool
	// ordinaryHandlers holds Options.OrdinaryHandlers.
	ordinaryHandlers []string
	// unchecked says that a namespace is not checked, see systemFilter.
	unchecked func(ns string) bool
	// handlers caches the handlers of each RuntimeClass name.
	handlers map[string][]string
	// claim caches what the input claims about confidential computing.
	claim *claim
	// notes holds what the running scan check could not judge or cover.
	notes []note
	// versions holds what GPW-056 reports, see buildVersionReport.
	versions *versionReport
	// fab caches what GPW-201 needs about the tenant ports.
	fab *fabricPorts
	// secnet caches the secondary network index of the scan.
	secnet *secnetIndex
	// idx caches the by-kind and by-namespace index of the scan.
	idx *resIndex
	// keys and gone hold, during one check call, what key and absent noted.
	keys map[string]string
	gone map[string][]string
	// ctx ends the scan, see stopped. May be nil.
	ctx context.Context
	// configs caches the device plugin configs in force, see sharingConfigsOf,
	// and nodeConfigs the config keys the node labels name.
	configs     map[pluginConfig][]sharingEntry
	nodeConfigs map[string]bool
	// gpuTenants and nsLabels cache gpuTenantNamespaces and
	// tenantNamespaceLabels.
	gpuTenants []string
	nsLabels   map[string]map[string]string
	// sccGrants caches sccsGrantedBy for every binding, and nonRoot the answer
	// of templateRunsNonRoot by namespace and ServiceAccount.
	sccGrants []sccGrant
	nonRoot   map[[2]string]bool
	// open is what GPW-066 reads once for all pods.
	open *openCache
	// metrics is what GPW-067 reads once for all pods.
	metrics *metricsCache
}

// newScope builds the part of a scope that every user of it needs.
func newScope(resources []model.Resource, o Options) *scope {
	system := platformSystem(resources, o)
	looks := system
	if !o.FromCluster {
		claimed := o
		claimed.FromCluster = true
		if claimed.Platform == "" {
			claimed.Platform = DetectPlatform(resources)
		}
		looks = platformSystem(resources, claimed)
	}
	sc := &scope{kubelet: o.KubeletConfigs, system: system, looksPlatform: looks, unchecked: systemFilter(resources, o), platform: o.Platform,
		fromCluster: o.FromCluster, notCollected: o.NotCollected, tenantPatterns: o.TenantNamespaces, gpuDrivers: o.GPUDrivers,
		confidentialPatterns: o.ConfidentialNamespaces, confidentialHandlers: o.ConfidentialHandlers,
		ordinaryHandlers: o.OrdinaryHandlers, includeSystem: o.IncludeSystem, namespaces: o.Namespaces, declared: map[string]bool{},
		draStatus: draModel(o.ServerVersion)}
	for _, ns := range o.PlatformNamespaces {
		sc.declared[ns] = true
	}
	sc.declaredSubjects = map[string]bool{}
	for _, s := range o.PlatformSubjects {
		sc.declaredSubjects[s] = true
	}
	sc.clusters, sc.slurm = o.SlurmClusters, map[string]bool{}
	for _, ns := range o.SlurmNamespaces {
		sc.slurm[ns] = o.holdsSlurm(ns)
	}
	sc.namedPlatform = platformSystem(nil, o)
	sc.configMapsKnown = o.FromCluster && !o.NotCollected["ConfigMap"] && !o.PartlyRead["ConfigMap"]
	return sc
}

// finished reports whether a pod has ended and holds nothing any more. In a
// file the status says nothing: the API server ignores it when the file is
// applied, and the pod runs.
func (s *scope) finished(pod model.Resource) bool {
	phase := model.Str(pod, "status", "phase")
	return s.fromCluster && (phase == "Succeeded" || phase == "Failed")
}

// stopped reports whether the scan was canceled. A check with a loop inside a
// loop asks, and may then return anything: its answer is thrown away.
func (s *scope) stopped() bool { return s.ctx != nil && s.ctx.Err() != nil }

// draIndex returns the DRA index (device classes, claims, templates, slices).
func (s *scope) draIndex(all []model.Resource) *model.DRAIndex {
	if s.dra == nil {
		s.dra = model.NewDRAIndexDrivers(all, s.gpuDrivers)
	}
	return s.dra
}

// affects ties a message to the tenant namespaces it is about and returns the
// message unchanged, so a check can write `out = append(out, sc.affects(msg, ns))`.
// An empty namespace is kept: it marks a finding tied to no single tenant, for
// a grant that reaches everyone. The result is sorted and without repeats.
func (s *scope) affects(msg string, namespaces ...string) string {
	set := map[string]bool{}
	for _, ns := range s.noted[msg] {
		set[ns] = true
	}
	for _, ns := range namespaces {
		set[ns] = true
	}
	if len(set) == 0 {
		return msg
	}
	if s.noted == nil {
		s.noted = map[string][]string{}
	}
	list := make([]string, 0, len(set))
	for ns := range set {
		list = append(list, ns)
	}
	sort.Strings(list)
	s.noted[msg] = list
	return msg
}

// severity gives one message a severity other than the rule's, for a rule
// whose messages fall into classes (GPW-005, GPW-042). It returns the message
// unchanged, like affects.
func (s *scope) severity(msg, sev string) string {
	if s.sevs == nil {
		s.sevs = map[string]string{}
	}
	s.sevs[msg] = sev
	return msg
}

// key names the problem behind a message whose text also holds things that
// change by themselves: counts, lists of tenants, dates. It has to keep
// everything that tells two problems on one object apart. It returns the
// message unchanged, like affects.
func (s *scope) key(msg, key string) string {
	if s.keys == nil {
		s.keys = map[string]string{}
	}
	s.keys[msg] = key
	return msg
}

// absent marks a message that says something is missing, with the kinds that
// could hold it. It returns the message unchanged, like affects.
func (s *scope) absent(msg string, kinds ...string) string {
	if s.gone == nil {
		s.gone = map[string][]string{}
	}
	s.gone[msg] = kinds
	return msg
}

// workload reports whether ns is a tenant that counts for the rules that
// compare or judge tenants: a tenant namespace that the
// operator did not declare a platform namespace.
func (s *scope) workload(ns string) bool { return s.tenant(ns) && !s.declared[ns] }

// tenant reports whether ns holds tenant workloads.
func (s *scope) tenant(ns string) bool {
	if ns == "" || s.system(ns) {
		return false
	}
	if len(s.tenantPatterns) == 0 {
		return true
	}
	for _, p := range s.tenantPatterns {
		if ok, _ := path.Match(p, ns); ok {
			return true
		}
	}
	return false
}

// holdsGPUOperator finds the namespaces that really hold the GPU operator.
// Two things prove it, in a live scan only (see Options.FromCluster):
//
//   - the namespace a collected ClusterPolicy reports in status.namespace.
//     A ClusterPolicy is cluster scoped and the operator writes its status, so
//     tenants cannot forge it;
//   - a DaemonSet or Deployment labelled part-of=gpu-operator, or the NVIDIA
//     device plugin, in one of the two fixed operator namespaces (gpu-operator,
//     nvidia-gpu-operator). This cannot be checked against the API: anyone who
//     can create a labelled DaemonSet in a namespace of that name can get it
//     skipped. That is why the skipped namespaces are always listed by name.
//
// An ownerReference to a ClusterPolicy is deliberately not proof. Tenants
// write the ownerReferences of their own objects, so a forged one would let
// them hide a namespace from the scan. A namespace the operator declares with
// --platform-namespaces (or in a config or profile) is handled by the callers.
func holdsGPUOperator(resources []model.Resource) map[string]bool {
	out := map[string]bool{}
	for _, r := range resources {
		if r.Kind() == "ClusterPolicy" {
			if ns := model.Str(r, "status", "namespace"); ns != "" {
				out[ns] = true
			}
		}
	}
	for _, r := range resources {
		ns := r.Namespace()
		if !model.IsGPUOperatorNamespace(ns) {
			continue
		}
		if k := r.Kind(); k != "DaemonSet" && k != "Deployment" {
			continue
		}
		if model.Str(r, "metadata", "labels", "app.kubernetes.io/part-of") == "gpu-operator" ||
			strings.HasPrefix(r.Name(), "nvidia-device-plugin") {
			out[ns] = true
		}
	}
	return out
}

// holdsFlannel finds a kube-flannel namespace that really runs the CNI: a
// DaemonSet named kube-flannel*, or labelled app=flannel or k8s-app=flannel.
// Without one the namespace is an ordinary namespace, so a tenant cannot hide
// workloads from the scan by choosing that name. As with the GPU operator, a
// forged DaemonSet gets the namespace skipped, which is why skipped namespaces
// are always listed by name.
func holdsFlannel(resources []model.Resource) map[string]bool {
	out := map[string]bool{}
	for _, r := range resources {
		ns := r.Namespace()
		if !model.IsFlannelNamespace(ns) || r.Kind() != "DaemonSet" {
			continue
		}
		labels := model.Map(r, "metadata", "labels")
		if strings.HasPrefix(r.Name(), "kube-flannel") || labels["app"] == "flannel" || labels["k8s-app"] == "flannel" {
			out[ns] = true
		}
	}
	return out
}

// declaredSystem reports whether the user named ns in SystemNamespaces.
func (o Options) declaredSystem(ns string) bool {
	for _, p := range o.SystemNamespaces {
		if ok, _ := path.Match(p, ns); ok {
			return ns != ""
		}
	}
	return false
}

// platformSystem returns the test for "this namespace belongs to the
// platform", for the platform and resources of this scan. The kube-* names
// count everywhere, because every cluster has them. What the resources say
// counts only when they come from a cluster.
func platformSystem(resources []model.Resource, o Options) func(ns string) bool {
	var gpu, flannel map[string]bool
	if o.FromCluster {
		gpu, flannel = holdsGPUOperator(resources), holdsFlannel(resources)
	}
	return func(ns string) bool {
		switch {
		case ns == "":
			return false
		case o.declaredSystem(ns):
			return true
		case model.IsSystemNamespace(ns):
			return true
		case o.openshift() && model.IsOpenShiftNamespace(ns):
			return true
		}
		return gpu[ns] || flannel[ns]
	}
}

// systemFilter returns the test for "this namespace is not checked". In a live
// scan that is every platform namespace. In a file scan it is only what the
// user declared: a file that puts a privileged pod into kube-system is a
// change someone is about to make, not something the platform already runs. A
// namespace the user named with --namespace is never skipped.
func systemFilter(resources []model.Resource, o Options) func(ns string) bool {
	system := o.declaredSystem
	if o.FromCluster {
		system = platformSystem(resources, o)
	}
	return func(ns string) bool { return !slices.Contains(o.Namespaces, ns) && system(ns) }
}

// systemNamespaceOf returns the namespace a resource counts under for the
// system filter: its own name for Namespace and Project objects.
func systemNamespaceOf(res model.Resource) string {
	if k := res.Kind(); k == "Namespace" || k == "Project" {
		return res.Name()
	}
	return res.Namespace()
}

// SkippedSystem returns how many resources the system namespace filter leaves
// out and the sorted names of those namespaces, so the caller can say so.
func SkippedSystem(resources []model.Resource, o Options) (n int, namespaces []string) {
	if o.IncludeSystem {
		return 0, nil
	}
	isSystem := systemFilter(resources, o)
	seen := map[string]bool{}
	for _, r := range resources {
		if ns := systemNamespaceOf(r); isSystem(ns) {
			n++
			seen[ns] = true
		}
	}
	for ns := range seen {
		namespaces = append(namespaces, ns)
	}
	sort.Strings(namespaces)
	return n, namespaces
}

// inScope drops the resources the rules should not look at. Pods and
// workloads are always evaluated: nothing is skipped because of who claims to
// own them.
func inScope(resources []model.Resource, o Options) []model.Resource {
	isSystem := systemFilter(resources, o)
	out := make([]model.Resource, 0, len(resources))
	for _, r := range resources {
		if !o.IncludeSystem && isSystem(systemNamespaceOf(r)) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// mergeOwned folds a finding on an owned object (a Pod, a ReplicaSet, a Job)
// into the identical finding on its owner, so one misconfigured Deployment is
// not reported once per replica.
//
// Only the finding is merged, never the object: every pod is still evaluated
// on its own spec. A finding is dropped only when an ancestor, reached through
// controller ownerReferences that match a collected object by uid, kind, name and
// namespace, carries the same rule, severity, key, affected namespace and
// message. A link that cannot be
// verified ends the chain there: nothing above it counts. That is normal for a
// workload that an operator owns through a custom resource the scan does not
// read, and its pods still merge into it. Anyone who can create pods can write
// any ownerReference, so the worst a forged one can do is merge a finding into
// an ancestor that reports the very same thing.
//
// The rule: an object merges only when it runs the same as the owner's template
// and the owner reports the same finding, equally confirmed. A pod may also
// differ in where it runs and in how much cpu and memory it has; the owner's
// finding then names it. A pod with any other difference, an added sidecar
// included, keeps all its findings, since nobody can list all that such a part
// gets from the pod (see compare). Only an object whose pod spec was read and
// compared can merge: a RayCluster, a binding or a network definition that
// names a controller keeps its findings, since nothing shows that it is a copy.
// Pods with ephemeral containers are never merged.
func mergeOwned(findings []Finding, subjects []model.Resource, ix *ownerIndex, o Options) []Finding {
	ix.openshift = o.Platform == PlatformOpenShift
	confirmed := func(i int) bool { return !o.unconfirmed(findings[i].Absent) }
	// The whole of what a finding says, so that no two that differ are taken
	// for one.
	key := func(i int) string {
		f := findings[i]
		return fmt.Sprintf("%q", []string{f.RuleID, f.Severity, f.Key, f.AffectedNamespace, f.Message})
	}
	for i := range findings {
		id := identity(subjects[i])
		if ix.reported[id] == nil {
			ix.reported[id] = map[string]int{}
		}
		if j, seen := ix.reported[id][key(i)]; !seen || !confirmed(j) && confirmed(i) {
			ix.reported[id][key(i)] = i
		}
	}

	// into is the finding that takes in finding i, or -1 when i stays. Only a
	// finding that stays takes another in, and it is compared with that one
	// directly, so nothing is lost on the way up a chain.
	into := map[int]int{}
	differs := map[int]map[string][]string{} // by finding: pod name to fields
	var target func(i int) int
	target = func(i int) int {
		if j, known := into[i]; known {
			return j
		}
		into[i] = -1
		res := subjects[i]
		if len(model.Slice(model.Map(res, "spec"), "ephemeralContainers")) != 0 {
			return -1
		}
		best := -1
		var fields []string
		exact := false
		for _, owner := range ix.ancestors(res) {
			j, reports := ix.reported[identity(owner)][key(i)]
			if !reports || confirmed(i) && !confirmed(j) || target(j) >= 0 {
				continue
			}
			d := ix.compare(owner, res)
			if d.code {
				continue
			}
			// The highest owner that runs the same, else the highest of all.
			if same := len(d.fields) == 0; same || !exact {
				best, fields, exact = j, d.fields, same
			}
		}
		into[i] = best
		if best >= 0 && len(fields) > 0 {
			if differs[best] == nil {
				differs[best] = map[string][]string{}
			}
			differs[best][res.Name()] = fields
		}
		return best
	}
	for i := range findings {
		target(i)
	}
	out := findings[:0:0]
	for i, f := range findings {
		if into[i] >= 0 {
			continue
		}
		if pods := differs[i]; pods != nil {
			f.Differing = differing(pods)
		}
		out = append(out, f)
	}
	return out
}

// The most pods a finding names, and the most fields it gives for one.
const maxDifferingPods, maxDifferingFields = 5, 8

// differing names the pods whose resources differ first, then the others, so
// that many pods placed elsewhere cannot push those out.
func differing(pods map[string][]string) *Differing {
	rank := func(name string) int {
		if strings.HasSuffix(pods[name][0], "resources") || pods[name][0] == "spec.overhead" {
			return 0
		}
		return 1
	}
	names := slices.SortedFunc(maps.Keys(pods), func(a, b string) int {
		return cmp.Or(rank(a)-rank(b), strings.Compare(a, b))
	})
	out := &Differing{Count: len(pods)}
	for _, name := range names[:min(len(names), maxDifferingPods)] {
		p := DifferingPod{Name: correlate.SafeText(name)}
		for _, field := range pods[name][:min(len(pods[name]), maxDifferingFields)] {
			p.Fields = append(p.Fields, correlate.SafeText(field))
		}
		p.Omitted = len(pods[name]) - len(p.Fields)
		out.Pods = append(out.Pods, p)
	}
	return out
}

// newOwnerIndex indexes the resources by uid for the owner chain walks.
func newOwnerIndex(all []model.Resource) *ownerIndex {
	ix := &ownerIndex{
		byUID:     map[string]model.Resource{},
		dup:       map[string]bool{},
		reported:  map[string]map[string]int{},
		covers:    map[[2]uintptr]difference{},
		templates: map[uintptr]map[string]any{},
		accounts:  map[string]bool{},
		ranges:    map[string]sccRanges{},
	}
	for _, r := range all {
		switch r.Kind() {
		case "ServiceAccount":
			at := r.Namespace() + "/" + r.Name()
			mounts, read := ix.accounts[at]
			ix.accounts[at] = (!read || mounts) && r["automountServiceAccountToken"] != false
		case "Namespace", "Project":
			// Two copies that disagree say nothing.
			got := namespaceRanges(r)
			if had, read := ix.ranges[r.Name()]; read && had != got {
				got = sccRanges{}
			}
			ix.ranges[r.Name()] = got
		}
		uid := model.Str(r, "metadata", "uid")
		if uid == "" {
			continue
		}
		if _, seen := ix.byUID[uid]; seen {
			ix.dup[uid] = true // --dir input is arbitrary; live uids are unique
		}
		ix.byUID[uid] = r
	}
	return ix
}

// ownerIndex is what the owner chain walk looks things up in.
type ownerIndex struct {
	byUID map[string]model.Resource
	// dup holds uids that more than one object claims. A chain that touches
	// one cannot be told apart from a forged one, so it is unverifiable.
	dup map[string]bool
	// reported holds "rule|message" per exact object, keyed by identity and
	// not by the bare uid. The value is the finding, a confirmed one if any.
	reported map[string]map[string]int
	// covers remembers compare per owner and object, which has many findings,
	// and templates what each owner's template runs.
	covers    map[[2]uintptr]difference
	templates map[uintptr]map[string]any
	// accounts says for each ServiceAccount that was read whether it mounts a
	// token where the pod says nothing, and ranges what each namespace got.
	accounts  map[string]bool
	ranges    map[string]sccRanges
	openshift bool
}

// identity names one exact object, so two objects that share a uid still get
// separate entries.
func identity(r model.Resource) string {
	return r.Namespace() + "/" + r.Kind() + "/" + r.Name() + "/" + model.Str(r, "metadata", "uid")
}

// ancestors follows the verified controller chain up from res and returns the
// objects on it, the nearest first, without res. The chain ends at an object
// with no controller owner, or at the first link that cannot be verified: more
// than one controller reference, or an owner that was not collected, shares its
// uid or does not match on uid, kind, name and namespace.
//
// Merging needs the chain to end. A loop (A owns B owns A, or an object that
// owns itself) is forged by definition, and merging along one could drop every
// finding in it, so a loop or a chain too long to follow to its end has no
// ancestors.
func (ix *ownerIndex) ancestors(res model.Resource) []model.Resource {
	onChain := map[string]bool{}
	if uid := model.Str(res, "metadata", "uid"); uid != "" {
		if ix.dup[uid] {
			return nil
		}
		onChain[uid] = true
	}
	var found []model.Resource
	cur := res
	for depth := 0; depth < 8; depth++ {
		var ctrl []map[string]any
		refs, _ := model.Map(cur, "metadata")["ownerReferences"].([]any)
		for _, o := range refs {
			if ref, _ := o.(map[string]any); ref != nil {
				if isController, _ := ref["controller"].(bool); isController {
					ctrl = append(ctrl, ref)
				}
			}
		}
		// The first object is the subject itself.
		if depth > 0 {
			found = append(found, cur)
		}
		if len(ctrl) != 1 {
			return found
		}
		uid, _ := ctrl[0]["uid"].(string)
		kind, _ := ctrl[0]["kind"].(string)
		name, _ := ctrl[0]["name"].(string)
		owner, ok := ix.byUID[uid]
		if onChain[uid] {
			return nil
		}
		if !ok || ix.dup[uid] || owner.Kind() != kind || owner.Name() != name || owner.Namespace() != cur.Namespace() {
			return found
		}
		onChain[uid] = true
		cur = owner
	}
	return nil
}
