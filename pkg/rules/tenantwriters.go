// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// A label removes findings only while no tenant can write it. A list of the
// powers that lead to that write would always miss one, so the scan asks the
// opposite: everything a possible tenant may do outside its own namespaces has
// to be on a list of what is known to be harmless. A verb, resource, API
// group, wildcard or subresource that is not listed counts against the label.

// permission allows every combination of its groups, resources and verbs. With
// names, only a rule limited to some of those names.
type permission struct {
	groups, resources, verbs, names []string
}

var (
	readVerbs  = []string{"get", "list", "watch"}
	editVerbs  = []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"}
	createOnly = []string{"create"}
)

// harmlessAnywhere is what a tenant may hold cluster wide, or in a namespace
// that is not its own. The reads are of objects that hold no credentials. The
// rest is what Kubernetes and OpenShift give every user by default.
// https://github.com/openshift/openshift-apiserver/blob/8a56e479fe282b6eacf3655cf61aa1c31ba2a756/test/testdata/bootstrappolicy/bootstrap_cluster_roles.yaml
// https://github.com/openshift/console-operator/blob/fd6559ffe20f83528ad6f7df77a44b2a72e8d570/manifests/03-rbac-role-cluster-extensions.yaml
var harmlessAnywhere = []permission{
	{groups: []string{""}, resources: []string{"namespaces", "nodes"}, verbs: readVerbs},
	{groups: []string{"storage.k8s.io"}, resources: []string{"storageclasses"}, verbs: readVerbs},
	{groups: []string{"scheduling.k8s.io"}, resources: []string{"priorityclasses"}, verbs: readVerbs},
	{groups: []string{"node.k8s.io"}, resources: []string{"runtimeclasses"}, verbs: readVerbs},
	{groups: []string{"networking.k8s.io"}, resources: []string{"ingressclasses"}, verbs: readVerbs},
	{groups: []string{"resource.k8s.io"}, resources: []string{"deviceclasses", "resourceslices"}, verbs: readVerbs},
	{groups: []string{"apiextensions.k8s.io"}, resources: []string{"customresourcedefinitions"}, verbs: readVerbs},
	{groups: []string{"rbac.authorization.k8s.io", "authorization.openshift.io", ""}, resources: []string{"clusterroles"}, verbs: readVerbs},
	{groups: []string{"project.openshift.io", ""}, resources: []string{"projects", "projectrequests"}, verbs: readVerbs},
	{groups: []string{"user.openshift.io", ""}, resources: []string{"users"}, verbs: []string{"get"}},
	{groups: []string{"image.openshift.io", ""}, resources: []string{"imagestreams", "imagestreamtags", "imagestreamimages"}, verbs: readVerbs},
	{groups: []string{"console.openshift.io"}, resources: []string{"consoleclidownloads", "consoleexternalloglinks", "consolelinks",
		"consolenotifications", "consoleplugins", "consolequickstarts", "consolesamples", "consoleyamlsamples"}, verbs: readVerbs},
	{groups: []string{"helm.openshift.io"}, resources: []string{"helmchartrepositories"}, verbs: readVerbs},
	// These answer a question about the caller and change nothing.
	{groups: []string{"authorization.k8s.io", "authorization.openshift.io", ""}, resources: []string{"selfsubjectaccessreviews", "selfsubjectrulesreviews"}, verbs: createOnly},
	{groups: []string{"authentication.k8s.io"}, resources: []string{"selfsubjectreviews"}, verbs: createOnly},
	// A project request makes a new project from the cluster's template and
	// takes no labels from the request.
	{groups: []string{"project.openshift.io", ""}, resources: []string{"projectrequests"}, verbs: createOnly},
	// The API server refuses a label change on a Project:
	// https://github.com/openshift/openshift-apiserver/blob/8a56e479fe282b6eacf3655cf61aa1c31ba2a756/pkg/project/apis/project/validation/validation.go
	{groups: []string{"project.openshift.io"}, resources: []string{"projects"}, verbs: []string{"update", "patch"}},
	// Only says which build strategies may be used. Making a build needs
	// create on builds as well.
	{groups: []string{"build.openshift.io", ""}, resources: []string{"builds/docker", "builds/optimizeddocker", "builds/source", "builds/jenkinspipeline"}, verbs: createOnly},
	// Starts a build for whoever knows the secret in the URL.
	{groups: []string{"build.openshift.io", ""}, resources: []string{"buildconfigs/webhooks"}, verbs: []string{"get", "create"}},
	// Tokens are named by their hash, so this is for logging out.
	{groups: []string{"oauth.openshift.io", ""}, resources: []string{"oauthaccesstokens", "oauthauthorizetokens"}, verbs: []string{"delete"}},
	// Setting this extra can only narrow what the caller's own token may do.
	{groups: []string{"authentication.k8s.io"}, resources: []string{"userextras/scopes.authorization.openshift.io"}, verbs: []string{"impersonate"}},
}

// openshiftShared is what OpenShift lets every user read in its openshift
// namespace, the rules of the shared-resource-viewer role:
// https://github.com/openshift/openshift-apiserver/blob/8a56e479fe282b6eacf3655cf61aa1c31ba2a756/test/testdata/bootstrappolicy/bootstrap_namespace_roles.yaml
var openshiftShared = []permission{
	{groups: []string{"template.openshift.io", ""}, resources: []string{"templates"}, verbs: readVerbs},
	{groups: []string{"image.openshift.io", ""}, resources: []string{"imagestreamimages", "imagestreams", "imagestreamtags", "imagetags"}, verbs: readVerbs},
	{groups: []string{"image.openshift.io", ""}, resources: []string{"imagestreams/layers"}, verbs: []string{"get"}},
	{groups: []string{""}, resources: []string{"configmaps"}, verbs: []string{"get"}},
}

// harmlessURLs are the non resource URLs that tell about the API server itself.
var harmlessURLs = []string{"/api", "/apis", "/oapi", "/osapi", "/healthz", "/livez", "/readyz", "/version", "/openapi", "/openid", "/.well-known", "/swaggerapi", "/swagger.json", "/swagger-2.0.0.pb-v1"}

// publicConfigMaps are the ConfigMaps that a platform namespace publishes to
// everyone: kubeadm's cluster-info and the OpenShift console's console-public.
var publicConfigMaps = map[string]string{"kube-public": "cluster-info", "openshift-config-managed": "console-public"}

// harmlessAtHome is what a tenant may change in its own namespace, next to
// reading anything there: what the default admin and edit roles of Kubernetes
// and OpenShift write, and what cert-manager adds to them. None of it changes
// the Namespace object or grants more than the holder has.
var harmlessAtHome = []permission{
	{groups: []string{""}, resources: []string{"pods", "pods/attach", "pods/exec", "pods/portforward", "pods/proxy", "pods/eviction", "pods/ephemeralcontainers",
		"configmaps", "secrets", "serviceaccounts", "services", "services/proxy", "endpoints", "events", "persistentvolumeclaims",
		"replicationcontrollers", "replicationcontrollers/scale"}, verbs: editVerbs},
	{groups: []string{""}, resources: []string{"serviceaccounts"}, verbs: []string{"impersonate"}},
	{groups: []string{""}, resources: []string{"serviceaccounts/token"}, verbs: createOnly},
	// Deleting a namespace can't set a label.
	{groups: []string{""}, resources: []string{"namespaces"}, verbs: []string{"delete"}},
	{groups: []string{"project.openshift.io", ""}, resources: []string{"projects"}, verbs: []string{"delete", "update", "patch"}},
	{groups: []string{"apps", "extensions"}, resources: []string{"daemonsets", "deployments", "deployments/rollback", "deployments/scale",
		"replicasets", "replicasets/scale", "statefulsets", "statefulsets/scale", "replicationcontrollers/scale"}, verbs: editVerbs},
	{groups: []string{"extensions", "networking.k8s.io"}, resources: []string{"ingresses", "networkpolicies"}, verbs: editVerbs},
	{groups: []string{"autoscaling"}, resources: []string{"horizontalpodautoscalers"}, verbs: editVerbs},
	{groups: []string{"batch"}, resources: []string{"cronjobs", "jobs"}, verbs: editVerbs},
	{groups: []string{"policy"}, resources: []string{"poddisruptionbudgets"}, verbs: editVerbs},
	{groups: []string{"coordination.k8s.io"}, resources: []string{"leases"}, verbs: editVerbs},
	{groups: []string{"resource.k8s.io"}, resources: []string{"resourceclaims", "resourceclaimtemplates"}, verbs: editVerbs},
	{groups: []string{"rbac.authorization.k8s.io", "authorization.openshift.io", ""}, resources: []string{"roles", "rolebindings"}, verbs: editVerbs},
	{groups: []string{"authorization.k8s.io"}, resources: []string{"localsubjectaccessreviews"}, verbs: createOnly},
	{groups: []string{"authorization.openshift.io", ""}, resources: []string{"localresourceaccessreviews", "localsubjectaccessreviews",
		"resourceaccessreviews", "subjectaccessreviews", "subjectrulesreviews"}, verbs: createOnly},
	{groups: []string{"security.openshift.io", ""}, resources: []string{"podsecuritypolicyreviews", "podsecuritypolicyselfsubjectreviews", "podsecuritypolicysubjectreviews"}, verbs: createOnly},
	{groups: []string{"build.openshift.io", ""}, resources: []string{"buildconfigs", "buildconfigs/webhooks", "builds", "buildlogs", "builds/details",
		"buildconfigs/instantiate", "buildconfigs/instantiatebinary", "builds/clone"}, verbs: editVerbs},
	{groups: []string{"build.openshift.io"}, resources: []string{"jenkins"}, verbs: []string{"admin", "edit", "view"}},
	{groups: []string{"apps.openshift.io", ""}, resources: []string{"deploymentconfigs", "deploymentconfigs/scale", "deploymentconfigrollbacks",
		"deploymentconfigs/instantiate", "deploymentconfigs/rollback"}, verbs: editVerbs},
	{groups: []string{"image.openshift.io", ""}, resources: []string{"imagestreamimages", "imagestreammappings", "imagestreams", "imagestreams/secrets",
		"imagestreams/layers", "imagestreamtags", "imagetags", "imagestreamimports"}, verbs: editVerbs},
	{groups: []string{"route.openshift.io", ""}, resources: []string{"routes", "routes/custom-host", "routes/status"}, verbs: editVerbs},
	{groups: []string{"template.openshift.io", ""}, resources: []string{"processedtemplates", "templateconfigs", "templateinstances", "templates"}, verbs: editVerbs},
	{groups: []string{"cert-manager.io"}, resources: []string{"certificates", "certificates/status", "certificaterequests", "issuers"}, verbs: editVerbs},
	{groups: []string{"acme.cert-manager.io"}, resources: []string{"challenges", "orders"}, verbs: editVerbs},
}

// capsuleGuarded are the namespace writes that Capsule's webhooks judge, so
// they don't count against Capsule's own label.
var capsuleGuarded = []permission{
	{groups: []string{""}, resources: []string{"namespaces", "namespaces/status", "namespaces/finalize"}, verbs: []string{"create", "update", "patch", "delete"}},
	{groups: []string{"project.openshift.io"}, resources: []string{"projects"}, verbs: createOnly},
}

// labelReach is where a binding's rules apply, seen from one subject.
type labelReach struct {
	namespace string // of the RoleBinding, "" for a ClusterRoleBinding
	atHome    bool   // the subject's own namespace, or may be
	shared    bool   // the openshift namespace of an OpenShift cluster
	capsule   bool
}

func (w labelReach) allows(group, resource, verb string, names []string) bool {
	allowed := func(list []permission) bool {
		return slices.ContainsFunc(list, func(p permission) bool {
			if len(p.names) > 0 && (len(names) == 0 || slices.ContainsFunc(names, func(n string) bool { return !slices.Contains(p.names, n) })) {
				return false
			}
			return slices.Contains(p.groups, group) && slices.Contains(p.resources, resource) && slices.Contains(p.verbs, verb)
		})
	}
	switch {
	case w.atHome && (slices.Contains(readVerbs, verb) || allowed(harmlessAtHome)):
		return true
	case allowed(harmlessAnywhere) || w.capsule && allowed(capsuleGuarded) || w.shared && allowed(openshiftShared):
		return true
	case group == "security.openshift.io" && resource == "securitycontextconstraints" && verb == "use":
		return len(names) > 0 && !slices.ContainsFunc(names, func(n string) bool { return !safeSCCs[n] })
	case group == "" && resource == "configmaps" && verb == "get" && publicConfigMaps[w.namespace] != "":
		return len(names) == 1 && names[0] == publicConfigMaps[w.namespace]
	}
	return false
}

// harmlessURL reports a URL, or a pattern of URLs, under one of harmlessURLs.
// A bare "*" covers every URL, so what is left after trimming it matches none.
func harmlessURL(url string) bool {
	if url == "/" {
		return true
	}
	top, _, _ := strings.Cut(strings.TrimPrefix(url, "/"), "/")
	return slices.Contains(harmlessURLs, "/"+strings.TrimSuffix(top, "*"))
}

// beyond says the first thing the binding's role allows that is not known to
// be harmless there, or "".
func (w labelReach) beyond(b model.Resource, ix *resIndex) string {
	if !roleReadable(b, ix) {
		return "use a role that cannot be read"
	}
	roles := rolesFor(b, ix)
	if len(roles) == 0 {
		// Only the built-in SCC roles are readable without the object.
		name := strings.TrimPrefix(model.Str(b, "roleRef", "name"), sccRolePrefix)
		if safeSCCs[name] {
			return ""
		}
		return "use the SCC " + plain(name)
	}
	for _, r := range roles {
		for _, rule := range model.Slice(r, "rules") {
			verbs, names := model.Strings(rule, "verbs"), model.Strings(rule, "resourceNames")
			for _, url := range model.Strings(rule, "nonResourceURLs") {
				if !harmlessURL(url) || slices.ContainsFunc(verbs, func(v string) bool { return v != "get" }) {
					return "use " + plain(url) + " on the API server"
				}
			}
			for _, resource := range model.Strings(rule, "resources") {
				groups := model.Strings(rule, "apiGroups")
				for _, group := range groups {
					for _, verb := range verbs {
						if w.allows(group, resource, verb, names) {
							continue
						}
						what := plain(verb) + " " + plain(resource)
						if group != "" {
							what += "." + plain(group)
						}
						return what
					}
				}
			}
		}
	}
	return ""
}

// labelSubject is a subject of a binding that may be a tenant.
type labelSubject struct {
	who string
	// home is the namespace of a service account or of the service account
	// group. A user or group has none that the scan knows.
	home   string
	person bool // a user or group the scan cannot place
	// declare is what --platform-subjects takes for a person.
	declare string
}

// ValidPlatformSubject says why s cannot be declared a platform user or group,
// or nil. Names are exact. A name that stands for everyone, or for every
// account of a namespace, is refused: a tenant is in it.
func ValidPlatformSubject(s string) error {
	kind, name, _ := strings.Cut(s, ":")
	switch {
	case (kind != "User" && kind != "Group") || name == "":
		return fmt.Errorf("%q is not User:<name> or Group:<name>", s)
	case name != strings.TrimSpace(name) || strings.ContainsFunc(name, unicode.IsControl):
		return fmt.Errorf("%q: the name has space around it or a control character", s)
	case strings.Contains(name, "*"):
		return fmt.Errorf("%q: names are exact, wildcards are not allowed", s)
	case isBroadSubject(kind, name):
		return fmt.Errorf("%q stands for every user, so a tenant is in it", s)
	case strings.HasPrefix(name, "system:serviceaccount"):
		return fmt.Errorf("%q: declare the namespace of a service account with --platform-namespaces", s)
	}
	return nil
}

// tenantSideSubjects lists the subjects of a binding that are not known to be
// the platform or an administrator.
func (s *scope) tenantSideSubjects(b model.Resource, admins map[string]bool) []labelSubject {
	var out []labelSubject
	for _, sub := range model.Slice(b, "subjects") {
		kind, name, ns := model.Str(sub, "kind"), model.Str(sub, "name"), model.Str(sub, "namespace")
		if user, ok := strings.CutPrefix(name, "system:serviceaccount:"); ok && kind == "User" {
			if uns, sa, found := strings.Cut(user, ":"); found {
				kind, name, ns = "ServiceAccount", sa, uns
			}
		}
		if ns == "" {
			ns = b.Namespace()
		}
		group, saGroup := strings.CutPrefix(name, "system:serviceaccounts:")
		switch {
		case kind == "ServiceAccount":
			if !s.platformNamespace(ns) {
				out = append(out, labelSubject{who: "ServiceAccount " + plain(ns) + "/" + plain(name), home: ns})
			}
		case kind == "Group" && saGroup:
			if !s.platformNamespace(group) {
				out = append(out, labelSubject{who: "Group " + plain(name), home: group})
			}
		case isBroadSubject(kind, name):
			// Everyone: no namespace is its own.
			out = append(out, labelSubject{who: kind + " " + name, home: "*"})
		case strings.HasPrefix(name, "system:") || admins[kind+" "+name]:
		case (kind == "User" || kind == "Group") && s.declaredSubjects[kind+":"+name]:
		default:
			out = append(out, labelSubject{who: kind + " " + plain(name), person: true, declare: kind + ":" + name})
		}
	}
	return out
}

// administrators are the users and groups that hold the whole cluster. They
// need no label to reach another tenant.
func administrators(ix *resIndex) map[string]bool {
	out := map[string]bool{}
	for _, b := range ix.byKind["ClusterRoleBinding"] {
		if model.Str(b, "roleRef", "name") != "cluster-admin" && !fullAccess(rolesFor(b, ix)) {
			continue
		}
		for _, sub := range model.Slice(b, "subjects") {
			if kind := model.Str(sub, "kind"); kind == "User" || kind == "Group" {
				out[kind+" "+model.Str(sub, "name")] = true
			}
		}
	}
	return out
}

// fullAccess is a rule for every verb on every resource of every API group.
func fullAccess(roles []model.Resource) bool {
	for _, r := range roles {
		for _, rule := range model.Slice(r, "rules") {
			if len(model.Strings(rule, "resourceNames")) == 0 && hasString(model.Strings(rule, "apiGroups"), "*") &&
				hasString(model.Strings(rule, "resources"), "*") && hasString(model.Strings(rule, "verbs"), "*") {
				return true
			}
		}
	}
	return false
}

// maxWriters is how many subjects a refusal names.
const maxWriters = 10

// namespaceWriters judges by RBAC whether a tenant could write the label. The
// first result refuses the label for the whole scan. The second keeps single
// namespaces apart, where the grant reaches no other.
func (s *scope) namespaceWriters(resources []model.Resource, o Options) (string, map[string]string) {
	for _, kind := range []string{"ClusterRoleBinding", "ClusterRole", "RoleBinding", "Role"} {
		if o.NotCollected[kind] || o.PartlyRead[kind] {
			return "the " + kind + " objects could not all be read, so it is not known who can write the label", nil
		}
	}
	ix := s.index(resources)
	// Every cluster has ClusterRoleBindings. None at all means that the input
	// does not show the cluster's RBAC.
	if len(ix.byKind["ClusterRoleBinding"]) == 0 {
		return "the input holds no ClusterRoleBinding, so it does not show who can write the label", nil
	}
	admins := administrators(ix)
	tenant := s.tenantEvidence(resources, o, ix)
	cluster := map[string]offence{} // by subject
	local := map[string]string{}
	mapOnly := false
	for _, b := range slices.Concat(ix.byKind["ClusterRoleBinding"], ix.byKind["RoleBinding"]) {
		ns := b.Namespace()
		platform := ns != "" && (s.system(ns) || s.declared[ns])
		for _, sub := range s.tenantSideSubjects(b, admins) {
			w := labelReach{namespace: ns, capsule: o.TenantLabel == capsuleLabel}
			w.shared = platform && ns == "openshift"
			w.atHome = ns != "" && !platform && (sub.home == ns || sub.person)
			if ns != "" && !platform && !s.workload(ns) && sub.home == ns {
				continue // its own namespace, and not one that holds a tenant
			}
			what := w.beyond(b, ix)
			if what == "" {
				continue
			}
			text := sub.who + " may " + what + " (" + ref(b) + ")"
			if sub.person {
				text += ", and the scan cannot tell whether that is a tenant"
			}
			if ns != "" && !platform && s.workload(ns) {
				if local[ns] == "" {
					local[ns] = text + ", which may lead to writing the label; use --tenant-map if this namespace belongs to a tenant with others"
				}
				continue
			}
			c := offence{text: text}
			switch {
			case sub.person && !tenant.subjects[sub.declare] && ValidPlatformSubject(sub.declare) == nil:
				c.subject = sub.declare
			case !sub.person && sub.home != "*" && !tenant.namespace(sub.home) && !noPlatformAccounts(sub.home) && shellSafe.MatchString(sub.home):
				c.namespace = sub.home
			default:
				mapOnly = true
			}
			if _, seen := cluster[sub.who]; !seen {
				cluster[sub.who] = c
			}
		}
	}
	if len(cluster) == 0 {
		return "", local
	}
	shown, more := shownOffences(cluster)
	all := []string{}
	namespaces, subjects := map[string]bool{}, map[string]bool{}
	unprintable := false
	for _, c := range shown {
		all = append(all, c.text)
		switch {
		case c.namespace != "":
			namespaces[c.namespace] = true
		case shellSafe.MatchString(c.subject):
			subjects[c.subject] = true
		case c.subject != "":
			unprintable = true
		}
	}
	if more > 0 {
		all = append(all, fmt.Sprintf("and %d more", more))
	}
	return "a tenant may be able to write the label: " + strings.Join(all, "; ") + ". " + advice(namespaces, subjects, mapOnly, unprintable, more > 0), nil
}

// offence is what one subject may do, and what would declare it: a namespace
// or a user or group, neither when only the tenant map helps.
type offence struct{ text, namespace, subject string }

// shownOffences picks the offences that a refusal writes out, and counts the
// rest. One of each thing to declare comes first, so that many accounts of one
// namespace don't push the others out of sight.
func shownOffences(all map[string]offence) ([]offence, int) {
	var first, rest []offence
	seen := map[offence]bool{}
	for _, who := range slices.Sorted(maps.Keys(all)) {
		c := all[who]
		target := offence{namespace: c.namespace, subject: c.subject}
		if seen[target] {
			rest = append(rest, c)
			continue
		}
		seen[target] = true
		first = append(first, c)
	}
	first = append(first, rest...)
	n := min(len(first), maxWriters)
	return first[:n], len(first) - n
}

// tenants are the namespaces, users and groups that the input shows to be a
// tenant's.
type tenants struct {
	namespaces, subjects map[string]bool
	// listed says that tenantNamespaces holds a namespace.
	listed func(ns string) bool
}

func (t tenants) namespace(ns string) bool { return t.namespaces[ns] || t.listed(ns) }

// tenantEvidence finds what must never be suggested for declaring: a namespace
// that carries the label, is in the tenant map or in tenantNamespaces, and a
// user or group that a RoleBinding names in one of those.
func (s *scope) tenantEvidence(resources []model.Resource, o Options, ix *resIndex) tenants {
	t := tenants{namespaces: map[string]bool{}, subjects: map[string]bool{},
		listed: func(ns string) bool { return len(s.tenantPatterns) > 0 && s.tenant(ns) }}
	for ns := range o.TenantMap {
		t.namespaces[ns] = true
	}
	for _, r := range resources {
		if k := r.Kind(); (k == "Namespace" || k == "Project") && model.Map(r, "metadata", "labels")[o.TenantLabel] != nil {
			t.namespaces[r.Name()] = true
		}
	}
	for _, b := range ix.byKind["RoleBinding"] {
		if !t.namespace(b.Namespace()) {
			continue
		}
		for _, sub := range model.Slice(b, "subjects") {
			t.subjects[model.Str(sub, "kind")+":"+model.Str(sub, "name")] = true
		}
	}
	return t
}

// shellSafe is a name that can go into a command line as it is.
var shellSafe = regexp.MustCompile(`^[A-Za-z0-9._:@/=+-]+$`)

// advice is one sentence that says what would make the label usable. mapOnly
// is set when a grant belongs to no name that may be declared, and hidden when
// not every grant is written out.
func advice(namespaces, subjects map[string]bool, mapOnly, unprintable, hidden bool) string {
	const useMap = "group the namespaces with --tenant-map"
	var options []string
	for _, o := range []struct {
		flag  string
		names []string
	}{{"--platform-namespaces", sortedKeys(namespaces)}, {"--platform-subjects", sortedKeys(subjects)}} {
		if len(o.names) == 0 {
			continue
		}
		options = append(options, o.flag+" "+strings.Join(o.names, ","))
	}
	if unprintable {
		options = append(options, "platformSubjects in the config file for the names not written out here")
	}
	switch {
	case mapOnly || len(options) == 0:
		return "Group the namespaces with --tenant-map: declaring a namespace or a user cannot cover everything named here"
	default:
		next := ""
		if hidden {
			next = ", then scan again to see the rest"
		}
		return "If all of these belong to the platform and to no tenant, declare them with " + strings.Join(options, " and ") + next + ", otherwise " + useMap
	}
}
