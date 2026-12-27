// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/kubeyaml"
	"github.com/gustcol/gpuwarden/pkg/model"
)

// Runner runs one CLI command and returns what it printed. Tests replace it
// with a fake so nothing ever talks to a cluster.
type Runner func(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)

func execRunner(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, inClusterArgs(args, os.Getenv, fileExists)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		err = fmt.Errorf("timed out: %w", ctx.Err())
	}
	return stdout.Bytes(), stderr.Bytes(), err
}

const (
	requestTimeout = "--request-timeout=60s"
	// callTimeout bounds one CLI call. It is a little longer than the
	// request timeout so the CLI can report its own timeout first.
	callTimeout = 90 * time.Second
)

// Options configure a live collection.
type Options struct {
	CLI       string // "oc" or "kubectl"
	Namespace string // when set, only this namespace or project is read
	// ClusterView makes a --namespace scan read pods and DaemonSets from every
	// namespace too: the GPU sharing, node and secondary network rules judge
	// them across tenants.
	// Findings are cut back to the requested namespace afterwards. Without
	// Namespace it changes nothing, everything is read anyway.
	ClusterView bool
	// Kubeconfig and Context pick the cluster explicitly. When set they are
	// passed to the CLI as --kubeconfig and --context on every call.
	Kubeconfig string
	Context    string
	Run        Runner // defaults to running the real CLI
	Warn       io.Writer
	Timeout    time.Duration

	// inCluster says whether the CLI uses the account of its own pod.
	inCluster func() bool
	// selected and paging are set by Live.
	selected, paging bool
	// listTime is what is left for the paged reads of the whole scan.
	listTime *time.Duration
	// now and withTimeout measure and end that time. Tests set their own, so
	// that it does not run out by how fast the machine is.
	now         func() time.Time
	withTimeout func(context.Context, time.Duration) (context.Context, context.CancelFunc)
}

func (o *Options) defaults() {
	if o.Run == nil {
		o.Run = execRunner
	}
	o.selected = o.Kubeconfig != "" || o.Context != ""
	if o.inCluster == nil {
		o.inCluster = func() bool {
			return len(inClusterArgs([]string{requestTimeout}, os.Getenv, fileExists)) == 0
		}
	}
	o.Run = Selection{Kubeconfig: o.Kubeconfig, Context: o.Context}.Wrap(o.Run)
	o.Kubeconfig, o.Context = "", "" // applied by the wrapper now
	if o.Warn == nil {
		o.Warn = os.Stderr
	}
	if o.Timeout == 0 {
		o.Timeout = callTimeout
	}
	left := listTimeouts * o.Timeout
	o.listTime = &left
	if o.now == nil {
		o.now, o.withTimeout = time.Now, context.WithTimeout
	}
}

// Result is what a live collection returns.
type Result struct {
	Resources []model.Resource
	// NotCollected holds the kinds that could not be read. Rules that need
	// them must be skipped instead of reporting "none found".
	NotCollected map[string]bool
	// PartlyRead holds the kinds of which only some objects could be listed.
	PartlyRead map[string]bool
	// PodsCut says that the list of pods stopped part way, so none of them is
	// in Resources. Pod is in NotCollected too. A caller must not report such
	// a scan as clean.
	PodsCut bool
	// CollectedAt is when a saved collection was made, if it records that.
	CollectedAt string
	// Details says why a kind is in NotCollected, when the collector knows
	// (Slurm: an empty or oversized source, the first line of an error).
	Details map[string]string
	// OpenShift is true when the cluster serves the security.openshift.io
	// API. The platform decides which namespace names are reserved, not the
	// CLI that happened to be installed.
	OpenShift bool
	// OpenShiftUnknown says discovery failed and no SCC was read, so the
	// platform of the cluster is not known.
	OpenShiftUnknown bool
	// ServerVersion is the API server gitVersion (for example v1.31.2), read
	// with one `get --raw=/version`. Empty when the call failed or the answer
	// had no gitVersion.
	ServerVersion string
}

type kindSpec struct {
	arg  string // what `get` is given
	kind string // the Kind in the output, used in NotCollected
	// Pods are required: without them there is nothing to scan.
	required bool
	// optionalAPI kinds belong to an API that only some clusters have.
	// A cluster without it is fine and gets no warning.
	optionalAPI bool
	// ownerOnly kinds are read so findings on pods can be matched to the
	// workload that owns them. Failing to read them means duplicates are not
	// merged, and their templates are not judged.
	ownerOnly bool
	// clusterScoped kinds are read in full even with --namespace, because
	// bindings in a namespace point at ClusterRoles, and SCCs are not
	// namespaced at all.
	clusterScoped bool
	// allNamespaces kinds are read from every namespace even with
	// --namespace: the object that matters (a device plugin config) lives
	// in a platform namespace, not in the tenant one being scanned.
	allNamespaces bool
	// clusterView kinds are read from every namespace when ClusterView is set,
	// even with --namespace, because some rules compare tenants.
	clusterView bool
	// paged is the API path of the group and version, for the kinds that can
	// be very many. They are read a page at a time, see pages.
	paged string
}

var namespacedKinds = []kindSpec{
	{arg: "pods", kind: "Pod", required: true, clusterView: true, paged: "api/v1"},
	{arg: "networkpolicies", kind: "NetworkPolicy"},
	{arg: "resourcequotas", kind: "ResourceQuota"},
	// Cilium policies exist only where Cilium is the CNI. They are read so a
	// namespace guarded by them is not reported as having no policy; the
	// rules do not evaluate their content.
	{arg: "ciliumnetworkpolicies.cilium.io", kind: "CiliumNetworkPolicy", optionalAPI: true},
	{arg: "ciliumclusterwidenetworkpolicies.cilium.io", kind: "CiliumClusterwideNetworkPolicy", optionalAPI: true, clusterScoped: true},
	// Admin policies can allow or deny ingress ahead of any NetworkPolicy.
	// GPW-066 does not evaluate them, it says that they are there.
	{arg: "adminnetworkpolicies.policy.networking.k8s.io", kind: "AdminNetworkPolicy", optionalAPI: true, clusterScoped: true},
	{arg: "baselineadminnetworkpolicies.policy.networking.k8s.io", kind: "BaselineAdminNetworkPolicy", optionalAPI: true, clusterScoped: true},
	{arg: "clusternetworkpolicies.policy.networking.k8s.io", kind: "ClusterNetworkPolicy", optionalAPI: true, clusterScoped: true},
	{arg: "deployments", kind: "Deployment"},
	{arg: "statefulsets", kind: "StatefulSet"},
	{arg: "daemonsets", kind: "DaemonSet", clusterView: true},
	{arg: "jobs", kind: "Job", paged: "apis/batch/v1"},
	{arg: "cronjobs", kind: "CronJob"},
	{arg: "deploymentconfigs", kind: "DeploymentConfig", optionalAPI: true},
	{arg: "serviceaccounts", kind: "ServiceAccount"},
	// A NodePort or LoadBalancer Service publishes a GPU metrics exporter
	// (GPW-067).
	{arg: "services", kind: "Service"},
	{arg: "roles", kind: "Role"},
	{arg: "rolebindings", kind: "RoleBinding"},
	{arg: "clusterroles", kind: "ClusterRole", clusterScoped: true},
	{arg: "clusterrolebindings", kind: "ClusterRoleBinding", clusterScoped: true},
	// SCCs only exist on OpenShift. A cluster without the API is not an
	// error; one that has it but refuses the list is (the SCC rules skip).
	{arg: "securitycontextconstraints.security.openshift.io", kind: "SecurityContextConstraints", optionalAPI: true, clusterScoped: true},
	// Admission webhooks and nodes are cluster scoped. Each kind is read on
	// its own, so a login that may not list one only disables the rules
	// that need it.
	{arg: "validatingwebhookconfigurations.admissionregistration.k8s.io", kind: "ValidatingWebhookConfiguration", clusterScoped: true},
	{arg: "mutatingwebhookconfigurations.admissionregistration.k8s.io", kind: "MutatingWebhookConfiguration", clusterScoped: true},
	{arg: "nodes", kind: "Node", clusterScoped: true},
	// The GPU operator's ClusterPolicy exists only where the operator is
	// installed. Its device plugin config is a ConfigMap, so ConfigMaps are
	// read everywhere (and trimmed to the ones that configure GPU sharing).
	{arg: "clusterpolicies.nvidia.com", kind: "ClusterPolicy", optionalAPI: true, clusterScoped: true},
	// GPW-047 matches a pod's runtimeClassName to the handler. RuntimeClass is
	// part of core Kubernetes, so a missing API is a failed read, not silence.
	{arg: "runtimeclasses.node.k8s.io", kind: "RuntimeClass", clusterScoped: true},
	// Queueing systems (GPW-052). Either may be absent, which is fine.
	{arg: "clusterqueues.kueue.x-k8s.io", kind: "ClusterQueue", optionalAPI: true, clusterScoped: true},
	{arg: "localqueues.kueue.x-k8s.io", kind: "LocalQueue", optionalAPI: true},
	{arg: "queues.scheduling.volcano.sh", kind: "Queue", optionalAPI: true, clusterScoped: true},
	// KubeRay (GPW-053), present only where the operator is installed.
	{arg: "rayclusters.ray.io", kind: "RayCluster", optionalAPI: true},
	// Dynamic Resource Allocation. The API group is only served by clusters
	// that enable it (the version served differs by Kubernetes release, and
	// the CLI picks the preferred one). Confirm on lab cluster.
	{arg: "deviceclasses." + model.DRAAPIGroup, kind: "DeviceClass", optionalAPI: true, clusterScoped: true},
	{arg: "resourceslices." + model.DRAAPIGroup, kind: "ResourceSlice", optionalAPI: true, clusterScoped: true},
	{arg: "resourceclaims." + model.DRAAPIGroup, kind: "ResourceClaim", optionalAPI: true},
	{arg: "resourceclaimtemplates." + model.DRAAPIGroup, kind: "ResourceClaimTemplate", optionalAPI: true},
	// Secondary networks (GPW-058 to GPW-061), present only with Multus and
	// with the MultiNetworkPolicy CRD. A network is judged by every tenant
	// that uses it, so it is part of the cluster view.
	{arg: "network-attachment-definitions.k8s.cni.cncf.io", kind: "NetworkAttachmentDefinition", optionalAPI: true, clusterView: true},
	{arg: "multi-networkpolicies.k8s.cni.cncf.io", kind: "MultiNetworkPolicy", optionalAPI: true, clusterView: true},
	// Encryption settings (GPW-320 to GPW-322). Only the objects that hold the
	// setting are read, never a Secret or a key.
	{arg: "storageclasses.storage.k8s.io", kind: "StorageClass", clusterScoped: true},
	{arg: "persistentvolumeclaims", kind: "PersistentVolumeClaim"},
	// Shared storage (GPW-068, GPW-069). Both are cluster scoped. A volume can
	// name a Secret: the Secret is never read.
	{arg: "persistentvolumes", kind: "PersistentVolume", clusterScoped: true},
	{arg: "csidrivers.storage.k8s.io", kind: "CSIDriver", clusterScoped: true},
	{arg: "apiservers.config.openshift.io", kind: "APIServer", optionalAPI: true, clusterScoped: true},
	{arg: "networks.operator.openshift.io", kind: "Network", optionalAPI: true, clusterScoped: true},
	{arg: "felixconfigurations.crd.projectcalico.org", kind: "FelixConfiguration", optionalAPI: true, clusterScoped: true},
	// The key broker operator (GPW-308), present only where it is installed.
	// Both are read from all namespaces: a broker serves other namespaces than
	// its own. Its Deployment is only seen in the scanned one.
	{arg: "kbsconfigs.confidentialcontainers.org", kind: "KbsConfig", optionalAPI: true, allNamespaces: true},
	{arg: "trusteeconfigs.confidentialcontainers.org", kind: "TrusteeConfig", optionalAPI: true, allNamespaces: true},
	// The host devices that virtual machines may use (GPW-082). KubeVirt's
	// object is in its own namespace, not in a tenant one.
	{arg: "kubevirts.kubevirt.io", kind: "KubeVirt", optionalAPI: true, allNamespaces: true},
	{arg: "replicasets", kind: "ReplicaSet", ownerOnly: true, paged: "apis/apps/v1"},
	{arg: "replicationcontrollers", kind: "ReplicationController", ownerOnly: true},
	// ConfigMap bodies are read from every namespace, because the operator
	// namespace is not known before the read. Only the GPU configs are kept
	// (see GPUConfigMap); the rest is dropped as soon as it is decoded and is
	// never written anywhere. See docs/LAB.md. They are read last: the
	// workloads say which ones NVIDIA_VISIBLE_DEVICES comes from.
	{arg: "configmaps", kind: "ConfigMap", allNamespaces: true, paged: "api/v1"},
}

// KindOf returns the kind the rules know under a name, which can be the kind or
// the resource, with or without a group and in any case: NetworkPolicy,
// networkpolicies, networkpolicies.networking.k8s.io. ok is false for a kind
// that no rule reads.
func KindOf(name string) (kind string, ok bool) {
	name, _, _ = strings.Cut(strings.ToLower(name), ".")
	for _, k := range append([]kindSpec{{arg: "namespaces", kind: "Namespace"}, {arg: "projects", kind: "Project"}}, namespacedKinds...) {
		if arg, _, _ := strings.Cut(k.arg, "."); name == arg || name == strings.ToLower(k.kind) {
			return k.kind, true
		}
	}
	return "", false
}

func (o Options) get(ctx context.Context, arg string, name string, clusterScoped bool) ([]model.Resource, string, error) {
	args := []string{"get", arg}
	if name != "" {
		args = append(args, name)
	}
	// Namespaces and projects are cluster-scoped: no -n, and a namespace
	// filter means "fetch that one object by name" (the caller passes it).
	if !clusterScoped {
		if o.Namespace != "" {
			args = append(args, "-n", o.Namespace)
		} else {
			args = append(args, "--all-namespaces")
		}
	}
	args = append(args, "-o", "json", requestTimeout)
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	stdout, stderr, err := o.Run(ctx, o.CLI, args...)
	msg := strings.TrimSpace(string(stderr))
	if err != nil {
		return nil, msg, fmt.Errorf("%s get %s failed: %w: %s", o.CLI, arg, err, msg)
	}
	res, err := DecodeJSON(stdout)
	if err != nil {
		return nil, msg, fmt.Errorf("%s get %s: cannot read output: %w", o.CLI, arg, err)
	}
	return res, msg, nil
}

// pageSize is how many objects one request of a paged read asks for.
const pageSize = 500

// list reads one kind and passes what it read through trim. trim must treat
// each object on its own, since a paged read calls it once for every page.
func (o Options) list(ctx context.Context, k kindSpec, trim func([]model.Resource) []model.Resource) ([]model.Resource, string, error) {
	if k.paged != "" && o.paging {
		res, msg, err := o.pages(ctx, k, trim)
		if !errors.Is(err, errNoRaw) {
			return res, msg, err
		}
		fmt.Fprintf(o.Warn, "note: could not read %s a page at a time (%s); reading them in one call, which needs much more memory\n",
			k.arg, logLine(msg))
	}
	res, msg, err := o.get(ctx, k.arg, "", k.clusterScoped)
	if err != nil {
		return nil, msg, err
	}
	return trim(res), msg, nil
}

// canPage says whether `get --raw` asks the same server as every other call.
// kubectl before 1.34 drops the path of the server URL from a --raw request, so
// behind a proxy such as https://host/k8s/clusters/c-1 it would read another
// cluster. Pages are only used when the URL is known to have no path. server is
// the URL that was read, "" when there is none.
func (o Options) canPage(ctx context.Context) (ok bool, server string) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	// Not Describe: it loses the URL when the file names no current context.
	out, _, err := o.Run(ctx, o.CLI, "config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}")
	if err == nil {
		server = strings.TrimSpace(string(out))
	}
	if server == "" && !o.selected && o.inCluster() {
		return true, "" // https://$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT
	}
	u, err := url.Parse(server)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" &&
		(u.Path == "" || u.Path == "/") && u.RawQuery == "", server
}

var (
	// errNoRaw says that --raw cannot be used at all, so the ordinary get may.
	errNoRaw = errors.New("--raw cannot be used")
	// errCut says that a list stopped after its first page.
	errCut = errors.New("the list stopped part way")
)

// listTimeouts is how many call timeouts all paged reads of a scan may take
// together: nine minutes, within the 900 s deadline of the chart's Job.
const listTimeouts = 6

// pages reads a kind with `get --raw`, one page per call. `get -o json` holds
// the whole list in the CLI before it prints it, which for some thousands of
// pods is more memory than a scan has. --raw copies the answer as it comes.
// Nothing is returned of a list that was not read to its end. The error wraps
// errCut when a page had been read, so that no later failure can be taken for
// a missing API, and errNoRaw when the first call shows that --raw is no use.
func (o Options) pages(ctx context.Context, k kindSpec, trim func([]model.Resource) []model.Resource) ([]model.Resource, string, error) {
	// A list that there is no time left for is not read, and like one that
	// stopped part way it costs its kind and not the scan.
	spent := fmt.Sprintf("the %s that all paged lists of a scan share are used up", listTimeouts*o.Timeout)
	if *o.listTime <= 0 {
		return nil, spent, fmt.Errorf("%s get %s failed: %w: %s", o.CLI, k.arg, errCut, spent)
	}
	// The start is taken before the deadline is set, so that a list that runs
	// into the deadline always leaves no time for the next one.
	start := o.now()
	ctx, cancel := o.withTimeout(ctx, *o.listTime)
	defer cancel()
	defer func() { *o.listTime -= o.now().Sub(start) }()
	path := "/" + k.paged
	if o.Namespace != "" {
		path += "/namespaces/" + url.PathEscape(o.Namespace)
	}
	path += "/" + k.arg + "?limit=" + strconv.Itoa(pageSize)

	var res []model.Resource
	read, restarted := false, false
	next, seen := "", map[string]bool{}
	for {
		page, token, msg, err := o.page(ctx, k, path+next)
		if err == nil && seen[token] {
			err = errors.New("the server gave the same continue token twice")
		}
		if err == nil && token != "" {
			err = ctx.Err()
		}
		if err != nil {
			said := msg != ""
			if !said {
				msg = err.Error()
			}
			// A token lasts a few minutes. One more try from the start.
			if read && !restarted && expired(msg) && ctx.Err() == nil {
				res, next, seen, restarted = nil, "", map[string]bool{}, true
				continue
			}
			out := ctx.Err() != nil // the shared time, not one call
			if out {
				msg, said = spent, true
			}
			switch {
			case read || out:
				err = fmt.Errorf("%w: %w", errCut, err)
			case errors.Is(err, errNotList) || strings.Contains(msg, "unknown flag") || notFound(msg) || apiMissing(msg):
				err = fmt.Errorf("%w: %w", errNoRaw, err)
			}
			if said {
				err = fmt.Errorf("%w: %s", err, msg)
			}
			return nil, msg, fmt.Errorf("%s get %s failed: %w", o.CLI, k.arg, err)
		}
		res, read = append(res, trim(page)...), true
		if token == "" {
			return res, msg, nil
		}
		seen[token] = true
		next = "&continue=" + url.QueryEscape(token)
	}
}

func expired(msg string) bool {
	return strings.Contains(msg, "(Expired)") || strings.Contains(msg, "(Gone)")
}

// errNotList is an answer that is not the list that was asked for.
var errNotList = errors.New("the answer is not the list that was asked for")

// page reads one page of a list and returns the token of the next one, "" on
// the last. A page that does not say clearly whether more follows is an error:
// part of a list must not pass for all of it.
func (o Options) page(ctx context.Context, k kindSpec, path string) (res []model.Resource, token, msg string, err error) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	stdout, stderr, err := o.Run(ctx, o.CLI, "get", "--raw="+path, requestTimeout)
	msg = strings.TrimSpace(string(stderr))
	if err != nil {
		return nil, "", msg, err
	}
	msg = "" // warnings of a call that worked are no reason for a failure
	var doc map[string]any
	if err := json.Unmarshal(stdout, &doc); err != nil {
		return nil, "", msg, fmt.Errorf("%w: cannot read output: %w", errNotList, err)
	}
	if kind, _ := doc["kind"].(string); kind != k.kind+"List" {
		return nil, "", msg, fmt.Errorf("%w: not a %sList", errNotList, k.kind)
	}
	meta, ok := doc["metadata"].(map[string]any)
	if !ok {
		return nil, "", msg, errors.New("incomplete list: no metadata object")
	}
	if v, has := meta["continue"]; has {
		if token, ok = v.(string); !ok {
			return nil, "", msg, errors.New("incomplete list: the continue token is not a string")
		}
	}
	if items, has := doc["items"]; !has {
		return nil, "", msg, errors.New("incomplete list: no items")
	} else if _, isArray := items.([]any); !isArray && items != nil {
		return nil, "", msg, errors.New("incomplete list: the items are not an array")
	}
	if v, has := meta["remainingItemCount"]; has && token == "" {
		if n, ok := v.(float64); !ok || n > 0 {
			return nil, "", msg, errors.New("incomplete list: items remain and there is no continue token")
		}
	}
	var out flat
	if err := (&Budget{}).flatten(ctx, doc, kubeyaml.Place{}, 0, &out); err != nil {
		return nil, "", msg, err
	}
	// kubectl leaves managedFields out of what it prints, the API does not.
	for _, r := range out.resources {
		delete(model.Map(r, "metadata"), "managedFields")
	}
	return out.resources, token, msg, nil
}

// isOpenShift asks for the security.openshift.io API. Only a clear "not found"
// says the cluster is not OpenShift: any other failure is returned, so that a
// timeout cannot turn the OpenShift rules into "not applicable".
func (o Options) isOpenShift(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	_, stderr, err := o.Run(ctx, o.CLI, "get", "--raw=/apis/security.openshift.io", requestTimeout)
	if err == nil {
		return true, nil
	}
	msg := strings.TrimSpace(string(stderr))
	if notFound(msg) || apiMissing(msg) {
		return false, nil
	}
	if msg == "" {
		msg = err.Error()
	}
	return false, errors.New(firstLine(msg))
}

// serverVersion reads the API server version. It is informational, so any
// failure gives "" and never stops the scan.
func (o Options) serverVersion(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	stdout, _, err := o.Run(ctx, o.CLI, "get", "--raw=/version", requestTimeout)
	if err != nil {
		return ""
	}
	var v struct {
		GitVersion string `json:"gitVersion"`
	}
	if json.Unmarshal(stdout, &v) != nil {
		return ""
	}
	return v.GitVersion
}

func notFound(msg string) bool { return strings.Contains(msg, "NotFound") }

func apiMissing(msg string) bool {
	return strings.Contains(msg, "doesn't have a resource type") ||
		strings.Contains(msg, "no matches for kind") ||
		strings.Contains(msg, "could not find the requested resource")
}

// Live reads the cluster through oc or kubectl with whatever login the caller
// already has. It only runs `get`, one kind at a time, so a kind the user may
// not read costs that kind and not the whole scan.
func Live(o Options) (*Result, error) {
	o.defaults()
	ctx := context.Background()
	out := &Result{NotCollected: map[string]bool{}}
	openShift, discoveryErr := o.isOpenShift(ctx)
	out.OpenShift = openShift
	out.ServerVersion = o.serverVersion(ctx)

	namespaces, partly, err := o.namespaces(ctx)
	if err != nil {
		return nil, err
	}
	if namespaces == nil {
		out.NotCollected["Namespace"] = true
	}
	if partly {
		out.PartlyRead = map[string]bool{"Namespace": true}
		out.Details = map[string]string{"Namespace": "only the projects this login can see"}
	}
	out.Resources = append(out.Resources, namespaces...)

	paging, server := o.canPage(ctx)
	if o.paging = paging; !paging && server != "" {
		fmt.Fprintln(o.Warn, "note: the server URL has a path, so long lists are read in one call, which needs much more memory")
	}

	for _, k := range namespacedKinds {
		scoped := o
		if k.allNamespaces {
			scoped.Namespace = ""
		}
		wide := o.Namespace != "" && o.ClusterView && k.clusterView
		if wide {
			scoped.Namespace = ""
		}
		var refs map[string]bool
		var devices map[[2]string]map[string]bool
		if k.kind == "ConfigMap" { // once, not for every page
			refs, devices = slurmRefs(out.Resources), deviceRefs(out.Resources)
		}
		trim := func(res []model.Resource) []model.Resource {
			switch k.kind {
			case "Pod":
				return withoutFinishedPods(res)
			case "ReplicaSet", "ReplicationController":
				return withoutScaledDown(res)
			case "ConfigMap":
				return filterConfigMaps(res, refs, devices)
			}
			return res
		}
		res, msg, err := scoped.list(ctx, k, trim)
		if err != nil && wide {
			// The cluster-wide read was refused. Read the namespace alone, as a
			// plain --namespace scan does, and say the rules that compare
			// tenants lack their input: they must not pass for "nothing found".
			out.NotCollected[k.kind] = true
			fmt.Fprintf(o.Warn, "warning: could not read %s in every namespace (%s); the rules that compare tenants are skipped\n",
				k.arg, logLine(msg))
			res, msg, err = o.list(ctx, k, trim)
		}
		switch {
		case err == nil:
			if len(res) > 0 && strings.HasPrefix(k.kind, "Cilium") {
				// Not a finding: nothing is wrong. It tells the reader that
				// these policies exist and the network rules ignore them.
				fmt.Fprintf(o.Warn, "note: found %d %s object(s); GPUWarden does not evaluate Cilium policies, so a namespace guarded only by them is not reported for GPW-010, GPW-043 or GPW-044\n",
					len(res), k.kind)
			}
			out.Resources = append(out.Resources, res...)
		case k.kind == "Pod" && errors.Is(err, errCut):
			// What was read of the pods is dropped: the other kinds are still
			// judged, and the rules that read pods say they lack them.
			out.NotCollected[k.kind], out.PodsCut = true, true
			fmt.Fprintf(o.Warn, "warning: could not read %s to the end (%s); no pod was checked and the scan is incomplete\n",
				k.arg, logLine(msg))
		case k.required:
			return nil, err
		case k.optionalAPI && apiMissing(msg):
			// This cluster does not have the API. Nothing to say.
		case k.ownerOnly && apiMissing(msg) && !errors.Is(err, errCut):
			// e.g. no ReplicationControllers API: nothing to match.
		case k.ownerOnly:
			out.NotCollected[k.kind] = true
			fmt.Fprintf(o.Warn, "warning: could not read %s (%s); duplicate findings will not be merged and their templates are not checked\n",
				k.arg, logLine(msg))
		default:
			out.NotCollected[k.kind] = true
			fmt.Fprintf(o.Warn, "warning: could not read %s (%s); rules that need them are skipped\n",
				k.arg, logLine(msg))
		}
	}
	if out.OpenShift && !out.NotCollected[sccKind] && MissingSCCs(out.Resources) {
		out.NotCollected[sccKind] = true
		fmt.Fprintln(o.Warn, SCCMissingWarning)
	}
	// SCCs that were read settle the platform whatever discovery said.
	if discoveryErr != nil && MissingSCCs(out.Resources) {
		out.OpenShiftUnknown = true
		out.NotCollected[sccKind] = true
		fmt.Fprintf(o.Warn, "warning: could not tell whether the cluster is OpenShift (%v); the SCC rules are skipped and the scan is incomplete (--platform sets it)\n", discoveryErr)
	}
	return out, nil
}

const sccKind = "SecurityContextConstraints"

// SCCMissingWarning is printed when an OpenShift scan has no SCCs.
const SCCMissingWarning = "warning: the cluster is OpenShift but no SecurityContextConstraints were read " +
	"(the API may still be starting); the SCC rules are skipped and the scan is incomplete"

// MissingSCCs reports whether no SCC was read. Every OpenShift cluster has
// SCCs, so on OpenShift an empty result means the read failed in a way that
// looked like an absent API (the openshift-apiserver still starting, say),
// and the SCC rules must not pass for "nothing found".
func MissingSCCs(res []model.Resource) bool {
	for _, r := range res {
		if r.Kind() == sccKind {
			return false
		}
	}
	return true
}

// namespaces reads namespaces, or projects when namespaces are off limits.
// `get projects` lists only what this login can see, so without --namespace
// partly is true: there may be namespaces the scan never saw.
func (o Options) namespaces(ctx context.Context) (out []model.Resource, partly bool, err error) {
	var nsErr string
	for _, arg := range []string{"namespaces", "projects"} {
		res, msg, err := o.get(ctx, arg, o.Namespace, true)
		if err == nil {
			if res == nil {
				res = []model.Resource{}
			}
			if arg != "projects" {
				return res, false, nil
			}
			asNamespaces(res)
			if o.Namespace != "" {
				return res, false, nil
			}
			fmt.Fprintf(o.Warn, "warning: could not list namespaces (%s); read the projects this login can see instead, which may not be all of them. A complete scan needs permission to list namespaces in the whole cluster (list on namespaces)\n", logLine(fmt.Sprint(nsErr)))
			return res, true, nil
		}
		if o.Namespace != "" && notFound(msg) {
			return nil, false, fmt.Errorf("namespace %q not found (checked with: %s get %s %s)", o.Namespace, o.CLI, arg, o.Namespace)
		}
		if nsErr == "" {
			nsErr = firstLine(msg)
		}
	}
	fmt.Fprintf(o.Warn, "warning: could not read namespaces or projects (%s); rules that need them are skipped\n", logLine(fmt.Sprint(nsErr)))
	return nil, false, nil
}

// asNamespaces turns Project objects, which carry the labels and annotations of
// their namespace, into Namespace objects, so that a finding keeps its kind and
// identity whichever API it was read from.
func asNamespaces(res []model.Resource) {
	for _, r := range res {
		if r.Kind() == "Project" {
			r["kind"], r["apiVersion"] = "Namespace", "v1"
		}
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}

// maxLogText bounds what a log line quotes from the CLI or the API server.
const maxLogText = 300

// logLine makes the first line of an error of the CLI safe for a log: control
// characters and CI markers are escaped, and it is cut. Only the error text is
// given to it, never the body of an answer, which could hold a secret.
func logLine(s string) string {
	s = Escaped(firstLine(s))
	if len(s) > maxLogText {
		s = strings.ToValidUTF8(s[:maxLogText], "") + "..."
	}
	return s
}

// withoutFinishedPods drops pods that have run to completion. They no longer
// hold any access to the node, and old Job pods would drown the report.
func withoutFinishedPods(res []model.Resource) []model.Resource {
	out := res[:0]
	for _, r := range res {
		if p := model.Str(r, "status", "phase"); p == "Succeeded" || p == "Failed" {
			continue
		}
		out = append(out, r)
	}
	return out
}

// gpuConfigMarkers are the strings that make a ConfigMap body a GPU config:
// the sharing section of a device plugin config, and the MIG layouts of
// mig-parted (the mig-configs key, the default-mig-parted-config ConfigMap).
var gpuConfigMarkers = []string{"sharing", "mig-configs", "mig-parted", "migStrategy"}

// GPUConfigMap says whether a ConfigMap looks like an NVIDIA device plugin
// config (sharing section) or a MIG layout config. Every namespace has a few
// ConfigMaps and none of the others matter to a rule, so they are dropped
// instead of being carried through the scan and counted as scanned resources.
// Live and --dir input use this same filter.
func GPUConfigMap(r model.Resource) bool {
	for _, v := range model.Map(r, "data") {
		s, ok := v.(string)
		if !ok {
			continue
		}
		for _, m := range gpuConfigMarkers {
			if strings.Contains(s, m) {
				return true
			}
		}
	}
	return false
}

// multusConfigMap says whether r is the Multus daemon config, which holds the
// namespaceIsolation setting.
func multusConfigMap(r model.Resource) bool {
	_, ok := model.Map(r, "data")["daemon-config.json"]
	return ok && r.Name() == "multus-daemon-config"
}

// exporterConfigMap says whether r holds a dcgm-exporter config file, which
// says where its metrics listen (GPW-067).
func exporterConfigMap(r model.Resource) bool {
	data := model.Map(r, "data")
	// A file of the wrong type is kept, so that the rule can say so.
	if v := data["config.yaml"]; v != nil {
		if _, ok := v.(string); !ok {
			return true
		}
	}
	for _, v := range data {
		s, ok := v.(string)
		if ok && strings.Contains(s, "version:") && (strings.Contains(s, "web_config_file") ||
			strings.Contains(s, "outputs:") && strings.Contains(s, "prometheus")) {
			return true
		}
	}
	return false
}

// scaleConfigMap says whether r holds the settings of the Storage Scale CSI
// driver (GPW-071). They name Secrets and hold none.
func scaleConfigMap(r model.Resource) bool { return r.Name() == "spectrum-scale-config" }

// ciliumKeys are the only settings of cilium-config the scan keeps (GPW-322).
var ciliumKeys = []string{"enable-wireguard", "enable-ipsec", "enable-ztunnel", "encrypt-node"}

// FilterConfigMaps drops every ConfigMap that is not a GPU config, the Multus
// daemon config, a dcgm-exporter config file, the Storage Scale CSI settings or
// the Cilium config, and cuts the Cilium config down to ciliumKeys. A GPU config
// is kept whole whatever its name, so the cut can never remove a GPU finding.
// Other kinds pass through. A ConfigMap that a workload takes
// NVIDIA_VISIBLE_DEVICES from is reduced to whether each such key asks for
// GPUs, see deviceRefs.
func FilterConfigMaps(res []model.Resource) []model.Resource {
	return filterConfigMaps(res, slurmRefs(res), deviceRefs(res))
}

// filterConfigMaps is FilterConfigMaps with the ConfigMaps that custom
// resources and workloads name already known.
func filterConfigMaps(res []model.Resource, refs map[string]bool, devices map[[2]string]map[string]bool) []model.Resource {
	out := res[:0]
	for _, r := range res {
		if r.Kind() == "ConfigMap" && !GPUConfigMap(r) && !multusConfigMap(r) && !exporterConfigMap(r) && !scaleConfigMap(r) {
			data, binary := map[string]any{}, map[string]any{}
			switch {
			case CiliumConfig(r):
				for _, k := range ciliumKeys {
					if v, ok := model.Map(r, "data")[k]; ok {
						data[k] = v
					}
				}
			case slurmConfigMap(r) || refs[r.Namespace()+"/"+r.Name()]:
				data, binary = slurmData(r)
			case devices[[2]string{r.Namespace(), r.Name()}] == nil:
				continue
			}
			// Whatever else the ConfigMap is kept for, the keys a workload
			// takes the variable from stay, as a verdict.
			for k, v := range model.Map(verdicts(r, devices[[2]string{r.Namespace(), r.Name()}]), "data") {
				if _, kept := data[k]; !kept {
					data[k] = v
				}
			}
			r = model.Resource{"apiVersion": "v1", "kind": "ConfigMap",
				"metadata": map[string]any{"name": r.Name(), "namespace": r.Namespace()}, "data": data}
			if len(binary) > 0 {
				r["binaryData"] = binary
			}
		}
		out = append(out, r)
	}
	return out
}

// CiliumConfig says whether a ConfigMap is where Cilium keeps its settings.
func CiliumConfig(r model.Resource) bool {
	ns := r.Namespace()
	return r.Name() == "cilium-config" && (ns == "kube-system" || ns == "cilium" || ns == "")
}

// withoutScaledDown drops ReplicaSets and ReplicationControllers kept only as
// old revisions (spec.replicas of 0). Nothing runs from them.
func withoutScaledDown(res []model.Resource) []model.Resource {
	out := res[:0]
	for _, r := range res {
		if n, ok := model.Map(r, "spec")["replicas"].(float64); ok && n == 0 {
			continue
		}
		out = append(out, r)
	}
	return out
}

// Precheck makes one cheap call to confirm the CLI can reach the cluster.
func Precheck(o Options) error {
	o.defaults()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, stderr, err := o.Run(ctx, o.CLI, "get", "--raw=/version", "--request-timeout=10s")
	if err != nil {
		return fmt.Errorf("%s cannot reach the cluster: %s (check your kubeconfig and login, or try --cli): %w",
			o.CLI, firstLine(strings.TrimSpace(string(stderr))), err)
	}
	return nil
}

// ResolveCLI picks the CLI to use and checks that it can reach the cluster.
// With an explicit name only that binary is tried. Without one it tries oc
// and then kubectl and takes the first that works; both read the same
// kubeconfig, and oc also works against plain Kubernetes.
func ResolveCLI(explicit string, look func(string) (string, error), run Runner) (string, error) {
	return ResolveCLISel(Selection{}, explicit, look, run)
}

// ResolveCLISel is ResolveCLI for an explicit kubeconfig and context. Before
// the first cluster call for a candidate it calls sel.Before, if set, so the
// caller can say which cluster is about to be used.
func ResolveCLISel(sel Selection, explicit string, look func(string) (string, error), run Runner) (string, error) {
	if look == nil {
		look = exec.LookPath
	}
	candidates := []string{"oc", "kubectl"}
	if explicit != "" {
		candidates = []string{explicit}
	}
	var problems []string
	for _, name := range candidates {
		if _, err := look(name); err != nil {
			problems = append(problems, name+" not found in PATH")
			continue
		}
		if sel.Before != nil {
			sel.Before(name)
		}
		if err := Precheck(Options{CLI: name, Run: run, Kubeconfig: sel.Kubeconfig, Context: sel.Context}); err != nil {
			problems = append(problems, err.Error())
			continue
		}
		return name, nil
	}
	if len(problems) == 0 {
		return "", errors.New("no CLI to try")
	}
	return "", errors.New(strings.Join(problems, "; "))
}
