// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// difference is how an object differs from the pod template of an owner. Its
// zero value means that it runs what the template says. code means that it
// may run or reach something else, so it keeps all its findings. Otherwise
// fields are the paths of what differs, resources first.
type difference struct {
	code   bool
	fields []string
}

var inCode = difference{code: true}

var replicaKinds = []string{"Pod", "ReplicaSet", "Job", "ReplicationController"}

// compare compares the whole pod spec of x with the template of owner, apart
// from spellings of the same value and what the control plane adds to a pod
// (see allowAdditions). Only a Pod may differ, and only in the fields that say
// where it runs and with how much (see podDifference). Any other difference
// counts as code, a new field of Kubernetes included, and so does metadata
// that a rule or a container runtime reads. Only what was read and compared can
// match: an object with no pod spec, x or owner, counts as code.
func (ix *ownerIndex) compare(owner, x model.Resource) difference {
	// Only these are replicas of a workload. A Deployment or a DaemonSet that
	// names a controller was written by somebody.
	spec, runs := model.PodSpec(x)
	if !runs || !slices.Contains(replicaKinds, x.Kind()) {
		return inCode
	}
	at := [2]uintptr{reflect.ValueOf(owner).Pointer(), reflect.ValueOf(x).Pointer()}
	if d, known := ix.covers[at]; known {
		return d
	}
	d := inCode
	same, other := ix.sameReadMetadata(owner, x)
	if template := ix.template(owner); template != nil && same {
		have := canonicalSpec(spec)
		// Admission and the controllers change pods. The workloads in
		// between hold the template as it is.
		var noted []string
		if x.Kind() == "Pod" {
			template, noted = ix.allowAdditions(have, template, owner, x)
		}
		switch {
		case reflect.DeepEqual(have, template):
			d = difference{}
		case x.Kind() == "Pod":
			d = podDifference(have, template)
		}
		if !d.code && x.Kind() == "Pod" {
			d.fields = append(append(d.fields, noted...), other...)
		}
	}
	ix.covers[at] = d
	return d
}

// readAnnotationKeys and readAnnotationPrefixes are the annotations of a pod or
// pod template that a rule reads. A test fails when a rule starts to read
// another one.
var (
	readAnnotationKeys = []string{annNetworks, annDefaultNetwork, kueueQueueLabel,
		hami.modeAnnotation, volcanoVGPU.modeAnnotation, hamiLimitDelivery,
		"gpu-fraction", "gpu-memory", "gpu-fraction-container-name", nriDomain}
	readAnnotationPrefixes = []string{"nvidia.com/container.", kataConfig, cdiPrefix, nriDomain + "/"}
)

// runtimeAnnotationPrefixes start the annotations that a container runtime or
// the kubelet acts on. CRI-O has some under domains of their own, see
// runtimeReads.
var runtimeAnnotationPrefixes = []string{
	"io.kubernetes.cri-o.", "io.cri-o.", "io.kubernetes.cri.", "io.containerd.", "io.katacontainers.", "dev.gvisor.",
	"org.systemd.property.", "run.oci.", "container.apparmor.security.beta.kubernetes.io/",
	seccompPodAnnotation, "container.seccomp.security.alpha.kubernetes.io/",
}

const seccompPodAnnotation = "seccomp.security.alpha.kubernetes.io/pod"

func runtimeReads(key string) bool {
	domain, _, _ := strings.Cut(key, "/")
	return domain == "cdi.k8s.io" || strings.HasSuffix(domain, ".cdi.k8s.io") ||
		strings.HasSuffix(domain, ".crio.io") || strings.HasSuffix(domain, ".cri-o.io") ||
		slices.ContainsFunc(runtimeAnnotationPrefixes, func(p string) bool { return strings.HasPrefix(key, p) })
}

// controllerWrites are the labels that the controller of each kind of owner
// gives the pods, or the workloads between, and that its template lacks.
var controllerWrites = func() map[string][]string {
	job := []string{"controller-uid", "job-name", "batch.kubernetes.io/job-name", "batch.kubernetes.io/controller-uid", completionIndexKey}
	return map[string][]string{
		"Deployment":  {"pod-template-hash"},
		"DaemonSet":   {"controller-revision-hash", "pod-template-generation"},
		"StatefulSet": {"controller-revision-hash", "statefulset.kubernetes.io/pod-name", "apps.kubernetes.io/pod-index"},
		"Job":         job, "CronJob": job,
		"DeploymentConfig": {"deployment", "deploymentconfig"},
	}
}()

// writtenAnnotations are the ones the control plane and network plugins are
// known to add to pods. They are no difference.
var writtenAnnotations = []string{
	// LimitRanger, plugin/pkg/admission/limitranger/admission.go
	"kubernetes.io/limit-ranger",
	// Multus, network-attachment-definition-client pkg/apis/k8s.cni.cncf.io/v1/types.go
	"k8s.v1.cni.cncf.io/network-status",
	// OVN-Kubernetes, go-controller/pkg/util/pod_annotation.go
	"k8s.ovn.org/pod-networks",
	// Calico, libcalico-go/lib/backend/k8s/conversion/constants.go. Not the
	// whole prefix: users ask for addresses and pools under it.
	"cni.projectcalico.org/containerID",
	// SCC admission, openshift/api security/v1/consts.go
	"openshift.io/scc", "security.openshift.io/validated-scc-subject-type",
}

// addressAnnotations repeat the addresses of the pod, as Calico
// (conversion/constants.go) and the AWS VPC CNI (pkg/ipamd/rpc_handler.go)
// write them. They are no difference only while that is what they say.
var addressAnnotations = []string{"cni.projectcalico.org/podIP", "cni.projectcalico.org/podIPs", "vpc.amazonaws.com/pod-ips"}

// ownAddresses reports whether value lists addresses that are all in the status
// of the pod.
func ownAddresses(value any, pod model.Resource) bool {
	own := map[netip.Addr]bool{}
	add := func(text string) {
		if a, err := netip.ParseAddr(text); err == nil {
			own[a] = true
		}
	}
	add(model.Str(pod, "status", "podIP"))
	for _, p := range model.Slice(model.Map(pod, "status"), "podIPs") {
		ip, _ := p["ip"].(string)
		add(ip)
	}
	text, _ := value.(string)
	for _, part := range strings.Split(text, ",") {
		if prefix, err := netip.ParsePrefix(part); err == nil && prefix.IsSingleIP() {
			part = prefix.Addr().String()
		}
		a, err := netip.ParseAddr(part)
		if err != nil || !own[a] {
			return false
		}
	}
	return true
}

// controllerAnnotations are the ones the controller of an owner adds to its
// pods: the Job controller, and openshift/library-go pkg/apps/appsutil.
var controllerAnnotations = map[string][]string{
	"Job": {completionIndexKey}, "CronJob": {completionIndexKey},
	"DeploymentConfig": {"openshift.io/deployment.name", "openshift.io/deployment-config.name", "openshift.io/deployment-config.latest-version"},
}

// maxNotedKey bounds an annotation key in the note.
const maxNotedKey = 80

// notedAnnotation names an annotation by its key, never its value. Characters
// that a key cannot have are replaced, so that one cannot write into the note.
func notedAnnotation(key string) string {
	key = strings.Map(func(r rune) rune {
		if r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("._-/", r)) {
			return r
		}
		return '?'
	}, key)
	if len(key) > maxNotedKey {
		key = key[:maxNotedKey] + "..."
	}
	return "metadata.annotations[" + key + "]"
}

// sameReadMetadata reports whether x has the labels of the template of owner,
// but for the ones its controller writes, and the same value of every
// annotation a rule or a runtime reads. Selectors can read any label. No
// finding rests on any other annotation: those that differ and that nothing
// known writes are returned, to be noted.
func (ix *ownerIndex) sameReadMetadata(owner, x model.Resource) (bool, []string) {
	var other []string
	template := podMetadata(owner)
	meta := podMetadata(x)
	for _, field := range []string{"labels", "annotations"} {
		have, want := model.Map(meta, field), model.Map(template, field)
		keys := maps.Clone(have)
		if keys == nil {
			keys = map[string]any{}
		}
		maps.Copy(keys, want)
		for key := range keys {
			differs := !reflect.DeepEqual(have[key], want[key])
			read := !slices.Contains(controllerWrites[owner.Kind()], key)
			if field == "annotations" {
				read = runtimeReads(key) || slices.Contains(readAnnotationKeys, key) ||
					slices.ContainsFunc(readAnnotationPrefixes, func(p string) bool { return strings.HasPrefix(key, p) })
				// SCC admission notes the profile it set (CreatePodSecurityContext).
				admitted := false
				if _, set := want[key]; ix.openshift && !set && key == seccompPodAnnotation && have[key] == "runtime/default" {
					read, admitted = false, true
				}
				if differs && !read && !admitted && !slices.Contains(writtenAnnotations, key) && !slices.Contains(controllerAnnotations[owner.Kind()], key) &&
					!(slices.Contains(addressAnnotations, key) && ownAddresses(have[key], x)) {
					other = append(other, notedAnnotation(key))
				}
			}
			if read && differs {
				return false, nil
			}
		}
	}
	slices.Sort(other)
	return true, other
}

// podMetadata is the metadata of a pod, or the one a workload gives its pods.
func podMetadata(r model.Resource) map[string]any {
	switch r.Kind() {
	case "Pod":
		return model.Map(r, "metadata")
	case "CronJob":
		return model.Map(r, "spec", "jobTemplate", "spec", "template", "metadata")
	}
	return model.Map(r, "spec", "template", "metadata")
}

// scheduling are the fields of a pod that say where and when it runs.
var scheduling = map[string]bool{
	"nodeSelector": true, "affinity": true, "tolerations": true, "nodeName": true,
	"schedulerName": true, "priorityClassName": true, "priority": true, "preemptionPolicy": true,
	"topologySpreadConstraints": true, "schedulingGates": true,
}

// computeOnly reports whether two sets of resources differ in cpu, memory,
// local storage and huge pages only. Any other resource, and a claim, gives a
// device.
func computeOnly(have, template any) bool {
	a, ok := have.(map[string]any)
	b, also := template.(map[string]any)
	if !ok && have != nil || !also && template != nil {
		return false
	}
	compute := func(name string) bool {
		return name == "cpu" || name == "memory" || name == "ephemeral-storage" || strings.HasPrefix(name, "hugepages-")
	}
	for _, list := range []string{"limits", "requests"} {
		x, y := model.Map(a, list), model.Map(b, list)
		for name := range x {
			if !compute(name) && !reflect.DeepEqual(x[name], y[name]) {
				return false
			}
		}
		for name := range y {
			if !compute(name) && !reflect.DeepEqual(x[name], y[name]) {
				return false
			}
		}
	}
	rest := func(m map[string]any) map[string]any {
		out := maps.Clone(m)
		delete(out, "limits")
		delete(out, "requests")
		if len(out) == 0 {
			return nil
		}
		return out
	}
	return reflect.DeepEqual(rest(a), rest(b))
}

// podDifference sorts the fields in which two canonical pod specs differ. What
// is not scheduling or compute resources is code: an added, removed or changed
// container, variable, volume or anything else.
func podDifference(have, template map[string]any) difference {
	var resources, placement []string
	keys := maps.Clone(have)
	maps.Copy(keys, template)
	for _, key := range slices.Sorted(maps.Keys(keys)) {
		a, b := have[key], template[key]
		if reflect.DeepEqual(a, b) {
			continue
		}
		switch {
		case scheduling[key]:
			placement = append(placement, "spec."+key)
		case key == "resources" && computeOnly(a, b), key == "overhead":
			resources = append(resources, "spec."+key)
		case key == "containers" || key == "initContainers":
			got, _ := a.([]any)
			want, _ := b.([]any)
			if len(got) != len(want) || len(got) == 0 {
				return inCode
			}
			for i := range got {
				c, ok := got[i].(map[string]any)
				t, also := want[i].(map[string]any)
				if !ok || !also {
					return inCode
				}
				if reflect.DeepEqual(c, t) {
					continue
				}
				c, t = maps.Clone(c), maps.Clone(t)
				if !computeOnly(c["resources"], t["resources"]) {
					return inCode
				}
				delete(c, "resources")
				delete(t, "resources")
				if !reflect.DeepEqual(c, t) {
					return inCode
				}
				resources = append(resources, "spec."+key+"["+strconv.Itoa(i)+"].resources")
			}
		default:
			return inCode
		}
	}
	fields := append(resources, placement...)
	if len(fields) == 0 {
		return inCode
	}
	return difference{fields: fields}
}

// template is the canonical pod spec of the template of owner, or nil without
// one. It is made once per owner, however many objects claim it.
func (ix *ownerIndex) template(owner model.Resource) map[string]any {
	at := reflect.ValueOf(owner).Pointer()
	if spec, known := ix.templates[at]; known {
		return spec
	}
	var out map[string]any
	if spec, ok := model.PodSpec(owner); ok {
		out = canonicalSpec(spec)
	}
	ix.templates[at] = out
	return out
}

// defaults are the values the API server writes where nothing is set, by the
// path of the field (SetDefaults_Pod, _PodSpec, _Container, _Probe and the
// volume sources in pkg/apis/core/v1/defaults.go). Init containers are read as
// containers and every probe as "probe".
var defaults = map[string]string{
	"dnsPolicy":                     "ClusterFirst",
	"restartPolicy":                 "Always",
	"terminationGracePeriodSeconds": "30",
	"schedulerName":                 "default-scheduler",
	"enableServiceLinks":            "true",

	"containers[].terminationMessagePath":                   "/dev/termination-log",
	"containers[].terminationMessagePolicy":                 "File",
	"containers[].ports[].protocol":                         "TCP",
	"containers[].probe.timeoutSeconds":                     "1",
	"containers[].probe.periodSeconds":                      "10",
	"containers[].probe.successThreshold":                   "1",
	"containers[].probe.failureThreshold":                   "3",
	"containers[].probe.httpGet.scheme":                     "HTTP",
	"containers[].lifecycle.postStart.httpGet.scheme":       "HTTP",
	"containers[].lifecycle.preStop.httpGet.scheme":         "HTTP",
	"containers[].env[].valueFrom.fieldRef.apiVersion":      "v1",
	"containers[].env[].valueFrom.resourceFieldRef.divisor": "0",

	"volumes[].secret.defaultMode":                                          "420",
	"volumes[].configMap.defaultMode":                                       "420",
	"volumes[].downwardAPI.defaultMode":                                     "420",
	"volumes[].downwardAPI.items[].fieldRef.apiVersion":                     "v1",
	"volumes[].projected.defaultMode":                                       "420",
	"volumes[].projected.sources[].serviceAccountToken.expirationSeconds":   "3600",
	"volumes[].projected.sources[].downwardAPI.items[].fieldRef.apiVersion": "v1",
}

// emptyIsUnset, falseIsUnset and blankIsUnset are the places where an empty
// object, false or an empty string says the same as no field. Elsewhere being
// there can mean something, as under a key that a user chose, so it is
// compared.
var (
	emptyIsUnset = map[string]bool{
		"securityContext": true, "containers[].securityContext": true, "affinity": true,
		"containers[].resources": true, "containers[].resources.limits": true, "containers[].resources.requests": true,
	}
	falseIsUnset = map[string]bool{
		"hostNetwork": true, "hostPID": true, "hostIPC": true,
		"containers[].stdin": true, "containers[].stdinOnce": true, "containers[].tty": true,
		"containers[].volumeMounts[].readOnly": true, "volumes[].persistentVolumeClaim.readOnly": true,
	}
	blankIsUnset = map[string]bool{
		"nodeName": true, "priorityClassName": true, "containers[].workingDir": true,
		"containers[].env[].value": true, "volumes[].hostPath.type": true,
	}
)

// canonical copies v, spelled one way. ok is false when it says nothing.
func canonical(path string, v any) (out any, ok bool) {
	switch v := v.(type) {
	case nil:
		return nil, false
	case map[string]any:
		m := map[string]any{}
		for key, value := range v {
			name := key
			switch {
			case path == "" && key == "initContainers":
				name = "containers"
			case strings.HasSuffix(key, "Probe"):
				name = "probe"
			}
			at := name
			if path != "" {
				at = path + "." + name
			}
			value, kept := canonical(at, value)
			if !kept || defaults[at] != "" && fmt.Sprint(value) == defaults[at] {
				continue
			}
			m[key] = value
		}
		return m, len(m) > 0 || !emptyIsUnset[path]
	case []any:
		list := make([]any, len(v))
		for i := range v {
			list[i], _ = canonical(path+"[]", v[i])
		}
		return list, len(list) > 0
	case string:
		return v, v != "" || !blankIsUnset[path]
	case bool:
		return v, v || !falseIsUnset[path]
	}
	return v, true
}

// canonicalSpec is a pod spec in one spelling, with the volumes by name: the
// StatefulSet controller reorders them.
func canonicalSpec(spec map[string]any) map[string]any {
	v, _ := canonical("", spec)
	out, _ := v.(map[string]any)
	if out == nil {
		return map[string]any{}
	}
	account, _ := out["serviceAccountName"].(string)
	if old, _ := out["serviceAccount"].(string); account == "" || old == account {
		if account == "" {
			account = old
		}
		delete(out, "serviceAccount") // the old name of the same field
	}
	if account == "" {
		account = "default"
	}
	out["serviceAccountName"] = account
	for _, c := range model.Containers(out) {
		image, _ := c["image"].(string)
		tag := image[strings.LastIndex(image, "/")+1:]
		pull := "IfNotPresent"
		if !strings.Contains(tag, "@") && (!strings.Contains(tag, ":") || strings.HasSuffix(tag, ":latest")) {
			pull = "Always"
		}
		if c["imagePullPolicy"] == pull {
			delete(c, "imagePullPolicy")
		}
		// A pod gets requests from its limits.
		resources := model.Map(c, "resources")
		requests := model.Map(resources, "requests")
		for name, limit := range model.Map(resources, "limits") {
			if reflect.DeepEqual(requests[name], limit) {
				delete(requests, name)
			}
		}
		if requests != nil && len(requests) == 0 {
			delete(resources, "requests")
		}
		// On the host network a container port is the host port.
		if out["hostNetwork"] == true {
			for _, p := range model.Slice(c, "ports") {
				if reflect.DeepEqual(p["hostPort"], p["containerPort"]) {
					delete(p, "hostPort")
				}
			}
		}
	}
	if list, ok := out["volumes"].([]any); ok {
		byName := map[string]any{}
		for i, volume := range list {
			m, _ := volume.(map[string]any)
			name := model.Str(m, "name")
			if _, twice := byName[name]; twice {
				name += "#" + strconv.Itoa(i)
			}
			byName[name] = volume
		}
		out["volumes"] = byName
	}
	return out
}

const (
	tokenVolumePrefix = "kube-api-access-"
	tokenMountPath    = "/var/run/secrets/kubernetes.io/serviceaccount"
)

// allowAdditions removes from the pod spec have what the control plane adds to
// a pod and the template left unset. It returns the template to compare with,
// which is a copy where a controller replaces a part of it, and the fields it
// could not check, for the note.
func (ix *ownerIndex) allowAdditions(have, template map[string]any, owner, pod model.Resource) (map[string]any, []string) {
	// The scheduler binds the pod. The Priority admission plugin resolves the
	// class, the ServiceAccount plugin copies the account's pull secrets.
	for _, field := range []string{"nodeName", "priority", "preemptionPolicy", "imagePullSecrets"} {
		if _, set := template[field]; !set {
			delete(have, field)
		}
	}
	allowTolerations(have, template, owner.Kind())
	var unchecked []string
	// The plugin adds the volume where the pod spec says so, or else where the
	// account does not say false (shouldAutomount).
	name, _ := have["serviceAccountName"].(string)
	mounts, read := ix.accounts[pod.Namespace()+"/"+name]
	wanted, set := template["automountServiceAccountToken"].(bool)
	if set && wanted || !set && (!read || mounts) {
		if allowTokenVolume(have, template, ix.openshift) && !set && !read {
			unchecked = append(unchecked, "spec.volumes")
		}
	}
	ix.allowCompletionIndex(have, template, pod)
	switch owner.Kind() {
	case "DaemonSet":
		template = allowDaemonAffinity(have, template)
	case "StatefulSet":
		template = allowOrdinalFields(have, template, owner, pod)
	}
	if ix.openshift {
		allowSCC(have, template, ix.ranges[pod.Namespace()])
	}
	return template, unchecked
}

// completionIndexKey is the label and annotation that holds the index of a pod
// of an Indexed Job.
const completionIndexKey = "batch.kubernetes.io/job-completion-index"

var wholeNumber = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})$`)

// allowCompletionIndex removes what the Job controller adds to a pod of an
// Indexed Job: the host name <job>-<index> and, to each container, the variable
// JOB_COMPLETION_INDEX in exactly the shape it writes
// (addCompletionIndexEnvVariable). The variable reads a label, or an
// annotation on older releases, which anyone who writes the pod can set, so it
// has to hold a plain number below spec.completions. A container with envFrom
// gets no such variable, since nobody can say which key it would override.
func (ix *ownerIndex) allowCompletionIndex(have, template map[string]any, pod model.Resource) {
	var job model.Resource
	refs, _ := model.Map(pod, "metadata")["ownerReferences"].([]any)
	for _, r := range refs {
		if ref, _ := r.(map[string]any); ref["controller"] == true && ref["kind"] == "Job" {
			uid, _ := ref["uid"].(string)
			job = ix.byUID[uid]
		}
	}
	completions, ok := model.Num(job, "spec", "completions")
	if job.Kind() != "Job" || model.Str(job, "spec", "completionMode") != "Indexed" || !ok {
		return
	}
	index := func(field string) (string, bool) {
		v := model.Str(model.Map(pod, "metadata", field), completionIndexKey)
		n, err := strconv.Atoi(v)
		return v, wholeNumber.MatchString(v) && err == nil && float64(n) < completions
	}
	var added []any
	for _, field := range []string{"labels", "annotations"} {
		v, valid := index(field)
		if !valid {
			continue
		}
		added = append(added, map[string]any{"name": "JOB_COMPLETION_INDEX", "valueFrom": map[string]any{"fieldRef": map[string]any{
			"fieldPath": "metadata." + field + "['" + completionIndexKey + "']"}}})
		if _, wanted := template["hostname"]; !wanted && have["hostname"] == job.Name()+"-"+v {
			delete(have, "hostname")
		}
	}
	for _, list := range []string{"containers", "initContainers"} {
		open := map[string]bool{}
		for _, c := range model.Slice(template, list) {
			open[model.Str(c, "name")] = c["envFrom"] == nil && !slices.ContainsFunc(model.Slice(c, "env"), func(e map[string]any) bool { return e["name"] == "JOB_COMPLETION_INDEX" })
		}
		for _, c := range model.Slice(have, list) {
			env, _ := c["env"].([]any)
			if !open[model.Str(c, "name")] || env == nil {
				continue
			}
			var kept []any
			for _, e := range env {
				if !slices.ContainsFunc(added, func(a any) bool { return reflect.DeepEqual(a, e) }) {
					kept = append(kept, e)
				}
			}
			setOrDelete(c, "env", kept, len(kept) > 0)
		}
	}
}

// allowTolerations removes what the DefaultTolerationSeconds plugin adds to
// every pod and the DaemonSet controller to its pods
// (AddOrUpdateDaemonPodTolerations).
func allowTolerations(have, template map[string]any, ownerKind string) {
	list, _ := have["tolerations"].([]any)
	if list == nil {
		return
	}
	toleration := func(key, effect string) map[string]any {
		return map[string]any{"key": "node.kubernetes.io/" + key, "operator": "Exists", "effect": effect}
	}
	var added []map[string]any
	if ownerKind == "DaemonSet" {
		added = []map[string]any{
			toleration("not-ready", "NoExecute"), toleration("unreachable", "NoExecute"),
			toleration("disk-pressure", "NoSchedule"), toleration("memory-pressure", "NoSchedule"),
			toleration("pid-pressure", "NoSchedule"), toleration("unschedulable", "NoSchedule"),
		}
		if have["hostNetwork"] == true {
			added = append(added, toleration("network-unavailable", "NoSchedule"))
		}
	}
	wanted, _ := template["tolerations"].([]any)
	var kept []any
	for _, t := range list {
		m, _ := t.(map[string]any)
		byDefault := len(m) == 4 && fmt.Sprint(m["tolerationSeconds"]) == "300" &&
			(m["key"] == "node.kubernetes.io/not-ready" || m["key"] == "node.kubernetes.io/unreachable") &&
			m["operator"] == "Exists" && m["effect"] == "NoExecute"
		byController := slices.ContainsFunc(added, func(a map[string]any) bool { return reflect.DeepEqual(a, m) })
		if (byDefault || byController) && !slices.ContainsFunc(wanted, func(w any) bool { return reflect.DeepEqual(w, t) }) {
			continue
		}
		kept = append(kept, t)
	}
	setOrDelete(have, "tolerations", kept, len(kept) > 0)
}

func setOrDelete(m map[string]any, key string, value any, set bool) {
	if set {
		m[key] = value
	} else {
		delete(m, key)
	}
}

// isTokenVolume reports whether a volume has the shape of the one the
// ServiceAccount plugin adds (TokenVolumeSource). OpenShift's adds the service
// CA. The lifetime is compared as text, since readers type numbers their way.
func isTokenVolume(volume any, openshift bool) bool {
	file := func(configMap, key string) any {
		return map[string]any{"configMap": map[string]any{"name": configMap, "items": []any{map[string]any{"key": key, "path": key}}}}
	}
	rest := []any{
		file("kube-root-ca.crt", "ca.crt"),
		map[string]any{"downwardAPI": map[string]any{"items": []any{map[string]any{"path": "namespace",
			"fieldRef": map[string]any{"fieldPath": "metadata.namespace"}}}}},
	}
	if openshift {
		rest = append(rest, file("openshift-service-ca.crt", "service-ca.crt"))
	}
	m, _ := volume.(map[string]any)
	projected := model.Map(m, "projected")
	sources, _ := projected["sources"].([]any)
	if len(m) != 2 || len(projected) != 1 || len(sources) == 0 {
		return false
	}
	first, _ := sources[0].(map[string]any)
	token := model.Map(first, "serviceAccountToken")
	return len(first) == 1 && len(token) == 2 && token["path"] == "token" &&
		fmt.Sprint(token["expirationSeconds"]) == "3607" && reflect.DeepEqual(sources[1:], rest)
}

// allowTokenVolume removes the token volume and its mounts, only in exactly
// the shape and at the path the plugin gives them, and says whether it did.
func allowTokenVolume(have, template map[string]any, openshift bool) (removed bool) {
	volumes := model.Map(have, "volumes")
	for _, name := range slices.Sorted(maps.Keys(volumes)) {
		if !strings.HasPrefix(name, tokenVolumePrefix) || model.Map(template, "volumes")[name] != nil ||
			!isTokenVolume(volumes[name], openshift) {
			continue
		}
		delete(volumes, name)
		removed = true
		mount := map[string]any{"name": name, "mountPath": tokenMountPath, "readOnly": true}
		for _, c := range model.Containers(have) {
			mounts, _ := c["volumeMounts"].([]any)
			var kept []any
			for _, m := range mounts {
				if !reflect.DeepEqual(m, any(mount)) {
					kept = append(kept, m)
				}
			}
			setOrDelete(c, "volumeMounts", kept, len(kept) > 0)
		}
	}
	if volumes != nil && len(volumes) == 0 {
		delete(have, "volumes")
	}
	return removed
}

// allowDaemonAffinity drops the required node affinity that names one node:
// the DaemonSet controller puts it in place of the template's
// (ReplaceDaemonSetPodNodeNameNodeAffinity).
func allowDaemonAffinity(have, template map[string]any) map[string]any {
	const required = "requiredDuringSchedulingIgnoredDuringExecution"
	terms := model.Slice(model.Map(have, "affinity", "nodeAffinity", required), "nodeSelectorTerms")
	if len(terms) != 1 || len(terms[0]) != 1 {
		return template
	}
	fields := model.Slice(terms[0], "matchFields")
	if len(fields) != 1 || fields[0]["key"] != "metadata.name" || fields[0]["operator"] != "In" {
		return template
	}
	if values, _ := fields[0]["values"].([]any); len(values) != 1 {
		return template
	}
	without := func(spec map[string]any) map[string]any {
		out := maps.Clone(spec)
		affinity := maps.Clone(model.Map(spec, "affinity"))
		node := maps.Clone(model.Map(affinity, "nodeAffinity"))
		delete(node, required)
		setOrDelete(affinity, "nodeAffinity", node, len(node) > 0)
		setOrDelete(out, "affinity", affinity, len(affinity) > 0)
		return out
	}
	trimmed := without(have)
	setOrDelete(have, "affinity", trimmed["affinity"], trimmed["affinity"] != nil)
	return without(template)
}

// allowOrdinalFields drops what the StatefulSet controller gives each pod: its
// host name, the service as subdomain (initIdentity) and a volume for each
// claim template (updateStorage).
func allowOrdinalFields(have, template map[string]any, set, pod model.Resource) map[string]any {
	ordinal, found := strings.CutPrefix(pod.Name(), set.Name()+"-")
	if n, err := strconv.Atoi(ordinal); !found || err != nil || n < 0 {
		return template
	}
	for field, value := range map[string]string{"hostname": pod.Name(), "subdomain": model.Str(set, "spec", "serviceName")} {
		if _, wanted := template[field]; !wanted && value != "" && have[field] == value {
			delete(have, field)
		}
	}
	volumes := model.Map(have, "volumes")
	wanted := maps.Clone(model.Map(template, "volumes"))
	for _, claim := range model.Slice(model.Map(set, "spec"), "volumeClaimTemplates") {
		name := model.Str(claim, "metadata", "name")
		added := map[string]any{"name": name, "persistentVolumeClaim": map[string]any{"claimName": name + "-" + pod.Name()}}
		if reflect.DeepEqual(volumes[name], any(added)) {
			delete(volumes, name)
			delete(wanted, name)
		}
	}
	out := maps.Clone(template)
	setOrDelete(out, "volumes", wanted, len(wanted) > 0)
	if volumes != nil && len(volumes) == 0 {
		delete(have, "volumes")
	}
	return out
}

// sccRanges is what OpenShift gave a namespace to admit pods with, read from
// its annotations. The zero value allows nothing.
type sccRanges struct {
	level      string // openshift.io/sa.scc.mcs
	uids       idBlock
	firstGroup int64 // of openshift.io/sa.scc.supplemental-groups, else the uid range
}

type idBlock struct{ first, last int64 }

// parseBlock reads "first/size" or "first-last" (uid.ParseBlock).
func parseBlock(text string) (idBlock, bool) {
	a, b, sized := strings.Cut(text, "/")
	if !sized {
		var ok bool
		if a, b, ok = strings.Cut(text, "-"); !ok {
			return idBlock{}, false
		}
	}
	first, err := strconv.ParseInt(a, 10, 64)
	second, also := strconv.ParseInt(b, 10, 64)
	if err != nil || also != nil || first <= 0 {
		return idBlock{}, false
	}
	if sized {
		second += first - 1
	}
	return idBlock{first, second}, second >= first
}

// namespaceRanges reads the annotations of a Namespace or Project.
func namespaceRanges(ns model.Resource) sccRanges {
	annotation := func(key string) string { return model.Str(ns, "metadata", "annotations", key) }
	out := sccRanges{level: annotation("openshift.io/sa.scc.mcs")}
	out.uids, _ = parseBlock(annotation("openshift.io/sa.scc.uid-range"))
	groups := annotation("openshift.io/sa.scc.supplemental-groups")
	if groups == "" {
		groups = annotation("openshift.io/sa.scc.uid-range")
	}
	first, _, _ := strings.Cut(groups, ",")
	block, _ := parseBlock(first)
	out.firstGroup = block.first
	return out
}

// allowSCC removes what SCC admission fills into a pod on OpenShift
// (CreatePodSecurityContext and CreateContainerSecurityContext). Each field
// goes only where the template left it unset, on the container and for the
// whole pod, and only in a value that admission takes from the namespace or
// that takes rights away: the group and SELinux level of the namespace, a uid
// of its range, the runtime's seccomp profile. Rules judge these fields, so any
// other value counts as a difference.
func allowSCC(have, template map[string]any, ns sccRanges) {
	number := func(v any) (int64, bool) {
		n, err := strconv.ParseInt(fmt.Sprintf("%v", v), 10, 64)
		if f, isFloat := v.(float64); isFloat {
			n, err = int64(f), nil
			if f != float64(n) {
				return 0, false
			}
		}
		return n, err == nil && n > 0
	}
	ofRange := func(v any) bool {
		n, ok := number(v)
		return ok && n >= ns.uids.first && n <= ns.uids.last
	}
	firstGroup := func(v any) bool {
		n, ok := number(v)
		return ok && n == ns.firstGroup
	}
	onlyLevel := func(v any) bool {
		m, _ := v.(map[string]any)
		return len(m) == 1 && ns.level != "" && m["level"] == ns.level
	}
	runtimeDefault := func(v any) bool {
		return reflect.DeepEqual(v, any(map[string]any{"type": "RuntimeDefault"}))
	}
	podWanted := model.Map(template, "securityContext")
	strip := func(sc, wanted map[string]any, allowed map[string]func(any) bool) {
		for field, ok := range allowed {
			_, here := wanted[field]
			_, whole := podWanted[field]
			if !here && !whole && ok(sc[field]) {
				delete(sc, field)
			}
		}
	}
	if sc := model.Map(have, "securityContext"); sc != nil {
		strip(sc, nil, map[string]func(any) bool{"fsGroup": firstGroup, "seLinuxOptions": onlyLevel, "seccompProfile": runtimeDefault})
		if len(sc) == 0 {
			delete(have, "securityContext")
		}
	}
	for _, list := range []string{"containers", "initContainers"} {
		wanted := map[string]map[string]any{}
		for _, c := range model.Slice(template, list) {
			wanted[model.Str(c, "name")] = model.Map(c, "securityContext")
		}
		for _, c := range model.Slice(have, list) {
			sc := model.Map(c, "securityContext")
			if sc == nil {
				continue
			}
			want := wanted[model.Str(c, "name")]
			strip(sc, want, map[string]func(any) bool{
				"runAsUser": ofRange, "seLinuxOptions": onlyLevel, "seccompProfile": runtimeDefault,
				"runAsNonRoot":             func(v any) bool { return v == true },
				"allowPrivilegeEscalation": func(v any) bool { return v == false },
			})
			if caps := model.Map(sc, "capabilities"); caps != nil && model.Map(want, "capabilities")["drop"] == nil {
				delete(caps, "drop")
				if len(caps) == 0 && model.Map(want, "capabilities") == nil {
					delete(sc, "capabilities")
				}
			}
			if len(sc) == 0 {
				delete(c, "securityContext")
			}
		}
	}
}
