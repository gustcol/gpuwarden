// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package records

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/model"
)

// The reader for saved `kubectl get pods,jobs -A -o json` output and for the
// audit log of the API server.
//
// Audit format: audit.k8s.io/v1 Event, one JSON object per line, as the log
// backend writes it.
// https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/

type kubeMeta struct {
	UID       string     `json:"uid"`
	Name      string     `json:"name"`
	Generate  string     `json:"generateName"`
	Namespace string     `json:"namespace"`
	Created   *time.Time `json:"creationTimestamp"`
	Owners    []struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		UID        string `json:"uid"`
		Controller bool   `json:"controller"`
	} `json:"ownerReferences"`
}

type kubeContainer struct {
	Resources     map[string]any `json:"resources"`
	RestartPolicy string         `json:"restartPolicy"`
}

type kubePodSpec struct {
	NodeName       string            `json:"nodeName"`
	Containers     []kubeContainer   `json:"containers"`
	InitContainers []kubeContainer   `json:"initContainers"`
	Claims         []json.RawMessage `json:"resourceClaims"`
}

type kubeObject struct {
	Kind     string   `json:"kind"`
	Metadata kubeMeta `json:"metadata"`
	Spec     struct {
		kubePodSpec
		Parallelism *int `json:"parallelism"`
		Template    struct {
			Spec kubePodSpec `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
	Status struct {
		Phase          string     `json:"phase"`
		StartTime      *time.Time `json:"startTime"`
		CompletionTime *time.Time `json:"completionTime"`
		Active         int        `json:"active"`
		Conditions     []struct {
			Type   string     `json:"type"`
			Status string     `json:"status"`
			Since  *time.Time `json:"lastTransitionTime"`
		} `json:"conditions"`
		ContainerStatuses []struct {
			State struct {
				Terminated *struct {
					FinishedAt *time.Time `json:"finishedAt"`
				} `json:"terminated"`
			} `json:"state"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

// gpus counts the GPUs a pod spec asks for, as the scheduler adds them up: the
// containers and the sidecars (init containers with restartPolicy Always) run
// together, and an ordinary init container runs beside the sidecars before it.
// A limit wins over a request. It is -1 when the spec has DRA claims (what
// they hold is not in the pod) or a quantity cannot be read.
// https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/#resource-sharing-within-containers
func (s kubePodSpec) gpus() int {
	if len(s.Claims) > 0 {
		return -1
	}
	known := true
	count := func(c kubeContainer) (n int) {
		seen := map[string]bool{}
		for _, section := range []string{"limits", "requests"} {
			m, _ := c.Resources[section].(map[string]any)
			for name, q := range m {
				if seen[name] || !model.IsGPUResource(name, nil) {
					continue
				}
				seen[name] = true
				v, ok := model.QuantityInt(q)
				if !ok || v < 0 || v > 1_000_000 {
					known = false
					continue
				}
				n += v
			}
		}
		return n
	}
	sum, sidecars, most := 0, 0, 0
	for _, c := range s.InitContainers {
		if c.RestartPolicy == "Always" {
			sidecars += count(c)
			most = max(most, sidecars)
		} else {
			most = max(most, sidecars+count(c))
		}
	}
	for _, c := range s.Containers {
		sum += count(c)
	}
	sum += sidecars
	if !known || len(s.Containers) == 0 {
		return -1
	}
	return min(max(sum, most), 1_000_000)
}

// Kube turns saved API output (a List, PodList or JobList of pods and jobs)
// and audit log files into job events. The user of an object is the user the
// API server authenticated for the request that created it, taken from the
// audit log only. Annotations and labels are not read.
func Kube(objects, audit []io.Reader) ([]events.Event, Stats, error) {
	var st Stats
	creates, err := readAudit(audit, &st)
	if err != nil {
		return nil, st, err
	}
	var items []kubeObject
	for _, r := range objects {
		more, err := readObjects(r, &st)
		if err != nil {
			return nil, st, err
		}
		items = append(items, more...)
	}
	// The Jobs that are known to exist, by uid, with their namespace.
	jobs := map[string]string{}
	for _, c := range creates.all {
		if c.resource == "jobs" && c.uid != "" {
			jobs[c.uid] = c.namespace
		}
	}
	for _, o := range items {
		if o.Kind == "Job" {
			jobs[text(o.Metadata.UID)] = text(o.Metadata.Namespace)
		}
	}
	var out []events.Event
	var unnamed []unnamedObject
	seen := map[string]bool{}
	for _, o := range items {
		e, resource, ok := objectEvent(o, &st)
		if !ok {
			continue
		}
		if seen[o.Metadata.UID] {
			st.note("objects listed twice were written once, as first read")
			continue
		}
		seen[o.Metadata.UID] = true
		if len(audit) > 0 {
			creates.name(&e, resource, o.Metadata, &st)
			if e.User == "" && o.Metadata.Generate != "" {
				unnamed = append(unnamed, unnamedObject{resource, e.Namespace, *o.Metadata.Created})
			}
		} else {
			st.note("objects have no user: no audit log was given")
		}
		if resource == "pods" {
			linkJob(&e, o.Metadata, jobs, &st)
		}
		if out, err = add(out, e, &st); err != nil {
			return nil, st, err
		}
	}
	nameless := pairNameless(creates, unnamed)
	// A create without a saved object: deleted before the objects were saved.
	for _, c := range creates.all {
		if c.used || (c.uid != "" && seen[c.uid]) {
			continue
		}
		if nameless[c] {
			st.notJudged("create records without a name (generateName at audit level Metadata) that fit a saved object: its user is unknown")
			continue
		}
		st.note("jobs and pods known from the audit log only, such as deleted ones: state, nodes and GPUs are unknown")
		created := c.received
		e := events.Event{Kind: events.KindJob, Source: "kube_audit", Time: created, User: c.user,
			Namespace: c.namespace, Job: &events.Job{State: "other", Name: c.objName, Submit: &created, GPUs: -1, AsUser: c.asUser}}
		if c.uid != "" {
			e.JobID = "k8s:" + c.uid
		}
		if c.resource == "pods" {
			e.Pod, e.PodUID = c.objName, c.uid
		}
		if out, err = add(out, e, &st); err != nil {
			return nil, st, err
		}
	}
	logins, err := apiLogins(creates.all, &st)
	if err != nil {
		return nil, st, err
	}
	return append(out, logins...), st, nil
}

// apiLogins gives one login per user, source address and hour of the create
// requests. The controllers of the cluster are not logins of anybody.
func apiLogins(all []*create, st *Stats) ([]events.Event, error) {
	var out []events.Event
	seen := map[string]bool{}
	for _, c := range all {
		if c.source == "" || strings.HasPrefix(c.user, "system:kube-") || strings.HasPrefix(c.user, "system:node:") ||
			strings.HasPrefix(c.user, "system:serviceaccount:kube-system:") {
			continue
		}
		key := c.user + "\x00" + c.source + "\x00" + c.received.UTC().Format("2006-01-02T15")
		if seen[key] {
			continue
		}
		seen[key] = true
		var err error
		out, err = add(out, events.Event{Kind: events.KindLogin, Source: "kube_audit", Time: c.received, User: c.user,
			Login: &events.Login{Service: "kube-apiserver", Outcome: "accepted", Source: c.source, SourceNet: events.SourceNet(c.source)}}, st)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// jobControllers are the names the job controller of the cluster signs in as:
// its service account, or the controller manager itself when it runs without
// --use-service-account-credentials.
// https://kubernetes.io/docs/reference/access-authn-authz/rbac/#controller-roles
var jobControllers = []string{"system:serviceaccount:kube-system:job-controller", "system:kube-controller-manager"}

// linkJob gives a pod the job id of its Job. Whoever creates a pod writes its
// owner references, so one counts only when the Job is known in the namespace
// of the pod and the job controller made the pod.
func linkJob(e *events.Event, m kubeMeta, jobs map[string]string, st *Stats) {
	for _, o := range m.Owners {
		if !o.Controller || o.Kind != "Job" || o.APIVersion != "batch/v1" {
			continue
		}
		uid := text(o.UID)
		if ns, ok := jobs[uid]; ok && uid != "" && ns == e.Namespace && e.Job.AsUser == "" && slices.Contains(jobControllers, e.User) {
			e.JobID = "k8s:" + uid
		} else {
			// Without a create record for the pod nothing speaks against
			// its owner; there is only nothing that confirms it.
			const why = "pods whose Job cannot be confirmed: their jobId is their own"
			if e.User == "" {
				st.note(why)
			} else {
				st.notJudged(why)
			}
		}
		return
	}
}

// unnamedObject is a saved object whose name the server generated and whose
// create record was not found.
type unnamedObject struct {
	resource, namespace string
	at                  time.Time
}

// pairNameless finds the create records without a name that belong to one such
// object: only one record fits it and it fits only one object. Writing both
// would show one pod twice.
func pairNameless(c creates, objects []unnamedObject) map[*create]bool {
	byPlace := map[string][]*create{}
	for _, n := range c.all {
		if !n.used && n.objName == "" && n.uid == "" {
			key := createKey(n.resource, n.namespace, "")
			byPlace[key] = append(byPlace[key], n)
		}
	}
	fits := map[*create]int{}
	var only []*create
	for _, o := range objects {
		var fit []*create
		for _, n := range byPlace[createKey(o.resource, o.namespace, "")] {
			if n.holds(o.at) {
				fit = append(fit, n)
				fits[n]++
			}
		}
		if len(fit) == 1 {
			only = append(only, fit[0])
		}
	}
	out := map[*create]bool{}
	for _, n := range only {
		out[n] = fits[n] == 1
	}
	return out
}

// holds says whether an object made at this whole second can be of the
// request: the API server sets the creation time while it handles it.
func (n *create) holds(at time.Time) bool {
	return !at.Before(n.received.Truncate(time.Second)) && !at.After(n.done)
}

// maxObjectBytes bounds one object of a list. etcd holds 1.5 MiB by default.
const maxObjectBytes = 8 << 20

// readObjects reads one saved document: a list, or a single pod or job. The
// items are decoded one at a time: a small file can hold millions of them.
func readObjects(r io.Reader, st *Stats) ([]kubeObject, error) {
	data, err := readWhole(r, maxDocumentBytes)
	if err != nil {
		return nil, err
	}
	bad := errors.New("not a JSON document (use kubectl get -o json); it may be cut off")
	if !json.Valid(data) {
		return nil, bad
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, bad
	}
	var listKind, next string
	var out []kubeObject
	n := 0
	item := func(raw []byte) {
		var o kubeObject
		switch {
		case len(raw) > maxObjectBytes:
			st.notJudged("objects over 8 MiB were not read")
		case json.Unmarshal(raw, &o) != nil:
			st.notJudged("objects could not be read")
		default:
			out = append(out, o)
		}
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, bad
		}
		var raw json.RawMessage
		if key != "items" {
			if dec.Decode(&raw) != nil {
				return nil, bad
			}
			switch key {
			case "kind":
				_ = json.Unmarshal(raw, &listKind) // not a string: refused below
			case "metadata":
				var m struct {
					Continue string `json:"continue"`
				}
				_ = json.Unmarshal(raw, &m) // a single object has other fields
				next = m.Continue
			}
			continue
		}
		if t, err := dec.Token(); err != nil || t != json.Delim('[') {
			return nil, errors.New("items is not a list")
		}
		for dec.More() {
			if n++; n > maxEvents {
				return nil, fmt.Errorf("more than %d objects in one file", maxEvents)
			}
			if dec.Decode(&raw) != nil {
				return nil, bad
			}
			item(raw)
		}
		if _, err := dec.Token(); err != nil {
			return nil, bad
		}
	}
	var kind string
	switch listKind {
	case "Pod", "Job":
		item(data)
	case "List":
	case "PodList", "JobList":
		kind = strings.TrimSuffix(listKind, "List") // the items of an API list carry no kind
	default:
		return nil, errors.New("not a List, PodList, JobList, Pod or Job")
	}
	if next != "" {
		st.notJudged("an object file is one page of a longer list")
	}
	for i := range out {
		if out[i].Kind == "" {
			out[i].Kind = kind
		}
	}
	return out, nil
}

func objectEvent(o kubeObject, st *Stats) (e events.Event, resource string, ok bool) {
	m := o.Metadata
	switch o.Kind {
	case "Pod":
		resource = "pods"
	case "Job":
		resource = "jobs"
	default:
		st.note("objects that are not pods or jobs were skipped")
		return e, "", false
	}
	if m.UID == "" || m.Name == "" || m.Namespace == "" || m.Created == nil || len(m.Name)+len(m.Namespace)+len(m.UID) > maxNameBytes {
		st.notJudged("pods or jobs without name, namespace, uid or creation time")
		return e, "", false
	}
	created := *m.Created
	j := &events.Job{Name: text(m.Name), Submit: &created}
	e = events.Event{Kind: events.KindJob, Source: "kube", Time: created, Namespace: text(m.Namespace), JobID: "k8s:" + text(m.UID), Job: j}
	j.Start = o.Status.StartTime
	if o.Kind == "Pod" {
		e.Pod, e.PodUID = j.Name, text(m.UID)
		e.Node = text(o.Spec.NodeName)
		j.GPUs = o.Spec.gpus()
		switch o.Status.Phase {
		case "Pending":
			j.State = "pending"
		case "Running":
			j.State = "running"
		case "Succeeded", "Failed":
			j.State = "completed"
			if o.Status.Phase == "Failed" {
				j.State = "failed"
			}
			for _, c := range o.Status.ContainerStatuses {
				if t := c.State.Terminated; t != nil && t.FinishedAt != nil && (j.End == nil || t.FinishedAt.After(*j.End)) {
					j.End = t.FinishedAt
				}
			}
		default:
			j.State = "other"
		}
		if e.Node != "" {
			j.Nodes = []string{e.Node}
		}
	} else {
		// A Job asks for what one pod asks for, times the pods it runs at once.
		parallel := 1
		if o.Spec.Parallelism != nil {
			parallel = *o.Spec.Parallelism
		}
		if j.GPUs = o.Spec.Template.Spec.gpus(); j.GPUs > 0 {
			j.GPUs = int(min(int64(j.GPUs)*int64(min(max(parallel, 0), 1_000_000)), 1_000_000))
		}
		j.State = "pending"
		if o.Status.Active > 0 {
			j.State = "running"
		}
		j.End = o.Status.CompletionTime
		for _, c := range o.Status.Conditions {
			if c.Status == "True" && c.Type == "Complete" {
				j.State = "completed"
			}
			if c.Status == "True" && c.Type == "Failed" {
				j.State, j.End = "failed", c.Since
			}
		}
	}
	// A count that a claim holds is not missing from the input: the record says
	// that it is unknown, and that is all the input says.
	spec := o.Spec.kubePodSpec
	if o.Kind == "Job" {
		spec = o.Spec.Template.Spec
	}
	claims := spec.Claims
	spec.Claims = nil // to see whether the rest can be read
	switch {
	case j.GPUs >= 0:
	case len(claims) > 0 && spec.gpus() >= 0:
		st.note("pods or jobs with DRA claims: their GPU count is not known (gpus is -1)")
	default:
		st.notJudged("pods or jobs whose GPU count cannot be read (gpus is -1)")
	}
	return e, resource, true
}

// create is one successful create request of a pod or job.
type create struct {
	resource, namespace, objName, uid string
	user, asUser                      string
	source                            string // the address the request came from
	received, done                    time.Time
	used                              bool
}

type creates struct {
	// first is when the oldest record of the logs was written, of any kind.
	first  time.Time
	all    []*create
	byUID  map[string][]*create
	byName map[string][]*create
}

func createKey(resource, namespace, name string) string {
	return resource + "/" + namespace + "/" + name
}

type auditEvent struct {
	Kind       string `json:"kind"`
	APIVersion string `json:"apiVersion"`
	Stage      string `json:"stage"`
	Verb       string `json:"verb"`
	RequestURI string `json:"requestURI"`
	User       struct {
		Username string `json:"username"`
	} `json:"user"`
	Impersonated *struct {
		Username string `json:"username"`
	} `json:"impersonatedUser"`
	ObjectRef *struct {
		Resource    string `json:"resource"`
		Namespace   string `json:"namespace"`
		Name        string `json:"name"`
		APIGroup    string `json:"apiGroup"`
		Subresource string `json:"subresource"`
	} `json:"objectRef"`
	Response *struct {
		Code int `json:"code"`
	} `json:"responseStatus"`
	// All but the last entry are what the client sent in headers.
	SourceIPs []string        `json:"sourceIPs"`
	Object    json.RawMessage `json:"responseObject"`
	Received  time.Time       `json:"requestReceivedTimestamp"`
	Done      time.Time       `json:"stageTimestamp"`
}

func readAudit(logs []io.Reader, st *Stats) (creates, error) {
	c := creates{byUID: map[string][]*create{}, byName: map[string][]*create{}}
	// Only a record that is there twice, as in overlapping files, is dropped.
	// A client chooses the audit id (the Audit-ID header).
	lines := repeats{}
	for _, r := range logs {
		err := eachJSONLine(r, st, func(_ int, line []byte) error {
			var a auditEvent
			if json.Unmarshal(line, &a) != nil || a.Kind != "Event" || a.APIVersion != "audit.k8s.io/v1" {
				st.notJudged("audit log " + reasonBadLine)
				return nil
			}
			// The time a record was written: a long watch is logged when it
			// ends, with the time it was opened.
			if !a.Done.IsZero() && (c.first.IsZero() || a.Done.Before(c.first)) {
				c.first = a.Done
			}
			o := a.ObjectRef
			// Server side apply creates with patch and answers 201.
			if a.Stage != "ResponseComplete" || o == nil || o.Subresource != "" ||
				!(o.Resource == "pods" && o.APIGroup == "" || o.Resource == "jobs" && o.APIGroup == "batch") ||
				a.Response == nil || a.Response.Code < 200 || a.Response.Code > 299 ||
				!(a.Verb == "create" || (a.Verb == "patch" || a.Verb == "apply") && a.Response.Code == 201) {
				return nil
			}
			// A dry run is what the server takes for one: the decoded query
			// has the key dryRun. A client can put that text in other places.
			uri, err := url.ParseRequestURI(a.RequestURI)
			if err != nil && a.RequestURI != "" {
				st.notJudged("audit records of a create with a request URI that cannot be read")
				return nil
			}
			if err == nil && uri.Query().Has("dryRun") {
				return nil
			}
			if lines.seen(line, st) {
				return nil
			}
			var obj struct {
				Kind     string `json:"kind"`
				Metadata struct {
					UID  string `json:"uid"`
					Name string `json:"name"`
				} `json:"metadata"`
			}
			if len(a.Object) > 0 && json.Unmarshal(a.Object, &obj) == nil && obj.Kind != "Status" {
				if o.Name == "" {
					o.Name = obj.Metadata.Name
				}
			} else {
				obj.Metadata.UID = ""
			}
			if a.User.Username == "" || o.Namespace == "" || a.Received.IsZero() || a.Done.IsZero() ||
				len(a.User.Username)+len(o.Namespace)+len(o.Name)+len(obj.Metadata.UID) > 4*maxNameBytes {
				st.notJudged("audit records of a create without user, namespace or time")
				return nil
			}
			n := &create{resource: o.Resource, namespace: text(o.Namespace), objName: text(o.Name), uid: text(obj.Metadata.UID),
				user: text(a.User.Username), received: a.Received, done: a.Done}
			if len(a.SourceIPs) > 0 {
				if addr, err := netip.ParseAddr(a.SourceIPs[len(a.SourceIPs)-1]); err == nil {
					n.source = addr.WithZone("").Unmap().String()
				}
			}
			if a.Impersonated != nil {
				n.asUser = text(a.Impersonated.Username)
			}
			if len(c.all) >= maxEvents {
				return fmt.Errorf("more than %d create records", maxEvents)
			}
			c.all = append(c.all, n)
			if n.uid != "" {
				c.byUID[n.uid] = append(c.byUID[n.uid], n)
			}
			key := createKey(n.resource, n.namespace, n.objName)
			c.byName[key] = append(c.byName[key], n)
			return nil
		})
		if err != nil {
			return c, err
		}
	}
	return c, nil
}

// name sets the user of an object from the create request that made it. With
// a uid in the audit record that decides. Without one (audit level Metadata)
// the name must match and the creation time, which the API server sets while
// it handles the request, must lie inside it. Two requests that fit and
// disagree name nobody.
func (c creates) name(e *events.Event, resource string, m kubeMeta, st *Stats) {
	fit := c.byUID[text(m.UID)]
	if len(fit) == 0 {
		at := *m.Created // whole seconds
		for _, n := range c.byName[createKey(resource, text(m.Namespace), text(m.Name))] {
			if n.uid == "" && n.holds(at) {
				fit = append(fit, n)
			}
		}
	}
	for _, n := range fit {
		n.used = true
	}
	switch {
	case len(fit) == 0 && m.Created.Before(c.first.Truncate(time.Second)):
		st.note("pods or jobs older than the audit log: their user is unknown")
	case len(fit) == 0:
		st.notJudged("pods or jobs without a create record in the audit log: their user is unknown")
	case slices.ContainsFunc(fit, func(n *create) bool { return n.user != fit[0].user || n.asUser != fit[0].asUser }):
		st.notJudged("pods or jobs that more than one create request fits: their user is unknown")
	default:
		e.User, e.Job.AsUser = fit[0].user, fit[0].asUser
	}
}
