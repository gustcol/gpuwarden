// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"encoding/json"
	"sort"
)

const mainContainer = "main"

// Resources are the requests and limits of one container. The tenant
// ResourceQuota counts limits and rejects pods without them.
type Resources struct {
	CPUReq, MemReq, CPULim, MemLim string
}

// DefaultResources is enough for a shell script.
var DefaultResources = Resources{CPUReq: "50m", MemReq: "64Mi", CPULim: "100m", MemLim: "128Mi"}

// Mount mounts a volume into a container.
type Mount struct{ Name, Path string }

// Container is one container of a probe pod.
type Container struct {
	Name      string
	Image     string
	Command   []string
	Env       map[string]string
	Res       *Resources // nil means DefaultResources
	GPU       bool       // limit nvidia.com/gpu: 1
	Mounts    []Mount
	Port      int      // containerPort, 0 for none
	ReadyExec []string // readiness probe command, empty for none
}

// Volume is an emptyDir or a hostPath. Host paths only appear in broken mode.
type Volume struct {
	Name      string
	HostPath  string // when set, a hostPath volume
	HostType  string // hostPath type, for example DirectoryOrCreate
	Memory    bool   // emptyDir medium Memory
	SizeLimit string // emptyDir sizeLimit
}

// PodSpec is everything needed to render one probe pod.
type PodSpec struct {
	Name, Namespace, Probe, RunID string
	Node                          string // empty lets the scheduler choose
	Privileged                    bool   // lab namespace only
	HostPID                       bool   // lab namespace only, B7's witness
	OpenShift                     bool
	Init                          []Container
	Main                          Container
	Volumes                       []Volume
	// Schedule places the pod with a nodeSelector on kubernetes.io/hostname
	// plus Tolerations instead of nodeName, so the scheduler, taints and
	// admission controllers (Kueue, Volcano, DRA) still apply.
	Schedule     bool
	Tolerations  []Toleration
	RuntimeClass string // runtimeClassName, empty for the cluster default
	// DeadlineSeconds ends the pod even when nobody deletes it. 0 sets none.
	DeadlineSeconds int
	GPUResource     string // resource key for Container.GPU, default nvidia.com/gpu
}

// Toleration lets a pod onto a tainted node.
type Toleration struct{ Key, Operator, Value, Effect string }

func (t Toleration) object() map[string]any {
	o := map[string]any{"key": t.Key, "operator": t.Operator, "effect": t.Effect}
	if t.Value != "" {
		o["value"] = t.Value
	}
	return o
}

func (p PodSpec) gpuResource() string {
	if p.GPUResource == "" {
		return gpuKey
	}
	return p.GPUResource
}

// Labels are put on every pod so cleanup can find exactly this run's pods.
func (p PodSpec) Labels() map[string]string {
	return map[string]string{
		ManagedByLabel: ManagedByValue,
		RunLabel:       p.RunID,
		ProbeLabel:     p.Probe,
	}
}

func (p PodSpec) security() map[string]any {
	if p.Privileged {
		return map[string]any{"privileged": true}
	}
	// Passes Pod Security "restricted" and the OpenShift restricted-v2 SCC.
	// runAsUser is only set on plain Kubernetes: restricted-v2 assigns the UID
	// itself and rejects one outside the namespace range.
	sc := map[string]any{
		"runAsNonRoot":             true,
		"allowPrivilegeEscalation": false,
		"seccompProfile":           map[string]any{"type": "RuntimeDefault"},
		"capabilities":             map[string]any{"drop": []any{"ALL"}},
	}
	if !p.OpenShift {
		sc["runAsUser"] = 1001
	}
	return sc
}

func (p PodSpec) container(c Container) map[string]any {
	res := DefaultResources
	if c.Res != nil {
		res = *c.Res
	}
	limits := map[string]any{"cpu": res.CPULim, "memory": res.MemLim}
	requests := map[string]any{"cpu": res.CPUReq, "memory": res.MemReq}
	if c.GPU {
		limits[p.gpuResource()] = "1"
		requests[p.gpuResource()] = "1"
	}
	o := map[string]any{
		"name":            c.Name,
		"image":           c.Image,
		"command":         toAny(c.Command),
		"securityContext": p.security(),
		"resources":       map[string]any{"requests": requests, "limits": limits},
	}
	if len(c.Env) > 0 {
		keys := make([]string, 0, len(c.Env))
		for k := range c.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var env []any
		for _, k := range keys {
			env = append(env, map[string]any{"name": k, "value": c.Env[k]})
		}
		o["env"] = env
	}
	if len(c.Mounts) > 0 {
		var m []any
		for _, v := range c.Mounts {
			m = append(m, map[string]any{"name": v.Name, "mountPath": v.Path})
		}
		o["volumeMounts"] = m
	}
	if c.Port > 0 {
		o["ports"] = []any{map[string]any{"containerPort": c.Port}}
	}
	if len(c.ReadyExec) > 0 {
		o["readinessProbe"] = map[string]any{
			"exec":          map[string]any{"command": toAny(c.ReadyExec)},
			"periodSeconds": 1, "timeoutSeconds": 3, "failureThreshold": 60,
		}
	}
	return o
}

func toAny(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

func volume(v Volume) map[string]any {
	o := map[string]any{"name": v.Name}
	if v.HostPath != "" {
		hp := map[string]any{"path": v.HostPath}
		if v.HostType != "" {
			hp["type"] = v.HostType
		}
		o["hostPath"] = hp
		return o
	}
	ed := map[string]any{}
	if v.Memory {
		ed["medium"] = "Memory"
	}
	if v.SizeLimit != "" {
		ed["sizeLimit"] = v.SizeLimit
	}
	o["emptyDir"] = ed
	return o
}

// Object renders the pod as a generic object.
func (p PodSpec) Object() map[string]any {
	labels := map[string]any{}
	for k, v := range p.Labels() {
		labels[k] = v
	}
	main := p.Main
	main.Name = mainContainer
	spec := map[string]any{
		"restartPolicy":                "Never",
		"automountServiceAccountToken": false,
		"containers":                   []any{p.container(main)},
	}
	if len(p.Init) > 0 {
		var ic []any
		for _, c := range p.Init {
			ic = append(ic, p.container(c))
		}
		spec["initContainers"] = ic
	}
	if p.DeadlineSeconds > 0 {
		spec["activeDeadlineSeconds"] = p.DeadlineSeconds
	}
	if p.HostPID {
		spec["hostPID"] = true
	}
	switch {
	case p.Node != "" && p.Schedule:
		spec["nodeSelector"] = map[string]any{"kubernetes.io/hostname": p.Node}
		if len(p.Tolerations) > 0 {
			var ts []any
			for _, t := range p.Tolerations {
				ts = append(ts, t.object())
			}
			spec["tolerations"] = ts
		}
	case p.Node != "":
		spec["nodeName"] = p.Node
	}
	if p.RuntimeClass != "" {
		spec["runtimeClassName"] = p.RuntimeClass
	}
	if len(p.Volumes) > 0 {
		var vs []any
		for _, v := range p.Volumes {
			vs = append(vs, volume(v))
		}
		spec["volumes"] = vs
	}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": p.Name, "namespace": p.Namespace, "labels": labels},
		"spec":       spec,
	}
}

// JSON renders the manifest. kubectl and oc accept JSON on stdin.
func (p PodSpec) JSON() ([]byte, error) {
	return json.MarshalIndent(p.Object(), "", "  ")
}
