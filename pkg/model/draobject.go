// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"math"
	"strings"
	"time"
)

// DRAObject is a DeviceClass, ResourceClaim or ResourceClaimTemplate with only
// the fields a DRAIndex reads. Decoding straight into it costs a small part of
// the memory a generic map takes, which matters for a process with a low
// memory limit.
type DRAObject struct {
	Metadata struct {
		Name              string `json:"name"`
		Namespace         string `json:"namespace"`
		UID               string `json:"uid"`
		CreationTimestamp string `json:"creationTimestamp"`
	} `json:"metadata"`
	Spec struct {
		Devices   draDevices `json:"devices"` // of a claim
		Selectors []struct {
			CEL struct {
				Expression string `json:"expression"`
			} `json:"cel"`
		} `json:"selectors"` // of a class
		Spec struct {
			Devices draDevices `json:"devices"`
		} `json:"spec"` // of a template
	} `json:"spec"`
	Status struct {
		Allocation *struct {
			Devices struct {
				Results []struct {
					Driver  string `json:"driver"`
					Request string `json:"request"`
				} `json:"results"`
			} `json:"devices"`
			NodeSelector struct {
				Terms []struct {
					MatchFields []struct {
						Key      string   `json:"key"`
						Operator string   `json:"operator"`
						Values   []string `json:"values"`
					} `json:"matchFields"`
				} `json:"nodeSelectorTerms"`
			} `json:"nodeSelector"`
		} `json:"allocation"`
	} `json:"status"`
}

type draDevices struct {
	Requests []struct {
		Name string `json:"name"`
		draChoice
		Exactly        *draChoice  `json:"exactly"`
		FirstAvailable []draChoice `json:"firstAvailable"`
	} `json:"requests"`
}

type draChoice struct {
	Class string   `json:"deviceClassName"`
	Mode  string   `json:"allocationMode"`
	Count *float64 `json:"count"`
}

func (c draChoice) choice(class string) claimChoice {
	out := claimChoice{class: class}
	switch c.Mode {
	case "", "ExactCount":
		out.counted = c.Count == nil || *c.Count >= 1 && *c.Count == math.Trunc(*c.Count)
	case "All":
		out.all = true
	}
	return out
}

// Size is about the memory in bytes an index takes to keep o.
func (o *DRAObject) Size() int {
	n := 400 + 3*(len(o.Metadata.Namespace)+len(o.Metadata.Name)) + len(o.Metadata.UID)
	for _, d := range []draDevices{o.Spec.Devices, o.Spec.Spec.Devices} {
		for _, r := range d.Requests {
			n += 80 + len(r.Name) + 48*len(r.FirstAvailable)
			if r.Exactly != nil {
				n += 48
			}
			if r.Class != "" {
				n += 48
			}
		}
	}
	if a := o.Status.Allocation; a != nil {
		for _, d := range a.Devices.Results {
			n += 100 + len(d.Request)
		}
	}
	return n
}

// claimRequests is claimRequests of the decoded spec of a claim.
func (x *DRAIndex) typedRequests(d draDevices) []claimRequest {
	var out []claimRequest
	if len(d.Requests) > 0 {
		out = make([]claimRequest, 0, len(d.Requests))
	}
	for _, r := range d.Requests {
		q := claimRequest{name: r.Name}
		n := len(r.FirstAvailable)
		if r.Class != "" {
			n++
		}
		if r.Exactly != nil && r.Exactly.Class != "" {
			n++
		}
		if n > 0 {
			q.choices = make([]claimChoice, 0, n)
		}
		if r.Class != "" {
			q.choices = append(q.choices, r.choice(x.intern(r.Class)))
		}
		if r.Exactly != nil && r.Exactly.Class != "" {
			q.choices = append(q.choices, r.Exactly.choice(x.intern(r.Exactly.Class)))
		}
		for _, f := range r.FirstAvailable {
			q.choices = append(q.choices, f.choice(x.intern(f.Class)))
		}
		out = append(out, q)
	}
	return out
}

// intern keeps one copy of a name that many claims repeat.
func (x *DRAIndex) intern(s string) string {
	if old, ok := x.names[s]; ok {
		return old
	}
	if x.names == nil {
		x.names = map[string]string{}
	}
	s = strings.Clone(s)
	x.names[s] = s
	return s
}

// classesOf names every device class the requests ask for, each once.
func classesOf(requests []claimRequest) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range requests {
		for _, c := range r.choices {
			if c.class != "" && !seen[c.class] {
				seen[c.class] = true
				out = append(out, c.class)
			}
		}
	}
	return out
}

// Add puts one decoded object of kind DeviceClass, ResourceClaim or
// ResourceClaimTemplate into an index, as NewDRAIndex does with a collected
// one. apiVersion is that of the list it came in.
func (x *DRAIndex) Add(o *DRAObject, kind, apiVersion string) {
	isDRA := strings.HasPrefix(apiVersion, DRAAPIGroup+"/")
	name := o.Metadata.Namespace + "/" + o.Metadata.Name
	switch kind {
	case "DeviceClass":
		var exprs []string
		for _, s := range o.Spec.Selectors {
			exprs = append(exprs, s.CEL.Expression)
		}
		x.addClass(o.Metadata.Name, exprs, isDRA)
	case "ResourceClaim":
		requests := x.typedRequests(o.Spec.Devices)
		x.claims[name] = classesOf(requests)
		if !isDRA {
			return
		}
		created, err := time.Parse(time.RFC3339, o.Metadata.CreationTimestamp)
		if err != nil {
			created = time.Time{}
		}
		object := ClaimObject{UID: o.Metadata.UID, Created: created}
		copied := claimCopy{requests: requests, allocated: map[string]bool{}}
		if a := o.Status.Allocation; a != nil {
			copied.hasAllocation = true
			for _, d := range a.Devices.Results {
				if d.Driver == nvidiaGPUDriver {
					request, _, _ := strings.Cut(d.Request, "/")
					copied.allocated[x.intern(request)], copied.allocated[x.intern(d.Request)] = true, true
				}
			}
			// As allocationNode: every term pins the same one node.
			for _, term := range a.NodeSelector.Terms {
				pinned := ""
				for _, f := range term.MatchFields {
					if f.Key == "metadata.name" && f.Operator == "In" && len(f.Values) == 1 {
						pinned = f.Values[0]
					}
				}
				if pinned == "" || object.Node != "" && pinned != object.Node {
					object.Node = ""
					break
				}
				object.Node = pinned
			}
		}
		x.objects[name] = object
		k := claimKey{false, name}
		x.copies[k] = append(x.copies[k], copied)
	case "ResourceClaimTemplate":
		requests := x.typedRequests(o.Spec.Spec.Devices)
		x.templates[name] = classesOf(requests)
		if isDRA {
			k := claimKey{true, name}
			x.copies[k] = append(x.copies[k], claimCopy{requests: requests})
		}
	}
}
