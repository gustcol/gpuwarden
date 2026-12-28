// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package events is the contract between collectors and rules: one Event per
// JSON line, and the Finding a rule returns. The schema is described in
// docs/events-schema.md.
package events

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// SchemaVersion is the value of the schemaVersion field in every event.
// Adding an optional field keeps the version.
const SchemaVersion = "1"

// Kind says which payload an event carries.
type Kind string

// Event kinds.
const (
	KindJob          Kind = "job"           // scheduler: a job or pod as the scheduler records it
	KindLogin        Kind = "login"         // host or API: an authenticated session
	KindFlow         Kind = "flow"          // network: traffic summed over a window
	KindProc         Kind = "proc"          // host: a process start
	KindRDMACounter  Kind = "rdma_counter"  // network: one cumulative RDMA counter
	KindRDMAResource Kind = "rdma_resource" // host: one RDMA resource and its owner
	KindHeartbeat    Kind = "heartbeat"     // agent: one per collection round
	KindUsage        Kind = "usage"         // host: CPU use of a pod or job over a window
)

// Event is one line. Exactly one payload pointer is set, the one that matches Kind.
type Event struct {
	SchemaVersion string    `json:"schemaVersion"`
	Kind          Kind      `json:"kind"`
	Source        string    `json:"source"` // sacct, kube, kube_audit, sshd, hubble, cadvisor, ss, tetragon, proc, rdma_sysfs, rdma_tool, agent
	Time          time.Time `json:"time"`   // UTC
	Node          string    `json:"node,omitempty"`

	// Join keys. Empty when the source does not know them.
	Tenant    string `json:"tenant,omitempty"`
	User      string `json:"user,omitempty"`
	Account   string `json:"account,omitempty"`
	JobID     string `json:"jobId,omitempty"` // "slurm:<job id>" or "k8s:<uid>"
	Namespace string `json:"namespace,omitempty"`
	Pod       string `json:"pod,omitempty"`
	PodUID    string `json:"podUid,omitempty"`

	Job          *Job          `json:"job,omitempty"`
	Login        *Login        `json:"login,omitempty"`
	Flow         *Flow         `json:"flow,omitempty"`
	Proc         *Proc         `json:"proc,omitempty"`
	RDMACounter  *RDMACounter  `json:"rdmaCounter,omitempty"`
	RDMAResource *RDMAResource `json:"rdmaResource,omitempty"`
	Heartbeat    *Heartbeat    `json:"heartbeat,omitempty"`
	Usage        *Usage        `json:"usage,omitempty"`
}

// Usage is the CPU use of a pod or job.
type Usage struct {
	CPUCores      float64  `json:"cpuCores"`                // average cores used over the window
	CPULimitCores *float64 `json:"cpuLimitCores,omitempty"` // nil when there is no limit
	WindowSeconds int      `json:"windowSeconds"`
}

// Job is a job or pod as the scheduler records it.
type Job struct {
	State            string     `json:"state"`               // pending, running, completed, failed, cancelled, timeout, other
	Name             string     `json:"name,omitempty"`      // untrusted
	Partition        string     `json:"partition,omitempty"` // Slurm partition or Kubernetes queue label
	Submit           *time.Time `json:"submit,omitempty"`
	Start            *time.Time `json:"start,omitempty"`
	End              *time.Time `json:"end,omitempty"`
	Nodes            []string   `json:"nodes,omitempty"`
	GPUs             int        `json:"gpus"`
	CPUs             int        `json:"cpus,omitempty"`
	TimeLimitSeconds int64      `json:"timeLimitSeconds,omitempty"`
	RDMARequested    *bool      `json:"rdmaRequested,omitempty"` // nil when unknown
	DeclaredType     string     `json:"declaredType,omitempty"`  // training, inference, notebook, batch; set by the tenant, untrusted
	// AsUser is the user the create request impersonated. User is the one
	// the API server authenticated.
	AsUser string `json:"asUser,omitempty"`
}

// Login is an authenticated session.
type Login struct {
	Service   string `json:"service"`             // sshd, kube-apiserver
	Method    string `json:"method,omitempty"`    // publickey, password, token, certificate
	Outcome   string `json:"outcome"`             // accepted, failed
	Source    string `json:"source,omitempty"`    // address, or "h:<hex>" when hashed
	SourceNet string `json:"sourceNet,omitempty"` // IPv4 /24 or IPv6 /48, or "h:<hex>"
	// Unverified is set when any local user could have written the line the
	// login was read from, as in a syslog text file.
	Unverified bool `json:"unverified,omitempty"`
}

// Flow is traffic summed over a window.
type Flow struct {
	Direction     string  `json:"direction"` // egress, ingress, internal
	Proto         string  `json:"proto,omitempty"`
	SrcIP         string  `json:"srcIp,omitempty"`
	DstIP         string  `json:"dstIp,omitempty"`
	SrcPort       int     `json:"srcPort,omitempty"`
	DstPort       int     `json:"dstPort,omitempty"`
	DstClass      string  `json:"dstClass,omitempty"`    // pod, cluster, private, public, unknown
	DstName       string  `json:"dstName,omitempty"`     // DNS name, only when the source knows it and policy allows keeping it
	OpenSeconds   int     `json:"openSeconds,omitempty"` // age of the oldest connection in the group, when known
	PeerNamespace string  `json:"peerNamespace,omitempty"`
	PeerPod       string  `json:"peerPod,omitempty"`
	PeerTenant    string  `json:"peerTenant,omitempty"`
	Verdict       string  `json:"verdict,omitempty"` // forwarded, dropped
	Bytes         *uint64 `json:"bytes,omitempty"`   // sent to the destination; nil when the source has no byte count
	BytesReceived *uint64 `json:"bytesReceived,omitempty"`
	Packets       *uint64 `json:"packets,omitempty"`
	Connections   int     `json:"connections,omitempty"`
	WindowSeconds int     `json:"windowSeconds,omitempty"`
}

// Proc is a process start. It holds no arguments or environment.
type Proc struct {
	PID          int    `json:"pid"`
	PPID         int    `json:"ppid,omitempty"`
	UID          *int   `json:"uid,omitempty"`
	Binary       string `json:"binary,omitempty"`
	ParentBinary string `json:"parentBinary,omitempty"`
	Cgroup       string `json:"cgroup,omitempty"` // kubepods, slurm, host
	// End is when the process exited, when the source says so.
	End *time.Time `json:"end,omitempty"`
}

// RDMACounter is one port counter of an RDMA device.
type RDMACounter struct {
	Device string `json:"device"`
	Port   int    `json:"port"`
	Group  string `json:"group"` // counters, hw_counters
	Name   string `json:"name"`
	Value  uint64 `json:"value"` // cumulative
}

// RDMAResource is one queue pair or connection ID and its owner.
type RDMAResource struct {
	Device  string `json:"device"`
	Port    int    `json:"port,omitempty"`
	Type    string `json:"type"` // qp, cm_id
	ID      string `json:"id"`   // local queue pair number or connection ID number
	QPType  string `json:"qpType,omitempty"`
	State   string `json:"state,omitempty"`
	PID     *int   `json:"pid,omitempty"`
	Comm    string `json:"comm,omitempty"`
	Kernel  bool   `json:"kernel,omitempty"`
	SrcAddr string `json:"srcAddr,omitempty"`
	DstAddr string `json:"dstAddr,omitempty"`
	// Where the process runs, from its cgroup: kubepods, slurm or host. Empty
	// when unknown. The pod UID or job is in PodUID or JobID of the event.
	Cgroup string `json:"cgroup,omitempty"`
	Exe    string `json:"exe,omitempty"` // path of the executable
	// Set when the file at Exe, seen from the node's root, is the one that
	// runs. A process in its own mount namespace can show any path.
	ExeVerified bool `json:"exeVerified,omitempty"`
}

// Heartbeat is written by the agent once per collection round.
type Heartbeat struct {
	Seq          uint64 `json:"seq"`
	AgentVersion string `json:"agentVersion"`
	ConfigHash   string `json:"configHash"`
	BootID       string `json:"bootId,omitempty"`
	// RunID is new each time the agent starts, so that a restart, which
	// starts Seq at 1 again, is not read as a gap.
	RunID string `json:"runId,omitempty"`
	// IntervalSeconds is the pause the agent is set to make between rounds.
	IntervalSeconds float64 `json:"intervalSeconds,omitempty"`
	// Once is set when the agent was started to run a single round.
	Once    bool              `json:"once,omitempty"`
	Sources map[string]string `json:"sources"` // source name to ok, partial, error or off
}

// Validate checks that the time and source are set and that the event carries
// exactly the payload for its kind. It does not check field values.
func (e Event) Validate() error {
	if e.Time.IsZero() {
		return errors.New("time is not set")
	}
	times := []*time.Time{&e.Time}
	if e.Job != nil {
		times = append(times, e.Job.Submit, e.Job.Start, e.Job.End)
	}
	if e.Proc != nil {
		times = append(times, e.Proc.End)
	}
	for _, t := range times {
		// encoding/json cannot write a year outside this range.
		if t != nil && (t.UTC().Year() < 0 || t.UTC().Year() > 9999) {
			return errors.New("time is out of range")
		}
	}
	if e.Source == "" {
		return errors.New("source is not set")
	}
	payloads := []struct {
		kind Kind
		set  bool
	}{
		{KindJob, e.Job != nil},
		{KindLogin, e.Login != nil},
		{KindFlow, e.Flow != nil},
		{KindProc, e.Proc != nil},
		{KindRDMACounter, e.RDMACounter != nil},
		{KindRDMAResource, e.RDMAResource != nil},
		{KindHeartbeat, e.Heartbeat != nil},
		{KindUsage, e.Usage != nil},
	}
	known := false
	for _, p := range payloads {
		known = known || p.kind == e.Kind
	}
	if !known {
		return fmt.Errorf("unknown kind %q", e.Kind)
	}
	for _, p := range payloads {
		if p.kind == e.Kind && !p.set {
			return fmt.Errorf("kind %q has no payload", e.Kind)
		}
		if p.kind != e.Kind && p.set {
			return fmt.Errorf("kind %q also has a %q payload", e.Kind, p.kind)
		}
	}
	return nil
}

// SortByTime sorts events by time and keeps the order of equal times.
func SortByTime(evs []Event) {
	slices.SortStableFunc(evs, func(a, b Event) int { return a.Time.Compare(b.Time) })
}
