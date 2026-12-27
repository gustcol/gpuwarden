// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package telemetry holds the node agent: it collects GPU usage attributed to
// pods and the processes that hold NVIDIA devices open, and writes them as
// JSON lines (schema in docs/telemetry-schema.md). The agent only reads.
package telemetry

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
)

// SchemaVersion is the value of the schemaVersion field in every record.
const SchemaVersion = "1"

// Record types.
const (
	TypePod        = "pod"         // inventory: a pod scheduled on the node
	TypeGPUUsage   = "gpu_usage"   // GPU memory and utilization (DCGM), of a pod or, with noPod, of a GPU
	TypeGPUProcess = "gpu_process" // a process that holds /dev/nvidia* open (/proc)
	// TypeSourceState says that a source could not be read in full in a
	// round. Without one, a recording says nothing either way.
	TypeSourceState = "source_state"
	// TypeGPUXid is the last driver fault code (Xid) the exporter reports
	// for a GPU or MIG instance, one record per pod it labels it with.
	TypeGPUXid = "gpu_xid"
	// TypeHeartbeat is written once per round, also when there is nothing
	// else to report.
	TypeHeartbeat = "heartbeat"
)

// States of a source, the values of the agent heartbeat in pkg/events.
const (
	StateOK    = "ok"
	StateError = "error"
	StateOff   = "off" // only in a heartbeat
	// StatePartial, only in a heartbeat: the source answered, but not all
	// that the agent reads from it was read.
	StatePartial = "partial"
)

// Record sources.
const (
	SourceKube = "kube"
	SourceDCGM = "dcgm"
	SourceProc = "proc"
	// SourceAgent is the source of a heartbeat.
	SourceAgent = "agent"
)

// FirstUserUID is the lowest user ID taken for a person's account; system
// accounts are below it.
const FirstUserUID = 1000

// Record is one JSON line. Which fields are set depends on Type, see
// docs/telemetry-schema.md. Records from one collection round share Time and
// Node.
type Record struct {
	SchemaVersion string    `json:"schemaVersion"`
	Type          string    `json:"type"`
	Source        string    `json:"source"`
	Time          time.Time `json:"time"`
	Node          string    `json:"node"`
	Namespace     string    `json:"namespace,omitempty"`
	Pod           string    `json:"pod,omitempty"`
	PodUID        string    `json:"podUid,omitempty"`
	Container     string    `json:"container,omitempty"`

	// pod
	GPURequest *int   `json:"gpuRequest,omitempty"`
	OwnerKind  string `json:"ownerKind,omitempty"` // kind of the controlling owner, "None" if there is none
	// UnresolvedClaims is the number of DRA claims of the pod that could not be
	// resolved to a DeviceClass. Omitted when 0.
	UnresolvedClaims int `json:"unresolvedClaims,omitempty"`
	// LostClaims is the number of DRA claims of the running pod that were
	// removed or replaced. Omitted when 0.
	LostClaims int `json:"lostClaims,omitempty"`
	// PodListCut, on a source_state record of kube, says that the round does
	// not have the whole pod list: it was cut short or could not be read.
	PodListCut bool `json:"podListCut,omitempty"`
	// PodNotRead says that the pod's spec was not read, "too large" or "not
	// reached". unresolvedClaims is then 1.
	PodNotRead string `json:"podNotRead,omitempty"`
	// LargeClaims and UnreadClaims name, as namespace/name, the claims and
	// templates of the pod that were too large or were not reached.
	LargeClaims  []string `json:"largeClaims,omitempty"`
	UnreadClaims []string `json:"unreadClaims,omitempty"`

	// gpu_usage
	GPU            string   `json:"gpu,omitempty"`
	GPUUUID        string   `json:"gpuUuid,omitempty"`
	FBUsedMiB      *float64 `json:"fbUsedMiB,omitempty"`
	GPUUtilPercent *float64 `json:"gpuUtilPercent,omitempty"`
	// NoPod says that the usage is that of the GPU and that no pod is known
	// for it. Only an agent on a Slurm node writes such records. GPUMinors
	// then holds the device number of the GPU, if the driver gave it.
	NoPod bool `json:"noPod,omitempty"`
	MIG   bool `json:"mig,omitempty"` // with noPod: the GPU is cut into MIG instances
	// ZeroUnknown says that the exporter gave 0 for a value it did not
	// measure for this pod, and that the value is left out: it is unknown.
	ZeroUnknown bool `json:"zeroUnknown,omitempty"`

	// gpu_xid, with GPU and GPUUUID
	GPUInstance        string `json:"gpuInstance,omitempty"`        // MIG GPU instance, "" for a whole GPU
	GPUComputeInstance string `json:"gpuComputeInstance,omitempty"` // MIG compute instance (GPU_CI_ID)
	// Xid is the last Xid code, 0 for none. It is the value held, not an
	// event: the same code again cannot be told from no new fault.
	Xid *int `json:"xid,omitempty"`

	// gpu_process
	PID         *int     `json:"pid,omitempty"`
	Devices     []string `json:"devices,omitempty"`
	ContainerID string   `json:"containerId,omitempty"`
	Match       string   `json:"deviceMatch,omitempty"` // "device" (stat) or "path" (fallback)
	Cgroup      string   `json:"cgroup,omitempty"`      // "kubepods", "host" or "unjudged"
	Comm        string   `json:"comm,omitempty"`
	Exe         string   `json:"exe,omitempty"`
	// ExeVerified is set when the running program is the file at Exe as the
	// node's root sees it. Absent means it was not shown.
	ExeVerified bool `json:"exeVerified,omitempty"`
	// ExeMismatch is set when the file at Exe was looked at and is not the
	// running program, or is not there. Neither one means not checked.
	ExeMismatch bool `json:"exeMismatch,omitempty"`
	// SlurmJob names the Slurm job cgroup of the process: the job id of a
	// job_<id> directory, or the SLUID that names it from Slurm 26.05 on.
	SlurmJob string `json:"slurmJob,omitempty"`
	// The next four only on a Slurm node. SlurmStep is the step of the job
	// cgroup. SlurmReason says why a cgroup that looks like Slurm's names no
	// job. ProcessStart is when the process started, and ReadTime, also on
	// gpu_usage with noPod, when the processes or the exporter were read.
	SlurmStep    string     `json:"slurmStep,omitempty"`
	SlurmReason  string     `json:"slurmReason,omitempty"`
	ProcessStart *time.Time `json:"processStartTime,omitempty"`
	ReadTime     *time.Time `json:"readTime,omitempty"`
	// GPUMinors are the device numbers of the GPUs held, from stat. In a
	// gpu_usage record with noPod, the number of that GPU.
	GPUMinors []int `json:"gpuMinors,omitempty"`
	// CapMinors are the device numbers of the nvidia-caps devices held, from
	// stat. Both lists are written only for a process outside pods.
	CapMinors []int `json:"capMinors,omitempty"`
	// UID is the real user ID of the process, a number only. It is nil when
	// it was not read, which is not the same as 0.
	UID *int `json:"uid,omitempty"`
	// MountNS is the number of the mount namespace of the process.
	MountNS uint64 `json:"mountNs,omitempty"`
	// SystemdUnit is the service of the node's systemd whose cgroup, directly
	// in system.slice, holds the process.
	SystemdUnit string `json:"systemdUnit,omitempty"`

	// source_state
	State string `json:"state,omitempty"` // "ok", or "error": the source could not be read in full
	// UnreadableProcesses is the number of processes whose open files could
	// not be read: of the node, or of the pod or the Slurm job when the record
	// names one.
	UnreadableProcesses int `json:"unreadableProcesses,omitempty"`
	// UnreadableJobsOmitted, on the record of the node, counts the Slurm jobs
	// with unread processes that got no record of their own.
	UnreadableJobsOmitted int `json:"unreadableJobsOmitted,omitempty"`

	// HostMountNS, also source_state with source proc, is the number of the
	// mount namespace of the node's PID 1. Only on the record of the node.
	HostMountNS uint64 `json:"hostMountNs,omitempty"`

	// heartbeat, the payload of the event format (docs/events-schema.md)
	Heartbeat *events.Heartbeat `json:"heartbeat,omitempty"`
}

// Writer writes records as JSON lines.
type Writer struct{ enc *json.Encoder }

// NewWriter returns a Writer on w.
func NewWriter(w io.Writer) *Writer { return &Writer{enc: json.NewEncoder(w)} }

// Write writes one record.
func (w *Writer) Write(r Record) error { return w.enc.Encode(r) }

// ReadAll reads JSON lines. Blank lines are skipped. A line with another
// schemaVersion or invalid JSON is an error that names the line.
func ReadAll(r io.Reader) ([]Record, error) {
	var out []Record
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	n := 0
	for sc.Scan() {
		n++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if rec.SchemaVersion != SchemaVersion {
			return nil, fmt.Errorf("line %d: schemaVersion %q is not supported (want %q)", n, rec.SchemaVersion, SchemaVersion)
		}
		out = append(out, rec)
	}
	return out, sc.Err()
}

func ip(v int) *int         { return &v }
func fp(v float64) *float64 { return &v }
