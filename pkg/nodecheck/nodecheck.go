// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package nodecheck looks at one node of a shared GPU cluster and says whether
// tenants are kept apart on it. It only reads local files under a root folder:
// no network, no commands and no process environments. It never changes the
// node.
package nodecheck

import (
	"os"
	"slices"
	"sync"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// State is the outcome of one check or of the whole run.
type State string

// The states. NotApplicable and Skipped count as neither good nor bad.
const (
	OK            State = "ok"
	Warning       State = "warning"
	Critical      State = "critical"
	Unknown       State = "unknown" // something needed could not be read
	NotApplicable State = "not_applicable"
	Skipped       State = "skipped"
)

// Defaults for Options.
const (
	DefaultTimeout = 2 * time.Second
	DefaultMinUID  = telemetry.FirstUserUID
)

// Result is the outcome of one check.
type Result struct {
	ID      string `json:"id"`
	State   State  `json:"state"`
	Message string `json:"message,omitempty"`
	// Details holds process IDs, user IDs and file names. It is only filled
	// when Options.Details is set.
	Details []string `json:"details,omitempty"`
}

// Report is the outcome of one run.
type Report struct {
	Tool    string   `json:"tool"`
	Version string   `json:"version,omitempty"`
	State   State    `json:"state"`
	Checks  []Result `json:"checks"`
}

// Options say what to look at.
type Options struct {
	Root         string        // folder that holds proc, sys, dev and etc; "" is /
	Timeout      time.Duration // checks still running after this are Unknown
	SlurmConfDir string        // folder with slurm.conf, below Root; "" searches the usual ones
	MinUID       uint32        // users below this are system accounts
	AllowUIDs    []uint32      // further accounts that may be on the node without a job
	EndingJob    string        // job whose Epilog is running, so it no longer counts
	Skip         []string      // check IDs not to run
	Details      bool
	// ExpectConfidential makes a missing part of a confidential computing
	// setup critical.
	ExpectConfidential bool
	// ConfComputeFile holds saved output of nvidia-smi conf-compute. It is a
	// path as given, not below Root.
	ConfComputeFile string
	// GPUMemoryFile holds saved output of nvidia-smi --query-gpu, and turns
	// on the gpu-memory check, and gpu-iommu for GPUs that are not bound to
	// VFIO. It is a path as given.
	GPUMemoryFile string

	// statFD follows the link of an open file and statEntry does not follow
	// one. Tests replace them, to stall or to give files to other users.
	statFD    func(path string) (fileStat, error)
	statEntry func(path string) (fileStat, error)
	// statOpen is about a file that is already open, so it cannot be about
	// another one than the content came from.
	statOpen func(f *os.File) (fileStat, error)
	// readLink reads where an open file points, in the second look at a
	// process.
	readLink func(path string) (string, error)
	// rereading lets a test change the node before it is read a second time.
	rereading func()
}

type check struct {
	id  string
	run func() Result
}

var checkIDs = []string{
	"gpu-fencing", "bmc-device", "dpu-device", "ib-management-device", "imex-channel",
	"checkpoint-restore", "driver-params", "monitoring-ports", "leftover-processes", "leftover-gpu", "leftover-shm",
	"cc-cpu-host", "cc-cpu-guest", "cc-host-memory", "cc-iommu-mode", "cc-kata-config",
	"cc-gpu-binding", "cc-gpu-state", "cc-swap", "cc-disk", "gpu-memory", "gpu-iommu",
	"vgpu-manager",
	"kvm-acs", "kvm-gpu-reset", "kvm-cpu-mitigations", "kvm-vfio-params", "kvm-ksm",
	"kvm-libvirt-socket", "kvm-vfio-device",
}

// IDs lists the checks in the order they are reported.
func IDs() []string { return slices.Clone(checkIDs) }

// Run runs the checks and returns within about Options.Timeout.
func Run(opt Options) Report {
	h := newHost(opt)
	opt = h.opt
	fns := map[string]func() Result{
		"gpu-fencing":          h.gpuFencing,
		"bmc-device":           h.bmcDevice,
		"dpu-device":           h.dpuDevice,
		"ib-management-device": h.ibDevice,
		"imex-channel":         h.imexChannel,
		"checkpoint-restore":   h.checkpointRestore,
		"driver-params":        h.driverParams,
		"monitoring-ports":     h.monitoringPorts,
		"leftover-processes":   h.leftoverProcesses,
		"leftover-gpu":         h.leftoverGPU,
		"leftover-shm":         h.leftoverShm,
		"cc-cpu-host":          h.ccCPUHost,
		"cc-cpu-guest":         h.ccCPUGuest,
		"cc-host-memory":       h.ccHostMemory,
		"cc-iommu-mode":        h.ccIOMMUMode,
		"cc-kata-config":       h.ccKataConfig,
		"cc-gpu-binding":       h.ccGPUBinding,
		"cc-gpu-state":         h.ccGPUState,
		"cc-swap":              h.ccSwap,
		"cc-disk":              h.ccDisk,
		"gpu-memory":           h.gpuMemory,
		"gpu-iommu":            h.gpuIOMMU,
		"vgpu-manager":         h.vgpuManager,
	}
	h.addKVMChecks(fns)
	checks := make([]check, 0, len(checkIDs))
	for _, id := range checkIDs {
		checks = append(checks, check{id, fns[id]})
	}
	return runChecks(checks, opt.Skip, opt.Timeout)
}

func newHost(opt Options) *host {
	if opt.Root == "" {
		opt.Root = "/"
	}
	if opt.Timeout <= 0 {
		opt.Timeout = DefaultTimeout
	}
	if opt.MinUID == 0 {
		opt.MinUID = DefaultMinUID
	}
	if opt.statFD == nil {
		opt.statFD = func(path string) (fileStat, error) { return statNoSync(path, true) }
	}
	if opt.readLink == nil {
		opt.readLink = os.Readlink
	}
	if opt.statEntry == nil {
		opt.statEntry = func(path string) (fileStat, error) { return statNoSync(path, false) }
	}
	if opt.statOpen == nil {
		opt.statOpen = func(f *os.File) (fileStat, error) { return fromInfo(f.Stat()) }
	}
	h := &host{opt: opt, stopBy: time.Now().Add(opt.Timeout - opt.Timeout/10)}
	h.procs = sync.OnceValues(h.readProcs)
	h.node = sync.OnceValues(func() (slurmNode, error) { return h.readNode(h.procs) })
	h.cc = sync.OnceValue(h.readCC)
	h.kata = sync.OnceValue(h.readKata)
	h.kvm = sync.OnceValue(h.readKVM)
	return h
}

// runChecks runs the checks side by side. One that panics or is still running
// at the deadline is Unknown. A blocked goroutine is left behind, which is
// fine for a command that exits right after.
func runChecks(checks []check, skip []string, timeout time.Duration) Report {
	rep := Report{Tool: "gpuwarden node-check", Checks: make([]Result, len(checks))}
	done := make([]chan Result, len(checks))
	for i, c := range checks {
		done[i] = make(chan Result, 1)
		if slices.Contains(skip, c.id) {
			done[i] <- Result{State: Skipped}
			continue
		}
		go func(out chan<- Result, run func() Result) {
			defer func() {
				if recover() != nil {
					out <- Result{State: Unknown, Message: "the check failed inside gpuwarden"}
				}
			}()
			out <- run()
		}(done[i], c.run)
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	expired := false
	for i, c := range checks {
		var r Result
		select {
		case r = <-done[i]:
		default:
			late := Result{State: Unknown, Message: "not finished within " + timeout.String()}
			if expired {
				r = late
				break
			}
			select {
			case r = <-done[i]:
			case <-deadline.C:
				expired, r = true, late
			}
		}
		r.ID = c.id
		rep.Checks[i] = r
	}
	rep.State = overall(rep.Checks)
	return rep
}

func rank(s State) int {
	switch s {
	case Critical:
		return 3
	case Warning:
		return 2
	case Unknown:
		return 1
	}
	return 0
}

// overall is the worst state. A real problem outranks Unknown, and Unknown
// outranks OK.
func overall(checks []Result) State {
	worst := OK
	for _, r := range checks {
		if rank(r.State) > rank(worst) {
			worst = r.State
		}
	}
	return worst
}
