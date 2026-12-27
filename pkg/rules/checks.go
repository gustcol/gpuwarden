// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// checkFunc inspects one resource. It receives all resources too, for checks
// that need context (a namespace and the policies inside it). It returns one
// message per violation, or nothing when the resource is fine.
type checkFunc func(res model.Resource, all []model.Resource, sc *scope) []string

var checks = map[string]checkFunc{
	"host-ipc":            podFlag("hostIPC", "pod shares the host IPC namespace"),
	"host-pid":            podFlag("hostPID", "pod shares the host PID namespace"),
	"host-network":        podFlag("hostNetwork", "pod uses the host network"),
	"privileged":          checkPrivileged,
	"cap-sys-admin":       checkCapSysAdmin,
	"hostpath":            checkHostPath(func(string) bool { return true }, "mounts host path %s"),
	"host-shm":            checkHostPath(isShmPath, "mounts host shared memory %s"),
	"kubelet-volumes":     checkKubeletVolumes,
	"gpu-device-hostpath": checkGPUHostPath,
	"gpu-env-bypass":      checkGPUEnvBypass,
	"ns-no-networkpolicy": checkNoNetworkPolicy,
	"netpol-ingress":      checkNetpolIngress,
	"netpol-egress":       checkNetpolEgress,
	"gpu-no-quota":        checkGPUNoQuota,
	"ns-no-quota":         checkNamespaceHas("ResourceQuota", "namespace has no ResourceQuota"),

	"run-as-root":          checkRunAsRoot,
	"priv-escalation":      checkPrivEsc,
	"host-port":            checkHostPort,
	"proc-mount":           checkProcMount,
	"seccomp-unconfined":   checkSeccompUnconfined,
	"automount-token":      checkAutomountToken,
	"runtime-socket":       checkHostPath(isRuntimeSocketPath, "mounts container runtime path %s"),
	"gpu-no-limit":         checkGPUNoLimit,
	"gpu-shared-env":       checkSharedGPUEnv,
	"broad-admin-binding":  checkBroadAdminBinding,
	"tenant-cluster-grant": checkTenantClusterGrant,
	"psa-missing":          checkPSAEnforce(),
	"psa-privileged":       checkPSAEnforce("privileged"),
	"psa-baseline":         checkPSAEnforce("baseline"),
	"scc-dangerous":        checkSCCDangerousUsable,
	"scc-broad-groups":     checkSCCBroadGroups,
	"scc-runasany":         checkSCCRunAsAnyUsable,
	"scc-restricted-loose": checkSCCRestrictedModified,
	"scc-grant-tenant":     checkSCCGrantToTenant,

	"webhook-val-fail-open":  checkWebhookFailOpen(kindValidatingWebhook),
	"webhook-mut-fail-open":  checkWebhookFailOpen(kindMutatingWebhook),
	"webhook-object-sel":     checkWebhookSkippable(kindValidatingWebhook),
	"webhook-mut-object-sel": checkWebhookSkippable(kindMutatingWebhook),
	"webhook-ns-coverage":    checkValidatingNamespaceCoverage,
	"webhook-ip-url":         checkWebhookIPAddress,
	"webhook-ns-sel":         checkValidatingNamespaceSelector,
	"webhook-tenant-svc":     checkWebhookTenantService,
	"gpu-time-slicing":       checkGPUSharing("timeSlicing", "GPU time-slicing"),
	"gpu-mps":                checkGPUSharing("mps", "GPU sharing with MPS"),
	"gpu-share-not-renamed":  checkSharedGPUNotRenamed,
	"gpu-node-shared":        checkSharedGPUNode,
	"gpu-toolkit-envvar":     checkToolkitAcceptsEnvvar,
	"gpu-nvidia-runtime":     checkNvidiaRuntimeNoGPU,
	"gpu-queue-bypass":       checkQueueBypass,
	"gpu-node-replicas":      checkNodeGPUReplicas,
	"gpu-node-mig-state":     checkNodeMIGState,
	"dra-no-quota":           checkDRANoQuota,
	"dra-admin-access":       checkDRAAdminAccess,
	"ray-no-auth":            checkRayAuth,
	"dra-write":              checkDRAWrite,
	"batch-for-all":          checkBatchForAll,
	"mig-capability":         checkMIGCapability,

	"secnet-cross-namespace": checkCrossNamespaceNetwork,
	"secnet-shared-segment":  checkSharedSegment,
	"secnet-vf":              checkVirtualFunction,
	"secnet-no-policy":       checkNoMultiNetworkPolicy,
	"vgpu-limits-off":        checkVGPULimitsOff,
	"inline-network-volume":  checkInlineNetworkVolume,
	"inference-admin-switch": checkInferenceSwitch,
	"inference-open-server":  checkOpenServer,
	"inference-shared-cache": checkSharedCache,
	"gpu-metrics-open":       checkGPUMetrics,
	"gpu-share-tenants":      checkSharedFractions,
}

func podFlag(field, msg string) checkFunc {
	return func(res model.Resource, _ []model.Resource, sc *scope) []string {
		spec, ok := model.PodSpec(res)
		if !ok || !model.Bool(spec, field) {
			return nil
		}
		return []string{msg}
	}
}

func checkPrivileged(res model.Resource, _ []model.Resource, sc *scope) []string {
	spec, ok := model.PodSpec(res)
	if !ok {
		return nil
	}
	var out []string
	for _, c := range model.Containers(spec) {
		if model.Bool(c, "securityContext", "privileged") {
			out = append(out, fmt.Sprintf("container %s runs privileged", model.Str(c, "name")))
		}
	}
	return out
}

// strongCaps are the capabilities that are as good as root on the node.
var strongCaps = map[string]bool{"SYS_ADMIN": true, "ALL": true}

// powerfulCaps are not SYS_ADMIN, but each one reaches past the container:
// tracing other processes, loading kernel modules, raw I/O, network
// reconfiguration, reading any file, and loading BPF or perf programs.
var powerfulCaps = map[string]bool{
	"SYS_PTRACE": true, "SYS_MODULE": true, "SYS_RAWIO": true, "NET_ADMIN": true,
	"DAC_READ_SEARCH": true, "BPF": true, "PERFMON": true,
}

// normalizeCap turns "cap_sys_admin" and "CAP_SYS_ADMIN" into "SYS_ADMIN".
func normalizeCap(c string) string {
	return strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(c)), "CAP_")
}

// checkCapSysAdmin reports added capabilities in two classes. SYS_ADMIN and
// ALL keep the rule's severity. The capabilities in powerfulCaps get a
// message of their own at medium severity.
func checkCapSysAdmin(res model.Resource, _ []model.Resource, sc *scope) []string {
	spec, ok := model.PodSpec(res)
	if !ok {
		return nil
	}
	var out []string
	for _, c := range model.Containers(spec) {
		for _, capability := range model.Strings(c, "securityContext", "capabilities", "add") {
			up := normalizeCap(capability)
			switch {
			case strongCaps[up]:
				out = append(out, fmt.Sprintf("container %s adds capability %s", model.Str(c, "name"), up))
			case powerfulCaps[up]:
				out = append(out, sc.severity(fmt.Sprintf("container %s adds powerful capability %s", model.Str(c, "name"), up), "medium"))
			}
		}
	}
	return out
}

func isShmPath(p string) bool {
	p = path.Clean(p)
	return p == "/dev/shm" || strings.HasPrefix(p, "/dev/shm/")
}

// gpuHostDirs are host directories the GPU stack uses to hand devices to
// pods: the device plugin sockets, the pod-resources socket, the driver
// root and the proc entry of the driver. Mounting any of them (or a path
// under them) reaches other tenants' devices or the driver itself.
var gpuHostDirs = []string{
	"/var/lib/kubelet/device-plugins",
	"/var/lib/kubelet/pod-resources",
	"/run/nvidia",
	"/var/run/nvidia-container-devices",
	"/proc/driver/nvidia",
}

// normalizeHostPath cleans a host path and maps /var/run to /run, which is a
// symlink to it on every mainstream distribution, so both spellings are
// compared the same way.
func normalizeHostPath(p string) string {
	p = path.Clean(p)
	if p == "/var/run" {
		return "/run"
	}
	if rest, ok := strings.CutPrefix(p, "/var/run/"); ok {
		return "/run/" + rest
	}
	return p
}

// ipmiDevice matches the BMC device nodes: /dev/ipmi<N>, /dev/ipmi/<N> and
// /dev/ipmidev/<N>, the names ipmitool opens.
var ipmiDevice = regexp.MustCompile(`^/dev/ipmi(dev)?([0-9]+|/.*)?$`)

// gpuHostPathVerdict says how a host path relates to the GPU, InfiniBand and
// IPMI device paths and the GPU driver paths: "direct" when it is one of them or under one, "parent" when it is
// above one (so mounting it reaches that path too: /, /var/lib/kubelet, /run,
// /proc), and "" when it is neither. The hostPath rule (GPW-001 family) also
// fires on a very broad path such as /; the messages differ so the two are not
// mistaken for one finding.
func gpuHostPathVerdict(p string) (verdict, protected string) {
	p = normalizeHostPath(p)
	if p == "/dev" || strings.HasPrefix(p, "/dev/nvidia") || strings.HasPrefix(p, "/dev/dri") ||
		p == "/dev/infiniband" || strings.HasPrefix(p, "/dev/infiniband/") || ipmiDevice.MatchString(p) {
		return "direct", p
	}
	if p == "/" {
		return "parent", "/dev and the GPU host directories"
	}
	for _, d := range gpuHostDirs {
		d = normalizeHostPath(d)
		switch {
		case p == d || strings.HasPrefix(p, d+"/"):
			return "direct", d
		case strings.HasPrefix(d, p+"/") && !strings.HasPrefix(d, "/proc/"):
			// Mounting /proc reaches /proc/driver/nvidia, but that directory
			// holds driver parameters and version text, not device access.
			// Monitoring agents mount /proc routinely and the hostPath rule
			// already reports it, so only a direct mount is reported here.
			return "parent", d
		}
	}
	return "", ""
}

// deviceMessage words a direct device mount. InfiniBand is high, the rest
// keep the rule's critical severity.
func deviceMessage(path, clean string, sc *scope) string {
	switch {
	case strings.HasPrefix(clean, "/dev/infiniband"):
		return sc.severity(fmt.Sprintf("mounts InfiniBand device path %s directly", path), "high")
	case ipmiDevice.MatchString(clean):
		return fmt.Sprintf("mounts IPMI device path %s directly, which reaches the BMC of the node", path)
	case strings.HasPrefix(clean, "/dev/nvidia-caps-imex-channels"):
		return fmt.Sprintf("mounts IMEX channel device path %s directly", path)
	}
	return fmt.Sprintf("mounts GPU device path %s directly", path)
}

// checkGPUHostPath flags host paths that are, are under, or contain a GPU,
// InfiniBand or IPMI device path or a GPU driver path.
func checkGPUHostPath(res model.Resource, _ []model.Resource, sc *scope) []string {
	spec, ok := model.PodSpec(res)
	if !ok {
		return nil
	}
	var out []string
	for _, v := range model.Slice(spec, "volumes") {
		p := model.Str(v, "hostPath", "path")
		if p == "" {
			continue
		}
		switch verdict, prot := gpuHostPathVerdict(p); verdict {
		case "direct":
			out = append(out, deviceMessage(p, prot, sc))
		case "parent":
			out = append(out, fmt.Sprintf("mounts host path %s, which contains the GPU device path %s", p, prot))
		}
	}
	return out
}

func checkHostPath(match func(string) bool, format string) checkFunc {
	return func(res model.Resource, _ []model.Resource, sc *scope) []string {
		spec, ok := model.PodSpec(res)
		if !ok {
			return nil
		}
		var out []string
		for _, v := range model.Slice(spec, "volumes") {
			p := model.Str(v, "hostPath", "path")
			if p != "" && match(p) {
				out = append(out, fmt.Sprintf(format, p))
			}
		}
		return out
	}
}

// volumeHostDirs are where the kubelet mounts the volumes of the pods of a
// node: under each pod, and for CSI drivers that stage a volume first, under
// plugins/kubernetes.io. The rest of plugins is the sockets of each driver.
var volumeHostDirs = []string{"/var/lib/kubelet/pods", "/var/lib/kubelet/plugins/kubernetes.io"}

// checkKubeletVolumes (GPW-072) reports a tenant host path that is one of
// those directories, is under one or contains one, also when it goes through
// the root of a process. GPW-006 reports the host path itself. A CSI node
// plugin in its own namespace mounts these, and needs --platform-namespaces.
// A PersistentVolume of a node's disk on such a path does the same for the
// tenant that claims it.
func checkKubeletVolumes(res model.Resource, all []model.Resource, sc *scope) []string {
	const reached = "which reaches the volumes that other pods of the node have mounted"
	if res.Kind() == kindPersistentVolume {
		spec := model.Map(res, "spec")
		p := model.Str(spec, "hostPath", "path")
		if p == "" {
			p = model.Str(spec, "local", "path")
		}
		if reaches, _ := reachesKubeletVolumes(p); !reaches || sc.released(res) {
			return nil
		}
		nss := sc.holdersOf(all, res)
		if len(nss) == 0 {
			return nil
		}
		return []string{sc.affects(fmt.Sprintf("PersistentVolume %s is the host path %s of a node, %s", printable(res.Name()), printable(p), reached), nss...)}
	}
	spec, ok := model.PodSpec(res)
	ns := res.Namespace()
	if !ok || !sc.workload(ns) {
		return nil
	}
	var out []string
	for _, v := range model.Slice(spec, "volumes") {
		p := model.Str(v, "hostPath", "path")
		reaches, wholeKubelet := reachesKubeletVolumes(p)
		if !reaches {
			continue
		}
		msg := sc.affects(fmt.Sprintf("mounts host path %s, %s", printable(p), reached), ns)
		// GPW-008 is already critical on a directory that holds the whole
		// kubelet, so one host path is not critical twice.
		if wholeKubelet {
			msg = sc.severity(msg, "high")
		}
		out = append(out, msg)
	}
	return out
}

// reachesKubeletVolumes reports whether a host path holds or contains volumes
// of pods. wholeKubelet is true when it is, or holds, the kubelet directory,
// written as it is and not through /proc.
func reachesKubeletVolumes(p string) (reaches, wholeKubelet bool) {
	if p == "" {
		return false, false
	}
	clean, throughProc := behindProc(p)
	for _, d := range volumeHostDirs {
		if clean == d || strings.HasPrefix(clean, d+"/") || clean == "/" || strings.HasPrefix(d, clean+"/") {
			return true, !throughProc && (clean == "/" || clean == "/var/lib/kubelet" || strings.HasPrefix("/var/lib/kubelet", clean+"/"))
		}
	}
	return false, false
}

// behindProc is the clean host directory that a path through /proc/<pid>/root
// or /proc/<pid>/cwd leads to, and any other path cleaned. Such a path can go
// through /proc again, any number of times. The working directory of a process
// is not known, so it counts as the root. A tenant writes the path, so it is
// cleaned once and each hop only moves along it.
func behindProc(p string) (dir string, through bool) {
	p = path.Clean(p)
	at := 0
	// The match ends with the slash after the link, or at the end of the path.
	for m := hostProcRoot.FindStringIndex(p); m != nil; m = hostProcRoot.FindStringIndex(p[at:]) {
		through = true
		end := at + m[1]
		if p[end-1] != '/' {
			return "/", true
		}
		at = end - 1
	}
	return normalizeHostPath(p[at:]), through
}

// checkGPUEnvBypass flags containers that set NVIDIA_VISIBLE_DEVICES by hand
// without requesting a GPU resource. Where the NVIDIA runtime is the default
// runtime, that variable can expose GPUs the scheduler never assigned to the
// pod, which bypasses the device plugin and any per-tenant GPU quota. It also
// reports the other ways of asking, see deviceListMounts and cdiAnnotations.
func checkGPUEnvBypass(res model.Resource, all []model.Resource, sc *scope) []string {
	spec, ok := model.PodSpec(res)
	if !ok {
		return nil
	}
	out := sc.cdiAnnotations(res, spec)
	// A container that holds a GPU through DRA has no GPU resource. It is
	// exempt only when a claim it names is certain to give it an NVIDIA GPU,
	// see claimedGPU.
	for _, c := range model.Containers(spec) {
		out = append(out, sc.deviceListMounts(res, spec, c, all)...)
		if sc.claimedGPU(res, spec, c, all) {
			continue
		}
		var msgs []string
		for _, e := range model.Slice(c, "env") {
			if model.Str(e, "name") == model.VisibleDevicesEnv {
				val := model.Str(e, "value")
				if !model.VisibleDevicesGPU(val) {
					continue
				}
				msgs = append(msgs, fmt.Sprintf(
					"container %s sets NVIDIA_VISIBLE_DEVICES=%s without requesting a GPU resource",
					model.Str(c, "name"), val))
			}
		}
		from, unread, _ := sc.referencedDevices(res, c, all)
		if from != "" {
			msgs = append(msgs, fmt.Sprintf(
				"container %s takes NVIDIA_VISIBLE_DEVICES from %s, which asks for GPUs, without requesting a GPU resource",
				model.Str(c, "name"), from))
		}
		// An explicit reference is worth a note. An envFrom source that cannot
		// be read needs another sign that this is a GPU container.
		unread = unread && (slices.ContainsFunc(model.Slice(c, "env"), func(e map[string]any) bool {
			return model.Str(e, "name") == model.VisibleDevicesEnv
		}) || sc.nvidiaSigns(spec, c, all))
		if len(msgs) == 0 && !unread {
			continue
		}
		requested, rejected := sc.nvidiaRequest(res, spec, c, all)
		if requested {
			continue
		}
		if unread {
			sc.notJudged(unreadVariable)
		}
		kinds := gpuNameKinds
		if len(model.Slice(c, "resources", "claims")) > 0 {
			kinds = slices.Concat(kinds, draKinds)
		}
		for _, msg := range msgs {
			shown := sc.noteClaimStatus(sc.rejectedRequest(msg, rejected), msg, res, spec, []map[string]any{c}, all)
			out = append(out, sc.absent(shown, kinds...))
		}
	}
	return out
}

// requestsGPUOrUnreadable reports whether a container asks for a GPU resource,
// for the rules where a request raises a finding (quota, queue, inventory): a
// GPU quantity that cannot be read counts as a request. extra holds the names
// the sharing configs advertise. Where a request suppresses a finding, use
// scope.nvidiaRequest.
func requestsGPUOrUnreadable(container map[string]any, extra map[string]bool) bool {
	return model.RequestsGPUOrUnreadable(container, extra)
}

func checkNamespaceHas(kind, msg string) checkFunc {
	return func(res model.Resource, all []model.Resource, sc *scope) []string {
		if res.Kind() != "Namespace" && res.Kind() != "Project" {
			return nil
		}
		name := res.Name()
		if kind == "ResourceQuota" && sc.slurm[name] || len(sc.ofKindIn(all, kind, name)) > 0 {
			return nil
		}
		return []string{sc.absent(msg, kind)}
	}
}
