// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// eachContainer runs fn for every container of a workload, with the pod spec.
func eachContainer(res model.Resource, fn func(spec, c map[string]any) []string) []string {
	spec, ok := model.PodSpec(res)
	if !ok {
		return nil
	}
	var out []string
	for _, c := range model.Containers(spec) {
		out = append(out, fn(spec, c)...)
	}
	return out
}

// privilegedSlurm reports a privileged container in a declared Slurm
// namespace, such as slurmd. It runs as root and cannot forbid escalation, and
// GPW-004 already reports it as critical.
func (s *scope) privilegedSlurm(res model.Resource, c map[string]any) bool {
	return s.slurm[res.Namespace()] && model.Bool(c, "securityContext", "privileged")
}

func cname(c map[string]any) string { return model.Str(c, "name") }

// secBool reads a bool from a container security context, falling back to
// the pod security context.
func secBool(spec, c map[string]any, key string) (val, ok bool) {
	if v, found := model.Map(c, "securityContext")[key].(bool); found {
		return v, true
	}
	v, found := model.Map(spec, "securityContext")[key].(bool)
	return v, found
}

// rootReason says why a container may run as root, or "" when it cannot.
// unset is true when the only reason is that nothing pins a non-root user.
func rootReason(spec, c map[string]any) (msg string, unset bool) {
	uid, hasUID := model.Num(c, "securityContext", "runAsUser")
	if !hasUID {
		uid, hasUID = model.Num(spec, "securityContext", "runAsUser")
	}
	nonRoot, hasNonRoot := secBool(spec, c, "runAsNonRoot")
	switch {
	case hasUID && uid == 0:
		return fmt.Sprintf("container %s runs as UID 0", cname(c)), false
	case hasNonRoot && nonRoot, hasUID && uid > 0:
		return "", false
	}
	return fmt.Sprintf("container %s does not set runAsNonRoot or a non-zero runAsUser", cname(c)), true
}

// checkRunAsRoot flags containers that can start as root: runAsUser 0, or
// neither runAsNonRoot nor a non-zero runAsUser set at container or pod level.
//
// On OpenShift a workload template that pins nothing is normal: admission
// gives its pods an SCC, and restricted-v2 sets runAsUser from the namespace
// range. So there, and only for templates, the "does not set" finding is
// dropped when no SCC the template's ServiceAccount may use admits an
// arbitrary UID (see templateRunsNonRoot). The proof comes from SCCs and RBAC
// only. Live pods are not used, because a tenant can create a pod that names
// any owner.
func checkRunAsRoot(res model.Resource, all []model.Resource, sc *scope) []string {
	return eachContainer(res, func(spec, c map[string]any) []string {
		msg, unset := rootReason(spec, c)
		if msg == "" || sc.privilegedSlurm(res, c) {
			return nil
		}
		if unset && sc.templateRunsNonRoot(res, all) {
			return nil
		}
		if unset && sc.platform == PlatformOpenShift && res.Kind() != "Pod" {
			sc.absent(msg, append([]string{"Namespace"}, kindsForSCCProof...)...) // what templateRunsNonRoot reads
		}
		return []string{msg}
	})
}

// kindsForSCCProof are the kinds the SCC proof reads. If any of them could not
// be collected the proof is not made.
var kindsForSCCProof = []string{"SecurityContextConstraints", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"}

// templateRunsNonRoot reports whether every pod made from the workload
// template res is admitted under an SCC that forces a non-root UID. It fails
// closed: in a file scan, off OpenShift, with missing SCC or RBAC data, with no usable SCC, or
// when any usable SCC (or a grant we cannot read) could allow UID 0, it says no.
func (sc *scope) templateRunsNonRoot(res model.Resource, all []model.Resource) bool {
	// Files cannot show that they hold every SCC and binding of the cluster.
	if !sc.fromCluster || sc.platform != PlatformOpenShift || res.Kind() == "Pod" {
		return false
	}
	for _, kind := range kindsForSCCProof {
		if sc.notCollected[kind] {
			return false
		}
	}
	spec, ok := model.PodSpec(res)
	if !ok {
		return false
	}
	saName, _ := spec["serviceAccountName"].(string)
	if saName == "" {
		saName, _ = spec["serviceAccount"].(string)
	}
	if saName == "" {
		saName = "default"
	}
	// Many templates share one ServiceAccount.
	who := [2]string{res.Namespace(), saName}
	answer, known := sc.nonRoot[who]
	if !known {
		if sc.nonRoot == nil {
			sc.nonRoot = map[[2]string]bool{}
		}
		answer = accountRunsNonRoot(who[0], who[1], sc.index(all))
		sc.nonRoot[who] = answer
	}
	return answer
}

func accountRunsNonRoot(ns, saName string, ix *resIndex) bool {
	usable, certain := sccsUsableBy(ns, saName, ix)
	if !certain || len(usable) == 0 {
		return false
	}
	for _, scc := range usable {
		if sccMayRunAsRoot(scc, ns, ix) {
			return false
		}
	}
	return true
}

func checkPrivEsc(res model.Resource, _ []model.Resource, sc *scope) []string {
	return eachContainer(res, func(_, c map[string]any) []string {
		if v, ok := model.Map(c, "securityContext")["allowPrivilegeEscalation"].(bool); ok && !v || sc.privilegedSlurm(res, c) {
			return nil
		}
		return []string{fmt.Sprintf("container %s does not set allowPrivilegeEscalation to false", cname(c))}
	})
}

func checkHostPort(res model.Resource, _ []model.Resource, sc *scope) []string {
	return eachContainer(res, func(_, c map[string]any) []string {
		var out []string
		for _, p := range model.Slice(c, "ports") {
			if n, ok := model.Num(p, "hostPort"); ok && n > 0 {
				out = append(out, fmt.Sprintf("container %s uses hostPort %d", cname(c), int(n)))
			}
		}
		return out
	})
}

func checkProcMount(res model.Resource, _ []model.Resource, sc *scope) []string {
	return eachContainer(res, func(_, c map[string]any) []string {
		if model.Str(c, "securityContext", "procMount") == "Unmasked" {
			return []string{fmt.Sprintf("container %s sets procMount Unmasked", cname(c))}
		}
		return nil
	})
}

func checkSeccompUnconfined(res model.Resource, _ []model.Resource, sc *scope) []string {
	spec, ok := model.PodSpec(res)
	if !ok {
		return nil
	}
	var out []string
	if model.Str(spec, "securityContext", "seccompProfile", "type") == "Unconfined" {
		out = append(out, "pod sets seccompProfile Unconfined")
	}
	for _, c := range model.Containers(spec) {
		if model.Str(c, "securityContext", "seccompProfile", "type") == "Unconfined" {
			out = append(out, fmt.Sprintf("container %s sets seccompProfile Unconfined", cname(c)))
		}
	}
	return out
}

// checkAutomountToken models what the kubelet does: the pod's own
// automountServiceAccountToken wins, otherwise the ServiceAccount's, and with
// neither set the token is mounted.
//
// If ServiceAccounts could not be read, the pod is still judged on its own
// field: false is safe, true is a finding, and an unset field is a finding that
// says the ServiceAccount was unknown. A ServiceAccount that is simply not in
// the data counts as silent. If several objects match the name and disagree,
// the unsafe value wins.
func checkAutomountToken(res model.Resource, all []model.Resource, sc *scope) []string {
	spec, ok := model.PodSpec(res)
	if !ok || res.Namespace() == "" {
		return nil
	}
	saName, _ := spec["serviceAccountName"].(string)
	if saName == "" {
		saName, _ = spec["serviceAccount"].(string) // deprecated alias
	}
	if saName == "" {
		saName = "default"
	}
	// The problem is the token of this account. Why it is mounted can change.
	key := "token of ServiceAccount " + saName
	if v, ok := spec["automountServiceAccountToken"].(bool); ok {
		if v {
			return []string{sc.key("pod sets automountServiceAccountToken to true", key)}
		}
		return nil
	}
	if sc.notCollected["ServiceAccount"] {
		return []string{sc.absent(sc.key(fmt.Sprintf("pod does not set automountServiceAccountToken and ServiceAccount %s could not be read", saName), key), "ServiceAccount")}
	}
	matched, allFalse, anyTrue := 0, true, false
	for _, sa := range sc.ofKindIn(all, "ServiceAccount", res.Namespace()) {
		if sa.Name() != saName {
			continue
		}
		matched++
		switch v, set := sa["automountServiceAccountToken"].(bool); {
		case set && v:
			anyTrue = true
			allFalse = false
		case !set:
			allFalse = false
		}
	}
	switch {
	case matched > 0 && allFalse:
		return nil
	case anyTrue:
		return []string{sc.key(fmt.Sprintf("ServiceAccount %s sets automountServiceAccountToken to true", saName), key)}
	}
	msg := sc.key(fmt.Sprintf("neither the pod nor ServiceAccount %s sets automountServiceAccountToken to false", saName), key)
	if matched > 0 {
		return []string{msg}
	}
	return []string{sc.absent(msg, "ServiceAccount")}
}

var runtimeSockets = []string{
	"/var/run/docker.sock", "/run/docker.sock",
	"/var/run/containerd/containerd.sock", "/run/containerd/containerd.sock",
	"/var/run/crio/crio.sock", "/run/crio/crio.sock",
	"/var/run/cri-dockerd.sock", "/run/cri-dockerd.sock",
}

var runtimeDirs = []string{
	"/var/run/docker", "/run/docker", "/var/run/containerd", "/run/containerd",
	"/var/run/crio", "/run/crio", "/var/run/podman", "/run/podman", "/var/lib/containerd", "/var/lib/docker", "/var/lib/containers",
}

// userRuntimePath matches the folder where rootless Podman keeps its socket,
// everything in it, and the parents that hold it.
var userRuntimePath = regexp.MustCompile(`^(/var)?/run/user(/[0-9]+(/podman(/.*)?)?)?$`)

// isRuntimeSocketPath is true for the runtime sockets, anything under a
// runtime directory, and the parents (/, /var/run, /run) that contain them.
func isRuntimeSocketPath(p string) bool {
	p = path.Clean(p)
	switch p {
	case "/", "/var", "/var/run", "/run", "/var/lib":
		return true
	}
	for _, s := range runtimeSockets {
		if p == s {
			return true
		}
	}
	for _, d := range runtimeDirs {
		if p == d || strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return userRuntimePath.MatchString(p) ||
		strings.HasSuffix(p, "/docker.sock") || strings.HasSuffix(p, "/containerd.sock") ||
		strings.HasSuffix(p, "/crio.sock") || strings.HasSuffix(p, "/podman.sock")
}

// checkGPUNoLimit flags GPU requests that have no matching limit. Extended
// resources are only enforced through limits, so a request alone leaves
// quotas out of the picture.
func checkGPUNoLimit(res model.Resource, _ []model.Resource, sc *scope) []string {
	return eachContainer(res, func(_, c map[string]any) []string {
		limits := model.Map(c, "resources", "limits")
		var out []string
		for key := range model.Map(c, "resources", "requests") {
			if !strings.HasPrefix(key, "nvidia.com/") {
				continue
			}
			if _, ok := limits[key]; !ok {
				out = append(out, fmt.Sprintf("container %s requests %s without a limit", cname(c), key))
			}
		}
		return out
	})
}

// checkSharedGPUEnv flags environment settings that point a container at
// another tenant's MPS daemon or widen the driver capabilities it gets.
func checkSharedGPUEnv(res model.Resource, _ []model.Resource, sc *scope) []string {
	return eachContainer(res, func(_, c map[string]any) []string {
		var out []string
		for _, e := range model.Slice(c, "env") {
			name, val := model.Str(e, "name"), model.Str(e, "value")
			switch {
			case name == "CUDA_MPS_PIPE_DIRECTORY" || name == "CUDA_MPS_LOG_DIRECTORY":
				out = append(out, fmt.Sprintf("container %s sets %s=%s", cname(c), name, val))
			case name == "NVIDIA_DRIVER_CAPABILITIES" && hasAll(val):
				out = append(out, fmt.Sprintf("container %s sets NVIDIA_DRIVER_CAPABILITIES=%s", cname(c), val))
			}
		}
		return out
	})
}

func hasAll(list string) bool {
	for _, p := range strings.Split(list, ",") {
		if strings.EqualFold(strings.TrimSpace(p), "all") {
			return true
		}
	}
	return false
}

// checkPSAEnforce looks at the Pod Security Admission enforce label on tenant
// namespaces. With no values it reports a missing label; with values it
// reports a label set to one of them.
func checkPSAEnforce(values ...string) checkFunc {
	return func(res model.Resource, _ []model.Resource, sc *scope) []string {
		if res.Kind() != "Namespace" {
			return nil
		}
		labels := model.Map(res, "metadata", "labels")
		val, _ := labels["pod-security.kubernetes.io/enforce"].(string)
		if len(values) == 0 {
			if val != "" {
				return nil
			}
			return []string{"namespace has no pod-security.kubernetes.io/enforce label"}
		}
		for _, v := range values {
			if val == v {
				return []string{fmt.Sprintf("namespace enforces Pod Security level %s", val)}
			}
		}
		return nil
	}
}
