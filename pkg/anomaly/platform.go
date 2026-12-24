// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package anomaly

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// PlatformPod is a pod of a declared platform namespace that holds a GPU
// device without requesting one, as a device plugin or a metrics exporter
// does. It is listed and not reported.
type PlatformPod struct {
	Node      string `json:"node"`
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
}

// DeclaredPlatformPod reports whether a pod that holds a device is a platform
// pod by the operator's declaration. The namespace must be declared: nothing
// in a recording proves it, since whoever creates a pod chooses its names. The
// recording must also say that a DaemonSet owns the pod, so that another kind
// of pod in that namespace is still reported. Where there are several records
// of a pod, the caller passes an owner other than DaemonSet if any has one.
func DeclaredPlatformPod(declared []string, namespace, owner string) bool {
	return owner == "DaemonSet" && slices.Contains(declared, namespace)
}

// PlatformHint is the text to add to a report about a pod that holds a device
// and requests no GPU. It is empty for an ordinary pod. It changes no finding.
func PlatformHint(declared []string, namespace, pod, owner string) string {
	if slices.Contains(declared, namespace) {
		return fmt.Sprintf("Namespace %q is declared with --platform-namespaces, but not every record of this pod says that a DaemonSet owns it, so it is still reported.", namespace)
	}
	if (owner != "" && owner != "DaemonSet") || !slices.ContainsFunc(platformPrefixes, func(p string) bool { return strings.HasPrefix(pod, p) }) {
		return ""
	}
	const looks = "A device plugin or a metrics exporter looks like this: a DaemonSet pod that holds the device and requests no GPU. " +
		"Whoever creates a pod chooses its name, so nothing is assumed."
	if owner == "" {
		return looks + " The recording does not say what owns this pod (no ownerKind), and --platform-namespaces needs that, " +
			"so declaring the namespace would change nothing for this recording."
	}
	return looks + fmt.Sprintf(" If tenants cannot create pods in namespace %q, declare it with --platform-namespaces.", namespace)
}

// platformNoteMax is how many pods a note names.
const platformNoteMax = 10

// PlatformNote says which declared platform pods were left out of the
// findings. It is empty when there are none. The pods are sorted and each is
// given once.
func PlatformNote(pods []PlatformPod) string {
	pods = SortPlatformPods(pods)
	if len(pods) == 0 {
		return ""
	}
	var names []string
	for _, p := range pods[:min(len(pods), platformNoteMax)] {
		names = append(names, p.Namespace+"/"+p.Pod+" on "+p.Node)
	}
	list := strings.Join(names, ", ")
	if n := len(pods) - platformNoteMax; n > 0 {
		list += fmt.Sprintf(" and %d more (the JSON output has them all)", n)
	}
	return fmt.Sprintf("%d DaemonSet pod(s) in namespaces declared with --platform-namespaces hold a GPU device and request no GPU. "+
		"They are listed here and not reported for that: %s.", len(pods), list)
}

// SortPlatformPods returns the pods sorted, each given once.
func SortPlatformPods(pods []PlatformPod) []PlatformPod {
	out := slices.Clone(pods)
	slices.SortFunc(out, func(a, b PlatformPod) int {
		return cmp.Or(strings.Compare(a.Namespace, b.Namespace), strings.Compare(a.Pod, b.Pod), strings.Compare(a.Node, b.Node))
	})
	return slices.Compact(out)
}
