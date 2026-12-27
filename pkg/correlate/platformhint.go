// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// maxHintNamespaces bounds the namespaces the platform hint names.
const maxHintNamespaces = 20

// platformHint is the line for a run without --platform-namespaces in which
// DaemonSet pods hold GPU devices without requesting one. It only says what was
// seen: whoever creates a pod chooses its namespace and names, so nothing here
// shows which of them is the operator's. It changes no finding.
func (ix *index) platformHint() string {
	if len(ix.cfg.PlatformNamespaces) > 0 {
		return ""
	}
	seen := map[string]bool{}
	for k, pts := range ix.procs {
		if k.Pod == "" || seen[k.Namespace] {
			continue
		}
		for _, p := range pts {
			if !holdsGPUDevice(p.Rec.Devices) {
				continue
			}
			// Every record of the pod has to say DaemonSet, see platformOwner.
			if j := ix.podAt(k, p.T); j != nil && j.GPUs == 0 && j.UnresolvedClaims == 0 && j.platformOwner() == "DaemonSet" {
				seen[k.Namespace] = true
				break
			}
		}
	}
	if len(seen) == 0 {
		return ""
	}
	names := slices.Sorted(maps.Keys(seen))
	more := ""
	if n := len(names) - maxHintNamespaces; n > 0 {
		names, more = names[:maxHintNamespaces], fmt.Sprintf(" and %d more", n)
	}
	return "DaemonSet pods in these namespaces hold GPU devices without requesting one: " + strings.Join(names, ", ") + more +
		". A GPU Operator looks like this, and so does a tenant's own DaemonSet. " +
		"Add a namespace to --platform-namespaces only if it is yours and tenants can't create pods in it."
}
