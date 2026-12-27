// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package noderecords

import (
	"regexp"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

var (
	// podLikeRe is a directory named like the cgroup of a pod.
	podLikeRe = regexp.MustCompile(`(?:^|-)pod[0-9a-f]{8}`)
	// staticPodRe is the form a static pod's cgroup has.
	staticPodRe = regexp.MustCompile(`(?:^|-)pod[0-9a-f]{32}(?:\.slice)?$`)
	// podOwnRe is the whole name of a pod's directory. A static pod has its
	// UID without dashes.
	podOwnRe = regexp.MustCompile(`(?:^|-)pod(?:[0-9a-f]{8}(?:[-_][0-9a-f]{4}){3}[-_][0-9a-f]{12}|[0-9a-f]{32})(?:\.slice)?$`)
)

// podCgroup says whether p is a pod's own cgroup. telemetry.PodCgroup says
// whether it is a place where kubelet puts pods, and reads the UID, which is
// empty for a static pod. What it does not say is whether p is the pod's own
// directory: what lies below a pod is not, since what runs there can make
// directories of any name.
func podCgroup(p string) (uid string, ok bool) {
	seg := strings.Split(strings.Trim(p, "/"), "/")
	last := len(seg) - 1
	if !podOwnRe.MatchString(seg[last]) || slices.ContainsFunc(seg[:last], podLikeRe.MatchString) {
		return "", false
	}
	uid, _, kind := telemetry.PodCgroup("0::/" + strings.Join(seg, "/"))
	return uid, kind == telemetry.CgroupKubepods
}

// namedLikePod says whether a segment of p is named like a pod's cgroup.
func namedLikePod(p string) bool {
	return slices.ContainsFunc(strings.Split(p, "/"), podLikeRe.MatchString)
}

// staticPod says whether p is, or lies below, the cgroup of a static pod at a
// place where a kubelet creates one. Such a pod has no UID to be found by.
func staticPod(p string) bool {
	seg := strings.Split(strings.Trim(p, "/"), "/")
	i := slices.IndexFunc(seg, podLikeRe.MatchString)
	if i < 0 || !staticPodRe.MatchString(seg[i]) {
		return false
	}
	_, own := podCgroup(strings.Join(seg[:i+1], "/"))
	return own
}

const (
	badPod = "a cgroup below kubepods that is neither a pod that can be read nor a QoS class"
	badJob = "a job_ cgroup below slurmstepd.scope that gives no job id"
)

// unreadable says whether p goes below a kubepods directory into something
// that is neither a QoS class nor a pod.
func unreadable(p string) bool {
	seg := strings.Split(strings.Trim(p, "/"), "/")
	i := slices.IndexFunc(seg, func(s string) bool { return s == "kubepods" || strings.HasSuffix(s, "kubepods.slice") })
	if i < 0 || seg[0] == "user.slice" {
		return false
	}
	for _, s := range seg[i+1:] {
		switch {
		case s == "burstable" || s == "besteffort" || strings.HasSuffix(s, "kubepods-burstable.slice") || strings.HasSuffix(s, "kubepods-besteffort.slice"):
		default:
			return !podOwnRe.MatchString(s)
		}
	}
	return false
}

// unreadableWhy names why a path that looks like a workload's is not one.
func unreadableWhy(p string) string {
	if unreadable(p) {
		return badPod
	}
	seg := strings.Split(strings.Trim(p, "/"), "/")
	for i := 1; i < len(seg) && seg[0] != "user.slice"; i++ {
		if strings.HasSuffix(seg[i-1], "slurmstepd.scope") && strings.HasPrefix(seg[i], "job_") &&
			telemetry.ParseSlurmCgroup("0::/"+strings.Join(seg[:i+1], "/")+"/step_0") == "" {
			return badJob
		}
	}
	return ""
}
