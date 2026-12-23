// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// Ray and KubeRay facts behind GPW-053. Sources:
// https://docs.ray.io/en/latest/ray-security/token-auth.html (token
// authentication exists from 2.52.0 and is on by default from 2.61 for every
// cluster, RAY_AUTH_MODE=disabled turns it off) and the KubeRay source. KubeRay
// 1.6 added spec.authOptions; KubeRay 1.8 sets RAY_AUTH_MODE=disabled on the
// Ray containers unless spec.authOptions.mode is token or the variable is
// already set. So on 2.61 and later the RayCluster alone does not say whether
// authentication is on. Field names, the pod label and that operator behavior:
// confirm on lab cluster.
const (
	kindRayCluster  = "RayCluster"
	rayAPIGroup     = "ray.io/"
	rayClusterLabel = "ray.io/cluster"
	rayAuthModeEnv  = "RAY_AUTH_MODE"
	rayModeToken    = "token"
	rayModeDisabled = "disabled"
)

// rayImageRepos are the image repositories whose tag is a Ray version. The tag
// of any other image says nothing about Ray.
var rayImageRepos = []string{"rayproject/ray", "rayproject/ray-ml"}

type rayVersion struct{ major, minor, patch int }

func (v rayVersion) before(major, minor int) bool {
	return v.major < major || (v.major == major && v.minor < minor)
}

var rayVersionPattern = regexp.MustCompile(`^(\d{1,4})\.(\d{1,4})\.(\d{1,4})`)

func parseRayVersion(s string) (rayVersion, bool) {
	m := rayVersionPattern.FindStringSubmatch(s)
	if m == nil {
		return rayVersion{}, false
	}
	var n [3]int
	for i := range n {
		n[i], _ = strconv.Atoi(m[i+1])
	}
	return rayVersion{n[0], n[1], n[2]}, true
}

// rayImageVersion reads the version from the tag of an official Ray image,
// mirrored under any registry.
func rayImageVersion(image string) (rayVersion, bool) {
	image, _, _ = strings.Cut(image, "@")
	i := strings.LastIndexByte(image, ':')
	if i < 0 || strings.Contains(image[i:], "/") {
		return rayVersion{}, false
	}
	repo, tag := image[:i], image[i+1:]
	for _, r := range rayImageRepos {
		if repo == r || strings.HasSuffix(repo, "/"+r) {
			return parseRayVersion(tag)
		}
	}
	return rayVersion{}, false
}

// rayContainer is the Ray container of a head or worker group. KubeRay takes
// the first container of the template.
func rayContainer(podSpec map[string]any) map[string]any {
	if cs := model.Slice(podSpec, "containers"); len(cs) > 0 {
		return cs[0]
	}
	return nil
}

// rayEnvMode reads RAY_AUTH_MODE of a container: "token", "disabled", "" when
// it is not set, or "unreadable" (a reference, or a value Ray does not list).
func rayEnvMode(c map[string]any) string {
	mode := ""
	for _, e := range model.Slice(c, "env") {
		if model.Str(e, "name") != rayAuthModeEnv {
			continue
		}
		switch v := strings.ToLower(model.Str(e, "value")); v {
		case rayModeToken, rayModeDisabled:
			mode = v // a later entry wins
		default:
			mode = "unreadable"
		}
	}
	return mode
}

// rayExposure names the Service type of the head when it is reachable from
// outside the cluster, "" otherwise.
func rayExposure(res model.Resource) string {
	for _, t := range []string{
		model.Str(res, "spec", "headGroupSpec", "serviceType"),
		model.Str(res, "spec", "headGroupSpec", "headService", "spec", "type"),
	} {
		if t == "NodePort" || t == "LoadBalancer" {
			return t
		}
	}
	return ""
}

// rayPodsDisabled reports whether a collected pod of the cluster runs with
// authentication off. Tenants write pod labels, so pods only ever add this
// finding and never clear one.
func rayPodsDisabled(res model.Resource, all []model.Resource, sc *scope) bool {
	for _, p := range sc.ofKindIn(all, "Pod", res.Namespace()) {
		if l, _ := model.Map(p, "metadata", "labels")[rayClusterLabel].(string); l != res.Name() {
			continue
		}
		if rayEnvMode(rayContainer(model.Map(p, "spec"))) == rayModeDisabled {
			return true
		}
	}
	return false
}

// checkRayAuth (GPW-053) flags a RayCluster in a tenant namespace whose head
// or workers run without token authentication. A finding that is certain keeps
// the rule's severity; one that depends on something the scanner cannot read
// (the Ray version, the KubeRay version, a referenced value) is one step lower
// and says what is missing. A NodePort or LoadBalancer head Service raises
// either by one step.
func checkRayAuth(res model.Resource, all []model.Resource, sc *scope) []string {
	ns := res.Namespace()
	if res.Kind() != kindRayCluster || !strings.HasPrefix(res.APIVersion(), rayAPIGroup) || !sc.workload(ns) {
		return nil
	}
	spec := model.Map(res, "spec")
	declared, hasDeclared := parseRayVersion(model.Str(spec, "rayVersion"))
	// A mode KubeRay does not read as token or disabled counts as not set, as
	// the operator treats it.
	option := model.Str(spec, "authOptions", "mode")
	groups := []map[string]any{model.Map(spec, "headGroupSpec")}
	groups = append(groups, model.Slice(spec, "workerGroupSpecs")...)

	var off, unsure string // the first reason of each kind
	disabled := false      // somebody turned it off
	note := func(dst *string, reason string) {
		if *dst == "" {
			*dst = reason
		}
	}
	if rayPodsDisabled(res, all, sc) {
		disabled = true
		note(&off, "the running pods of the cluster have RAY_AUTH_MODE=disabled")
	}
	for _, g := range groups {
		c := rayContainer(model.Map(g, "template", "spec"))
		version, known := rayImageVersion(model.Str(c, "image"))
		source := "the image tag"
		if !known && hasDeclared {
			version, known, source = declared, true, "spec.rayVersion"
		}
		mode, from := rayEnvMode(c), "a container env sets RAY_AUTH_MODE=disabled"
		if mode == "" && (option == rayModeToken || option == rayModeDisabled) {
			mode, from = option, "spec.authOptions.mode is disabled"
		}
		switch {
		case mode == rayModeDisabled:
			disabled = true
			note(&off, from)
		case known && version.before(2, 52) && (mode == rayModeToken || mode == ""):
			note(&off, fmt.Sprintf("Ray %d.%d.%d (from %s) has no token authentication", version.major, version.minor, version.patch, source))
		case mode == rayModeToken && !known:
			note(&unsure, "it asks for token authentication, but the Ray version cannot be told and Ray before 2.52 ignores it")
		case mode == rayModeToken:
		case mode == "unreadable":
			note(&unsure, "RAY_AUTH_MODE is set from a reference or to a value the scanner does not read")
		case known && version.before(2, 61):
			note(&off, fmt.Sprintf("neither spec.authOptions nor RAY_AUTH_MODE turns it on, and Ray %d.%d.%d (from %s) leaves it off by default",
				version.major, version.minor, version.patch, source))
		case known:
			note(&unsure, fmt.Sprintf("Ray %d.%d.%d (from %s) turns it on by default, but KubeRay 1.8 and later set RAY_AUTH_MODE=disabled when spec.authOptions is not set, and the KubeRay version cannot be told from the RayCluster",
				version.major, version.minor, version.patch, source))
		default:
			note(&unsure, "neither spec.authOptions nor RAY_AUTH_MODE turns it on, and the Ray version cannot be told (no official Ray image tag and no spec.rayVersion)")
		}
	}

	msg, sev := "", "high"
	switch {
	case off != "":
		msg = "RayCluster runs without token authentication: " + off
	case unsure != "":
		msg, sev = "RayCluster may run without token authentication: "+unsure, "medium"
	default:
		return nil
	}
	// The version changes with every upgrade and is not in the key. A login that
	// somebody turned off is another problem than one that may be missing, and so
	// is a head that becomes reachable from outside.
	key := "no token authentication"
	if disabled {
		key += ", disabled on purpose"
	}
	if t := rayExposure(res); t != "" {
		key += ", reachable from outside the cluster"
		msg += fmt.Sprintf("; the head Service is %s, reachable from outside the cluster", t)
		if sev = "critical"; off == "" {
			sev = "high"
		}
	}
	return []string{sc.affects(sc.severity(sc.key(msg, key), sev), ns)}
}
