// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"errors"
	"slices"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// ErrTooManyFindings is returned by Run when Options.MaxFindings or
// Options.MaxMessageBytes is reached.
var ErrTooManyFindings = errors.New("too many findings")

// Outcome is what Run found and what it could not judge.
type Outcome struct {
	Findings []Finding
	// Quieted holds the findings that Options.SlurmNamespaces keeps out of
	// Findings.
	Quieted []Finding
	// Skips holds the rules that did not run and the notes of those that ran
	// but did not judge everything. See Incomplete.
	Skips []Skip
	// Resources is how many objects the scan covers. With Options.Namespaces
	// it leaves out what was only read to compare tenants.
	Resources int
	// SkippedResources is how many of them are in SkippedNamespaces, the
	// system namespaces that were left out.
	SkippedResources  int
	SkippedNamespaces []string
	// Grouping is nil unless Options asked for namespaces to be grouped.
	Grouping *Grouping
}

// Run evaluates the rules and collects everything a report needs. The command
// and the public scan package both go through it, so they cannot disagree. It
// only reads the resources. On an error the outcome is empty.
func Run(ctx context.Context, rs []Rule, resources []model.Resource, o Options) (Outcome, error) {
	// The rules go first and alone: they stop at once at a limit or when ctx
	// ends, which most of the notes in allSkips do not.
	findings, err := evaluate(ctx, rs, resources, o)
	if err != nil {
		return Outcome{}, err
	}
	findings = limitTo(findings, o.Namespaces)
	for i, f := range findings {
		findings[i].Unconfirmed = o.unconfirmed(f.Absent)
	}
	covered := requestedScope(resources, o.Namespaces)
	out := Outcome{Findings: findings, Resources: len(covered), Grouping: TenantGrouping(resources, o)}
	if out.Quieted, err = quietedBySlurm(ctx, rs, resources, o, findings); err != nil {
		return Outcome{}, err
	}
	if out.Grouping != nil {
		if out.Grouping.Removed, err = removedByGrouping(ctx, rs, resources, o, out.Grouping, findings); err != nil {
			return Outcome{}, err
		}
	}
	// The cluster-wide reads that a namespace scan needs for the GPU rules are
	// not part of what the report covers, so they are not counted as skipped.
	out.SkippedResources, out.SkippedNamespaces = SkippedSystem(covered, o)
	out.Skips = allSkips(ctx, rs, resources, o)
	if err := ctx.Err(); err != nil {
		return Outcome{}, err
	}
	return out, nil
}

func limitTo(findings []Finding, namespaces []string) []Finding {
	if len(namespaces) == 0 {
		return findings
	}
	kept := findings[:0]
	for _, f := range findings {
		if inNamespaces(f, namespaces) {
			kept = append(kept, f)
		}
	}
	return kept
}

// removedByGrouping evaluates again without the grouping and counts what it
// took out, by rule. It returns nil, and no error, when the ungrouped run is
// over the limits of the scan: the count is then unknown.
func removedByGrouping(ctx context.Context, rs []Rule, resources []model.Resource, o Options, g *Grouping, grouped []Finding) (map[string]int, error) {
	removed := map[string]int{}
	if g.JoinedNamespaces == 0 {
		return removed, nil
	}
	o.TenantLabel, o.TenantMap = "", nil
	plain, err := evaluate(ctx, rs, resources, o)
	if errors.Is(err, ErrTooManyFindings) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	for _, f := range limitTo(plain, o.Namespaces) {
		removed[f.RuleID]++
	}
	for _, f := range grouped {
		removed[f.RuleID]--
	}
	for id, n := range removed {
		if n <= 0 {
			delete(removed, id)
		}
	}
	return removed, nil
}

// unconfirmed reports whether objects of a kind in absent were, or may have
// been, in input that was not read.
func (o Options) unconfirmed(absent []string) bool {
	return len(absent) > 0 &&
		(o.Unread || slices.ContainsFunc(absent, func(kind string) bool { return o.NotCollected[kind] || o.PartlyRead[kind] }))
}

// requestedScope returns the resources a scan limited to namespaces covers: the
// objects in them, the Namespace or Project objects themselves, and the cluster
// scoped objects (bindings, roles, SCCs), which are read in full because a
// grant anywhere can reach a namespace. A scan reads more than that (pods and
// DaemonSets of every namespace, so the GPU rules can compare tenants), and
// only this part is counted or reported as skipped. No namespaces means
// everything.
func requestedScope(resources []model.Resource, namespaces []string) []model.Resource {
	if len(namespaces) == 0 {
		return resources
	}
	var out []model.Resource
	for _, r := range resources {
		if ns := systemNamespaceOf(r); slices.Contains(namespaces, ns) || (ns == "" && !isNamespaceKind(r)) {
			out = append(out, r)
		}
	}
	return out
}

// inNamespaces says whether a finding belongs in a report limited to
// namespaces: it is in one of them, it affects one, it is about that Namespace
// or Project object, or it is a cluster scoped finding tied to no single tenant
// (a grant to system:authenticated, say), which reaches every namespace.
func inNamespaces(f Finding, namespaces []string) bool {
	if f.ClusterWide || slices.Contains(namespaces, f.Namespace) || slices.Contains(namespaces, f.AffectedNamespace) {
		return true
	}
	if f.Kind == "Namespace" || f.Kind == "Project" {
		return slices.Contains(namespaces, f.Name)
	}
	return f.Namespace == "" && f.AffectedNamespace == ""
}

// AllSkips lists what did not run or did not judge everything, as Run does. It
// is for a caller that evaluates with other options than it reports with.
func AllSkips(rs []Rule, resources []model.Resource, o Options) []Skip {
	return allSkips(context.Background(), rs, resources, o)
}

func allSkips(ctx context.Context, rs []Rule, resources []model.Resource, o Options) []Skip {
	// Each of these has a scope of its own and only reads the resources. The
	// order here is the order of the output.
	parts := []func() []Skip{
		func() []Skip { return ciliumNotes(ctx, rs, resources, o) },
		func() []Skip { return KVMNotes(rs, resources) },
		func() []Skip { return VersionNotes(rs, resources, o) },
		func() []Skip { return secondaryNetworkNotes(ctx, rs, resources, o) },
		func() []Skip { return SettingNotes(rs, resources, o) },
		func() []Skip { return ClusterSlurmNotes(rs, resources, o) },
		func() []Skip { return ContainerNotes(rs, resources, o) },
		func() []Skip { return SSHNotes(rs, resources, o) },
		func() []Skip { return VGPUNotes(rs, resources, o) },
		func() []Skip { return VolumeNotes(rs, resources, o) },
		func() []Skip { return InferenceNotes(rs, resources, o) },
		func() []Skip { return OpenServerNotes(rs, resources, o) },
		func() []Skip { return SharedCacheNotes(rs, resources, o) },
		func() []Skip { return GPUMetricsNotes(rs, resources, o) },
		func() []Skip { return gpuRequestNotes(ctx, rs, resources, o) },
		func() []Skip { return TwoSchedulerNotes(rs, resources, o) },
	}
	got := make([][]Skip, len(parts))
	run := make([]func(), len(parts))
	for i, part := range parts {
		run[i] = func() { got[i] = part() }
	}
	inParallel(run...)
	out := Skips(rs, o)
	for _, notes := range got {
		out = append(out, notes...)
	}
	return withSettingNotes(ctx, out, rs, resources, o)
}
