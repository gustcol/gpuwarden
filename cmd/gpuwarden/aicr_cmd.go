// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

// `gpuwarden aicr` runs the live scan as an external validator of NVIDIA AI
// Cluster Runtime (contract read at its v1.5.0 tag, see docs/INTEGRATIONS.md).
// That contract reads exit 0 as passed, 1 as failed, 2 as skipped and every
// other code as indeterminate, which blocks like failed. GPUWarden's own 2
// means "could not run", and a Go program that crashes also exits 2, so this
// command never exits 2: the scan runs in a child process and the parent only
// passes on a verdict the child actually printed.

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

const (
	aicrPassed     = 0
	aicrFailed     = 1
	aicrIncomplete = 3 // incomplete, could not run, usage error, out of time
	aicrCrashed    = 4

	// aicrScanCommand is the child process. It is not part of the usage text.
	aicrScanCommand = "aicr-scan"
	// aicrDefaultNamespace is the namespace AI Cluster Runtime creates for its
	// validator Jobs when the user does not name one.
	aicrDefaultNamespace = "aicr-validation"
	aicrDefaultTimeout   = 10 * time.Minute

	aicrResultPrefix = "result: "
	aicrResultPassed = aicrResultPrefix + "passed"
	aicrResultFailed = aicrResultPrefix + "failed"
)

// aicrTerminationLog is where Kubernetes reads the reason of a verdict.
var aicrTerminationLog = "/dev/termination-log"

// inAICRJob says whether this process runs in a validator Job. The
// orchestrator always sets AICR_VALIDATOR_NAME.
func inAICRJob() bool { return os.Getenv("AICR_VALIDATOR_NAME") != "" }

// aicrSupervise runs the scan in a child process and turns whatever happens to
// it into an exit code of the validator contract.
func aicrSupervise(args []string, stdout io.Writer) int {
	// The nonce authenticates the runner's own result lines. Neither the child
	// nor kubectl has any use for it.
	_ = os.Unsetenv("AICR_RESULT_NONCE")

	budget := aicrDefaultTimeout
	if d, err := time.ParseDuration(os.Getenv("AICR_CHECK_TIMEOUT")); err == nil && d > 0 {
		budget = d
	}
	// Stop a little early, so the verdict is written before the Job deadline.
	budget -= min(budget/10, 15*time.Second)

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(sigCtx, budget)
	defer cancel()

	self, err := os.Executable()
	if err != nil {
		return aicrEnd(stdout, aicrIncomplete, "incomplete: the scan process could not be started")
	}
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, self, append([]string{aicrScanCommand}, args...)...)
	// The child's stderr is dropped: the pod log, stderr included, becomes
	// evidence, and a crash dump or a CLI error can name objects and servers.
	cmd.Stdout, cmd.Stderr = &out, io.Discard
	cmd.WaitDelay = 5 * time.Second
	err = cmd.Run()

	_, _ = stdout.Write(out.Bytes())
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	last := lines[len(lines)-1]

	var exit *exec.ExitError
	code := 0
	switch {
	case ctx.Err() != nil:
		reason := "incomplete: the scan did not finish within its time limit"
		if sigCtx.Err() != nil {
			reason = "incomplete: the scan was interrupted"
		}
		return aicrEnd(stdout, aicrIncomplete, reason)
	case errors.As(err, &exit):
		code = exit.ExitCode() // -1 when a signal killed it
	case err != nil:
		return aicrEnd(stdout, aicrIncomplete, "incomplete: the scan process could not be run")
	}

	switch {
	case code == aicrPassed && strings.HasPrefix(last, aicrResultPassed):
		return aicrPassed
	case code == aicrFailed && strings.HasPrefix(last, aicrResultFailed):
		aicrTerminate(last)
		return aicrFailed
	case code == aicrIncomplete && strings.HasPrefix(last, aicrResultPrefix):
		aicrTerminate(last)
		return aicrIncomplete
	}
	return aicrEnd(stdout, aicrCrashed, "incomplete: the scan process crashed or was killed; this is not a verdict")
}

// aicrEnd prints a verdict the parent reached on its own.
func aicrEnd(w io.Writer, code int, reason string) int {
	fmt.Fprintln(w, aicrResultPrefix+reason)
	aicrTerminate(aicrResultPrefix + reason)
	return code
}

func aicrTerminate(msg string) {
	// Outside a pod the path is not writable, and nothing reads it there.
	_ = os.WriteFile(aicrTerminationLog, []byte(msg+"\n"), 0o644)
}

type aicrOptions struct {
	failOn   string
	platform string
	config   effectiveConfig
}

func parseAICRArgs(args []string) (aicrOptions, error) {
	fs := flag.NewFlagSet("aicr", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	failOn := fs.String("fail-on", "high", "")
	platform := fs.String("platform", "auto", "")
	profile := fs.String("profile", "", "")
	var platformNS, tenantNS nameList
	fs.Var(&platformNS, "platform-namespaces", "")
	fs.Var(&tenantNS, "tenant-namespaces", "")

	var o aicrOptions
	if err := fs.Parse(args); err != nil {
		return o, errors.New("the arguments of this check are not valid")
	}
	if fs.NArg() > 0 {
		return o, errors.New("this check takes flags only, and one argument is not a flag")
	}
	if rules.SeverityRank(*failOn) == 0 {
		return o, errors.New("--fail-on is not a known severity")
	}
	switch *platform {
	case "auto", rules.PlatformKubernetes, rules.PlatformOpenShift:
	default:
		return o, errors.New("--platform is not kubernetes, openshift or auto")
	}
	for _, p := range tenantNS.list() {
		if _, err := path.Match(p, ""); err != nil {
			return o, errors.New("--tenant-namespaces holds a bad pattern")
		}
	}
	cfg, err := mergeConfig(*profile, scanConfig{TenantNamespaces: tenantNS.list()}, platformNS.list(), *failOn, true)
	if err != nil {
		return o, errors.New("--profile is not a known profile")
	}
	return aicrOptions{failOn: *failOn, platform: *platform, config: cfg}, nil
}

// aicrScan is the child: it scans the cluster it runs in and prints evidence
// that carries no object, namespace or node name. The last line is the verdict.
func aicrScan(args []string, w io.Writer) int {
	incomplete := func(reason string) int {
		fmt.Fprintln(w, aicrResultPrefix+"incomplete: "+reason)
		return aicrIncomplete
	}
	fmt.Fprintf(w, "gpuwarden %s: tenant isolation settings, read only\n", version)
	opts, err := parseAICRArgs(args)
	if err != nil {
		return incomplete(err.Error())
	}
	rs, err := rules.Default()
	if err != nil {
		return incomplete("the rule catalogue could not be loaded")
	}
	cli, err := collect.ResolveCLI("kubectl", nil, nil)
	if err != nil {
		return incomplete("kubectl is missing from the image or cannot reach the API server")
	}
	res, err := collect.Live(collect.Options{CLI: cli, Warn: io.Discard})
	if err != nil {
		// The error text can hold the API server address, so it is not printed.
		return incomplete("the cluster could not be read (pods are required)")
	}
	if res.PodsCut {
		return incomplete("the list of pods could not be read to the end")
	}
	if len(res.Resources) == 0 {
		return incomplete("the cluster returned no objects")
	}

	runNS := os.Getenv("AICR_NAMESPACE")
	res.Resources = withoutRunGrant(res.Resources, runNS, os.Getenv("AICR_RUN_ID"))
	resources := res.Resources

	o := rules.Options{
		PlatformNamespaces: opts.config.PlatformNamespaces,
		TenantNamespaces:   opts.config.TenantNamespaces,
		GPUDrivers:         opts.config.GPUDrivers,
		SlurmNamespaces:    opts.config.SlurmNamespaces,
	}
	collectedOptions(&o, res, opts.platform)
	o.SlurmClusters = collect.SlurmClusters(resources)
	if rs, err = rules.WithSlurmClusters(rs, o); err != nil {
		return incomplete("the rule catalogue could not be loaded")
	}

	// A grant to the run namespace counts whatever the user calls a tenant, so
	// the rules get it next to the user's patterns. countTenants does not.
	judged := o
	if len(o.TenantNamespaces) > 0 && runNS != "" {
		judged.TenantNamespaces = append(slices.Clone(o.TenantNamespaces), runNS)
	}
	ran, err := rules.Run(context.Background(), rs, resources, judged)
	if err != nil {
		return incomplete("the rules could not run")
	}
	findings := ran.Findings
	var notCounted []string
	if runNS == aicrDefaultNamespace {
		findings = slices.DeleteFunc(findings, func(f rules.Finding) bool {
			own := ownNamespaceFinding(f, runNS)
			if own {
				notCounted = append(notCounted, f.RuleID)
			}
			return own
		})
	}
	skips := rules.AllSkips(rs, resources, o)

	tenants, system, unmatched := countTenants(resources, o, runNS)

	platform := o.Platform
	if platform == "" {
		platform = "unknown"
	}
	fmt.Fprintf(w, "platform: %s\n", platform)
	fmt.Fprintf(w, "fail on: %s or worse\n", opts.failOn)
	fmt.Fprintf(w, "scope: %d resources read, %d tenant namespaces, %d system namespaces not checked, %d platform namespaces declared\n",
		len(resources), tenants, system, len(opts.config.PlatformNamespaces))
	if len(notCounted) > 0 {
		sort.Strings(notCounted)
		fmt.Fprintf(w, "on the %s namespace, not counted: %s\n", runNS, strings.Join(slices.Compact(notCounted), " "))
	}
	for _, p := range unmatched {
		fmt.Fprintf(w, "--tenant-namespaces: %q matches no tenant namespace\n", p)
	}
	writeAICRRules(w, rs, skips)
	writeAICRFindings(w, findings)
	fmt.Fprintln(w, "not run: active isolation probes (gpuwarden verify)")
	fmt.Fprintln(w, "left out on purpose: object, namespace and node names, and finding messages.")
	fmt.Fprintln(w, "To see them, run `gpuwarden scan --live` with your own login.")

	worst, atThreshold := 0, 0
	threshold := rules.SeverityRank(opts.failOn)
	for _, f := range findings {
		r := rules.SeverityRank(f.Severity)
		worst = max(worst, r)
		if r >= threshold {
			atThreshold++
		}
	}
	// A pass needs a known platform, every rule fed and every tenant the user
	// named to be there.
	var gap string
	switch {
	case o.Platform == "":
		gap = "it is not known whether this cluster is OpenShift (API discovery failed)"
	case rules.Incomplete(skips):
		gap = "some rules could not run because their input was not readable"
	case len(unmatched) > 0:
		gap = "a --tenant-namespaces pattern matches no tenant namespace"
	case tenants == 0:
		gap = "there is no tenant namespace to check"
	}
	switch exitCode(worst, threshold, gap != "", false) {
	case aicrFailed:
		fmt.Fprintf(w, "%s: %d findings at %s or worse\n", aicrResultFailed, atThreshold, opts.failOn)
		return aicrFailed
	case aicrPassed:
		fmt.Fprintf(w, "%s: no finding at %s or worse\n", aicrResultPassed, opts.failOn)
		return aicrPassed
	}
	return incomplete(gap)
}

// ownNamespaceFinding reports whether f only says how AI Cluster Runtime sets
// up the namespace it runs checks in. v1.5.0 creates it with three labels of
// its own and nothing else: no NetworkPolicy, no ResourceQuota and no Pod
// Security label. Everything else found there counts, and so does everything
// about the pods in it.
func ownNamespaceFinding(f rules.Finding, ns string) bool {
	switch f.RuleID {
	case "GPW-010", "GPW-011", "GPW-022":
		return !f.ClusterWide && (f.Kind == "Namespace" || f.Kind == "Project") && f.Name == ns
	}
	return false
}

// withoutRunGrant drops the ClusterRoleBinding to cluster-admin and the
// ServiceAccount that AI Cluster Runtime creates for this run and deletes when
// it ends. The match is exact (run ID, namespace, single subject), so a binding
// left over from another run is still reported.
func withoutRunGrant(in []model.Resource, ns, runID string) []model.Resource {
	if ns == "" || runID == "" {
		return in
	}
	name := "aicr-validator-" + runID
	return slices.DeleteFunc(slices.Clone(in), func(r model.Resource) bool {
		if r.Name() != name {
			return false
		}
		switch r.Kind() {
		case "ServiceAccount":
			return r.Namespace() == ns
		case "ClusterRoleBinding":
			subjects, _ := r["subjects"].([]any)
			if len(subjects) != 1 || model.Str(r, "roleRef", "name") != "cluster-admin" {
				return false
			}
			s, _ := subjects[0].(map[string]any)
			return s["kind"] == "ServiceAccount" && s["name"] == name && s["namespace"] == ns
		}
		return false
	})
}

// countTenants counts the namespaces that count as tenants, and the system
// namespaces the rules leave out, and lists the --tenant-namespaces patterns
// that match no tenant. The namespace the check runs in is not a tenant here:
// a cluster with only that one left has nothing to judge.
func countTenants(resources []model.Resource, o rules.Options, runNS string) (tenants, system int, unmatched []string) {
	_, names := rules.SkippedSystem(resources, o)
	seen, matched := map[string]bool{}, map[string]bool{}
	for _, r := range resources {
		if r.Kind() != "Namespace" && r.Kind() != "Project" {
			continue
		}
		ns := r.Name()
		if seen[ns] || ns == runNS || slices.Contains(names, ns) || slices.Contains(o.PlatformNamespaces, ns) {
			continue
		}
		seen[ns] = true
		tenant := len(o.TenantNamespaces) == 0
		for _, p := range o.TenantNamespaces {
			if ok, _ := path.Match(p, ns); ok {
				matched[p], tenant = true, true
			}
		}
		if tenant {
			tenants++
		}
	}
	for _, p := range o.TenantNamespaces {
		if !matched[p] {
			unmatched = append(unmatched, p)
		}
	}
	return tenants, len(names), unmatched
}

// writeAICRRules says which rules ran and which did not judge everything. The
// details of a skip can name namespaces, so only kinds and counts are printed.
func writeAICRRules(w io.Writer, rs []rules.Rule, skips []rules.Skip) {
	notRun := map[string]bool{}
	var otherPlatform, noClaim, unread []string
	notes, uncovered := map[string]int{}, map[string]int{}
	for _, s := range skips {
		switch s.Reason {
		case rules.SkipPlatform:
			notRun[s.RuleID] = true
			otherPlatform = append(otherPlatform, s.RuleID)
		case rules.SkipNoClaim:
			notRun[s.RuleID] = true
			noClaim = append(noClaim, s.RuleID)
		case rules.SkipNotCovered:
			uncovered[s.RuleID]++
		case rules.SkipNotCollected:
			if !s.Partial {
				notRun[s.RuleID] = true
				unread = append(unread, s.RuleID+" not run, "+s.Detail)
			} else {
				unread = append(unread, s.RuleID+" ran on part of its input")
			}
		default:
			notes[s.RuleID]++
		}
	}
	var ran []string
	for _, r := range rs {
		if !notRun[r.ID] {
			ran = append(ran, r.ID)
		}
	}
	fmt.Fprintf(w, "rules: %d in the catalogue, %d run\n", len(rs), len(ran))
	writeIDs(w, "  run: ", ran)
	writeIDs(w, "  other platform: ", otherPlatform)
	writeIDs(w, "  not run, no confidential computing claimed: ", noClaim)
	for _, line := range unread {
		fmt.Fprintln(w, "  input not readable: "+line)
	}
	ids := make([]string, 0, len(notes))
	for id := range notes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		fmt.Fprintf(w, "  not judged: %s, %d case(s), for example an unknown version or a Cilium policy\n", id, notes[id])
	}
	for _, id := range slices.Sorted(maps.Keys(uncovered)) {
		fmt.Fprintf(w, "  not covered: %s, %d case(s), outside what the rule reads\n", id, uncovered[id])
	}
}

// writeIDs wraps a list of rule IDs: AI Cluster Runtime cuts long lines.
func writeIDs(w io.Writer, label string, ids []string) {
	for part := range slices.Chunk(ids, 10) {
		fmt.Fprintln(w, label+strings.Join(part, " "))
	}
}

func writeAICRFindings(w io.Writer, findings []rules.Finding) {
	type key struct{ rule, severity string }
	counts, titles := map[key]int{}, map[key]string{}
	bySeverity := map[string]int{}
	var order []key
	// Findings arrive sorted by severity, worst first.
	for _, f := range findings {
		k := key{f.RuleID, strings.ToLower(f.Severity)}
		if counts[k] == 0 {
			order = append(order, k)
			titles[k] = f.Title
		}
		counts[k]++
		bySeverity[k.severity]++
	}
	fmt.Fprintf(w, "findings: critical=%d high=%d medium=%d low=%d\n",
		bySeverity["critical"], bySeverity["high"], bySeverity["medium"], bySeverity["low"])
	sort.SliceStable(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if ra, rb := rules.SeverityRank(a.severity), rules.SeverityRank(b.severity); ra != rb {
			return ra > rb
		}
		return a.rule < b.rule
	})
	for _, k := range order {
		fmt.Fprintf(w, "  %s %s x%d: %s\n", k.rule, k.severity, counts[k], titles[k])
	}
}
