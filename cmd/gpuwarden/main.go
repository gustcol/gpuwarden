// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Command gpuwarden scans a Kubernetes or OpenShift cluster, or a directory of
// manifests, for settings that weaken isolation between tenants.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/ocsf"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
	"github.com/gustcol/gpuwarden/pkg/sarif"
)

var version = "0.7.0-dev"

// textReport is what the text output prints. The JSON report lives in
// pkg/report.
type textReport struct {
	Version   string
	Source    string
	Resources int
	Rules     int
	Counts    map[string]int
	Findings  []rules.Finding
	Platform  string
	Skips     []rules.Skip
	// OrdinaryHandlers are the ordinaryHandlers of the scan config.
	OrdinaryHandlers []string
	// SystemNamespaces were declared with --system-namespaces. The next two
	// say what the scan left out because it is in a system namespace.
	SystemNamespaces  []string
	SkippedResources  int
	SkippedNamespaces []string
	Grouping          *rules.Grouping
}

func main() {
	limitMemory(cgroupMemoryMax)
	os.Exit(run(os.Args[1:]))
}

// run dispatches a command line (without the program name) and returns the
// exit code. Asking for help is not an error: it prints the usage on stdout
// and exits 0. No command, or an unknown one, prints the usage on stderr and
// exits 2.
func run(args []string) int {
	// In an AI Cluster Runtime validator Job the exit code is the verdict. Only
	// the aicr command may give one: "version" would pass, a typo would exit 2
	// (skipped) and no arguments would start the image's default command.
	if inAICRJob() {
		if len(args) > 0 && args[0] == "aicr" {
			return aicrSupervise(args[1:], os.Stdout)
		}
		if len(args) > 0 && args[0] == aicrScanCommand {
			return aicrScan(args[1:], os.Stdout)
		}
		return aicrEnd(os.Stdout, aicrIncomplete, "incomplete: in an AI Cluster Runtime validator the arguments must start with aicr")
	}
	if len(args) < 1 {
		usage(os.Stderr)
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help", "-help":
		usage(os.Stdout)
		return 0
	case "version", "--version":
		fmt.Println(version)
		return 0
	}
	switch args[0] {
	case "scan":
		return withProfile(func() int { return scan(args[1:]) })
	case "rules":
		return listRules(args[1:])
	case "controls":
		return runControls(args[1:])
	case "report":
		return renderReport(args[1:])
	case "verify":
		return verifyCmd(args[1:])
	case "agent":
		return runAgent(args[1:])
	case "anomaly":
		return runAnomaly(args[1:])
	case "correlate":
		return runCorrelate(args[1:])
	case "exporter":
		return runExporter(args[1:])
	case "collect-ufm":
		return collectUFM(args[1:])
	case "flows":
		return runFlows(args[1:])
	case "send":
		return runSend(args[1:])
	case "events":
		return runEvents(args[1:])
	case "collect":
		return runCollect(args[1:])
	case "aicr":
		return aicrSupervise(args[1:], os.Stdout)
	case aicrScanCommand:
		return aicrScan(args[1:], os.Stdout)
	case "node-check":
		return nodeCheck(args[1:])
	case "attest":
		return attestCmd(args[1:])
	}
	fmt.Fprintf(os.Stderr, "error: unknown command %q\n\n", args[0])
	usage(os.Stderr)
	return 2
}

func usage(w io.Writer) {
	fmt.Fprintln(w, asProg(`gpuwarden: tenant isolation checks for shared GPU clusters

Usage:
  gpuwarden scan --dir <manifests>          scan manifest files
  gpuwarden scan --live [--cli oc|kubectl]  scan the Kubernetes or OpenShift cluster you are logged in to (read only)
  gpuwarden scan --slurm                    scan the Slurm cluster this host belongs to (scontrol, read only)
  gpuwarden scan --slurm-dir <saved>        scan saved scontrol output and cgroup.conf/gres.conf
  gpuwarden scan --fabric-dir <saved>       scan saved InfiniBand partition and OpenSM files (no hardware
                                           access, see docs/GUIDE.md; not tried on a real fabric)
  gpuwarden collect-ufm --url https://<ufm> --out <dir>
                                           save InfiniBand partitions, ports, switches and SM settings from UFM
                                           (GET only, see gpuwarden collect-ufm -h; not tried on a real UFM)
  gpuwarden scan --ufm-dir <dir>            scan what collect-ufm saved, with your tenants.yaml
  gpuwarden scan --nfs-dir <saved>          scan the saved output of exportfs -v from an NFS server
  gpuwarden scan --nvlink-dir <saved>       scan saved NVLink partitions of a
                                          rack-scale system, with tenants.yaml
                                          (not tried on a real one)
  gpuwarden scan --libvirt-dir <saved>      scan saved domain XML of the VMs of a KVM host, with tenants.yaml
  gpuwarden scan --proxmox-dir <saved>      scan saved VM configurations of a Proxmox VE host, with tenants.yaml
  gpuwarden scan --lustre-dir <saved>       scan saved output of lctl get_param or aws fsx describe-file-systems
  gpuwarden scan --bluefield-dir <saved>    scan saved output of mlxprivhost and mlxconfig about BlueField cards
  gpuwarden report --from <json> [--verify <json>] --html <file>  render a saved JSON report as HTML
  gpuwarden verify [b1|b2|b3|b4|b5|b6|b7|b8] [--cli oc|kubectl] [--node n] [--keep] [--json f]
                                           active isolation probes (lab only, see gpuwarden verify -h)
  gpuwarden rules                           list the rule catalogue
  gpuwarden controls [--framework <list>] [--results <json> [--verify <json>]]
                                           which published controls the rules and probes are evidence
                                           toward, and what saved results show for each
  gpuwarden agent [--dcgm-url <url>] [--out <file>]   node telemetry agent (read only), JSON lines
  gpuwarden anomaly --in <telemetry.jsonl> [--fail-on low|medium|high] [--ocsf <file>]
                    [--platform-namespaces <list>]
                                           find anomalies in recorded telemetry (--fail-on default: never, exit 0)
  gpuwarden correlate [--telemetry <jsonl>] [--sacct <file>] [--flows <jsonl>]
                                           join saved scheduler, GPU, network and host records and run the
                                           cross-layer rules (offline, --ocsf <file>, see gpuwarden correlate -h)
  gpuwarden exporter --file <metrics file>  serve the file written by --metrics on /metrics
  gpuwarden flows --from netobserv --in <jsonl> --out <jsonl>
                                           convert NetObserv flow logs for correlate --flows (see gpuwarden flows -h)
  gpuwarden send --in <ocsf file> --otlp|--webhook|--alertmanager <url>
                                           send the findings of a --ocsf file (see gpuwarden send -h)
  gpuwarden events --from <source> --in <file> --out <jsonl>
                                           turn saved scheduler and host records, or a node's RDMA state, into events
                                           (see gpuwarden events -h)
  gpuwarden collect --config <yaml> --out <folder>
                                           run the converters and a read-only read of pods and jobs,
                                           with a manifest of what is complete (see gpuwarden collect -h)
  gpuwarden aicr [--fail-on <sev>] [--platform-namespaces <list>] [--tenant-namespaces <list>]
                 [--platform <name>] [--profile <name>]
                                           the live scan as an external validator of NVIDIA AI Cluster
                                           Runtime. Its exit codes differ: 0 passed, 1 failed, 3 incomplete
                                           or could not run, 4 crashed, never 2 (see docs/INTEGRATIONS.md)
  gpuwarden node-check [--format nagios|json|npd|nhc]
                                           isolation checks on this node, for health check slots
                                           (read only, see gpuwarden node-check -h)
  gpuwarden attest nonce|verify             check an SEV-SNP report or an NVIDIA attestation token
                                           offline against your own nonce (see gpuwarden attest -h)
  gpuwarden version                         print the version (also --version)
  gpuwarden help                            print this text on stdout, exit 0 (also -h, --help)

With no command, or an unknown one, this text goes to stderr and the exit code is 2.

Metrics (scan, anomaly and correlate):
  --metrics <file>   also write rule ids, severities and counts in the Prometheus text
                     format, replacing the file. A run that fails or is incomplete writes
                     gpuwarden_run_complete 0. If the write fails, the exit code is not 0.
                     A path that is not a regular file is refused
  --metrics-namespaces  add counts by tenant namespace. Anyone who can read the metrics
                     sees the namespace names

Scan options:
  --rules <file>     use this catalogue instead of the built-in one
  --json <file>      also write the report as JSON (schema in docs/report-schema.md)
  --html <file>      also write the report as one self-contained HTML page
`+exportUsage+`
  --sarif <file>     with --dir: also write SARIF 2.1.0 for code scanning (name ending in
                     .sarif or .sarif.json). Paths are relative to the root of the git
                     repository that holds --dir. Look at executionSuccessful in it
                     before you upload: false means the scan was incomplete
  --platform <name>  kubernetes, openshift or auto (default auto). Rules that name the
                     other platform are skipped (informational). auto on --live means
                     openshift when the cluster serves security.openshift.io, otherwise
                     kubernetes. auto on --dir is unknown and every rule runs: files
                     cannot choose the platform. --openshift is an alias
                     for --platform openshift
  --fail-on <sev>    exit 1 when a finding is at least this severe (default high)
  --kubeconfig <file>  with --live: kubeconfig to use (passed to kubectl/oc on every call)
  --context <name>   with --live: kubeconfig context to use
  --config <file>    scan config (YAML, docs/gpuwarden.example.yaml); flags override it
  --profile <name>   nebius-mk8s, soperator, openshift or k3s: preset platform namespaces
  --platform-namespaces <list>  namespaces you declare as platform components, not
                     tenants (comma list, repeatable)
  --system-namespaces <list>  namespaces (names or globs) to leave out as system
                     namespaces. Their service accounts are not tenants (comma list,
                     repeatable). With --dir nothing else is left out
  --allow-skipped    do not exit 3 when the scan is incomplete (see below)
  --namespace <ns>   only read and report this namespace. With --live the namespace must
                     exist (the read fails otherwise). With --dir it is only a filter on
                     the files: a name no object is in ends with exit 3
  --include-system   also check system namespaces (kube-system, openshift-* on OpenShift,
                     GPU operator namespaces that hold the operator). --live skips them
                     by default, --dir checks them.
                     A namespace named with --namespace is always checked.

Exit codes:
  0  no finding at or above --fail-on, and no rule was skipped
  1  at least one finding at or above --fail-on
  2  usage error or the scan could not run
  3  no failing finding, but the scan is incomplete: some rules were skipped because
     their input could not be read (for example NetworkPolicy), or --dir skipped files
     it could not read (dangling or outside symlink, malformed file), or the input held
     no Kubernetes objects at all, or none in the --namespace you named, or a Slurm
     rule could not judge a setting it needs. Use --allow-skipped to accept
     skipped rules and skipped files. An empty input or namespace is always exit 3.
     With --defectdojo, also 3 when that file is not written because the scan did not
     judge everything, with --allow-skipped too.
     If every manifest file fails the scan stops with 2.`))
}

// The two InfiniBand scans share a platform and rule ids, but their checks read
// different saved files. These are the prefixes of their check names.
const opensmChecks, ufmChecks = "fabric-", "ufm-"

// withoutChecks drops the rules of a catalogue that are for the other source.
func withoutChecks(rs []rules.Rule, prefix string) []rules.Rule {
	return slices.DeleteFunc(slices.Clone(rs), func(r rules.Rule) bool { return strings.HasPrefix(r.Check, prefix) })
}

// nothingApplies reports, and says on stderr, that no rule of the catalogue is
// for any of these platforms: every rule would be skipped, and "No findings"
// would read as a clean result.
func nothingApplies(rs []rules.Rule, platforms ...string) bool {
	for _, r := range rs {
		if slices.ContainsFunc(platforms, r.AppliesTo) {
			return false
		}
	}
	fmt.Fprintf(os.Stderr, "error: the catalogue has no rule for a %s scan, so nothing would be checked\n",
		strings.Join(platforms, " or "))
	return true
}

func loadRules(path string) ([]rules.Rule, error) {
	if path == "" {
		return rules.Default()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return rules.Load(data)
}

func listRules(args []string) int {
	fs := flag.NewFlagSet(prog+" rules", flag.ExitOnError)
	rulesPath := fs.String("rules", "", "catalogue file")
	_ = fs.Parse(args)
	rs, err := loadRules(*rulesPath)
	if err == nil && *rulesPath == "" {
		var slurm []rules.Rule
		if slurm, err = rules.DefaultSlurm(); err == nil {
			rs = append(rs, slurm...)
		}
		var fabric []rules.Rule
		if err == nil {
			fabric, err = rules.DefaultFabric()
			rs = append(rs, fabric...)
		}
		var ufm []rules.Rule
		if err == nil {
			ufm, err = rules.DefaultUFM()
			rs = addUnlisted(rs, ufm)
		}
		var nfs []rules.Rule
		if err == nil {
			nfs, err = rules.DefaultNFS()
			rs = append(rs, nfs...)
		}
		var lustre []rules.Rule
		if err == nil {
			lustre, err = rules.DefaultLustre()
			rs = append(rs, lustre...)
		}
		var nvlink []rules.Rule
		if err == nil {
			nvlink, err = rules.DefaultNVLink()
			rs = append(rs, nvlink...)
		}
		var kvm []rules.Rule
		if err == nil {
			kvm, err = rules.DefaultKVM()
			rs = append(rs, kvm...)
		}
		var bluefield []rules.Rule
		if err == nil {
			bluefield, err = rules.DefaultBlueField()
			rs = append(rs, bluefield...)
		}
		var keys []rules.Rule
		if err == nil {
			keys, err = rules.DefaultSlurmKeys()
			rs = append(rs, keys...)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	fmt.Printf("%-8s %-9s %-11s %s\n", "ID", "SEVERITY", "PLATFORMS", "TITLE")
	for _, r := range rs {
		fmt.Printf("%-8s %-9s %-11s %s\n", r.ID, r.Severity, r.PlatformLabel(), r.Title)
	}
	return 0
}

// printSlurmQuieted says what --slurm-namespaces did, so that nothing it keeps
// out of the report goes unseen.
func printSlurmQuieted(out, warn io.Writer, o rules.Options, resources []model.Resource, quieted []rules.Finding) {
	if len(o.SlurmNamespaces) == 0 {
		return
	}
	fmt.Fprintf(warn, "namespaces declared with --slurm-namespaces: %s\n", quotedList(o.SlurmNamespaces))
	for _, ns := range o.SlurmNamespacesWithoutCluster() {
		why := "holds no Slurm cluster, so nothing is quieted there"
		if !slices.ContainsFunc(resources, func(r model.Resource) bool {
			return r.Namespace() == ns || r.Kind() == "Namespace" && r.Name() == ns
		}) {
			why = "matches no namespace in the input (names, not patterns)"
		}
		fmt.Fprintf(warn, "warning: --slurm-namespaces %s %s\n", collect.Quoted(ns), why)
	}
	fmt.Fprintf(out, "\nDeclared with --slurm-namespaces: %s. That no Kubernetes tenant can create objects there was not verified.\n", quotedList(o.SlurmNamespaces))
	fmt.Fprintf(out, "Findings quieted by the declaration: %d\n", len(quieted))
	for _, f := range quieted {
		fmt.Fprintf(out, "  %s  %s %s/%s: %s\n", f.RuleID, collect.Quoted(f.Kind), collect.Quoted(f.Namespace), collect.Quoted(f.Name), collect.Escaped(f.Message))
	}
}

// kubernetesScanFlags are read by a --dir or --live scan and by no other.
var kubernetesScanFlags = []string{"include-system", "metrics-namespaces", "namespace", "openshift",
	"platform", "platform-namespaces", "profile", "slurm-namespaces", "system-namespaces"}

// unusedScanFlag says why a flag that was given would not be read, or "". Such a
// flag is refused: ignored, it would look as if it had been applied. A flag
// left at its default asks for nothing and passes.
func unusedScanFlag(given map[string]bool) string {
	saved := ""
	for _, source := range []string{"slurm", "slurm-dir", "fabric-dir", "ufm-dir", "nfs-dir", "lustre-dir", "nvlink-dir", "bluefield-dir", "libvirt-dir", "proxmox-dir"} {
		if given[source] {
			saved = source
		}
	}
	if saved != "" {
		for _, name := range kubernetesScanFlags {
			if given[name] {
				return "--" + name + " does not apply to a scan with --" + saved + ": use it with --dir or --live"
			}
		}
	}
	switch {
	case given["cli"] && !given["live"]:
		return "--cli only works with --live"
	case given["ssh-admins"] && !given["slurm-dir"]:
		return "--ssh-admins needs --slurm-dir"
	case given["defectdojo-partial"] && !given["defectdojo"]:
		return "--defectdojo-partial needs --defectdojo"
	}
	return ""
}

// seeScanFlags lets a test list every flag of scan.
var seeScanFlags = func(*flag.FlagSet) {}

func scan(args []string) (code int) {
	fs := flag.NewFlagSet(prog+" scan", flag.ExitOnError)
	dir := fs.String("dir", "", "directory with manifests")
	live := fs.Bool("live", false, "read from the cluster")
	cli := fs.String("cli", "", "CLI used with --live: oc or kubectl (default: the first of oc, kubectl that reaches the cluster)")
	rulesPath := fs.String("rules", "", "catalogue file")
	jsonPath := fs.String("json", "", "write JSON report to this file")
	htmlPath := fs.String("html", "", "write HTML report to this file")
	sarifPath := fs.String("sarif", "", "with --dir: write SARIF 2.1.0 to this file")
	failOn := fs.String("fail-on", "high", "lowest severity that makes the exit code 1")
	namespace := fs.String("namespace", "", "only read and report this namespace")
	allowSkipped := fs.Bool("allow-skipped", false, "exit 0 even when some rules were skipped or could not judge a setting")
	includeSystem := fs.Bool("include-system", false, "also check system namespaces")
	platformFlag := fs.String("platform", "auto", "kubernetes, openshift or auto")
	openshift := fs.Bool("openshift", false, "alias for --platform openshift")
	var platformNS nameList
	fs.Var(&platformNS, "platform-namespaces", "namespaces you declare to be platform components (policy engine, cert-manager): scanned, but not judged as tenants by GPW-034 to 039, 042, 048 to 054, 056 to 066, 068, 072, 078, 079, 081, 082, 091 and 092, and GPU sharing configs in them count for GPW-009, 035 to 038, 045, 047, 052 and 081; comma list, repeatable")
	var platformSubjects nameList
	fs.Var(&platformSubjects, "platform-subjects", "users and groups you declare to belong to the platform, as User:name or Group:name, exact names: their grants don't stop --tenant-label from being used; comma list, repeatable")
	var slurmNS nameList
	fs.Var(&slurmNS, "slurm-namespaces", "namespaces you declare to hold a Slurm cluster and no Kubernetes tenant: GPW-011, 034, 039 and 045 do not judge them, nor GPW-012 and 013 their privileged containers; comma list, repeatable")
	tenantLabel := fs.String("tenant-label", "", "namespace label key that names the tenant, such as capsule.clastix.io/tenant: the rules that compare tenants count tenants, not namespaces (--live only)")
	tenantMapFile := fs.String("tenant-map", "", "YAML file that names the tenant of each namespace under \"namespaces\" (docs/GUIDE.md)")
	var systemNS nameList
	fs.Var(&systemNS, "system-namespaces", "namespaces to leave out as system namespaces, names or globs; comma list, repeatable")
	slurmLive := fs.Bool("slurm", false, "scan a Slurm cluster with scontrol (read only)")
	slurmDir := fs.String("slurm-dir", "", "directory with saved scontrol output and cgroup.conf/gres.conf")
	var sshAdmins nameList
	fs.Var(&sshAdmins, "ssh-admins", "users and groups who may log in to compute nodes without a job, as access.conf names them: GPW-120 and 121 take them as admins (--slurm-dir only); comma list, repeatable")
	fabricDir := fs.String("fabric-dir", "", "directory with saved InfiniBand files: partitions.conf, opensm.conf, tenants.yaml and smpquery-pkeys-*.txt")
	ufmDir := fs.String("ufm-dir", "", "folder saved by gpuwarden collect-ufm, with tenants.yaml")
	lustreDir := fs.String("lustre-dir", "", "directory with saved output of lctl get_param from Lustre metadata servers or of aws fsx describe-file-systems and, optionally, "+collect.NFSFileAdminHosts)
	nvlinkDir := fs.String("nvlink-dir", "", "directory with saved nv show sdn partition output of one NVLink domain, and tenants.yaml")
	blueFieldDir := fs.String("bluefield-dir", "", "directory with saved output of mlxprivhost and mlxconfig about BlueField cards: "+collect.BlueFieldFilePrivhost+"<card>.txt and "+collect.BlueFieldFileConfig+"<card>.txt")
	libvirtDir := fs.String("libvirt-dir", "", "directory with saved virsh dumpxml output of the VMs of one host, iommu.txt and tenants.yaml")
	proxmoxDir := fs.String("proxmox-dir", "", "directory with saved <id>.conf files of the VMs of one Proxmox VE host, iommu.txt and tenants.yaml")
	kubeletDir := fs.String("kubelet-config", "", "with --dir or --live: directory with saved kubelet configurations, one <node name>.json (configz) or .yaml (config.yaml) for each node, for GPW-091")
	nfsDir := fs.String("nfs-dir", "", "directory with a saved "+collect.NFSFileExports+" from an NFS server and, optionally, "+collect.NFSFileAdminHosts)
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file for --live (passed to the CLI as --kubeconfig)")
	kctx := fs.String("context", "", "kubeconfig context for --live (passed to the CLI as --context)")
	configPath := fs.String("config", "", "scan config file (YAML, see docs/gpuwarden.example.yaml); flags override it")
	profile := fs.String("profile", "", "preset of platform namespaces: "+profileNames())
	metrics := metricsFlags(fs, "scan")
	var exp exports
	exp.register(fs)
	seeScanFlags(fs)
	_ = fs.Parse(args)
	// Taken now: the lists below are later merged with the config file.
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = f.Value.String() != f.DefValue })
	defer func() { code = metrics.finish(code) }()
	exp.namespace = *namespace
	if err := distinct(*sarifPath, *jsonPath, *htmlPath); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	if err := exp.prepare(*rulesPath, *jsonPath, *htmlPath, *sarifPath, *metrics.path, *rulesPath, *configPath, *tenantMapFile); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}

	failOnSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "fail-on" {
			failOnSet = true
		}
	})
	var fileCfg scanConfig
	if *configPath != "" {
		var err error
		if fileCfg, err = loadScanConfig(*configPath); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
	}
	eff, err := mergeConfig(*profile, fileCfg, platformNS.list(), *failOn, failOnSet)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	platformNS = eff.PlatformNamespaces
	slurmNS = uniqueSorted(append(slurmNS.list(), eff.SlurmNamespaces...))
	*failOn = eff.FailOn
	// Only the flag is refused for a Slurm or InfiniBand scan: a config file
	// may be shared with the Kubernetes scans.
	subjectFlag := len(platformSubjects) > 0
	for _, s := range platformSubjects {
		if err := rules.ValidPlatformSubject(s); err != nil {
			fmt.Fprintln(os.Stderr, "error: --platform-subjects:", err)
			return 2
		}
	}
	platformSubjects = uniqueSorted(append(platformSubjects, eff.PlatformSubjects...))
	if (*tenantLabel != "" || *tenantMapFile != "" || subjectFlag) && (*slurmLive || *slurmDir != "" || *fabricDir != "" || *ufmDir != "" || *nvlinkDir != "" || *nfsDir != "" || *lustreDir != "" || *blueFieldDir != "" || *libvirtDir != "" || *proxmoxDir != "") {
		fmt.Fprintln(os.Stderr, "error: --tenant-label, --tenant-map and --platform-subjects are about Kubernetes and do not apply to this scan: use them with --dir or --live")
		return 2
	}
	if *tenantLabel != "" {
		if !rules.ValidLabelKey(*tenantLabel) {
			fmt.Fprintf(os.Stderr, "error: --tenant-label: %q is not a label key\n", *tenantLabel)
			return 2
		}
		eff.TenantLabel = *tenantLabel
	}
	if *tenantMapFile != "" {
		eff.TenantMapFile = *tenantMapFile
	}
	// scope.failOn is recorded only when a flag or the config file set it.
	recordedFailOn := ""
	if failOnSet || fileCfg.FailOn != "" {
		recordedFailOn = eff.FailOn
	}
	if (*kubeconfig != "" || *kctx != "") && !*live {
		fmt.Fprintln(os.Stderr, "error: --kubeconfig and --context only work with --live")
		return 2
	}

	if *sarifPath != "" && (*libvirtDir != "" || *proxmoxDir != "") {
		fmt.Fprintln(os.Stderr, "error: --sarif works with --dir only: a finding from a KVM host has no file and line to point at")
		return 2
	}
	if *sarifPath != "" && *nvlinkDir != "" {
		fmt.Fprintln(os.Stderr, "error: --sarif works with --dir only: a finding from an NVLink switch has no file and line to point at")
		return 2
	}
	if *sarifPath != "" && *blueFieldDir != "" {
		fmt.Fprintln(os.Stderr, "error: --sarif works with --dir only: a finding from a BlueField card has no file and line to point at")
		return 2
	}
	if *sarifPath != "" && *lustreDir != "" {
		fmt.Fprintln(os.Stderr, "error: --sarif works with --dir only: a finding from a Lustre server has no file and line to point at")
		return 2
	}
	if *sarifPath != "" && (*live || *slurmLive || *slurmDir != "" || *fabricDir != "" || *ufmDir != "" || *nfsDir != "") {
		fmt.Fprintln(os.Stderr, "error: --sarif works with --dir only: a finding from a live cluster, Slurm, InfiniBand or an NFS server has no file and line to point at")
		return 2
	}
	if why := unusedScanFlag(given); why != "" {
		fmt.Fprintln(os.Stderr, "error:", why)
		return 2
	}
	// A catalogue of the user's own may hold nothing for this source. Which of
	// kubernetes and openshift applies is checked again once it is known.
	if *rulesPath != "" {
		custom, err := loadRules(*rulesPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
		platforms := []string{rules.PlatformKubernetes, rules.PlatformOpenShift}
		switch {
		case *libvirtDir != "" || *proxmoxDir != "":
			platforms = []string{rules.PlatformKVM}
		case *nvlinkDir != "":
			platforms = []string{rules.PlatformNVLink}
		case *blueFieldDir != "":
			platforms = []string{rules.PlatformBlueField}
		case *lustreDir != "":
			platforms = []string{rules.PlatformLustre}
		case *nfsDir != "":
			platforms = []string{rules.PlatformNFS}
		case *fabricDir != "" || *ufmDir != "":
			platforms = []string{rules.PlatformFabric}
		case *slurmLive || *slurmDir != "":
			platforms = []string{rules.PlatformSlurm}
		case *openshift || *platformFlag == rules.PlatformOpenShift:
			platforms = platforms[1:]
		case *platformFlag == rules.PlatformKubernetes:
			platforms = platforms[:1]
		}
		switch {
		case *fabricDir != "":
			custom = withoutChecks(custom, ufmChecks)
		case *ufmDir != "":
			custom = withoutChecks(custom, opensmChecks)
		}
		if nothingApplies(custom, platforms...) {
			return 2
		}
	}

	if *kubeletDir != "" && (*slurmLive || *slurmDir != "" || *fabricDir != "" || *ufmDir != "" || *nfsDir != "" || *lustreDir != "" || *nvlinkDir != "" || *blueFieldDir != "" || *libvirtDir != "" || *proxmoxDir != "") {
		fmt.Fprintln(os.Stderr, "error: --kubelet-config goes with --dir or --live")
		return 2
	}
	if *libvirtDir != "" || *proxmoxDir != "" {
		s := savedScan{dir: *libvirtDir, otherSource: *dir != "" || *live || *slurmLive || *slurmDir != "" || *fabricDir != "" || *ufmDir != "" || *nfsDir != "" || *lustreDir != "" || *nvlinkDir != "" || *blueFieldDir != "" || *libvirtDir != "" && *proxmoxDir != "",
			rulesPath: *rulesPath, jsonPath: *jsonPath, htmlPath: *htmlPath, failOn: *failOn, allowSkipped: *allowSkipped,
			metrics: metrics, exports: exp}
		if *proxmoxDir != "" {
			s.dir = *proxmoxDir
			return scanProxmox(s)
		}
		return scanLibvirt(s)
	}
	if *nvlinkDir != "" {
		return scanNVLink(savedScan{dir: *nvlinkDir, otherSource: *dir != "" || *live || *slurmLive || *slurmDir != "" || *fabricDir != "" || *ufmDir != "" || *nfsDir != "" || *lustreDir != "" || *blueFieldDir != "",
			rulesPath: *rulesPath, jsonPath: *jsonPath, htmlPath: *htmlPath, failOn: *failOn, allowSkipped: *allowSkipped,
			metrics: metrics, exports: exp})
	}
	if *blueFieldDir != "" {
		return scanBlueField(savedScan{dir: *blueFieldDir, otherSource: *dir != "" || *live || *slurmLive || *slurmDir != "" || *fabricDir != "" || *ufmDir != "" || *nfsDir != "" || *lustreDir != "" || *nvlinkDir != "",
			rulesPath: *rulesPath, jsonPath: *jsonPath, htmlPath: *htmlPath, failOn: *failOn, allowSkipped: *allowSkipped,
			metrics: metrics, exports: exp})
	}
	if *lustreDir != "" {
		return scanLustre(savedScan{dir: *lustreDir, otherSource: *dir != "" || *live || *slurmLive || *slurmDir != "" || *fabricDir != "" || *ufmDir != "" || *nfsDir != "",
			rulesPath: *rulesPath, jsonPath: *jsonPath, htmlPath: *htmlPath, failOn: *failOn, allowSkipped: *allowSkipped,
			metrics: metrics, exports: exp})
	}
	if *nfsDir != "" {
		return scanNFS(savedScan{dir: *nfsDir, otherSource: *dir != "" || *live || *slurmLive || *slurmDir != "" || *fabricDir != "" || *ufmDir != "",
			rulesPath: *rulesPath, jsonPath: *jsonPath, htmlPath: *htmlPath, failOn: *failOn, allowSkipped: *allowSkipped,
			metrics: metrics, exports: exp})
	}
	if *fabricDir != "" {
		return scanFabric(fabricScan{dir: *fabricDir, otherSource: *dir != "" || *live || *slurmLive || *slurmDir != "" || *ufmDir != "",
			rulesPath: *rulesPath, jsonPath: *jsonPath, htmlPath: *htmlPath, failOn: *failOn, allowSkipped: *allowSkipped,
			metrics: metrics, exports: exp})
	}
	if *ufmDir != "" {
		return scanUFM(ufmScan{dir: *ufmDir, otherSource: *dir != "" || *live || *slurmLive || *slurmDir != "" || *fabricDir != "",
			rulesPath: *rulesPath, jsonPath: *jsonPath, htmlPath: *htmlPath, failOn: *failOn, allowSkipped: *allowSkipped,
			metrics: metrics, exports: exp})
	}
	if *slurmLive || *slurmDir != "" {
		return scanSlurm(slurmScan{sshAdmins: sshAdmins, live: *slurmLive, dir: *slurmDir, otherSource: *dir != "" || *live,
			rulesPath: *rulesPath, jsonPath: *jsonPath, htmlPath: *htmlPath, failOn: *failOn, allowSkipped: *allowSkipped,
			metrics: metrics, exports: exp})
	}
	for _, p := range systemNS {
		if _, err := path.Match(p, ""); err != nil {
			fmt.Fprintf(os.Stderr, "error: --system-namespaces: bad pattern %q\n", p)
			return 2
		}
	}
	if (*dir == "") == !*live {
		fmt.Fprintln(os.Stderr, "error: give exactly one of --dir or --live")
		return 2
	}
	threshold := rules.SeverityRank(*failOn)
	if threshold == 0 {
		fmt.Fprintf(os.Stderr, "error: unknown severity %q\n", *failOn)
		return 2
	}
	if *openshift {
		if *platformFlag != "auto" && *platformFlag != rules.PlatformOpenShift {
			fmt.Fprintf(os.Stderr, "error: --openshift conflicts with --platform %s\n", *platformFlag)
			return 2
		}
		*platformFlag = rules.PlatformOpenShift
	}
	switch *platformFlag {
	case "auto", rules.PlatformKubernetes, rules.PlatformOpenShift:
	default:
		fmt.Fprintf(os.Stderr, "error: unknown platform %q\n", *platformFlag)
		return 2
	}
	rs, err := loadRules(*rulesPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}

	var sarifOut sarifOutput
	if *sarifPath != "" {
		if sarifOut, err = prepareSARIF(*sarifPath, *dir); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
	}

	var tenantMap events.TenantMap
	if eff.TenantMapFile != "" {
		if tenantMap, err = events.LoadTenantMap(eff.TenantMapFile); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
		if len(tenantMap.Namespaces) == 0 {
			fmt.Fprintf(os.Stderr, "error: tenant map %s names no namespace under \"namespaces\"\n", eff.TenantMapFile)
			return 2
		}
		// The namespaces a tenant map lists as platform services are declared
		// platform namespaces here too.
		platformNS = uniqueSorted(append(platformNS, tenantMap.Platform...))
	}

	started := time.Now()
	var dirResult collect.DirResult
	var resources []model.Resource
	opts := rules.Options{IncludeSystem: *includeSystem, PlatformNamespaces: platformNS.list(),
		TenantNamespaces: eff.TenantNamespaces, GPUDrivers: eff.GPUDrivers,
		ConfidentialNamespaces: eff.ConfidentialNamespaces, ConfidentialHandlers: eff.ConfidentialHandlers,
		OrdinaryHandlers: eff.OrdinaryHandlers,
		TenantLabel:      eff.TenantLabel, TenantMap: tenantMap.Namespaces,
		SlurmNamespaces: slurmNS.list()}
	if len(platformSubjects) > 0 {
		opts.PlatformSubjects = platformSubjects.list()
		fmt.Fprintf(os.Stderr, "users and groups declared with --platform-subjects, trusted not to write the tenant label: %s\n",
			collect.Escaped(strings.Join(opts.PlatformSubjects, ", ")))
	}
	if *kubeletDir != "" {
		if opts.KubeletConfigs, err = collect.KubeletConfigDir(*kubeletDir); err != nil {
			fmt.Fprintln(os.Stderr, "error: --kubelet-config:", err)
			return 2
		}
	}
	opts.FromCluster = *live
	opts.SystemNamespaces = systemNS.list()
	if *namespace != "" {
		opts.Namespaces = []string{*namespace}
	}
	var clusterInfo collect.ClusterInfo
	var skippedInputs []collect.SkippedInput
	var ignored *report.IgnoredFiles
	podsCut := false // a live scan that has none of the pods
	if len(opts.PlatformNamespaces) > 0 {
		fmt.Fprintf(os.Stderr, "platform namespaces declared with --platform-namespaces, not judged as tenants by GPW-034 to 039, 042, 048 to 054, 056 to 066, 068, 072, 078, 079, 081, 082, 091 and 092: %s\n",
			strings.Join(opts.PlatformNamespaces, ", "))
	}
	source, sourceType, sourceLoc := "dir:"+*dir, "dir", *dir
	platformSource, serverVersion := "", ""
	if *live {
		sel := collect.Selection{Kubeconfig: *kubeconfig, Context: *kctx}
		sel.Before = announceCluster(sel, &clusterInfo, nil, os.Stderr)
		cli, err := collect.ResolveCLISel(sel, *cli, nil, nil)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
		source, sourceType, sourceLoc = "live:"+cli, "live", cli
		res, err := collect.Live(collect.Options{CLI: cli, Namespace: *namespace, ClusterView: rules.NeedsClusterView(rs),
			Kubeconfig: *kubeconfig, Context: *kctx})
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
		resources = res.Resources
		platformSource = collectedOptions(&opts, res, *platformFlag)
		serverVersion, podsCut = res.ServerVersion, res.PodsCut
	} else {
		dr, err := collect.ScanDir(*dir)
		for _, sk := range dr.Skipped {
			fmt.Fprintf(os.Stderr, "warning: skipped %s: %s\n", collect.Quoted(sk.Path), sk.Reason)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
		if ignored = report.BuildIgnored(dr.Ignored); ignored != nil {
			more := ""
			if n := ignored.Count - len(ignored.Examples); n > 0 {
				more = fmt.Sprintf(" and %d more", n)
			}
			fmt.Fprintf(os.Stderr, "note: ignored what is not a Kubernetes object, such as Helm values, in %d files: %s%s\n",
				ignored.Count, quotedList(ignored.Examples), more)
		}
		dirResult, resources, skippedInputs = dr, dr.Resources, dr.Skipped
		if countObjects(resources) == 0 {
			fmt.Fprintf(os.Stderr, "warning: no Kubernetes objects were found under %s (%d manifest files), so nothing was checked; exit 3 (incomplete)\n", *dir, dr.Files)
			if *sarifPath != "" {
				if err := sarifOut.write(dr, sarif.Input{Rules: rs, NoObjects: true, Incomplete: true, Notices: ignoredNotice(ignored), ExitCode: 3}); err != nil {
					fmt.Fprintln(os.Stderr, "error: sarif:", err)
					return 2
				}
			}
			if exp.ocsf != "" {
				data, err := ocsf.Scan(report.Build(report.Input{Version: version, SourceType: sourceType, SourceLoc: sourceLoc,
					Rules: rs, SkippedInputs: reportInputs(skippedInputs), Started: started, Finished: time.Now()}), *namespace)
				if err := writeOCSF(exp.ocsf, data, err); err != nil {
					fmt.Fprintln(os.Stderr, "error:", err)
					return 2
				}
			}
			return 3
		}
	}

	if !*live {
		opts.Platform, platformSource = rules.ResolvePlatform(*platformFlag, false, false, resources)
	}
	platform := opts.Platform
	if nothingApplies(rs, platform) {
		return 2
	}
	if !*live && platform == "" && rules.DetectPlatform(resources) == rules.PlatformOpenShift {
		fmt.Fprintln(os.Stderr, "note: the files hold SecurityContextConstraints, but files do not choose the platform, so every rule runs; pass --platform openshift if they are for OpenShift")
	}
	opts.Unread = len(skippedInputs) > 0
	emptyNamespace := !*live && *namespace != "" && !hasNamespace(resources, *namespace)
	if emptyNamespace {
		skippedInputs = append(skippedInputs, collect.SkippedInput{Path: "--namespace " + *namespace,
			Reason: "no object in the files is in this namespace, so nothing in it was checked"})
		fmt.Fprintf(os.Stderr, "warning: no object in the files is in namespace %s, so nothing in it was checked; exit 3 (incomplete) unless a cluster scoped finding fails the scan\n", *namespace)
	}
	// Slurm on Kubernetes. A catalogue of your own is run as it is.
	opts.SlurmClusters = collect.SlurmClusters(resources)
	if *rulesPath == "" {
		if rs, err = rules.WithSlurmClusters(rs, opts); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
	}
	ran, err := rules.Run(context.Background(), rs, resources, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	if ran.SkippedResources > 0 {
		fmt.Fprintf(os.Stderr, "skipped %d resources in %d system namespaces: %s (use --include-system)\n",
			ran.SkippedResources, len(ran.SkippedNamespaces), quotedList(ran.SkippedNamespaces))
	}
	findings, skips, scanned := ran.Findings, ran.Skips, ran.Resources
	if podsCut {
		skips = sayPodsMissing(rs, platform, skips)
	}
	if !*live && *namespace == "" {
		for _, f := range findings {
			if model.IsSystemNamespace(f.Namespace) {
				fmt.Fprintln(os.Stderr, "note: some findings are in system namespaces such as kube-system. Files do not show what the platform installed, so a --dir scan checks those too. For a dump of your own cluster, name the ones to leave out with --system-namespaces")
				break
			}
		}
	}
	rep := textReport{
		Version: version, Source: source, Resources: scanned, Rules: len(rs),
		Counts: map[string]int{}, Findings: findings, Platform: platform, Skips: skips,
		SystemNamespaces: opts.SystemNamespaces, SkippedResources: ran.SkippedResources, SkippedNamespaces: ran.SkippedNamespaces,
		Grouping: ran.Grouping,
	}
	worst := 0
	for _, f := range findings {
		rep.Counts[strings.ToLower(f.Severity)]++
		if r := rules.SeverityRank(f.Severity); r > worst {
			worst = r
		}
	}

	rep.OrdinaryHandlers = eff.OrdinaryHandlers
	printText(rep)
	printSlurmQuieted(os.Stdout, os.Stderr, opts, resources, ran.Quieted)
	metrics.set(scanRun(rs, findings, skips, len(skippedInputs) == 0 && !emptyNamespace))
	refused := false
	if *jsonPath != "" || *htmlPath != "" || exp.wanted() {
		out := report.Build(report.Input{
			Version: version, SourceType: sourceType, SourceLoc: sourceLoc,
			Platform: platform, PlatformSource: platformSource, Skips: skips,
			Started: started, Finished: time.Now(),
			Rules: rs, Resources: scanned, Findings: findings,
			PlatformNamespaces: opts.PlatformNamespaces, SystemNamespaces: opts.SystemNamespaces,
			PlatformSubjects: opts.PlatformSubjects,
			SlurmNamespaces:  opts.SlurmNamespaces, SlurmQuieted: ran.Quieted,
			SkippedResources: ran.SkippedResources, SkippedNamespaces: ran.SkippedNamespaces,
			TenantNamespaces: eff.TenantNamespaces, GPUDrivers: eff.GPUDrivers,
			TenantGrouping:         ran.Grouping,
			ConfidentialNamespaces: eff.ConfidentialNamespaces, ConfidentialHandlers: eff.ConfidentialHandlers,
			OrdinaryHandlers: eff.OrdinaryHandlers,
			SkippedInputs:    reportInputs(skippedInputs), IgnoredFiles: ignored,
			FailOn: recordedFailOn, Profile: eff.Profile,
			ClusterServer: clusterInfo.Server, ClusterContext: clusterInfo.Context,
			Namespace: namespace,
			Cluster:   report.BuildCluster(resources, serverVersion),
			Inventory: inventory(resources, opts, podsCut),
		})
		err := writeReports(out, *jsonPath, *htmlPath)
		if err == nil {
			refused, err = exp.write(out)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
	}
	incomplete := rules.Incomplete(skips) || len(skippedInputs) > 0
	code = exitCode(worst, threshold, incomplete, *allowSkipped)
	// Like an empty input, --allow-skipped does not turn this into a pass.
	emptyPass := code == 0 && emptyNamespace
	if code == 0 && podsCut { // --allow-skipped does not make this a pass either
		code = 3
	}
	refusedPass := code == 0 && refused && !emptyPass // the refusal is already explained
	if emptyPass || refusedPass {
		code = 3
	}
	if *sarifPath != "" {
		in := sarif.Input{Rules: rs, Findings: findings, Fingerprint: report.Fingerprint, Skips: skips, Incomplete: incomplete,
			Notices: ignoredNotice(ignored), ExitCode: code}
		if ran.Grouping != nil {
			in.Notices = append(in.Notices, groupingText(ran.Grouping)...)
		}
		switch {
		case emptyNamespace:
			in.NotChecked = append(in.NotChecked, "no object in the files is in namespace "+*namespace+" (--namespace), so nothing in it was checked")
		case *namespace != "":
			in.Notices = append(in.Notices, "only findings for namespace "+*namespace+" were reported (--namespace)")
		}
		if ran.SkippedResources > 0 {
			in.Notices = append(in.Notices, fmt.Sprintf("%d resources in namespaces left out with --system-namespaces were not checked: %s",
				ran.SkippedResources, strings.Join(ran.SkippedNamespaces, ", ")))
		}
		if err := sarifOut.write(dirResult, in); err != nil {
			fmt.Fprintln(os.Stderr, "error: sarif:", err)
			return 2
		}
	}
	if code == 3 && !emptyPass && !refusedPass && !podsCut { // a cut list of pods was already explained
		fmt.Fprintln(os.Stderr, "error: some rules could not run, or some files were not read, so a clean result proves nothing (use --allow-skipped to accept that)")
	}
	return code
}

// sayPodsMissing makes a scan without its pods incomplete in every output when
// the catalogue has no rule that reads them, which --rules allows: every rule
// that ran says what was missing. A catalogue with such a rule says it already.
func sayPodsMissing(rs []rules.Rule, platform string, skips []rules.Skip) []rules.Skip {
	for _, s := range rules.Skips(rs, rules.Options{Platform: platform, NotCollected: map[string]bool{"Pod": true}}) {
		if s.Reason == rules.SkipNotCollected {
			return skips
		}
	}
	absent := map[string]bool{}
	for _, s := range skips {
		if s.Reason == rules.SkipPlatform || s.Reason == rules.SkipNoClaim {
			absent[s.RuleID] = true
		}
	}
	for _, r := range rs {
		if !absent[r.ID] {
			skips = append(skips, rules.Skip{RuleID: r.ID, Reason: rules.SkipNotCollected, Partial: true,
				Detail: "could not read Pod to the end; no pod is in this scan"})
		}
	}
	return skips
}

// inventory is left out without the pods: it would show GPU nodes that no
// tenant runs on.
func inventory(resources []model.Resource, o rules.Options, podsCut bool) *report.Inventory {
	if podsCut {
		return nil
	}
	return report.BuildInventory(resources, o)
}

// collectedOptions tells the rules what a live collection says: what could not
// be read and which platform this is. It returns how the platform was decided.
// scan --live and the aicr command both use it, so that a new field of
// collect.Result can't be handled in one and forgotten in the other.
func collectedOptions(o *rules.Options, res *collect.Result, platformFlag string) (platformSource string) {
	o.FromCluster = true
	o.NotCollected, o.PartlyRead, o.Details = res.NotCollected, res.PartlyRead, res.Details
	o.ServerVersion = res.ServerVersion
	o.Platform, platformSource = rules.ResolvePlatform(platformFlag, true, res.OpenShift, res.Resources)
	if res.OpenShiftUnknown && platformSource == "no-scc-api" {
		o.Platform, platformSource = "", "undetermined" // every rule applies
	}
	if o.Platform == rules.PlatformOpenShift && !o.NotCollected["SecurityContextConstraints"] && collect.MissingSCCs(res.Resources) {
		if o.NotCollected == nil {
			o.NotCollected = map[string]bool{}
		}
		o.NotCollected["SecurityContextConstraints"] = true
		fmt.Fprintln(os.Stderr, collect.SCCMissingWarning)
	}
	return platformSource
}

// hasNamespace reports whether any object is in ns, or is the Namespace itself.
func hasNamespace(resources []model.Resource, ns string) bool {
	for _, r := range resources {
		if r.Namespace() == ns || r.Name() == ns && (r.Kind() == "Namespace" || r.Kind() == "Project") {
			return true
		}
	}
	return false
}

// countObjects is the number of documents that look like Kubernetes objects
// (they have a kind).
func countObjects(resources []model.Resource) int {
	n := 0
	for _, r := range resources {
		if r.Kind() != "" {
			n++
		}
	}
	return n
}

func reportInputs(in []collect.SkippedInput) []report.SkippedInput {
	out := make([]report.SkippedInput, 0, len(in))
	for _, s := range in {
		out = append(out, report.SkippedInput{Path: s.Path, Reason: s.Reason})
	}
	return out
}

// nameList is a flag that takes a comma list and can be repeated.
type nameList []string

func (n *nameList) String() string { return strings.Join(*n, ",") }

func (n *nameList) Set(v string) error {
	for _, name := range strings.Split(v, ",") {
		if name = strings.TrimSpace(name); name != "" {
			*n = append(*n, name)
		}
	}
	return nil
}

// list returns the names sorted and without repeats.
func (n nameList) list() []string {
	set := map[string]bool{}
	for _, name := range n {
		set[name] = true
	}
	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// writeReports writes the JSON and HTML views of one report model.
func writeReports(rep report.Report, jsonPath, htmlPath string) error {
	if jsonPath != "" {
		data, err := report.Marshal(rep)
		if err == nil {
			err = os.WriteFile(jsonPath, data, 0o644)
		}
		if err != nil {
			return err
		}
	}
	if htmlPath != "" {
		return report.WriteHTMLFile(htmlPath, rep)
	}
	return nil
}

// renderReport turns a saved JSON report into an HTML page.
func renderReport(args []string) int {
	fs := flag.NewFlagSet(prog+" report", flag.ExitOnError)
	from := fs.String("from", "", asProg("JSON report written by gpuwarden scan --json"))
	verifyPath := fs.String("verify", "", asProg("also show the probe results of this gpuwarden verify --json file"))
	htmlPath := fs.String("html", "", "write the HTML report to this file")
	_ = fs.Parse(args)
	if *from == "" || *htmlPath == "" {
		fmt.Fprintln(os.Stderr, "error: give --from <report.json> and --html <report.html>")
		return 2
	}
	if err := report.ConvertFileWithVerify(*from, *verifyPath, *htmlPath); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	return 0
}

// exitCode: 1 when a finding reaches the threshold, 3 when rules did not run
// for lack of input and the caller did not accept that, 0 otherwise. Rules
// skipped because they name the other platform are not a gap and do not count.
func exitCode(worst, threshold int, incomplete, allowSkipped bool) int {
	switch {
	case worst >= threshold:
		return 1
	case incomplete && !allowSkipped:
		return 3
	}
	return 0
}

// quotedList joins names taken from the input.
func quotedList(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = collect.Quoted(n)
	}
	return strings.Join(out, ", ")
}

// groupingText says in lines what tenant grouping did.
func groupingText(g *rules.Grouping) []string {
	by := []string{}
	if g.Label != "" {
		by = append(by, "label "+g.Label)
	}
	if g.Map {
		by = append(by, "the tenant map")
	}
	out := []string{fmt.Sprintf("Tenant grouping by %s: %d namespaces counted with others", strings.Join(by, " and "), g.JoinedNamespaces)}
	if g.LabelNotUsed != "" {
		out = append(out, "The label was not used: "+g.LabelNotUsed)
	}
	if len(g.Unmatched) > 0 {
		out = append(out, "Entries of the tenant map that match no tenant namespace: "+quotedList(g.Unmatched))
	}
	switch {
	case g.Removed == nil:
		out = append(out, "How many findings grouping removed was not counted: without it the scan is over its limits")
	case len(g.Removed) > 0:
		rules := make([]string, 0, len(g.Removed))
		for _, id := range slices.Sorted(maps.Keys(g.Removed)) {
			rules = append(rules, fmt.Sprintf("%s %d", id, g.Removed[id]))
		}
		out = append(out, "Findings removed by grouping: "+strings.Join(rules, ", "))
	}
	for _, t := range g.Tenants {
		out = append(out, fmt.Sprintf("  tenant %s: %s", strconv.Quote(t.Name), quotedList(t.Namespaces)))
	}
	for _, a := range g.Apart {
		out = append(out, fmt.Sprintf("  kept apart %s: %s", collect.Quoted(a.Namespace), a.Reason))
	}
	return out
}

func printText(rep textReport) {
	fmt.Printf("gpuwarden %s  source=%s  resources=%d  rules=%d\n\n",
		rep.Version, rep.Source, rep.Resources, rep.Rules)
	if len(rep.OrdinaryHandlers) > 0 {
		names := make([]string, len(rep.OrdinaryHandlers))
		for i, h := range rep.OrdinaryHandlers {
			names[i] = collect.Escaped(strconv.Quote(h))
		}
		fmt.Printf("Runtime handlers the config calls ordinary: %s\n\n", strings.Join(names, ", "))
	}
	if rep.Grouping != nil {
		for _, line := range groupingText(rep.Grouping) {
			fmt.Println(collect.Escaped(line))
		}
		fmt.Println()
	}
	printSkips(rep)
	printNotChecked(rep)
	if len(rep.Findings) == 0 {
		if rep.SkippedResources > 0 {
			fmt.Println("No findings in what was checked.")
			return
		}
		fmt.Println("No findings.")
		return
	}
	unconfirmed := false
	for _, f := range rules.GroupNodes(rep.Findings, 10,
		func(f rules.Finding) (string, string) { return f.RuleID, f.Message },
		func(f rules.Finding, msg string) rules.Finding { f.Message = msg; return f }) {
		target := collect.Quoted(f.Name)
		if f.Namespace != "" {
			target = collect.Quoted(f.Namespace) + "/" + target
		}
		mark := ""
		if f.Unconfirmed {
			mark, unconfirmed = " [unconfirmed]", true
		}
		fmt.Printf("%-8s %-8s %s %s: %s%s\n", strings.ToUpper(f.Severity), f.RuleID, collect.Quoted(f.Kind), target, collect.Escaped(f.Message), mark)
		if f.Differing != nil {
			fmt.Printf("         %s\n", collect.Escaped(f.Differing.String()))
		}
	}
	if unconfirmed {
		fmt.Println("\n[unconfirmed]: what is missing may be in input that was not read.")
	}
	fmt.Printf("\ncritical=%d high=%d medium=%d low=%d\n",
		rep.Counts["critical"], rep.Counts["high"], rep.Counts["medium"], rep.Counts["low"])
}

// printNotChecked says, next to the result and not only on stderr, which system
// namespaces the scan left out.
func printNotChecked(rep textReport) {
	if len(rep.SystemNamespaces) > 0 {
		fmt.Printf("Declared as system namespaces, so not checked and not tenants: %s\n", strings.Join(rep.SystemNamespaces, ", "))
	}
	if rep.SkippedResources > 0 {
		fmt.Printf("NOT CHECKED: %d resources in system namespaces %s (use --include-system)\n",
			rep.SkippedResources, quotedList(rep.SkippedNamespaces))
	}
	if len(rep.SystemNamespaces) > 0 || rep.SkippedResources > 0 {
		fmt.Println()
	}
}

// printSkips lists the rules that did not run. Rules for the other platform
// are one informational line; rules that lacked input are listed one by one,
// because the scan is incomplete for them.
func printSkips(rep textReport) {
	var platform []string
	var explained, missing, notes, versions, settings, releases, files, uncovered []rules.Skip
	var noClaim []string
	for _, s := range rep.Skips {
		s.Detail = collect.Escaped(s.Detail)
		switch s.Reason {
		case rules.SkipNotCollected:
			missing = append(missing, s)
		case rules.SkipVersion:
			versions = append(versions, s)
		case rules.SkipSetting, rules.SkipNotJudged:
			settings = append(settings, s)
		case rules.SkipRelease:
			releases = append(releases, s)
		case rules.SkipPartitionFile:
			files = append(files, s)
		case rules.SkipNoClaim:
			noClaim = append(noClaim, s.RuleID)
		case rules.SkipNotCovered:
			uncovered = append(uncovered, s)
		case rules.SkipCilium:
			notes = append(notes, s)
		default:
			if s.Explain {
				explained = append(explained, s)
				continue
			}
			platform = append(platform, s.RuleID)
		}
	}
	if len(platform) > 0 {
		fmt.Printf("Not applicable on %s: %s\n", rep.Platform, strings.Join(platform, ", "))
	}
	if len(noClaim) > 0 {
		fmt.Printf("Not applicable, no confidential computing claimed: %s\n", strings.Join(noClaim, ", "))
	}
	for _, s := range explained {
		fmt.Printf("Not applicable: %s: %s\n", s.RuleID, collect.Escaped(s.Detail))
	}
	if len(missing) > 0 {
		fmt.Println("Skipped, input not readable:")
		for _, s := range missing {
			fmt.Printf("  %s: %s\n", s.RuleID, collect.Escaped(s.Detail))
		}
	}
	if len(notes) > 0 {
		fmt.Println("Not evaluated, Cilium policies guard these namespaces:")
		for _, s := range notes {
			fmt.Printf("  %s: %s\n", s.RuleID, strings.TrimPrefix(s.Detail, "not evaluated for namespaces guarded by Cilium policies: "))
		}
	}
	if len(versions) > 0 {
		fmt.Println("Versions not judged (this is not a clean result for them):")
		for _, s := range versions {
			fmt.Printf("  %s: %s\n", s.RuleID, collect.Escaped(s.Detail))
		}
	}
	if len(settings) > 0 {
		fmt.Println("Settings not judged (this is not a clean result for them):")
		// Rules that could not be judged for one reason share a line.
		var details []string
		ids := map[string][]string{}
		for _, s := range settings {
			if ids[s.Detail] == nil {
				details = append(details, s.Detail)
			}
			ids[s.Detail] = append(ids[s.Detail], s.RuleID)
		}
		for _, d := range details {
			fmt.Printf("  %s: %s\n", strings.Join(ids[d], ", "), collect.Escaped(d))
		}
	}
	if len(releases) > 0 {
		// One release, one message: list the rules it covers once.
		ids := make([]string, len(releases))
		for i, s := range releases {
			ids[i] = s.RuleID
		}
		fmt.Printf("Slurm release not checked: %s\n  rules: %s\n", releases[0].Detail, strings.Join(ids, ", "))
	}
	for _, s := range files {
		fmt.Printf("Partition file: %s\n", s.Detail)
	}
	if len(uncovered) > 0 {
		fmt.Println("What a passing setting does not cover:")
		for _, s := range uncovered {
			fmt.Printf("  %s: %s\n", s.RuleID, collect.Escaped(s.Detail))
		}
	}
	if len(platform)+len(explained)+len(missing)+len(notes)+len(versions)+len(settings)+len(releases)+len(files)+len(noClaim)+len(uncovered) > 0 {
		fmt.Println()
	}
}
