// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/verify"
)

const verifyUsage = `Usage:
  gpuwarden verify [b1|b2|b3|b4|b5|b6 ...] [options]   run isolation probes (default: all)
  gpuwarden verify b7 [--allow-fault]            two tenants on one shared GPU, only when named
  gpuwarden verify b8                            cloud metadata from a tenant pod, only when named
  gpuwarden verify b1 --docker [--cap-mib N]     B1 on this host with docker, no cluster

Each probe runs a positive control (a deliberately broken setup that must leak) and
an isolated run (tenant-a and tenant-b, which must not). Pods are created only in
tenant-a, tenant-b and gpuwarden-e4, labelled app.kubernetes.io/managed-by=gpuwarden-verify.

Options:
  --cli oc|kubectl   CLI to use (default: the first of oc, kubectl that reaches the cluster)
  --node <name>      pin all pods to this node (B2 and B3 always use one node)
  --kubeconfig <file>  kubeconfig to use (passed to the CLI on every call)
  --context <name>   kubeconfig context to use. Required unless --yes is given
  --yes              create pods on the cluster your kubeconfig points at now, without --context
  --keep             do not delete the pods (or the node markers) afterwards
  --timeout <dur>    wait per pod (default 3m; B1 waits five times longer, and
                     B6 longer with many exporter pods, up to 30m)
  --json <file>      also write the report as JSON (schema in docs/verify-schema.md)
  --image-base, --image-net, --image-cuda <image>   override the pinned images (B8 uses --image-net)
  --gpu-resource <r> GPU resource to request and to find GPU nodes (default nvidia.com/gpu; for
                     MIG use nvidia.com/mig-1g.10gb)
  --schedule         place pods with a nodeSelector on kubernetes.io/hostname and tolerations
                     instead of nodeName, so the scheduler, taints and admission (Kueue, Volcano,
                     DRA) apply. Tolerations come from the node's taints plus --toleration
  --toleration <t>   key[=value]:effect, repeatable, with --schedule
  --runtime-class <c>  B5: RuntimeClass for the third variant (default nvidia; "" skips it)
  --metrics-target <host:port>  B6: the GPU metrics exporter to fetch (default: ready
                     dcgm-exporter pods, found by their usual labels in any namespace)
  --allow-fault      B7: let tenant B make an invalid memory access on the shared GPU. It can
                     crash every program on that GPU. Refused unless nothing else uses it.
                     Without it B7 can find a leak but never passes. Not with --keep
  --allow-busy-gpu   B7: run the memory part although other pods hold a GPU. It fills GPU
                     memory, so their allocations can fail. Without it B7 starts nothing there
  --reader-tries <n> B1: reruns of the reader when it lands on another GPU than the writer (default 3)
  --docker           B1 only: use the local docker and GPU instead of a cluster
  --cap-mib <n>      B1 and B7: GPU memory each process of the probe may touch. Cluster default 8192, 0 is the whole GPU.
                     With --docker: default 4096, 64 to 8192
  --apparmor-unconfined  with --docker: run the probe containers without AppArmor, for hosts
                     whose docker-default profile makes CUDA fail ("OS call failed")
  --gpu <id>         with --docker: GPU index or UUID (default 0)

Exit codes: 0 all probes pass, 1 a leak in isolated mode, 2 usage error or the
cluster could not be reached, 4 at least one probe is inconclusive (its positive
control did not leak, or a run failed). 1 wins over 4.`

// verifySignals cancels the run when it is told to stop, so that it still
// deletes its pods. SIGPIPE is ignored: a closed output, such as a tee that
// died of the same Ctrl-C, must not end the process before the cleanup.
func verifySignals(parent context.Context) (context.Context, context.CancelFunc) {
	signal.Ignore(syscall.SIGPIPE)
	sigs := []os.Signal{os.Interrupt, syscall.SIGTERM}
	// Under nohup the hangup stays ignored.
	if !signal.Ignored(syscall.SIGHUP) {
		sigs = append(sigs, syscall.SIGHUP)
	}
	return signal.NotifyContext(parent, sigs...)
}

// The flags of verify that only one of its two modes reads. Every other flag is
// read by both.
var (
	dockerOnlyVerifyFlags  = []string{"apparmor-unconfined", "gpu"}
	clusterOnlyVerifyFlags = []string{"cli", "context", "gpu-resource", "image-base", "image-net",
		"kubeconfig", "metrics-target", "node", "reader-tries", "runtime-class", "schedule", "timeout",
		"toleration", "yes"}
)

// seeVerifyFlags lets a test list every flag of verify.
var seeVerifyFlags = func(*flag.FlagSet) {}

func verifyCmd(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprintln(os.Stderr, asProg(verifyUsage)) }
	cli := fs.String("cli", "", "oc or kubectl")
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file (passed to the CLI as --kubeconfig)")
	kctx := fs.String("context", "", "kubeconfig context (passed to the CLI as --context)")
	yes := fs.Bool("yes", false, "create pods on the cluster your kubeconfig points at without naming it with --context")
	node := fs.String("node", "", "pin pods to this node")
	keep := fs.Bool("keep", false, "do not clean up")
	timeout := fs.Duration("timeout", 3*time.Minute, "wait per pod")
	jsonPath := fs.String("json", "", "write the JSON report to this file")
	img := verify.DefaultImages()
	fs.StringVar(&img.Base, "image-base", img.Base, "image for B2 and B3")
	fs.StringVar(&img.Net, "image-net", img.Net, "image for B4, B6 and B8")
	fs.StringVar(&img.CUDA, "image-cuda", img.CUDA, "image for B1")
	docker := fs.Bool("docker", false, "B1 on this host with docker")
	unconfined := fs.Bool("apparmor-unconfined", false, "with --docker: run without the AppArmor profile")
	capMiB := fs.Int("cap-mib", -1, "B1 and B7 GPU memory cap in MiB (cluster default 8192, 0 is the whole GPU; docker default 4096)")
	gpuRes := fs.String("gpu-resource", "nvidia.com/gpu", "extended resource that requests a GPU")
	schedule := fs.Bool("schedule", false, "use nodeSelector and tolerations instead of nodeName")
	var tols tolerationFlag
	fs.Var(&tols, "toleration", "toleration key[=value]:effect for --schedule (repeatable)")
	runtimeClass := fs.String("runtime-class", verify.DefaultRuntimeClass, "B5: RuntimeClass for the third variant, empty to skip")
	readerTries := fs.Int("reader-tries", verify.DefaultReaderTries, "B1: reader attempts when it lands on another GPU")
	gpu := fs.String("gpu", "0", "GPU index or UUID with --docker")
	metricsTarget := fs.String("metrics-target", "", "B6: exporter to fetch, as host:port")
	allowFault := fs.Bool("allow-fault", false, "B7: make an invalid memory access on the shared GPU")
	allowBusy := fs.Bool("allow-busy-gpu", false, "B7: run the memory part while other pods hold a GPU")

	seeVerifyFlags(fs)

	// Probe names and flags may be mixed: parse, take one name, parse again.
	var names []string
	for {
		if err := fs.Parse(args); err != nil {
			return verify.ExitUsage
		}
		if fs.NArg() == 0 {
			break
		}
		names = append(names, fs.Arg(0))
		args = fs.Args()[1:]
	}
	var probes []verify.Probe
	for _, n := range names {
		p, ok := verify.Lookup(n)
		if !ok {
			fmt.Fprintf(os.Stderr, "error: unknown probe %q (b1, b2, b3, b4, b5, b6, b7, b8)\n", n)
			return verify.ExitUsage
		}
		probes = append(probes, p)
	}
	if len(probes) == 0 {
		probes = verify.All()
	}
	if *metricsTarget != "" {
		if err := verify.CheckMetricsTarget(*metricsTarget); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return verify.ExitUsage
		}
	}
	if *allowFault && !slices.ContainsFunc(probes, func(p verify.Probe) bool { return p.ID == "B7" }) {
		fmt.Fprintln(os.Stderr, "error: --allow-fault is only for b7")
		return verify.ExitUsage
	}
	if *allowFault && *keep {
		fmt.Fprintln(os.Stderr, "error: --allow-fault cannot be used with --keep: the pods hold every replica of the GPU")
		return verify.ExitUsage
	}
	if *allowBusy && !slices.ContainsFunc(probes, func(p verify.Probe) bool { return p.ID == "B7" }) {
		fmt.Fprintln(os.Stderr, "error: --allow-busy-gpu is only for b7")
		return verify.ExitUsage
	}
	if *docker && (len(probes) != 1 || probes[0].ID != "B1") {
		fmt.Fprintln(os.Stderr, asProg("error: --docker works with b1 only: gpuwarden verify b1 --docker"))
		return verify.ExitUsage
	}
	// A flag of the other mode is refused: ignored, it would look as if it had
	// been applied.
	ignored, why := dockerOnlyVerifyFlags, "needs --docker"
	if *docker {
		ignored, why = clusterOnlyVerifyFlags, "is about a cluster and does not apply with --docker"
	}
	unused := ""
	fs.Visit(func(f *flag.Flag) {
		if unused == "" && f.Value.String() != f.DefValue && slices.Contains(ignored, f.Name) {
			unused = f.Name
		}
	})
	if unused != "" {
		fmt.Fprintf(os.Stderr, "error: --%s %s\n", unused, why)
		return verify.ExitUsage
	}
	fmt.Fprintln(os.Stderr, asProg("gpuwarden verify runs active probes. Use it only on a lab cluster you operate or may test."))

	ctx, stop := verifySignals(context.Background())
	defer stop()
	started := time.Now()
	meta := verify.Meta{Version: version, Kept: *keep, Node: *node, Started: started}
	var results []verify.ProbeResult

	if *docker {
		if *capMiB < 0 {
			*capMiB = verify.DefaultCapMiB
		}
		if err := verify.ValidateCap(*capMiB); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return verify.ExitUsage
		}
		results = []verify.ProbeResult{verify.RunB1Docker(ctx, verify.DockerOptions{
			Run: verify.ExecRunner, Image: img.CUDA, Device: *gpu, CapMiB: *capMiB, AppArmorUnconfined: *unconfined, Keep: *keep, Log: os.Stderr,
		})}
		meta.CLI, meta.Platform, meta.Node = "docker", "host", "host"
	} else {
		if err := requireExplicitCluster(*kctx, *yes); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return verify.ExitUsage
		}
		sel := collect.Selection{Kubeconfig: *kubeconfig, Context: *kctx}
		var info collect.ClusterInfo
		sel.Before = announceCluster(sel, &info, func(ctx context.Context, name string, a ...string) ([]byte, []byte, error) {
			return verify.ExecRunner(ctx, nil, name, a...)
		}, os.Stderr)
		resolved, err := collect.ResolveCLISel(sel, *cli, nil, func(ctx context.Context, name string, a ...string) ([]byte, []byte, error) {
			return verify.ExecRunner(ctx, nil, name, a...)
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return verify.ExitUsage
		}
		if *capMiB < 0 {
			*capMiB = verify.DefaultClusterCapMiB
		}
		if len(tols.list) > 0 && !*schedule {
			fmt.Fprintln(os.Stderr, "error: --toleration needs --schedule")
			return verify.ExitUsage
		}
		cluster := verify.NewCluster(resolved)
		cluster.Kubeconfig, cluster.Context = *kubeconfig, *kctx
		fixed := false
		fs.Visit(func(f *flag.Flag) { fixed = fixed || f.Name == "timeout" })
		env, err := verify.NewEnv(ctx, cluster, verify.Options{
			FixedTimeout: fixed,
			Node:         *node, Keep: *keep, Timeout: *timeout, Images: img, Log: os.Stderr,
			GPUResource: *gpuRes, CapMiB: *capMiB, ReaderTries: *readerTries,
			Schedule: *schedule, Tolerations: tols.list, RuntimeClass: *runtimeClass,
			MetricsTarget: *metricsTarget, AllowFault: *allowFault, AllowBusy: *allowBusy,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return verify.ExitUsage
		}
		for _, p := range probes {
			results = append(results, env.RunProbe(ctx, p))
		}
		meta.CLI, meta.RunID, meta.Platform = resolved, env.RunID, "kubernetes"
		if env.OpenShift {
			meta.Platform = "openshift"
		}
	}
	meta.Finished = time.Now()
	rep := verify.BuildReport(meta, results)
	verify.WriteText(os.Stdout, rep)
	if *jsonPath != "" {
		data, err := verify.Marshal(rep)
		if err == nil {
			err = os.WriteFile(*jsonPath, data, 0o644)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return verify.ExitUsage
		}
	}
	if rep.ExitCode == verify.ExitInconclusive {
		fmt.Fprintln(os.Stderr, "some probes are inconclusive: a clean result needs a working positive control")
	}
	return rep.ExitCode
}

// tolerationFlag collects repeated --toleration values.
type tolerationFlag struct{ list []verify.Toleration }

func (t *tolerationFlag) String() string { return fmt.Sprint(len(t.list)) }

func (t *tolerationFlag) Set(v string) error {
	tol, err := verify.ParseToleration(v)
	if err != nil {
		return err
	}
	t.list = append(t.list, tol)
	return nil
}
