# Nebius lab

This is the kit for running GPUWarden on a short-lived Nebius managed
Kubernetes cluster with one GPU node. Everything lives in `lab/nebius/`, plus
`lab/slurm/collect.sh` for the Slurm part. The scripts only create and delete
things whose names start with a prefix we choose, and they never read your
default kubeconfig.

Status: written, checked with `shellcheck -x --source-path=SCRIPTDIR` (plain
`shellcheck` exits 1 on an SC1091 note about the sourced `lib.sh`), and
exercised with fake values only (the `--dry-run` paths and a fake CLI). **Nothing has run against Nebius yet.** The
first real run will turn up wrong guesses; write them down in the diary and fix
this page.

## What this lab is for

The k3s and OKD labs had no GPU, so a lot is still unproven:

- B1 (GPU memory) has run as docker containers on a workstation card (RTX
  A6000) and as pods on a one node k3s with an A100
  ([GPU-LAB.md](GPU-LAB.md)), never on a managed cluster.
- The scanner has seen a GPU node, the device plugin and a GPU Operator
  ClusterPolicy only on that one node k3s. GPW-035, GPW-037 and GPW-038 fired
  live there. The other GPU rules have mostly fired on fixtures.
- The telemetry agent has run as a DaemonSet on that node and read
  dcgm-exporter. Its `/proc` parsing, which needs the privileged variant, is
  untested on a cluster.
- A managed control plane is new. On k3s and OKD we owned the webhooks and
  add-ons. Here the provider installs things, and we find out which namespaces
  and webhooks are theirs (the `--platform-namespaces` question).
- MIG and Slurm (planned below, T8 and T9) have only run on a single VM
  ([GPU-LAB.md](GPU-LAB.md)), not with these scripts.

What it will not prove: that a production cluster is safe. One node means B1's
writer and reader share the one GPU, which is what we want, but it says nothing
about multi-node scheduling.

## Safety

The Nebius account belongs to a client. Treat that as a hard rule, not a
suggestion.

- Use a dedicated project for the lab. Not one that holds anything else.
- The kit touches only resources named `NAME_PREFIX-*` (default
  `gpuwarden-lab-*`). `down.sh` reads the name of every cluster and node group
  before deleting and refuses anything else. A prefix shorter than six
  characters is rejected.
- Inside the cluster, the scripts write only to `tenant-a`, `tenant-b` and
  `gpuwarden-e4`. T6 and T7 also create and delete the agent namespace
  `gpuwarden-system` and its ClusterRole and binding, and T7 deletes them again.
  Everything else is read only.
- The kubeconfig is `lab/nebius/state/kubeconfig`, mode 600, written by
  `get-credentials --kubeconfig`. The scripts refuse to run when `KUBECONFIG` points at
  `~/.kube/config`, and they override it for every call, so the default file is
  never read or changed.
- No project id, subnet id, address or key is in any file in git. They come
  from the environment or from `lab/nebius/.env.local`, which is git-ignored,
  as are `state/` and `results/`.
- The API endpoint is public (the scanner runs from your laptop) but limited
  to `ALLOWED_CIDR`. `0.0.0.0/0` is refused. Use your own address as a /32.
- `MAX_HOURS` (default 4) is the budget. Nothing deletes the cluster for you.
  `status.sh` shouts when you are over it and exits 1, so you can run it from a
  loop or a reminder.
- Always finish with `down.sh`, even when `up.sh` failed half way. It verifies
  afterwards. A failed listing counts as "not verified", not as "clean".
- After `down.sh`, look at the project's billing page once. The node's compute
  instance and boot disk are named by Nebius, not by us, so the prefix check
  cannot see them. `down.sh` prints a warning when the project still has any
  compute instance.

## Prerequisites

- `nebius` CLI installed and logged in, with a profile that can create mk8s
  clusters and node groups in the lab project. Set `NEBIUS_PROFILE` if it is not
  the default one.
- A project and a subnet in it. Ask whoever owns the account for a dedicated
  project and quota for one GPU of the platform you pick.
- `kubectl`, `jq`, `make` and Go (see the README) on the machine that runs the
  scripts. The scanner runs from there, not in the cluster. T0 builds it.
- GPU software in the cluster. A node group with a drivers preset gets the
  driver in the node image. Whether `nvidia.com/gpu` shows up as allocatable
  depends on the device plugin or GPU Operator that Nebius installs or expects
  you to install. `up.sh` prints a warning when it does not. **Follow the Nebius
  and NVIDIA GPU Operator docs for this step; this kit does not install it and
  does not guess Helm values.** T5 and T6 are inconclusive without it.
- For T6: an image built from the `Dockerfile` (the same image the release
  workflow publishes as `ghcr.io/<owner>/gpuwarden`; its entrypoint is
  `gpuwarden` and the DaemonSet runs `gpuwarden agent`) pushed to a registry the
  cluster can pull from, set as `AGENT_IMAGE`. T6 swaps the
  `ghcr.io/gustcol/gpuwarden:...` placeholder in a copy of
  `deploy/agent/` for that name; it does not edit the files in the repository.
- Egress from the node to `nvcr.io` (the CUDA image) and, for T6, to your
  registry. `NODE_PUBLIC_IP=1` gives the node a public address for that.

## Configure

Create `lab/nebius/.env.local` (git-ignored):

```
PROJECT_ID=...        # the dedicated lab project
SUBNET_ID=...         # a subnet in that project
ALLOWED_CIDR=.../32   # your own public address
# optional
NEBIUS_PROFILE=...
PRICE_PER_GPU_HOUR=...   # copied from the live price list, for the cost line
AGENT_IMAGE=...          # for T6
```

Everything else has a default in `lab/nebius/config.env`, with a comment on
why. The ones to check before the first run:

| Variable | Default | Why check it |
| --- | --- | --- |
| `K8S_VERSION` | 1.35 | must be offered in your region (`nebius mk8s cluster list-control-plane-versions`) |
| `GPU_PLATFORM`, `GPU_PRESET` | `gpu-h100-sxm`, `1gpu-16vcpu-200gb` | availability and quota differ per region, and the preset name is a guess until you list the platforms |
| `DRIVERS_PRESET` | `cuda12` | depends on platform and Kubernetes version: `nebius mk8s node-group get-compatibility-matrix --cluster-kubernetes-version <v> --platform <p>` |
| `SPOT` | 1 | spot is cheaper and can be preempted mid-run, see troubleshooting |
| `MAX_HOURS` | 4 | the budget `status.sh` enforces by shouting |
| `IMAGE_CUDA` | `nvcr.io/nvidia/cuda:12.6.3-devel-ubuntu22.04` | NVIDIA's registry, because Docker Hub rate limits hit us before |
| `PLATFORM_NAMESPACES` | empty | fill in after the first T1, see below |

Preview what `up.sh` would do, without calling anything:

```
lab/nebius/up.sh --dry-run
```

## Running it

```
lab/nebius/up.sh                  # asks you to type the project id; --yes skips that
lab/nebius/status.sh
lab/nebius/run-tests.sh           # all steps; or --only T4,T5, or --skip T6
lab/nebius/run-tests.sh --dry-run # print the steps and commands, touch nothing
lab/nebius/down.sh
```

`up.sh` is safe to run twice: a cluster or node group that already exists by
name is reused. It records the start time in `state/`, so `status.sh` and
`down.sh` can say how long the lab lived.

`run-tests.sh` writes to `lab/nebius/results/<UTC timestamp>/`: one log per step
(`T0.log` ...), the JSON and HTML reports, `environment.txt` (Kubernetes
version, nodes, GPU labels, operator pods) and `summary.md` with exit code,
seconds and verdict for every step. A failing step does not stop the others.
Exit code: 0 nothing failed, 1 a step failed, 4 nothing failed but something
was inconclusive. `--dry-run` prints the selected steps and what each would
run, then exits 0. It does not contact the cluster, read the kubeconfig or
build anything.

`down.sh` refuses to delete a prefixed cluster that holds a node group whose
name does not start with the prefix (deleting the cluster would delete that
group too). It names the group, exits 1 and leaves the cluster alone.

JSON outputs are recorded, not validated: the repo has no schema validator
outside the Go tests (`pkg/report`, `pkg/telemetry`), so the script only checks
that `schemaVersion` is `"1"`. To validate by hand, use any JSON Schema 2020-12
tool with `docs/report.schema.json`, `docs/verify.schema.json` and
`docs/telemetry.schema.json`.

### Platform namespaces

Run T1 once. Then read `T1-namespaces.txt` and the GPW-034 line in the note:
GPW-034 treats every non-platform namespace as a tenant, so a managed add-on
that runs a webhook in its own namespace shows up as critical. Decide which
namespaces are Nebius-managed, put them in `PLATFORM_NAMESPACES`, and write the
list and the date here:

```
Nebius-managed namespaces seen on <date>: (not filled in yet)
```

## Test plan

Times are guesses for one node, from a warm start. The first image pulls
(CUDA devel image, a few GB) dominate T5 and T6.

| Step | Command | Expected | Accept when | If it fails | Time |
| --- | --- | --- | --- | --- | --- |
| T0 | `make build`, offline scans of `test/fixtures/good` and `bad` | binary built, good exits 0, bad exits 1 | both exit codes as stated | the build or scanner is broken on this machine, nothing else is worth running | 1 min |
| T1 | `gpuwarden scan --live --cli kubectl --json --html [--platform-namespaces ...]` | report written, platform `kubernetes`, some findings or skipped rules likely | exit 0, 1 or 3 and a valid report (exit 0 is PASS, 1 or 3 is REVIEW); scan time under 2 minutes | exit 2 or no report: the scanner cannot read this cluster (RBAC, kubeconfig, API reachability). Slow scan: note the size of the cluster | 2 min |
| T2 | apply `lab/e2-tenants.yaml`, scan `tenant-a` and `tenant-b` | no finding in either tenant namespace | zero findings that name the tenant namespace (cluster wide ones are listed, not counted) | a rule fires on a correct tenant: either the rule is wrong or the quota or policy in the manifest does not fit this cluster | 3 min |
| T3 | apply `lab/e4-broken.yaml`, wait for 8 pods, scan `gpuwarden-e4` | every rule GPW-001 to 014, 016 to 018, 020, 023 present (OpenShift list does not apply) | no expected rule missing, 8 pods Running | missing rule with 8 pods: a scanner or collector bug, open an issue. Fewer than 8 pods: a policy engine or admission rule rejected the lab pods, so the result is inconclusive | 6 min |
| T4 | `gpuwarden verify b2 b3 b4 --cli kubectl --json` | each probe PASS: control FOUND, isolated NOT_FOUND | exit 0 | exit 1 is a leak in isolated mode (a real finding, or a CNI that ignores NetworkPolicy for B4). Exit 4: a control did not leak, or a pod failed to run | 5 min |
| T5 | `gpuwarden verify b1 --image-cuda $IMAGE_CUDA`, then `gpuwarden verify b5` on the same GPU node. B5 runs even when B1 did not pass; the step verdict is the worse of the two | B1: control FOUND, isolated NOT_FOUND, no "bytes were not 0" in the isolated detail. B5: control lists a GPU, all three isolated pods (plain CUDA image, `NVIDIA_VISIBLE_DEVICES=all`, `runtimeClassName: nvidia`) list none | exit 0 for both, no leftover non-zero bytes (leftovers give REVIEW) | B1 inconclusive: no allocatable GPU, image pull, driver or AppArmor trouble, or the control did not leak. B1 LEAK: keep every log, this is the result the project exists for. B5 LEAK: a tenant pod with no GPU request reached a GPU on the provider's setup; report it to Nebius privately before showing it to anyone (SECURITY.md) | 15 to 30 min |
| T6 | apply `deploy/agent` (image from `AGENT_IMAGE`), run a CUDA load pod in `tenant-a` for `LOAD_SECONDS`, collect the agent logs, `gpuwarden anomaly` | agent records the load pod with `gpuRequest` 1; with `DCGM=1` also `gpu_usage` for `tenant-a`; anomaly runs without findings | pod record present, anomaly exit 0, zero findings (findings give REVIEW) | no pod record: RBAC or inventory problem. No usage with DCGM=1: the exporter is not reachable on `<node ip>:9400` (see `docs/TELEMETRY.md`). Findings on a legit load: read them, tune or file a rule bug | 10 to 20 min |
| T7 | delete `gpuwarden-e4`, the load pod and what T6 created (the `gpuwarden-agent` objects by name; `gpuwarden-system` only when T6 created it, so a scanner ServiceAccount from `deploy/scanner-rbac.yaml` is never deleted); list leftovers | no pod with `app.kubernetes.io/managed-by=gpuwarden-verify`, namespaces and agent RBAC gone | all checks clean (a failed listing counts as failure) | something is stuck (finalizers, terminating namespace). Does not matter for billing, since `down.sh` deletes the cluster, but write it down | 3 min |

The order matters a little: T2 before T4 and T5 (the tenants must exist; those
steps apply them again if you run them alone), T7 last.

## What each new rule needs from the lab

The rules added on 2026-12-09 (GPW-042 to GPW-052, GPW-109 to GPW-112,
ANM-007) and probe B5 have run on fixtures. GPW-042 to GPW-052 also ran on the
k3s and OKD labs, and B5 on k3s, but those labs have no GPU. Several of them read
field names and labels taken from vendor documentation, each kept as a constant
marked "confirm on lab cluster" in the code. The lab is where they get checked.
For each one, record in the diary what the cluster actually showed.

| Item | Where in the code | Confirm on the lab | Pass |
| --- | --- | --- | --- |
| GPW-042 tenant grants | `pkg/rules/checks_rbac.go` | In T2, create a ClusterRoleBinding of a read-secrets ClusterRole to `tenant-a:default`, and a RoleBinding of it in `kube-system`; scan; delete both | GPW-042 high for the first, critical for the second, gone after the delete |
| GPW-043/044 network quality | `pkg/rules/checks_network.go` | Which CNI mk8s runs (Cilium is assumed). If Cilium, whether any CiliumClusterwideNetworkPolicy selects tenant namespaces | e2 tenants clean; a "not evaluated, Cilium" note only where a Cilium policy covers the whole namespace; B4 agrees with the static result |
| GPW-045 GPU quota | `pkg/rules/checks_network.go` | That `requests.nvidia.com/gpu` is the quota key the API accepts | e2 tenants clean; removing the GPU line from the quota makes GPW-045 fire |
| GPW-046 toolkit env | `pkg/rules/checks_gpuaccess.go` | Whether the GPU Operator is installed, its version, the ClusterPolicy field paths for toolkit env, `DEVICE_LIST_STRATEGY` and `cdi.enabled` | The finding (or its absence) matches the B5 result: B5 LEAK with no GPW-046 means the rule misses a case |
| GPW-047 nvidia RuntimeClass | `pkg/rules/checks_gpuaccess.go` | The RuntimeClass handler names on the cluster (`kubectl get runtimeclass`) | A tenant pod with `runtimeClassName: nvidia` and no GPU request is reported |
| GPW-048/049 node GPU state | `pkg/rules/checks_nodedra.go`, `pkg/model/gpu.go` | The GPU Feature Discovery labels on the node (`nvidia.com/gpu.replicas`, `gpu.sharing-strategy`, `mig.config.state`) and their values | Labels read as documented; with time-slicing and two tenants, GPW-048 fires (T8 or a time-slicing run) |
| GPW-050/051 DRA | `pkg/model/gpu.go`, `pkg/rules/checks_nodedra.go` | Whether the node group runs with `--template-gpu-settings-dra`, the `resource.k8s.io` version served, the DeviceClass name and the quota key spelling | Only if DRA is on: a tenant claim counts as GPU use, and a claim with `adminAccess` is rejected by the API or reported |
| GPW-052 Kueue/Volcano | `pkg/rules/checks_gpuaccess.go` | Only if Kueue is installed (optional, about 20 minutes) | A GPU pod without a valid LocalQueue label in a namespace without GPU quota is reported |
| Inventory in the report | `pkg/report/inventory.go` | `nvidia.com/gpu.product`, `gpu.count` and the operator Deployment name | The HTML report lists the GPU node with the right product, count and mode |
| B1 GPU info | `pkg/verify/b1.go`, `b1probe.cu` | The probe compiles and prints GPU name, driver and UUID on the H100/H200 | The verify JSON has the `gpu` block filled in |
| ANM-007 | `pkg/anomaly`, `pkg/telemetry/kube.go` | Only with DRA: the agent can read claims with the RBAC in `deploy/agent/02-rbac.yaml` | No ANM-007 for resolved claims |
| `--profile nebius-mk8s` | `cmd/gpuwarden/config.go` | Which namespaces Nebius manages (from T1) | Fill the profile from T1 so the baseline scan has no provider namespace flagged as a tenant |

## T8: MIG (documented only, not scripted)

> Commands to verify against the NVIDIA GPU Operator docs before running. This
> section lists the steps and what to look at. It deliberately has no Helm
> values and no `nvidia-smi mig` commands, because I have not checked them for
> the operator version you will install.

Why: GPW-035 to GPW-038 reason about GPU sharing, and B1 with MIG has only run
on one A100, through the [GPU lab](GPU-LAB.md). Hardware needs to support MIG (A100 and H100 do), and the 1 GPU
preset must be one that allows it.

Steps:

1. Read the GPU Operator documentation for MIG: the MIG strategy (`single` or
   `mixed`), how to pick a profile layout through the MIG manager, and how the
   device plugin then advertises resources (`nvidia.com/gpu` for single,
   `nvidia.com/mig-<profile>` for mixed). Pick two slices of the same size.
2. Enable MIG on the GPU node the way that documentation says. Wait until the
   node advertises the MIG resources. Expect a node reboot or driver reload,
   depending on the setup.
3. Scan again (`gpuwarden scan --live`): note whether GPW-035 to GPW-038 behave
   (MIG alone is not a finding), and whether the node counts as a GPU node.
4. B1 between two MIG slices: `verify b1` today requests `nvidia.com/gpu` and
   needs the writer and the reader on the same GPU. With MIG, writer and
   reader would have to land on different slices (or the same one, in
   sequence). The current probe does not choose slices, so decide first what
   you want to measure, and expect to write a variant. What the probe should
   show between two different slices: NOT_FOUND, because MIG slices have
   separate memory. If a marker crosses slices, that is a leak and the biggest
   finding of the project.
5. Run the telemetry agent with `DCGM=1` and look at the per-instance DCGM
   labels. `docs/TELEMETRY.md` says these differ between exporter versions and
   are untested.
6. Record the layout, versions and results in the diary. Return the node to
   its original state before `down.sh`, or just delete the cluster.

## T9: Slurm on Nebius (documented only)

Goal: the first scan of a Slurm cluster with real GPU nodes. So far the Slurm
rules have run on hand written fixtures and on a Slurm in containers without
GPUs ([what ran](GUIDE.md#what-has-run-on-a-real-slurm)), so a real cluster may
still show differences.

1. Deploy Soperator (Nebius's Slurm on Kubernetes) the way the Nebius
   documentation says, in a separate project or at least with a separate
   prefix. This kit does not automate it, and it needs GPU nodes too, so the
   cost is a different order of magnitude from the one node lab. Price it
   first.
2. Log into a login node as a normal user. Copy `lab/slurm/collect.sh` there.
3. Run `collect.sh <dir>`. It runs `scontrol show config`, `scontrol show
   partition -a -o` and `scontrol show node -a -o`, and copies `cgroup.conf` and
   `gres.conf` from the directory the config reports. It is read only and
   writes only into `<dir>`. If the two conf files are not readable by a normal
   user, the script says so and exits 3; the scanner falls back to the cgroup
   section of the config.
4. Copy the directory to your machine. It holds host names: keep it out of git.
5. `bin/gpuwarden scan --slurm-dir <dir>`. Compare with `--slurm` run on the
   login node itself.
6. Expected: nothing is known in advance. Look closely at GPW-100
   (`ConstrainDevices`), GPW-102 (`task/cgroup`), GPW-107 (`job_container/tmpfs`)
   and GPW-108 (`PrologFlags` with `Contain`). A rule that fires on a setting
   you can see is set correctly is a parser bug.
7. Positive control for GPW-100, from `docs/LAB.md`: with `ConstrainDevices=no`
   a one-GPU job sees all GPUs in `nvidia-smi`; with `yes` it sees one. Only if
   you may change that setting on the lab Slurm.
8. Note any difference between the real output and `test/fixtures/slurm/`.

## Cost

Price changes and depends on region, so check the live price list first and do
not trust numbers written in a document, including this one. Then:

```
PRICE_PER_GPU_HOUR=<live price> lab/nebius/up.sh --dry-run
```

The estimate is `price x GPUs x MAX_HOURS`. It covers the GPU only. The control
plane, the boot disk and the public IP come on top, and so does the time the
cluster sits there while you read logs. Spot is cheaper per hour and can be
preempted. A full run (up, T0 to T7, down) should fit in two to three hours,
mostly waiting for node provisioning and image pulls. Roughly: price it for
`MAX_HOURS`, not for the hours you hope to use.

After `down.sh`, check the project's billing page, and again the next day.

## Teardown and verification

```
lab/nebius/down.sh
```

It deletes node groups first, then the cluster, waits for both to disappear,
removes `state/kubeconfig`, and lists clusters and node groups with the prefix.
Exit codes: 0 clean, 1 something left or a delete failed (the leftovers are
printed), 3 the check could not be done. Run it again after exit 1 or 3. If the
CLI is broken, delete the cluster in the console and check the billing page.

`down.sh --dry-run` lists what it would delete. The listing is a read call.

## Troubleshooting

- **Spot preemption.** With `SPOT=1` the node can be taken away at any time. If
  a step fails oddly in the middle, check `kubectl get nodes` (with the lab
  kubeconfig) and `status.sh`. Run `up.sh` again to get a node back (the node
  group is reused), or set `SPOT=0` and recreate the node group. B1 and T6 need
  the node to stay up for several minutes, so rerun just those steps with
  `--only`.
- **Docker Hub rate limits.** The defaults use `nvcr.io` for CUDA and busybox
  style images for B2 to B4 come from the verify defaults (`--image-base`,
  `--image-net`). If a probe pod sits in `ImagePullBackOff` on a rate limit
  message, mirror those images into a registry you control and pass them to
  `gpuwarden verify` (edit `run-tests.sh` to add the flags, or run the probe by
  hand).
- **Node not Ready.** Give it the full `NODE_TIMEOUT_MIN`; GPU nodes take
  longer than CPU nodes. `kubectl describe node` (lab kubeconfig) shows the
  reason. A node with no `nvidia.com/gpu` allocatable is usually the device
  plugin or operator, not the node.
- **Driver preset mismatch.** `node-group create` fails or the node never gets
  GPUs when `DRIVERS_PRESET` does not fit the platform and Kubernetes version.
  List the valid presets with `get-compatibility-matrix`, fix `config.env` or
  `.env.local`, delete the failed node group with `down.sh` and run `up.sh`
  again.
- **Public endpoint unreachable.** Your address changed, so `ALLOWED_CIDR` no
  longer matches. Update it and edit the cluster's allowed range, or recreate.
- **Wrong kubeconfig refusal.** `KUBECONFIG points at ~/.kube/config` means just
  that. `unset KUBECONFIG` and try again.
- **B4 isolated says FOUND.** The CNI may not enforce NetworkPolicy. That is a
  correct finding about the cluster.

## Assumptions to check before the first real run

None of these has been verified against the live service. They come from the
CLI's `--help` and from memory.

1. The state strings: the scripts wait for `.status.state == "RUNNING"` on the
   cluster and the node group. Check what `get-by-name --format json` really
   returns.
2. `cluster list` and `node-group list` accept `--all` and return `.items[]`
   with `.metadata.id` and `.metadata.name`.
3. `get-credentials --kubeconfig <file> --context-name <name> --force` writes
   one context, and the token plugin in that file uses the same profile you
   passed. If it falls back to the CLI default profile, set that profile
   as default for the run.
4. The preset name `1gpu-16vcpu-200gb` for `gpu-h100-sxm` and the driver preset
   `cuda12` are from memory.
5. `--template-follows-spot-price=true` goes with `--template-preemptible`, and
   `--template-on-demand=true` is the on-demand switch.
6. `--template-network-interfaces '[{"public_ip_address":{}}]'` is how the help
   describes a public IP. If your subnet already has egress, set
   `NODE_PUBLIC_IP=0`.
7. The mk8s create calls block until done. The scripts wait again anyway.
8. Which GPU software Nebius installs on the node, and whether you must install
   the operator yourself (see prerequisites).
9. The scan of the managed control plane may be rejected for RBAC reasons
   (cluster-admin from `get-credentials` should be enough).

## Writing the results down

Keep one record per run. Put in:
platform and preset, Kubernetes version, driver version and operator version
(from `environment.txt`), the GPUWarden commit, the verdict table from
`summary.md`, anything you had to change, and how long the lab lived and what
it cost according to the billing page. Keep `results/` out of git; copy only
numbers and short excerpts into the record.
