# GPU lab on a rented VM

Three scripts that test GPUWarden on real GPU hardware in a few hours. Each one
runs on a plain Ubuntu 22.04 or 24.04 x86_64 VM that you reach over SSH, from
any provider. They never create or delete a VM and call no provider API.

Status: session 1 has run on a real SEV-SNP guest, and session 2 twice on a real
A100. **Session 3 has not run.** A few things changed after those runs, see
[What has been tried](#what-has-been-tried).

| Session | VM to rent | Time to book | Script |
| --- | --- | --- | --- |
| 1 | confidential CPU VM (AMD SEV-SNP guest), 4 vCPU, 20 GiB free disk | 2 h | `lab/gpu/session1-cpu-cc.sh` |
| 2 | one A100 80 GB, 30 GiB memory or more, 60 GiB free disk | 4 h | `lab/gpu/session2-a100.sh` |
| 3 | one RTX PRO 6000 in a confidential VM (SEV-SNP, GPU in CC mode), 40 GiB free disk | 3 h | `lab/gpu/session3-gpu-cc.sh` |

Use a fresh VM that holds nothing you care about. Session 2 installs k3s, the
GPU Operator and Slurm, and two of its tests run privileged pods.

Pick the image for sessions 2 and 3:

- Ubuntu 24.04 with CUDA and the open NVIDIA driver already installed, without
  Docker, on a 200 GB disk. The kit keeps the driver.
- A plain Ubuntu image also works. The kit then installs a pinned driver, which
  may need a reboot.
- Not a ready made Kubernetes image. The preflight refuses it.

## Run it

```
git clone https://github.com/gustcol/gpuwarden && cd gpuwarden
tmux                       # the run must survive a dropped SSH connection
sudo lab/gpu/session2-a100.sh --deadline 4h
```

The first step is a preflight of under two minutes. When the VM can't run the
session it says why and stops, so you can delete the VM before you have paid for
much. Run it once right after the VM boots.

`--deadline` prints the time used since boot and the time left before every
step, and starts no new step after it. It doesn't stop a running step (each has
its own time limit) and it **deletes nothing**. Delete the VM yourself, with its
disks and public IP.

Other options: `--list`, `--dry-run`, `--only b1,b5`, `--skip mig`,
`--from slurm-install`. A step can be repeated alone. It needs the steps before
it to have passed in the same results folder, and a preflight that passed since
the VM booted (`--only preflight` after a reboot). `--results` takes a new or
empty folder, or one the kit made.

Nothing from an earlier run is deleted: old step folders move to
`previous/`, and old attestation evidence gets a timestamped name.

The kit never reboots and, in session 3, never unloads the NVIDIA driver. If the
VM has no driver, the `driver` step installs one pinned version from NVIDIA's
repository. Where that only works after a reboot, the step says so. A provider
image with a driver already in it is the better choice, and the only one on a
VM that can't reboot from inside.

If you copy the files over as an archive without `.git`, put the commit in a
file called `COMMIT` next to `go.mod`, or set `GPUWARDEN_COMMIT`, so the results
say which version ran:

```
git archive --prefix=gpuwarden/ HEAD | ssh user@vm 'tar -x'
git rev-parse --short HEAD | ssh user@vm 'cat > gpuwarden/COMMIT'
```

To use a `gpuwarden` binary you built elsewhere, set `GPUWARDEN_BIN`:
`sudo env GPUWARDEN_BIN=$PWD/gpuwarden lab/gpu/...`. Without it the `build` step
downloads Go and builds from the checkout.

## Results

Everything goes to `lab/gpu/results/<session>/`: a folder per step with its
output, exit code and timing, `versions.txt`, and `summary.md`. Every step ends
in one of three verdicts:

- **PASS**: it ran and did what was expected.
- **FAIL**: it ran and something is wrong. The cause can be the cluster, this
  kit or GPUWarden. Read the step's `output.log`.
- **COULD NOT TELL**: it didn't run, ran out of time, or a person has to read it.

`results/<session>-share/` is a copy with host names, user names, IP and MAC
addresses, GPU UUIDs, serial numbers and chip IDs replaced. Evidence files
(reports, certificates, tokens, nonces) are left out. Search and replace can
miss things, so read it before you send it. Keep both folders out of git.

Copy them off before you delete the VM:

```
scp -r user@vm:gpuwarden/lab/gpu/results ./
```

Don't share the other folder: an SNP report and a VCEK name the physical chip.

## Session 1: confidential CPU VM

| Step | What it does |
| --- | --- |
| `node-check` | the `cc-cpu-guest` check must say the node is an SEV-SNP guest |
| `snp-report` | fresh nonce, report from `snpguest`, VCEK from AMD's key service (which learns the chip ID), or the certificates the host offers |
| `snp-verify` | `gpuwarden attest verify` with no network, then again with a policy that names the report's own measurement |
| `snp-negative` | another nonce, one changed byte and a wrong measurement must each be refused for that reason |
| `snp-sweep` (optional) | each of the report's 1184 bytes changed alone must be refused. Ask with `sudo env BYTE_SWEEP=1 ...`; without it the step says COULD NOT TELL |

It shows that the collect and verify path works on a real guest from this
provider. It doesn't show that the provider's firmware is current (no TCB floor
or firmware floor is set), that the measurement is the one you expect (it comes
from the report itself), or anything about what runs in the guest. A
provider that signs with its own key (VLEK) is accepted here; the policy used
says so.

It has run on an AMD Turin guest with report version 5, kernel 6.8 and 4 vCPU:
every step passed in about 30 seconds, AMD's own `snpguest` agreed, and a
report with any single byte changed was refused.

## Session 2: A100

| Step | What it does | Time on an A100 |
| --- | --- | --- |
| `t0` to `t4`, `t7` | the test plan of [NEBIUS.md](NEBIUS.md#test-plan) on a one node k3s, with the same pass rules | 3 min |
| `b1`, `b1-full` | GPU memory between two tenants, with 8 GiB and with the whole GPU | 1 min, 4 min |
| `b5` | tenant pods without a GPU request: a plain one, one with `NVIDIA_VISIBLE_DEVICES=all` and one with `runtimeClassName: nvidia`. A LEAK can come from the default NVIDIA runtime setting | 30 s |
| `b5-hardened` | the same with that setting turned off for unprivileged containers, then put back | 30 s |
| `telemetry` | T6: the agent reads dcgm-exporter, a CUDA load runs in a tenant, the records must show GPU use above 0% and `gpuwarden anomaly` must find nothing | 5 min |
| `time-slicing` | 4 replicas per GPU. GPW-048 must stay silent with one tenant and fire with two | 40 s |
| `gpu-metrics` | can a pod in an open namespace read the exporter, does GPW-067 say so, what does `verify b6` say, and does an ingress policy stop it. An allowed pod must still read them, and so must the first one after the policy is gone | 1.5 min |
| `slurm-install`, `slurm-gpu`, `slurm-epilog` | Slurm on the same node. With `ConstrainDevices=no` a job without `--gres` opens the GPU, with `yes` it can't; GPW-100 and `node-check` must agree. Then `node-check` as a job epilog | 4 min |
| `mig-check`, `mig` | a short try at enabling MIG early on; `mig` applies the seven slice layout, scans with a GPU pod in each tenant and runs B1, where PASS or INCONCLUSIVE is right because the reader may never be given the writer's slice. Then one slice over the whole GPU, where B1 must PASS | 9 min |
| `mig-cross` | two large slices. A writer holds a marker in one while a reader in the other looks for it, after a control in the reader's slice. COULD NOT TELL if the writer let go, or if less than 90% of a slice was written or scanned | 6 min |


The steps before these (packages, toolkit, k3s, images, GPU Operator) take about
3.5 minutes together.

It shows how these rules and probes behave on one datacenter GPU, with these
driver, operator and exporter versions. It says nothing about several nodes or
GPUs, NVLink, the fabric, a managed Kubernetes service, or a Slurm that someone
else configured. B1 passing means this driver didn't hand the next process the
previous one's memory. It doesn't rule out other leaks.

On a VM that already has the driver the steps add up to about 40 minutes, most
of it the two MIG steps, the telemetry load, Slurm and the full GPU run of B1.
A driver install and repeated steps come on top. A B5 FAIL can be a real finding of the default
NVIDIA runtime and not a broken kit.

The telemetry agent runs from an image the kit makes out of the binary it
built. No registry is needed.

k3s runs with the GPU Operator's `driver` and `toolkit` turned off: the driver
is on the host, and the toolkit is the image's or the one the kit installs. If a
GPU pod gets no GPU with CDI, the `gpu-operator` step switches on its own to
`nvidia` as the default runtime and says so in its notes. That changes what B5
shows: every pod then goes through the NVIDIA runtime.

### What it showed on an A100 80 GB

Two runs, each on a fresh VM, with driver 580.196.07, GPU Operator 26.7.3 and
CDI on. The first ran every step. The second, with a later version of the kit,
repeated the setup, `b1`, `telemetry`, `time-slicing`, `gpu-metrics`, the Slurm
install and `slurm-gpu`, and both MIG steps. What is said below about B5, the
full GPU run of B1 and the job epilog comes from the first run.

- B1 passed with 8 GiB and with the whole GPU: the next process got only zeroed
  memory. That is one driver on one GPU.
- B5 was a LEAK with the default NVIDIA runtime setting: the pod with
  `runtimeClassName: nvidia` and no GPU request got the GPU. The plain pod and
  the one that only set `NVIDIA_VISIBLE_DEVICES=all` did not, in this run with
  CDI on. With the setting turned off none of the three got it.
- A pod in a namespace without a NetworkPolicy read the GPU metrics, GPW-067
  said so, and an ingress policy on the exporter blocked the fetch. `verify b6`
  reported a LEAK in the first run. In the second it was INCONCLUSIVE and the
  step ended COULD NOT TELL: a new pod can reach the exporter until its own
  egress policy takes effect. A check by hand showed the same: with only an
  egress policy on the tenant new pods read the metrics for a moment, and with
  an ingress policy on the exporter they were blocked from the first try.
- Slurm let a job without `--gres` open the GPU with `ConstrainDevices=no` and
  refused it with `yes`.
- GPW-048 fired with two tenants on a time sliced GPU and not with one.
- The telemetry agent ran under a 4 minute load and `anomaly` found nothing.
- MIG with seven slices: B1 was INCONCLUSIVE, because in seven attempts the
  reader never got the writer's slice. With one slice over the whole GPU it
  passed. `verify b1` compared the MIG devices, not the GPU UUID, which is the
  same for every slice.
- MIG across slices: with two 3g.40gb slices, `mig-cross` passed. A reader in
  one did not find what a writer held in the other, after the control in the
  reader's own slice had found it.
- The scan with a GPU pod of each tenant on its own slice reported GPW-038 and
  none of the rules for a shared GPU. MIG was disabled again after each step.

## Session 3: confidential GPU VM

| Step | What it does |
| --- | --- |
| `persistence`, `cc-state` | UVM persistence mode, and `nvidia-smi conf-compute` must report CC on. Until persistence mode runs, a background process holds `/dev/nvidia0` open, because a confidential GPU that loses its last client needs a reset |
| `node-check` | before the GPU is marked ready: the guest and the CC state as `node-check` reads them |
| `gpu-attest` | `nvattest` with the remote verifier and the same nonce as the CPU report |
| `attest-verify`, `attest-negative` | both pieces of evidence verified offline, with a GPU count in the policy, and the three bad inputs refused |
| `ready-state` | `nvidia-smi conf-compute -srs 1`, only after verification passed |

It shows that the formats NVIDIA's tools and service produce today are ones
`gpuwarden attest verify` accepts. It doesn't show that the GPU belongs to the
VM that made the CPU report (nothing in either ties them together), and no
claim in the token says CC mode is on. The CC state is what the driver reports.

The NVIDIA trust anchor is taken from NVIDIA's key set during the run, which is
trust in that TLS connection and no more. Set `NVIDIA_ROOT=<pem>` to use a
certificate you kept. See [Attestation evidence](GUIDE.md#attestation-evidence).

Result of the run on December 27, 2026, on a rented VM with 30 vCPUs of an AMD
EPYC (Turin) and one RTX PRO 6000 Blackwell Server Edition, driver 595.112.07:

- The image came with CC on, persistence mode on and the GPU not ready.
  `node-check` reported exactly that, and OK once the ready state was set.
- The CPU report and the token (claims version 4.0) carried our nonce and were
  verified offline, 4 seconds after the nonce was made.
- A different nonce, one changed character in a signature and a wrong GPU count
  were each refused with the expected reason.
- The kit first took the driver's `not-ready` for ready and skipped setting the
  state. That is fixed, and the step passed when it was repeated.

The run took under two minutes. It was one VM, one GPU and one token.

## Two nodes

`lab/gpu/two-node.sh` takes two Ubuntu 22.04 or 24.04 x86_64 VMs with one GPU
each. It has run on two A100 VMs, see the [end of this section](#what-ran-on-two-nodes).

Run it as root on the first VM. That VM needs SSH access to the second one as
root, or as a user with `sudo` without a password. `ssh -A` with your own key
works, and so does a throwaway key made on the first VM.

```
tmux
sudo env LAB_PEER=root@SECOND_VM GPUWARDEN_BIN=$PWD/gpuwarden \
  lab/gpu/two-node.sh --deadline 4h
```

It joins the VMs with WireGuard and drops everything that comes in from outside
except SSH, and the tunnel from the other VM. The rules are loaded before
address translation, so node ports are closed too. They remove themselves after
three minutes unless a new SSH connection still works, and they are not kept
across a reboot. k3s, flannel and the two `kubelet`s use the tunnel. Traffic
going out is not limited.

For each rule it applies an object that should be reported and one that should
not, scans the live cluster, and writes a line such as
`GPW-038 bad=found good=quiet` to `results/two-node/rules.txt`. `quiet` is only
written when nothing says the rule could not judge. The `tally` step puts a
line for every GPU rule in `rules-final.txt`, also for those nothing ran.

Where each GPU rule for Kubernetes stood before this script, from the one node
A100 runs. "Reported" means a live scan showed the finding there.

| Rule (GPW-) | On a real GPU node so far | What this script adds |
| --- | --- | --- |
| 008, 009, 020 | reported; no example that should stay quiet was recorded | both sides |
| 019 | never | a request without a limit, which the API server rejects |
| 035, 037 | reported with time slicing; no quiet example | both sides |
| 036 | never in a scan (only `verify b7` ran with MPS) | both sides with MPS |
| 038, 045, 047, 056 | reported; no quiet example | both sides |
| 046, 049, 050, 051, 052, 054, 057, 062, 065 | never | both sides |
| 048 | reported with two tenants, quiet with one | run again |
| 067 | reported; a NetworkPolicy blocked the fetch, no scan after it | both sides |
| 081 | six cases passed, before the last change to the rule | the six cases again |
| 082 | never | nothing: needs KubeVirt with a GPU passed through |
| 304, 305, 307, 309 | never | nothing: needs confidential computing |
| 306 | never | nothing: needs Kata, so nested virtualization |

Not counted here: GPW-100 is for Slurm and has run on an A100. GPW-053, 055,
058 to 061, 064 and 066 are about inference servers and extra networks, and
GPW-201 and 202 need InfiniBand.

| Step | What it does | Took |
| --- | --- | --- |
| `preflight` to `gpu-operator` | both VMs, the tunnel and firewall, k3s, images, the GPU Operator | 4 min |
| `cluster`, `spec-rules` | GPW-008, 009, 019, 020, 045, 047, 054, 056, 062, 065 from one scan | 1 min |
| `node-share`, `metrics` | GPW-038, 067 | 1 min |
| `agent`, `agent-match` | the agent on both nodes, one idle and one busy job on each, compared record by record, and `anomaly` | 9 min |
| `sharing` | GPW-035, 036, 037, 048: time slicing on one node, MPS on the other, then renamed GPUs | 4 min |
| `mig-state`, `mig` | GPW-049, 057 | 4 min |
| `two-schedulers` | GPW-081 | 2 min |
| `kueue` | GPW-052 | 1 min |
| `dra` | GPW-050, 051 with the DRA driver on the second node in place of the device plugin | 5 min |
| `toolkit-envvar` | GPW-046 on the ClusterPolicy. The toolkit DaemonSet is kept off the nodes, so this shows what the rule reads, not what the toolkit does | 1 min |
| `volcano`, `hami` (extras) | GPW-052 with Volcano, GPW-062 and 065 with HAMi installed | 1 and 2 min |

The whole session took 40 minutes on two A100 VMs that came with a driver. If
time runs short, leave out `hami` first, then `volcano`, `dra`, `two-schedulers`
and `toolkit-envvar`: `--skip hami,volcano,dra`. A step can be run again alone
with `--only`.

GPW-019 has no live example: the API server rejects a GPU request without a
limit, so the rule matters for files only. GPW-304 to 307 and 309 need
confidential computing or Kata, and GPW-082 needs KubeVirt with a GPU passed
through. These VMs show none of them. Nothing here shows AMD or Intel GPUs,
NVLink across nodes, or InfiniBand.

Copy the results off before you delete the VMs:
`scp -r root@FIRST_VM:gpuwarden/lab/gpu/results ./`

### What ran on two nodes

On 2026-12-24, two VMs with an A100 80 GB each: Ubuntu 24.04, driver 580.196.07,
k3s v1.35.12, GPU Operator v26.7.3, container toolkit 1.20.3.

- **Rules:** GPW-008, 009, 020, 035 to 038, 045 to 052, 054, 056, 057, 062, 065,
  067 and 081 each reported the bad example and were quiet on the good one.
  GPW-056 added a note to the good one that a version could not be read. GPW-019
  could not be shown, as above. GPW-046 was judged from the object only.
- **Agent:** four jobs, one idle and one busy on each node, 904 records, no
  mismatch. Every job had records only from its own node, the right GPU
  request, no usage outside its run, and 0% or 100% utilization as expected.
  `anomaly` reported both idle jobs (ANM-008) and the start of GPU work in one
  namespace (ANM-003). These were short test jobs, so this says nothing about the
  thresholds on real work.
- **HAMi:** the first run of that step failed. HAMi preloads a glibc library that
  the busybox image can't start with, so the pods ended at once and the scan
  leaves out pods that ended. With the CUDA image both rules passed.

Not shown: GPW-082, 304 to 307 and 309, for the reasons above.

`lab/gpu/test/two-node-kind.sh` runs the rule and agent steps without a GPU, on
a two node kind cluster with made-up GPU capacity. It tests the scripts, and
nothing about a GPU.

## Two schedulers on one GPU

`lab/gpu/two-schedulers.sh KUBECONFIG GPUWARDEN` checks GPW-081 on a k3s node
that offers one `nvidia.com/gpu`, in a few minutes. It installs no Slurm: a
stand-in `NodeSet` definition and a `slurmd` pod are what the rule reads. Its
positive control runs that pod privileged, without a request, next to a tenant
pod that holds the GPU. It removes what it made.

On 2026-12-24 all six cases passed on a k3s node with one NVIDIA A100 and GPU
Operator v26.7.3. Both pods ran on the one GPU, and the script left no taint
behind. Changes to the rule after that run are covered by unit tests only.

## CDI annotations

`lab/gpu/cdi-annotation.sh KUBECONFIG` is not one of the sessions. It takes a
one-node k3s with the GPU Operator and a free GPU, starts unprivileged pods
with a CDI annotation and no GPU request, and prints which of them see the GPU
and which GPW-009 reports. A pod that requests a GPU is its positive control.
The run is not valid when the scan fails to report the annotation pods.

On an A100 with k3s v1.35.12 and GPU Operator v26.7.3, driver and toolkit on
the host, no annotation gave a GPU. A live scan there reported the pod with the
`cdi.k8s.io/` annotation; the NRI form was not checked. The pods of the `nvidia-cdi` RuntimeClass
did not start there. The likely reason is that k3s's containerd had no handler
of that name.

## What has been tried

Sessions 1, 2 and 3 on real hardware, as above. In session 1's byte sweep none of
the 1184 changes was accepted: 626 were rejected and 558 could not be judged.
Session 1 ran before the later changes to the kit and has not been repeated.

After the second A100 run the fetch in `gpu-metrics` was changed to try a few
times, because the first request of a new pod can be refused even where the
policy allows it. That change has only run against a stand-in server.

Without a GPU or SEV-SNP, on an Ubuntu 24.04 VM under KVM:

- Real: the preflights refusing a VM that can't run a session, every pinned
  download and checksum, the Go build, k3s, T0 to T4 and T7, the container
  toolkit, installing the GPU Operator chart, and Slurm with `ConstrainDevices`
  on and off against a device file with no driver behind it.
- With stand-ins on k3s: GPW-048 with time slicing against made-up GPU capacity,
  GPW-067 and `verify b6` against a made-up exporter, and the telemetry agent
  starting from the image the kit builds.
- The real `nvattest` package installing and running up to the point where it
  needs a driver.
- With made-up parts: sessions 1 and 3 with a fake `nvidia-smi`, and
  `snpguest`, `nvattest` and `gpuwarden` replaced by a test binary that signs
  evidence with test keys. The verify code was the real one.
- Never: the kit installing a driver.

`lab/gpu/test/` holds the fake `nvidia-smi`. Point `NVIDIA_SMI` at it to walk
through steps; its results mean nothing.

## Idle GPU and Xid check

`lab/gpu/idle-xid.sh KUBECONFIG [OUTPUT_DIR]` is not part of a session. Run it
on the node of a one-node k3s that already has the GPU Operator, with
`GPUWARDEN` pointing at a binary built from this tree. It checks
[ANM-008 and ANM-009](TELEMETRY.md#idle-gpus-anm-008) with a pod that holds a
GPU and does nothing, and then a pod whose own CUDA kernel writes to an address
it does not have. It takes about 10 minutes, refuses to run when another
process or pod uses a GPU, and deletes its namespace at the end. It has run
on one A100 (k3s v1.35.12, GPU Operator v26.7.3, driver 580.196.07), and
both checks passed. A cut of that recording is a test case in
`pkg/anomaly/testdata`.

## Memory protection readings

`lab/gpu/memory-health.sh` is a short script of its own, apart from the
sessions. Run it on any node with an NVIDIA driver:

```bash
sudo GPUWARDEN=$PWD/gpuwarden lab/gpu/memory-health.sh
```

It queries ECC, error counters and row remapping, saves the output without
serial numbers or UUIDs to `memory-health-results/`, and runs `node-check` on
it. It changes nothing on the GPU. It fails when `node-check` can't judge the
output, or misses ECC off in an edited copy.

## Versions

`lab/gpu/pins.sh` holds the versions, and a checksum for each file the kit
downloads itself (Go, `snpguest`, `nvattest`, the container toolkit, k3s, Helm,
the GPU Operator chart and Slurm). Not everything is checked that way:
distribution packages come from the Ubuntu archive unpinned, a driver from
NVIDIA's repository is pinned by version and checked by apt's signatures, the
CUDA and busybox images are pinned by digest, and the images of the GPU
Operator follow the chart by tag. `summary.md` records one hash of the kit's
own files.
