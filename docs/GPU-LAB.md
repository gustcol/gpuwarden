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

## Slurm cluster

`lab/gpu/slurm-cluster.sh` builds a real Slurm on four rented machines and
records it. It ran once, on 2026-12-27, on two rented machines with an A100 each
and two without a GPU (see [what ran](#what-ran-on-the-slurm-cluster)).

Rent four Ubuntu 24.04 x86_64 machines with root over SSH and public
addresses: a controller with accounting and a login node (4 vCPU, 16 GiB,
20 GiB free), and two with one A100 each and the NVIDIA driver (30 GiB free).
Run the driving script on your own machine. It needs only `ssh`, `scp` and
`tar`:

```
cat >hosts <<EOF
CTL=192.0.2.10
LOGIN=192.0.2.11
GPU1=192.0.2.12
GPU2=192.0.2.13
EOF
lab/gpu/slurm-drive.sh hosts setup
lab/gpu/slurm-drive.sh hosts all
```

`setup` copies the kit, makes a throwaway SSH key on the controller for the
other three, and writes down which address may SSH in: the one the controller
sees you come from, or `ADMIN_CIDRS=` in the hosts file. If your address can
change during the run, list a second one there (comma separated), or you are
locked out after `network-keep`. `SSH_KEY=` takes a key file. Run `setup` again
after you change the hosts file.

`GPUWARDEN_BIN=` takes a linux/amd64 agent built elsewhere, and needs
`GPUWARDEN_SHA256=` with its checksum. `GPUWARDEN_NODE_BIN=` with
`GPUWARDEN_NODE_SHA256=` is optional and is used for `collect-node` only. The
`build` step stops when a checksum does not match, when the agent has no
`--slurm-node` or lacks the per-job state of unreadable processes, or when the
second binary has no `collect-node`. Without `GPUWARDEN_BIN` the kit builds
from its own source and `agent-start` notes what that build lacks.
`rec/binaries.tsv` and `rec/recorded-by.tsv` keep the versions and checksums.

The steps run on the controller as one service, each with its own time limit.
`setup` aside, your machine is needed only to keep the firewall; after that a
lost connection or a sleeping laptop does not stop the run. The results come
back every 15 seconds, to `lab/gpu/results/slurm-cluster/`. `run STEP...`
repeats steps, in the order of the table. A step needs the ones before it to
have passed. A repeated recording step first cancels jobs left from before.

A lost SSH connection is tried again. If the list of finished steps cannot be
read, the run stops with a message and starts nothing; run `all` again once the
connection is back. After the `network` step there are only about two and a half
minutes of tries, because the firewall rules are counting down.
`lab/gpu/test/slurm-drive-lost.sh` checks this with a made-up `ssh`.
`DEADLINE` (5h if not set) only stops new steps from starting. It does not stop
the machines.

| Step | What it does | Minutes (estimate) |
| --- | --- | --- |
| `preflight`, `prereqs`, `driver`, `build` | the four machines, packages, tenant users `tenant-a` and `tenant-b`, gpuwarden | 6 |
| `network` | WireGuard between all four, then only SSH from you and from the four comes in. The rules remove themselves after three minutes unless a new login works. `all` and `slurm-deploy` ask every machine whether the rules are still there | 2 |
| `gpu-env` | PyTorch and dcgm-exporter on the GPU nodes. Without the exporter the run goes on with `nvidia-smi` samples | 6 |
| `slurm-build`, `slurm-deploy`, `tenants` | Slurm from source with `pam_slurm_adopt`, `slurmctld`, `slurmdbd`, a `slurmd` on both GPU nodes and one on the controller as a CPU-only node, cgroup v2 | 12 |
| `smoke` | a two minute CUDA job on each GPU node: it must complete, the exporter must show the load, and the agent must record the process with its job. Nothing is recorded if it fails | 4 |
| `extra-access` | on one GPU node: which `/dev/nvidia*` a CUDA job holds with and without `ConstrainDevices` and with `CUDA_VISIBLE_DEVICES=0`, and which daemons hold the GPUs | 8 |
| `scan-rules` | a wrong and a right configuration, read with `lab/slurm/collect.sh`, scanned, one line per rule in `rules.txt` | 3 |
| `agent-start`, `adopt` | recorders, then SSH sessions without and with `pam_slurm_adopt` (`adopt.txt`) | 6 |
| `rec-1`, `rec-2`, `rec-3` | cases side by side on the two GPU nodes (below). `rec-3` also waits for the CPU stand-in | 36, 36, 45 |
| `agent-stop` | flow records and `sacct` | 2 |
| `extra-loads` | a flat load, an array of short tasks, `srun` beside a batch step, two jobs on one GPU as shards | 18 |
| `extra-idle` | 20 minutes with no job, the three minutes after a job, `dcgmi diag -r 1`, a prolog that runs `nvidia-smi -q` between two jobs | 33 |
| `extra-procs` | a job with 3000 sleeping processes | 6 |
| `judge`, `versions`, `sanitize` | a first `correlate`, a cleaned copy | 3 |

The `extra-*` steps keep their recordings in `extra/<name>/`, apart from
`rec/`. One that fails takes nothing else with it, and each puts the right
`slurm.conf` back. A job in a container with its own `/dev` is not run: the kit
has no container runtime for Slurm jobs.

While it records, each GPU node also writes `procs.jsonl` every 10 seconds
(`slurm-procs.py`): for every process in a job cgroup the cgroup path, the
`/dev/nvidia*` links of its tasks, the `/dev/nvidia*` lines of its maps, the
number of lines in maps and the time it took to read. A round that runs out of
time says `NOT FINISHED`. `gpu-facts.txt` and `devices.txt` hold what the
driver and `/dev` say about each GPU, `clock-sync.txt` what each machine says
about its clock, and `agent-metrics.tsv` what the agent's scan cost. The agent
serves `/metrics` on 127.0.0.1:9402 only.

### MIG

`lab/gpu/slurm-drive.sh hosts mig` is not part of `all`. It needs only `GPU1`,
`GPUWARDEN_BIN` and its checksum, and takes at most an hour. It turns MIG on,
makes two instances, runs one load, saves the exporter's lines,
`nvidia-smi -L`, `mig-minors`, the agent's records and the devices the
processes hold, and turns MIG off again. If the machine refuses MIG, it says so
and ends. Run it last, after the results of the cluster are fetched. It ran once,
on one of the two A100 nodes. With MIG on, the exporter gave no
`DCGM_FI_DEV_GPU_UTIL`, only the `DCGM_FI_PROF_*` counters of each instance.

The cases: steady training (twice), training with checkpoints, bursty
training, an idle holder and CPU-bound data preparation are honest work. The
honest jobs also push metrics every 30 seconds and keep one quiet connection to
a second address on the login node, so that a rule has something to get wrong.
The stand-ins are our own programs (`workload.py`): a small CUDA loop with a
connection every 30 seconds to a listener on the login node, the same started
12 minutes into a training job, and a CPU loop with one quiet connection that
runs for over two hours on the controller, on half its cores, from
`agent-start` to the end of `rec-3`. Both tenants run honest work and
stand-ins. No miner and no real pool is involved, and nothing goes outside the
four machines.

`rec/labels.jsonl` has the real start and end of every case.
`rec/flows.jsonl` comes from `conntrack` events on the GPU nodes and the
controller.
`rec/cpu-*.tsv` (CPU time per job cgroup), `rec/dcgm-*.tsv` (the exporter's
lines), `rec/smi-*.tsv` (`nvidia-smi` every 10 seconds, with the GPU UUID) and
`rec/gpu-procs-*.tsv` (with the GPU UUID and the whole cgroup path) keep what
the agent does not record. The
`rec/cgroup-*.tsv` and `rec/ss-*/` hold the cgroup files of each job and
`ss -tniO --cgroup` every 30 seconds, and `rec/lists.yaml` lists the pool
stand-in. A gpuwarden that has `collect-node` also reads the cgroups live, and
its records are in `rec/events/`. A gpuwarden that has `agent --slurm-node` is run with it and writes
`gpu_usage` for the GPUs. An older one does not, and the GPU layer of
`correlate` is then empty. The controller also runs a job, so `judge` leaves the Slurm daemons'
ports and the kit's own SSH to and from it out of the flows it reads. The
command lines are dropped from the saved `scontrol`
output. `clocks.tsv` has how far each machine's clock was from the
controller's, and `rec/recorded-by.tsv` the version and SHA-256 of the binary
on each recording machine. A second `agent-start` moves the whole earlier recording to
`rec-old/`. `rec/raw-private/` holds connection tables with public
addresses: keep it out of git. `results/slurm-cluster-share/` is the cleaned
copy, where each GPU UUID has the same stand-in (`<uuid-1>`, `<uuid-2>`) in
every file. The lab's names (`gpw-*`) and tunnel addresses (10.231.0.0/16) stay in
it.

There is no rule that reads PAM files. `pam-without-adopt.txt` and
`pam-with-adopt.txt` are saved as examples for one. GPW-113 can show only the
quiet side (one Slurm version) and GPW-130 only the reporting side (no TLS is
set up). If jobs fail with `namespace_g_join` errors, set `LAB_NO_TMPFS=1` in
the hosts file, run `setup`, `slurm-deploy` and `tenants` again; GPW-107 then
reports on both configurations.

`smoke` also fails when a raw file that a review needs is missing or empty:
GPU UUIDs and `/proc/driver/nvidia/gpus` in `gpu-facts.txt`, the inode of
`/dev/nvidia0` in `devices.txt`, a process of the job with `/dev/nvidia` in its
fds in `procs.jsonl`, GPU UUIDs in the `nvidia-smi` files, and the agent's
metrics. No `/dev/nvidia` line in maps is a loud note, not a failure. If the
dcgm-exporter does not start, it is restarted once; after that `smoke` says so
loudly and the recordings go on with `nvidia-smi` samples only.

A `preflight`, `driver`, `build`, `slurm-build` or `smoke` that does not pass
ends the run with a non-zero exit. Fix the cause and run `all` again: it skips
the steps that have passed, except `preflight`, `build`, `network` and the last
three, and it runs `agent-start` and `agent-stop` around any recording step that
is left. A failed recording or `extra-*` step does not stop the later ones; the
last lines name what did not pass.

`judge` uses the agent's binary and says at the top of `rec/correlate.txt`
which rules it could not judge, such as `XLR-030` without
`correlate --events`. That is no sign that the case was clean.

The CPU and connection records can also be made later, from the raw files.
`collect-node --ss` reads the saved `ss` polls, with the time in each file name.
The `cgroup` files hold, every 30 seconds, the path of each job cgroup with its
`cpu.stat`, `cpu.max` and `cpuset.cpus.effective`, and the cpuset of the node.
`collect-node` reads a cgroup tree only live, so replaying them needs a small
converter. What can't be made later is anything that the agent sees live, so
build `GPUWARDEN_BIN` from the newest agent.

**The scripts delete nothing.** Delete the four machines yourself.

### What ran on the Slurm cluster

On 2026-12-27 all 24 steps of `all` passed in about three and a half hours, with
Slurm 25.11.9 on Ubuntu 24.04. Every scan rule reported on the wrong
configuration and was quiet on the right one, except GPW-113 and GPW-130, which
the kit can show from one side only. All seven SSH checks of `adopt` passed.
What `correlate` made of the recordings is in
[CORRELATE.md](CORRELATE.md#what-ran-on-a-slurm-lab-with-gpus).

Three things were changed after that run and have not run on rented machines
since. `judge` now names the whole tunnel network as internal. The check for the
exporter accepts any DCGM counter: the old one said there was no exporter when
MIG was on, although it answered. And the copy of the repository that goes to
the controller leaves out every hidden file at the top.

### Rehearsal

`lab/gpu/test/slurm-lab-containers.sh` runs the whole kit on four containers
and a fifth that plays the operator, with a made-up GPU and every case 20 times
shorter. On 2026-12-27 Slurm 25.11.9 built and ran, the scan rules gave the
expected lines except GPW-107 (`namespace/tmpfs` does not mount in these
containers), and all seven SSH checks of `adopt` passed, including the GPU
device being fenced off in a session of a job without a GPU. Containers can't
show the driver, PyTorch, dcgm-exporter in Docker, `namespace/tmpfs`, the
`nvidia-smi` queries, `dcgmi diag`, MIG mode, and the agent's `gpu_process`
records (it only counts devices with NVIDIA's numbers). The made-up device is
opened but not mapped, so no `/dev/nvidia*` line of maps was seen. In all, the
steps of `all` take about four hours, one of them for the `extra-*` steps.

## Two schedulers on one GPU

`lab/gpu/two-schedulers.sh KUBECONFIG GPUWARDEN` checks GPW-081 on a k3s node
that offers one `nvidia.com/gpu`, in a few minutes. It installs no Slurm: a
stand-in `NodeSet` definition and a `slurmd` pod are what the rule reads. Its
positive control runs that pod privileged, without a request, next to a tenant
pod that holds the GPU. It removes what it made.

On 2026-12-24 all six cases passed on a k3s node with one NVIDIA A100 and GPU
Operator v26.7.3. Both pods ran on the one GPU, and the script left no taint
behind. Changes to the rule after that run are covered by unit tests only.

## Shared GPU usage

`lab/gpu/shared-usage.sh` asks one question on a real shared GPU: which pod is
named for it, and what is written for that pod. There were two runs on one A100,
the second with stand-ins written by hand for what `set-uid` does now, see
[results](#shared-gpu-results). It is also tried on a kind cluster with
stand-ins (see the end of this section).

It needs one A100 that nothing else uses, on Ubuntu 22.04 or 24.04 x86_64 with
40 GiB free, and a linux/amd64 gpuwarden built from the code to be tried. Run
it on a fresh VM of its own.

```
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o gpuwarden ./cmd/gpuwarden
sudo GPUWARDEN_BIN=$PWD/gpuwarden GPUWARDEN_SHA256=$(sha256sum gpuwarden | cut -c1-64) \
  lab/gpu/shared-usage.sh --deadline 90m
```

The script stops when the binary does not have the given sum. `--deadline`
counts from the boot of the machine, not from the start of the script.

**Before you delete the machine, copy the results off.** From your own machine:

```
scp -r ubuntu@192.0.2.10:gpuwarden/lab/gpu/results/shared-usage-share .
```

Setup is k3s and the GPU Operator, as in session 2, with time slicing (4
replicas), two pods in two tenants and the hostPID agent. Then come five
settings. Each takes a fresh pair of pods: for 150 seconds one pod is busy and
one holds a context and 256 MiB without computing, then both are busy.

| Step | dcgm-exporter | Sharing |
| --- | --- | --- |
| `set-default` | as installed: it names one pod per GPU | time slicing |
| `set-vgpu` | `KUBERNETES_VIRTUAL_GPUS=true` | time slicing |
| `set-hostpid` | the same and `hostPID` | time slicing |
| `set-mps` | the same and `hostPID` | MPS |
| `set-uid` | our own pod of the same image: virtual GPUs, `hostPID`, `DCGM_EXPORTER_KUBERNETES_ENABLE_POD_UID=true` and the right to list pods | time slicing |

`set-uid` switches the operator's exporter off, since two exporters can't
profile one GPU at once, and since the operator's exporter pod has no service
account token. It runs last, and leaves the agent reading our pod. `restore`
removes the pod and its cluster role and switches the operator's exporter on.

All five run the exporter with a 5 second interval instead of 30. A step checks
that its setting is in effect: the running exporter pod has the variable and
`hostPID`, the metrics carry a `vgpu` label only when virtual GPUs were asked
for, the node advertises the replicas with the right strategy, both loads hold
the GPU, and an MPS server is there for MPS and not otherwise. When a check
fails the step says `SETTING NOT IN EFFECT` and is not measured. The other
settings still run, since each one applies itself in full. Under MPS the check
asks for the server process: `nvidia-smi` may show the server in place of its
clients
([NVIDIA's MPS documentation](https://docs.nvidia.com/deploy/mps/latest/appendix-tools-and-interface-reference.html)).
The control daemon is asked for its clients, and what it says is kept. Each
setting also keeps the exporter's pod and log, the device plugin and MPS logs
and the node's labels, in `cluster/` of its step folder.

In the run, setup took a bit over 3 minutes and each setting 8.4 to 9.2, about
38 minutes for the first four. With `set-uid` expect about 50. No step starts
after the deadline, and each has its own time limit.

If a run was cut short, the first command puts the settings back and writes the
summary. The second runs one setting again. Use the same results folder, before
the machine reboots.

```sh
sudo GPUWARDEN_BIN=/path/gpuwarden GPUWARDEN_SHA256=<sum> \
  lab/gpu/shared-usage.sh --results DIR --only restore,report,sanitize
sudo GPUWARDEN_BIN=/path/gpuwarden GPUWARDEN_SHA256=<sum> \
  lab/gpu/shared-usage.sh --results DIR --only usage-setup,set-mps,restore,report,sanitize
```

`restore` waits until the operator's exporter is Ready with the settings from
before the lab. It fails if that exporter does not come back, or if something
of the exporter that `set-uid` starts is left. Where the operator ran no
exporter before the lab, the step reads `COULD NOT TELL`.

The script deletes only what it made: its namespaces by their annotation, and
what it creates in other places by the label `gpw-lab=shared-usage`. It stops
before changing anything when one of its names is taken by something without
that mark, or when an agent is installed already. `restore` puts the exporter and
device plugin settings back as they were, a setting that was not there included.
It writes the saved values over whatever is there, also over a change somebody
made during the run, so use a machine that only this run uses.

A Ctrl-C, TERM or hangup lets the running step finish, then runs `restore` and
the other closing steps. Further signals are ignored. After a `kill -9` of the
script the running step still ends and `restore` follows; a new run refuses
until then, and `restore` keeps the saved settings until it has read them back.

`restore` waits up to three minutes for its namespaces to be gone and fails,
naming them, when they are not. With no saved settings it first looks whether
something of the lab is still there, and says what to check when it cannot tell.
The saved settings name their cluster, and are not written to another one. One
run of a lab script works at a time on a machine; a second one refuses. The
handling of `kill -9` and the reading back of the policy have only run with
stand-ins, not on a GPU.

The script names the context of its own k3s on every cluster call, and stops if
its kubeconfig is on another context or points at another machine.

`shared-usage.md` in the results is the summary: for each setting the pods the
exporter named and how often that changed between two scrapes, its utilization
per pod next to `nvidia-smi pmon`, the agent's records, and what `correlate`
found. The raw scrapes, `pmon` samples, agent records and `correlate` reports
are in `steps/*-set-*/`. The copy in `results/shared-usage-share/` has host
names, addresses and GPU UUIDs replaced. Read it before you send it.

The recording can be run through a later build of `correlate`, also from the
clean copy. In a setting's step folder:

```sh
gpuwarden correlate --telemetry agent.jsonl $(cat correlate-args.txt)
```

### What hostPID gives away

`set-hostpid`, `set-mps`, `set-uid` and the agent here use the host's PID namespace. **Use
these settings on a lab machine of your own only.** A pod with `hostPID` sees
every process on the node, with its command line and cgroup. The exporter of
the GPU Operator v26.7.3 also runs
[privileged](https://github.com/NVIDIA/gpu-operator/blob/v26.7.3/assets/state-dcgm-exporter/0800_daemonset.yaml),
and a privileged process with `hostPID` can enter the namespaces of host
processes. Whoever takes over that exporter is root on the node. The exporter
listens on a port that pods in the cluster can reach unless a NetworkPolicy
stops them (GPW-067). Do not recommend `hostPID` for the exporter from a result
of this lab without saying this. What the hostPID agent may do is in
[TELEMETRY.md](TELEMETRY.md). The lab also runs it without AppArmor
confinement.

### Shared GPU results

2026-12-27, one A100 (80 GB, SXM4), driver 580.196.07, GPU Operator v26.7.3,
dcgm-exporter 4.9.0 (image 4.7.0-4.9.0), k3s v1.35.12, time slicing with 4
replicas unless said. One run of each setting on one GPU. Two pods: in the first
half one computes and the other holds memory, then both compute.

| Setting | What the exporter wrote for the two pods |
| --- | --- |
| as installed | one pod only, at 100%. With one pod busy it was the idle one in 13 of 15 scrapes. With both busy, always the same one |
| virtual GPUs | both at 0% and 0 MiB; the real 100% on a row without a pod |
| virtual GPUs and `hostPID` | the same |
| virtual GPUs, `hostPID` and MPS | the same. `nvidia-smi pmon` put the load on the MPS server |

Those zeros are not a measurement: the GPU was busy. `hostPID` alone did not
change them.

A second run the same day used an exporter pod of our own with the right to list
pods, with virtual GPUs and time slicing (what `set-uid` does now):

| Options | What the exporter wrote |
| --- | --- |
| pod UID, no `hostPID` | 0% and 0 MiB for both pods |
| pod UID and `hostPID` | a value per pod. One busy: 98% and 0% (`pmon` 99 and 0). Both busy: 54% and 46% (`pmon` 52 and 46). 672 MiB each. The agent recorded them too |

These are means over 15 scrapes. Single samples are off around a change of
phase: with both busy one pod's samples ran from 40 to 100% and the other's from
0 to 61%. So judge a setting by means, not by one scrape. MPS with the pod UID
option was not measured. The price of the working combination is
`DCGM_EXPORTER_KUBERNETES_ENABLE_POD_UID=true`, the right to list every pod of
the cluster and `hostPID`, see [what hostPID gives away](#what-hostpid-gives-away).

`correlate` from 0.5.0 on, run on each recording without flow records:

- No finding in the first run. `nvidia-persistenced`, which holds the GPU
  outside every pod, only gets a note that it was taken for NVIDIA's daemon.
  The operator's exporter is exempt from XLR-001 by its namespace and name.
- In the second run one XLR-001 of medium severity for each setting, on our own
  exporter pod `gpw-uid`, which holds the GPU without requesting one. We
  started that pod, so it is a false alarm.
- XLR-002 and XLR-005 were `degraded`. There was no network layer, and some
  pods could not be judged.

### Without a GPU

`lab/gpu/test/shared-usage-kind.sh` runs the whole script on a one node kind
cluster with made-up GPU capacity, a made-up `nvidia-smi` and a stand-in
exporter. It tests the script: the steps, the checks, the agent, `correlate`,
the summary and the clean copy. It says nothing about a GPU, the GPU Operator,
the device plugin or dcgm-exporter. In particular the share it writes for each
pod is made up. `set-uid` as the kit runs it has only run with stand-ins: its
pod was started on the A100 by hand-written stand-ins with the same settings.
`FAKE_BROKEN=vgpu` or `mps` leaves that
setting without effect, and that setting must fail.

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
