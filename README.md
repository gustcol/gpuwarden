<p align="center">
  <a href="https://www.gpuwarden.com"><img src="docs/assets/gpuwarden.png" alt="GPUWarden scanning an unsafe example cluster and listing critical isolation findings" width="860"></a>
</p>

<p align="center">
  <a href="https://github.com/gustcol/gpuwarden/actions/workflows/ci.yml"><img src="https://github.com/gustcol/gpuwarden/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="https://github.com/gustcol/gpuwarden/releases/latest"><img src="https://img.shields.io/github/v/release/gustcol/gpuwarden?color=14191a" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-14191a" alt="Apache 2.0 license"></a>
  <img src="https://img.shields.io/badge/rules-142-d42a20" alt="142 rules">
  <img src="https://img.shields.io/badge/Kubernetes%20%7C%20OpenShift%20%7C%20Slurm-14191a" alt="Kubernetes, OpenShift and Slurm">
</p>

<p align="center">
  <a href="https://www.gpuwarden.com">Website</a> ·
  <a href="https://www.gpuwarden.com/roadmap">Roadmap</a> ·
  <a href="docs/GUIDE.md">Guide</a> ·
  <a href="https://github.com/gustcol/gpuwarden/releases">Release notes</a> ·
  <a href="CONTRIBUTING.md">Contribute</a>
</p>

GPUWarden is an open source security scanner for multi-tenant GPU clusters on
Kubernetes, OpenShift and Slurm. It checks whether the tenants of a shared
cluster are really kept apart. It finds risky settings, then tries to cross the
boundary itself in a lab, so you don't have to take the configuration's word
for it.

It is for people who run GPU clouds, research clusters and internal AI platforms.

## Try it in a minute

You need Go 1.24.7 or newer and `make`. You don't need a cluster or a GPU.

```bash
git clone https://github.com/gustcol/gpuwarden
cd gpuwarden
make build
bin/gpuwarden scan --dir test/fixtures/bad --html report.html
```

You can also download a binary for Linux or macOS from the
[latest release](https://github.com/gustcol/gpuwarden/releases/latest) and
[check its signature](docs/RELEASING.md#verify-a-download).

Open `report.html` to read the findings. To check your own cluster, read only:

```bash
bin/gpuwarden scan --live --context my-cluster
```

If one team has several namespaces, as with Capsule, say so with
`--tenant-label` or `--tenant-map`, so the scan does not report a team for
sharing with itself. See
[Tenants with several namespaces](docs/GUIDE.md#tenants-with-several-namespaces).

### Or run the container image

With Docker or Podman you don't need Go. Run this in a folder of manifests:

```bash
podman run --rm --network none --read-only --cap-drop all \
  -v "$PWD:/w:ro" ghcr.io/gustcol/gpuwarden:v0.7.0 scan --dir /w
```

[What works in the image and what doesn't](docs/GUIDE.md#run-the-container-image).

## What it does

The website explains [every feature](https://www.gpuwarden.com/features), with what
each one can't see. In short:

| Command | What you get |
|---|---|
| `scan` | Checks Kubernetes, OpenShift, Slurm, InfiniBand, NVLink partition, NFS export, Lustre, BlueField and KVM host settings against 142 rules. Read only. Writes text, JSON or a single HTML page. |
| `verify` | Acts as one tenant and tries to reach another through GPU memory, shared memory, scratch files, the network, a GPU it never asked for or the GPU metrics exporter. `verify b7`, run by name, tries it on a shared GPU, and `verify b8` tries to read the metadata service of the machine below a pod. Lab only. |
| `collect-ufm` | Saves InfiniBand partitions, ports, switches and subnet manager settings from NVIDIA UFM with GET requests, for `scan`. |
| `agent` | Records which pod uses each GPU on a node. Read only. |
| `anomaly` | Looks through those records for GPU use that nobody requested, GPUs held and left idle, and GPU driver faults. |
| `correlate` | Joins scheduler, GPU, network and host records to look for hidden mining, data theft, stolen accounts and silenced monitoring. Experimental. |
| `events` | Reads Slurm accounting, Kubernetes audit logs, SSH logins, process starts and RDMA records you already keep, for `correlate`. |
| `collect` | Runs the converters of `events` and `flows` and a read of pods and Jobs from one file, and records what is complete, for `correlate --collection`. It writes nothing to the cluster. |
| `flows` | Turns a saved network flow export into records for `correlate`. |
| `send` | Delivers findings to an OpenTelemetry collector, Prometheus Alertmanager or a webhook. Nothing is sent until you name a target. |
| `node-check` | Checks the isolation settings of one GPU node, its GPU memory protection and its vGPU Manager version, for the health check of Slurm, Node Health Check or Node Problem Detector. Read only. |
| `controls` | Shows which published controls a saved scan or probe result is evidence toward, and what was not judged. |
| `attest` | Checks an AMD SEV-SNP report and an NVIDIA attestation token offline against your own nonce, and says what they do not show. |

## Works with

| Tool | How |
|---|---|
| GitHub code scanning | An [example workflow](docs/examples/gpuwarden-code-scanning.yml) shows findings on the lines of your manifests in a pull request |
| DefectDojo | `scan --defectdojo` writes an import file, and a reimport updates findings instead of adding copies |
| OpenReports and PolicyReport | `scan --openreports` or `--policyreport` writes Kubernetes report objects that you apply yourself |
| OCSF | `scan`, `anomaly` and `correlate --ocsf` write OCSF 1.3.0 events as JSON lines, for data lakes and SIEMs. Checked with the official OCSF server and read with Tenzir 7.0.0. No SIEM or data lake has ingested them yet |
| OpenTelemetry and Alertmanager | `gpuwarden send` [delivers findings](docs/INTEGRATIONS.md#sending-findings). Tried with OpenTelemetry Collector 0.167.0 and Alertmanager 0.35.1, with no log backend, mail or chat behind them |
| Prometheus | `scan --metrics` and a small exporter, with example alerts and a [Grafana dashboard](docs/INTEGRATIONS.md#grafana-dashboard) |
| NVIDIA AI Cluster Runtime | GPUWarden as a validator, run in AICR v1.5.0 on kind without GPUs |
| NetObserv | `gpuwarden flows` converts its Kafka or Loki export for `correlate`. Tried on a lab cluster |
| Cilium Hubble | `gpuwarden flows` reads its flow export for `correlate`: tenant contact, no byte counts. Tried on kind |
| Cilium Tetragon | `gpuwarden events` reads its saved process events, without command lines. Tried on kind |
| NVIDIA AI Cloud Validation Suite | GPUWarden as a step in the suite |
| Kubernetes admission, Kyverno, Compliance Operator | [Five single-object checks](docs/GUIDE.md#admission-and-compliance-policies) as policies. The first two tried on kind, the third on a single-node OKD 4.20 cluster |
| Meta GCM | `node-check` as a [GCM health check](docs/INTEGRATIONS.md#inside-meta-gcm), tried in a container with made-up node data |
| Your own Go program | The [`pkg/scan`](docs/EMBEDDING.md) package |

The [integrations page](docs/INTEGRATIONS.md) says how to set each one up and
how far it has been tested. None of these projects has reviewed or endorsed
GPUWarden.

## Things it catches

- GPUs time-sliced between tenants, with no memory isolation between them
- Pods that mount `/dev/nvidia*` or the host's shared memory directly
- Namespaces that any other tenant can reach over the network
- Tenants on the same secondary network, or a pod that joins another tenant's
- Admission webhooks that fail open or can be skipped with a label
- Slurm jobs that can see GPUs they were not given, on hosts or run by an
  operator in Kubernetes
- NFS exports that are open to everyone or let a client act as root
- Lustre settings that let a client act as root or as another tenant
- NVLink partitions of a rack-scale system that two tenants share
- BlueField cards that trust the host they sit in
- KVM and Proxmox VMs of two tenants that share an IOMMU group or a writable
  disk, and an open QEMU monitor
- GPU software versions with known security flaws
- Jobs that look like they are mining on a GPU they were given (`correlate`)

Run `bin/gpuwarden rules` for the full list, or
[search the rules on the website](https://www.gpuwarden.com/#catalogue).

## New in 0.7.0

The [changelog](CHANGELOG.md) has the rest. On a host that runs virtual
machines, `node-check` looks at more than before and can report new warnings.
The changelog lists them under "Before you upgrade".

| What | What it does | What it can't see |
|---|---|---|
| [Virtual machine hosts](docs/GUIDE.md#kvm-hosts) | `node-check` looks at the walls between virtual machines: PCIe access control above GPUs, CPU flaws open to guests, merged memory pages, unsafe VFIO settings, who can open libvirt | Which tenant owns a machine. No host that passes a GPU to one was tried |
| [Saved libvirt and Proxmox settings](docs/GUIDE.md#kvm-and-proxmox-hosts) | `scan` reports two tenants that share an IOMMU group or a writable disk, unconfined QEMU and an open QEMU monitor | Anything the saved files leave out. Tried on made-up files only |
| [NVIDIA vGPU Manager](docs/GUIDE.md#vgpu-manager) | Compares its version with NVIDIA's own security bulletins | A real vGPU host was not tried |
| [Cloud metadata probe](docs/VERIFY.md#b8-cloud-metadata) | `verify b8` tries to read the metadata service as a tenant, and never shows what it got | Runs only when you name it. Tried against a fake service, not on any cloud |
| [Follow records as they arrive](docs/CORRELATE.md) | `correlate --follow` reports GPU use without an allocation within minutes | Kubernetes only, and only that rule. Not tried on a real cluster |

## A test that can fail

Before `verify` reports a pass, the same probe has to catch a leak made on
purpose. If it misses that leak, the result is **inconclusive**, never a pass.
The scanner works the same way: a check it could not run is listed as skipped,
and the exit code says the scan is incomplete.

## What has been tested so far

This is early software. The latest release is version 0.7.0.
The [changelog](CHANGELOG.md) says what changed in each version.

| Part | Tested on | Still open |
|---|---|---|
| Kubernetes and OpenShift rules | Every rule on examples, most of them live on k3s and OKD 4.20 lab clusters, 22 GPU rules on a two node k3s cluster with an A100 each, with a bad and a good example | GPUs passed to virtual machines, confidential GPUs, Kata, AMD and Intel GPUs |
| Scans of large clusters | A live cluster with 25,000 made-up pods within the chart's 1 GiB, and saved files with 40,000 | Real pods, which are often larger. 30,000 live pods did not finish with 1 GiB |
| Slurm rules and `correlate` on Slurm | Slurm 25.11.9 and 24.11.5 in a lab without GPUs, and saved output. Slurm 25.11.9 on two nodes with an A100 each: 14 rules reported a wrong configuration and were quiet on the right one, and `correlate` judged a two hour recording of 12 jobs ([results](docs/CORRELATE.md#what-ran-on-a-slurm-lab-with-gpus)) | A production cluster, GPU nodes at scale, the load of MIG instances, the released form of `agent --slurm-node` (the load was recorded with an earlier build), a real miner |
| GPU memory probe | NVIDIA RTX A6000 in Docker, A100 80 GB on a one node k3s with and without MIG | Several GPUs or nodes |
| Shared GPU probe (B7) | k3s with one A100, time slicing and MPS | Other GPUs, several nodes |
| Shared memory, scratch and network probes | k3s and OKD 4.20 | Managed GPU clouds |
| Cloud metadata probe (B8) | A `kind` cluster with Calico where a fake service answered at `169.254.169.254`: readable, refusing without a login, and blocked by a network policy. With the default plugin of `kind` the policy started too late on a new pod | No cloud or OpenStack metadata service, no OpenShift, no IPv6 |
| Unrequested GPU probe | k3s with one A100: a `nvidia` RuntimeClass pod got the GPU with the default runtime setting, none with it off | Other platforms |
| `agent` | One GPU host, and as a DaemonSet on two k3s nodes with an A100 each, where its records matched the four jobs that ran | Long runs, real work |
| Idle GPUs and driver faults in `anomaly` | A pod left idle and a fault caused on purpose, on k3s with one A100 | GPUs split with MIG, long recordings |
| Slurm on Kubernetes | Slinky 1.3.1 in a `kind` cluster without GPUs, and with one worker on an A100, where the key and port rules told an open setup from a closed one. Soperator from its source only | A real cluster with GPU workers |
| `correlate` | Synthetic records, `sacct`, `scontrol` and metrics output of Slurm labs, network records of a small lab cluster, and GPU process and load records of one Slurm cluster with two A100 nodes, from an earlier build of `agent --slurm-node` | The load of MIG instances, a production cluster, a cluster of real size |
| Apptainer, Enroot and Pyxis settings | All five rules on a one node Slurm 25.11.2 lab with Apptainer 1.6.1, Enroot 4.2.1 and Pyxis 0.24.0, no GPU. Apptainer in a lab VM showed that the default lets the kernel mount a user's encrypted image | A production cluster, GPU nodes, SingularityCE |
| InfiniBand rules | Saved files, and OpenSM on the ibsim simulator | A real fabric |
| NVLink partition rules | Simulated switch output only | A real rack-scale system |
| NFS export rules | Saved files, and `exportfs -v` of a Linux NFS server in a test VM | A production server, older nfs-utils releases, other NFS servers |
| Lustre rules | Saved files, and a Lustre 2.17.0 server with a separate client in test VMs | A production cluster, older releases, several metadata servers, a real file system on AWS |
| BlueField rules | Saved files written by hand from the tool sources and docs | Any real card |
| KVM host rules (libvirt and Proxmox VE) | Made-up files written from the libvirt, QEMU and Proxmox VE documentation | Files saved from a real libvirt or Proxmox VE host |
| `collect-ufm` | A local test server with synthetic answers | A real UFM |
| `node-check` | One GPU host read only, a confidential VM with one GPU, GPU memory health on an A100 and an RTX A6000, Slurm hooks and NHC in the lab, Node Problem Detector on a kind node, and the KVM checks in a VM with an emulated IOMMU and read only on a server that runs VMs | A real cron or systemd setup, Node Problem Detector on a GPU node, a host that passes a GPU to a VM |
| vGPU Manager versions, in `scan` and `node-check` | Made-up `/sys` trees and manifests. Never run on a real vGPU host | A real vGPU host |
| `attest` | AMD SEV-SNP reports from two rented confidential VMs, and a real NVIDIA token from one RTX PRO 6000 in confidential mode | Other GPU models, several GPUs, Intel TDX |

Nothing has been validated in production yet. InfiniBand settings are read
from saved OpenSM files or through NVIDIA UFM, and neither has been tried on a
real fabric. The Kubernetes network rules compare partition keys as the network
objects declare them, not as the subnet manager enforces them. If you run a GPU cluster and can try GPUWarden on it,
[open an issue](https://github.com/gustcol/gpuwarden/issues). Reports from real
clusters are the most useful thing you can send. Please remove host and tenant
names first.

## Documentation

- [Guide](docs/GUIDE.md): options, access rights, rule details, exit codes
- [Isolation probes](docs/VERIFY.md) and the [lab walkthrough](docs/LAB.md)
- [Node agent and telemetry](docs/TELEMETRY.md)
- [Cross-layer rules](docs/CORRELATE.md), with their evaluation and limits
- [Controls](docs/CONTROLS.md): which results are evidence toward NIST, AI Conformance, NIS2, BSI C5, SecNumCloud and DORA items
- [Integrations](docs/INTEGRATIONS.md) with other tools, and what is planned
- [Use it from your own program](docs/EMBEDDING.md)
- [Attestation evidence](docs/GUIDE.md#attestation-evidence)
- [Helm chart](docs/INTEGRATIONS.md#helm-chart) for the scheduled scan and the node agent, installed on OKD 4.20 and, in a lab, on plain Kubernetes
- [JSON report format](docs/report-schema.md)

## Use it safely

`scan` never changes the cluster. `verify` creates pods, and its broken setups
are privileged on purpose. Run it only on a cluster you operate or have written
permission to test.

Found a vulnerability in GPUWarden? See [SECURITY.md](SECURITY.md).

## License

[Apache 2.0](LICENSE). Copyright 2026 Brainiacs B.V.
