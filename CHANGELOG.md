# Changelog

## 0.1.0 (not released yet)

The first release. This is early software: nothing has been validated in
production.

### What is in it

- `gpuwarden scan`: 71 rules for Kubernetes, OpenShift and Slurm. It reads a
  live cluster or saved files, changes nothing, and writes text, JSON or a
  single HTML page. A check it could not run is listed as skipped.
- `gpuwarden verify`: probes that act as one tenant and try to reach another
  through GPU memory, shared memory, scratch files, the network or a GPU it
  never asked for. For lab clusters only: it creates pods, some privileged.
- `gpuwarden agent` and `gpuwarden anomaly`: record which pod uses each GPU on
  a node, then look for GPU use that nobody requested.
- `gpuwarden correlate`: joins scheduler, GPU, network and host records.
  Experimental.
- Downloads for linux and darwin (amd64 and arm64), with signed checksums and
  an SBOM, a multi-arch container image, and a krew manifest so it can run as
  `kubectl gpuwarden`.
- The license and the third-party notices are in every archive and in the image.

### What has been tested

| Part | Tested on | Still open |
|---|---|---|
| Kubernetes and OpenShift rules | Every rule on examples, most of them live on k3s and OKD 4.20 lab clusters | GPU rules on a cluster with GPUs |
| Slurm rules | Saved command output | A live Slurm cluster |
| GPU memory probe | NVIDIA RTX A6000, in Docker | Inside a cluster |
| Shared memory, scratch and network probes | k3s and OKD 4.20 | Managed GPU clouds |
| Unrequested GPU probe | k3s without a GPU, so inconclusive | A cluster with GPUs |
| `agent` | One GPU host | Several GPU nodes, running as a DaemonSet next to a device plugin |
| `correlate` | Synthetic records only | Real records |

### Known limits

- The scanner has not yet read a real GPU node, device plugin or GPU Operator
  ClusterPolicy. Some field names and labels come from vendor documentation.
- InfiniBand partition keys are not checked.
- `correlate` misses the slow leak and the paused variant in its own synthetic
  evaluation, and reports a planned agent outage as an attack. See
  [docs/CORRELATE.md](docs/CORRELATE.md).
- MIG has not been tested with the agent or the GPU memory probe.
- The lab tests above were run before this release. They were not repeated
  with the published downloads, and installing through krew has not been tried
  against a published release.
- GPUWarden is not in the krew plugin index yet.
