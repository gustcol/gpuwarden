# Integrations

This is a plan. Apart from the agent's own `/metrics` endpoint and its DCGM
exporter input, nothing on this page is built yet. The
[roadmap](https://www.gpuwarden.com/roadmap) shows the status of each item.

## Why connect to other tools

A GPU cluster usually has monitoring already. GPUWarden should read from it and
report to it. It adds what those tools don't know: which tenant should hold
which GPU, and whether the records of different layers agree.

## What each source gives

| Source | Kubernetes | OpenShift | Slurm | What it adds | Limits |
|---|---|---|---|---|---|
| [NVIDIA DCGM exporter](https://github.com/NVIDIA/dcgm-exporter) | yes | yes | yes | GPU use and memory | Already read by the agent, tried on one host |
| [NetObserv](https://github.com/netobserv/network-observability-operator) | yes | yes | no | Bytes, addresses, pod names and DNS names per flow | Needs an exporter: Kafka, OpenTelemetry or IPFIX |
| [Cilium Hubble](https://docs.cilium.io/en/stable/observability/hubble/configuration/export/) | with Cilium | with Cilium | no | Which pods talk to each other | Flow records have no byte count |
| [Tetragon](https://github.com/cilium/tetragon) | yes | to confirm | on Linux hosts | Process starts and exits | Command lines may hold secrets, so we drop them |
| Slurm accounting (`sacct`) | no | no | yes | Who held which node, and when | Does not say which GPU index a job got |
| [Slurm metrics](https://slurm.schedmd.com/metrics.html) | no | no | 25.11 and newer | Job, user, node and partition totals | No login by default |

## Where findings should go

| Output | Good for |
|---|---|
| Prometheus metrics and alerts | On-call teams, on Kubernetes and OpenShift |
| OpenTelemetry logs | Search and security tools the operator already has |
| [OpenReports](https://github.com/openreports/reports-api) objects | Clusters that show policy results from several tools |
| SARIF | Manifests checked in a pull request |

## Order of work

1. **NetObserv input.** The data theft and tenant contact rules exist and have
   no live source of byte counts. One reader would cover Kubernetes and OpenShift.
2. **Prometheus output.** Findings are only printed today, so nobody is told.
3. **Helm chart.** Trying the agent on a cluster should take one command.
4. **Slurm sources and SARIF.** Both can be tested without a GPU.
5. **OpenTelemetry, OpenReports, Hubble and Tetragon**, when a user asks for one.

## Rules every integration follows

- Read only by default. Anything that writes is a separate option.
- A missing source is reported as "not evaluated", never as clean.
- Names and labels set by a tenant are untrusted input.
- Metrics carry rule and severity. Tenant and pod names are optional, because a
  metrics endpoint may be readable by other tenants.
- No command lines, tokens or packet contents are stored.
