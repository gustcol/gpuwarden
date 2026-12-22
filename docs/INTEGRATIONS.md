# Integrations

This is mostly a plan. The agent's own `/metrics` endpoint, its DCGM exporter
input and the [Prometheus output](#prometheus-output) are built. The rest is not.
The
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
2. **Prometheus output.** Built, see below. Not yet run on a cluster.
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

## Prometheus output

`scan`, `anomaly` and `correlate` take `--metrics <file>` and write the result
of the run in the Prometheus text format. Nothing here has run against a live
cluster, a Prometheus Operator, OpenShift or a node exporter. The format and the
alert rules were checked with `promtool`, and the exporter with plain HTTP
requests. The scanner image and the manifests have not been built or applied.

| Metric | Labels | Meaning |
|---|---|---|
| `gpuwarden_findings` | `command`, `rule`, `severity` | Findings of the last run. 0 for a rule that ran over all its input and found nothing |
| `gpuwarden_namespace_findings` | the same and `tenant_namespace` | Only with `--metrics-namespaces`, only counts above 0 |
| `gpuwarden_rule_not_evaluated` | `command`, `rule` | The rule did not run for lack of input |
| `gpuwarden_rule_partial` | `command`, `rule` | The rule ran but did not judge everything |
| `gpuwarden_rule_not_applicable` | `command`, `rule` | The rule is for another platform |
| `gpuwarden_run_complete` | `command` | 1 when all input was read and every applicable rule ran |
| `gpuwarden_last_run_timestamp_seconds` | `command` | When the last run wrote the file |

How it avoids looking clean:

- A run that fails still writes the file, with `gpuwarden_run_complete 0` and no
  finding counts. An incomplete run writes 0 there too, also with
  `--allow-skipped`.
- A rule that did not run, or ran over part of its input, never reports 0.
- If the file cannot be written, the exit code is 2 (or stays 1 or 3).
- A run that is killed writes nothing. The old file stays and the stale alert
  catches it.
- The file is replaced in one step, so a scrape never reads half of it.

### What the metrics give away

Whoever can read them learns which rules fail on your cluster, and how often.
That is a list of weak spots. Keep the endpoint to your monitoring. Pod names,
users, addresses and evidence are never written. `--metrics-namespaces` adds the
names of the affected tenant namespaces, so a tenant who can read the metrics or
the alerts sees who else is on the cluster and what is wrong there. Leave it off
unless every reader may know that. For `correlate` only Kubernetes namespaces are
used, never a Slurm account or user.

One metric has at most 2000 series, the other per-rule metrics too. Counts past
that are added up under `rule="_other"` or `tenant_namespace="_other"`.

### How a scheduled scan reaches Prometheus

A CronJob pod is gone before Prometheus scrapes it. The example in
[`deploy/prometheus/`](../deploy/prometheus) splits the work:

- A CronJob runs `gpuwarden scan --live` with the read-only scanner account and
  writes the file to a small volume.
- A Deployment runs `gpuwarden exporter`, which serves that file on `/metrics`.
  It has no service account token and mounts the volume read only, so the part
  that listens on the network can't read the cluster.

We did not use the Pushgateway: the
[Prometheus docs](https://prometheus.io/docs/practices/pushing/) say it never
forgets pushed series, and a last clean result would stay after the scan
stopped. It would also be one more service that accepts writes. The node
exporter textfile collector fits a host where you run the node exporter
yourself, for example a Slurm controller:

```
gpuwarden scan --slurm --metrics /var/lib/node_exporter/textfile_collector/gpuwarden_scan.prom
```

The folder is the one given to `--collector.textfile.directory`. Use one file
per command. Two files with the same command would report the same series twice.
The collector reads `*.prom` only, so the temporary file is ignored.

Setup on a cluster:

1. Build both images (see `deploy/prometheus/Dockerfile.scanner`), push them and
   put their digests in `02-cronjob.yaml` and `03-exporter.yaml`.
2. Set the monitoring namespace in `04-networkpolicy.yaml`.
3. Apply `deploy/agent/00-namespace.yaml`, `deploy/scanner-rbac.yaml`, then
   `deploy/prometheus/`.
4. Run the first scan by hand:
   `kubectl -n gpuwarden-system create job --from=cronjob/gpuwarden-scan first-scan`

The Job shows as failed when there are findings or the scan is incomplete,
because the exit codes are unchanged. A live scan also reports on
`gpuwarden-system` itself, for example that it has no quota.

### Alerts

`prometheusrule.yaml` (and `promtool/rules.yaml` for a plain Prometheus) has:

| Alert | Fires when |
|---|---|
| `GPUWardenCriticalFinding` | a critical finding is open |
| `GPUWardenHighFinding` | a high finding is open. `anomaly` and `correlate` rate nothing above high |
| `GPUWardenRunIncomplete` | the last run failed or was incomplete |
| `GPUWardenRunStale` | no new result for three hours |
| `GPUWardenScanMissing` | there are no scan metrics at all |

A finding alert clears when a complete run no longer counts the finding. When
the finding drops out of the metrics for any other reason (a failed run, a
skipped rule, the exporter gone), the alert holds for one day. After that only
the incomplete, stale or missing alert remains. Test the rules with
`cd deploy/prometheus/promtool && promtool test rules alerts.test.yaml`.

### OpenShift

A cluster administrator has to
[enable monitoring for user-defined projects](https://github.com/openshift/openshift-docs/blob/main/modules/monitoring-enabling-monitoring-for-user-defined-projects.adoc)
(`enableUserWorkload: true`). Then:

- The `ServiceMonitor` must be in the same namespace as the Service, which it is
  ([docs](https://github.com/openshift/openshift-docs/blob/main/modules/monitoring-specifying-how-a-service-is-monitored.adoc)).
- A user project rule only sees its own project and platform metrics, and the
  `namespace` label is added to it
  ([docs](https://github.com/openshift/openshift-docs/blob/main/modules/monitoring-about-creating-alerting-rules-for-user-defined-projects.adoc)).
  Keep the rule in `gpuwarden-system`, next to the exporter.
- A namespace labeled `openshift.io/user-monitoring=false` is
  [left out](https://github.com/openshift/openshift-docs/blob/main/modules/monitoring-excluding-a-user-defined-project-from-monitoring.adoc).
- In `04-networkpolicy.yaml` use `openshift-user-workload-monitoring`, and delete
  the two `fsGroup` lines.
- People who may read this project's metrics or alerts see the findings by rule.

### Known limits

- The metrics count findings. If one is fixed and another of the same rule
  appears, the number stays and nobody is told again.
- `anomaly` and `correlate` read a recording, so "open" means found in the
  recording of the last run.
- `anomaly` without hostPID has no process records, and `correlate` without flow
  records can't run its network rules. Both are then incomplete every time, and
  the incomplete alert keeps firing. Silence it for that `command` if you accept
  the gap.
- `anomaly` judges coverage from the kinds of records it finds. It can't tell a
  broken source from a quiet one. A namespace with fewer samples than
  `--min-samples` makes the two baseline rules partial.
- The stale alert is set for an hourly run. An `anomaly` or `correlate` file that
  you write once in a while will be reported as stale.
- A command line with a mistyped flag may stop before `--metrics` is read. Then
  nothing is written and only the stale alert tells you.
- A scan with `--namespace` writes only that scope, over whatever was in the file.
- A rule that does not judge namespaces guarded by Cilium policies, or a version
  it can't read, is `partial` while the run stays complete, as with the exit
  code.
- The exporter speaks plain HTTP with no authentication. The NetworkPolicy is
  the only guard, and it needs a network plugin that enforces it.
- If the node of the exporter can't take the scan pod, scans stop until it can.
- There is no Grafana dashboard. We had no way to check one here, so we left it
  out.
