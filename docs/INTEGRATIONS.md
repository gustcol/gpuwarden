# Integrations

What is built today: the agent's own `/metrics` endpoint and its DCGM exporter
input, the UFM collector below, the [Prometheus output](#prometheus-output) with
a [Grafana dashboard](#grafana-dashboard), the [SARIF output](#sarif-output),
the NetObserv converter, the [node check](#node-check) with its
[Meta GCM health check](#inside-meta-gcm), the
[AI Cluster Runtime validator](#nvidia-ai-cluster-runtime-validator), the step
for the [AI Cloud Validation Suite](#nvidia-ai-cloud-validation-suite), the
[DefectDojo](#defectdojo), [OpenReports](#openreports) and
[PolicyReport](#policyreport-wgpolicyk8sio) files, the [OCSF events](#ocsf-output),
[sending findings](#sending-findings) to OpenTelemetry, Alertmanager or a webhook, the
[admission and compliance policies](GUIDE.md#admission-and-compliance-policies)
and a [Helm chart](#helm-chart). Each section says how far it was tested. The
AI Cluster Runtime validator, for one, has not run on a GPU cluster. Hubble and
Tetragon are not built. The
[roadmap](https://www.gpuwarden.com/roadmap) shows the status of each item.

## Why connect to other tools

A GPU cluster usually has monitoring already. GPUWarden should read from it and
report to it. It adds what those tools don't know: which tenant should hold
which GPU, and whether the records of different layers agree.

## What each source gives

| Source | Kubernetes | OpenShift | Slurm | What it adds | Limits |
|---|---|---|---|---|---|
| [NVIDIA DCGM exporter](https://github.com/NVIDIA/dcgm-exporter) | yes | yes | yes | GPU use and memory | Already read by the agent, tried on one host and on two Kubernetes nodes with an A100 each |
| [NetObserv](https://github.com/netobserv/network-observability-operator) | yes | yes | no | Bytes, addresses, pod names and DNS names per flow | Converter for Kafka and Loki JSON, run on a lab cluster. Samples packets by default. DNS names are not kept |
| [Cilium Hubble](https://docs.cilium.io/en/stable/observability/hubble/configuration/export/) | with Cilium | with Cilium | no | Which pods talk to each other | Flow records have no byte count |
| [Tetragon](https://github.com/cilium/tetragon) | yes | to confirm | on Linux hosts | Process starts and exits | Command lines may hold secrets, so we drop them |
| Slurm accounting (`sacct`) | no | no | yes | Who held which node, and when | Does not say which GPU index a job got |
| [Slurm metrics](https://slurm.schedmd.com/metrics.html) | no | no | 25.11 and newer | Job, user, node and partition totals | No login by default |

## NVIDIA UFM Enterprise

`gpuwarden collect-ufm` reads partitions, ports, switches, subnet manager settings and the
version from UFM's REST API, with GET requests only, and `scan --ufm-dir` judges
the saved files. It has not run against a real UFM.

For the account, use a UFM user with the `Monitoring_Only` role, the lowest of
the four. NVIDIA's documentation does not say whether that role may read
partition keys and subnet manager settings, so check that no input comes back
as `HTTP 403`. Don't use an access token unless you have to: only System Admin
users can create one. Details are in the [guide](GUIDE.md#infiniband-through-nvidia-ufm).

## Where findings should go

| Output | Good for |
|---|---|
| Prometheus metrics and alerts | On-call teams, on Kubernetes and OpenShift |
| [OpenTelemetry logs](#opentelemetry-logs) | Search and security tools the operator already has |
| [Alertmanager](#alertmanager) or a [webhook](#webhook) | Telling someone |
| [OpenReports](https://github.com/openreports/reports-api) or [PolicyReport](#policyreport-wgpolicyk8sio) objects | Clusters that show policy results from several tools |
| SARIF | Manifests checked in a pull request |
| [OCSF events](#ocsf-output) | Security data lakes and SIEMs that read one common schema |

## Order of work

1. **NetObserv input.** `gpuwarden flows --from netobserv` converts exports
   ([details](flows-schema.md#netobserv-input)). Run on a lab cluster of plain
   Kubernetes. Next is OpenShift.
2. **Prometheus output.** Built, with a [Grafana dashboard](#grafana-dashboard).
   Run on a lab cluster. Not yet with the Prometheus Operator.
3. **Helm chart.** Built, see [below](#helm-chart). Installed on OKD and on
   plain Kubernetes in a lab, not on a production cluster.
4. **Slurm sources and SARIF.** SARIF is built and was tried on GitHub, see
   below. The Slurm sources are not in it.
5. **Hubble and Tetragon**, when a user asks for one.
   [OpenReports](#openreports) and [OpenTelemetry](#opentelemetry-logs) are built.

## Rules every integration follows

- Read only by default. Anything that writes is a separate option.
- A missing source is reported as "not evaluated", never as clean.
- Names and labels set by a tenant are untrusted input.
- Metrics carry rule and severity. Tenant and pod names are optional, because a
  metrics endpoint may be readable by other tenants.
- No command lines, tokens or packet contents are stored.

## Sending findings

`gpuwarden send` delivers what `scan`, `anomaly` or `correlate` wrote with
`--ocsf`. Nothing is sent unless you name a target, and no scan command sends
anything itself.

```sh
rc=0
gpuwarden scan --dir deploy --ocsf findings.jsonl || rc=$?
sent=0
if [ "$rc" != 2 ]; then
  gpuwarden send --in findings.jsonl --cluster prod \
    --otlp https://collector.example.com:4318 --otlp-token-file /etc/gpuwarden/otlp.token \
    --alertmanager https://alertmanager.example.com || sent=$?
fi
[ "$rc" != 0 ] && exit "$rc"   # the scan decides
exit "$sent"                   # a clean scan that was not delivered fails too
```

The exit code of `send` is about delivery only. It does not tell you whether
there are findings, so keep the exit code of the scan.

| Exit code | Meaning |
| --- | --- |
| 0 | Every target accepted everything |
| 2 | Wrong usage, or the file could not be read. Nothing was sent |
| 3 | Delivered, but the file is damaged, does not end with exactly one run record, does not hold the number of events the run wrote, or is over a limit, so some of it may be missing. What is sent says the report is incomplete |
| 4 | A target did not accept everything. The other targets are still tried |

`send` only reads the file. The findings stay there and in the output of the
scan whatever happens to the delivery.

### Connection rules

- TLS certificates are always checked. There is no switch to turn that off.
  For a private CA give `--ca-file`. It is trusted beside the system's
  certificates, for every target of that command.
- Plain `http` works for loopback addresses only, unless you pass
  `--insecure-http`. Then findings and tokens travel unencrypted.
- A token is sent as `Authorization: Bearer`. It comes from
  `--otlp-token-file`, `--webhook-token-file` or `--alertmanager-token-file`,
  or else from `GPUWARDEN_OTLP_TOKEN`, `GPUWARDEN_WEBHOOK_TOKEN` or
  `GPUWARDEN_ALERTMANAGER_TOKEN`. Each target gets only its own. Other ways to
  log in, such as basic authentication, a client certificate or an API key
  header, are not supported.
- A URL with a user or password is refused. A secret in the path or query of a
  URL works and is left out of messages, but other users of the machine can see
  it in the process list.
- No redirect is followed.
- `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` apply, but never to a loopback
  address. Plain `http` to another host, through a proxy or not, needs
  `--insecure-http`.
- One request has 10 seconds (`--timeout`). Targets are sent to side by side
  and each has 2 minutes (`--max-time`). Raise it for very large files.
- The file is read line by line. Up to 2 GiB is read and 256 MiB of events is
  kept, the most severe first. What is over a limit is left out, counted in
  what is sent, and the exit code is 3. A line over 4 MiB is left out in the
  same way. Over the 256 MiB, the namespace that holds the most loses first,
  its least severe events before the others. Each namespace keeps one event as
  long as they all fit, and after that the least severe goes.
- A finding without a namespace, such as one about a Slurm job, counts for the
  tenant it names in the same way: the `sacct` account, or the user when there
  is no account. So users of one account share its place, and someone who can
  submit under several accounts gets a place for each. Findings that name
  neither share one.
- Findings of one severity go out with these groups taking turns, and a
  fingerprint goes out once, also from two files joined into one.
- A request is tried up to four times when the server cannot be reached or
  answers 408, 429, 502, 503 or 504, with a growing pause or the pause that
  `Retry-After` asks for. These are the
  [OTLP rules](https://opentelemetry.io/docs/specs/otlp/#retryable-response-codes),
  used for all three targets. A `Retry-After` above one minute ends the
  attempts.

### Once, or more than once

Every finding is in one record of one run. `send` keeps no state, so:

- Each time you send, every current finding goes out again. A finding keeps its
  [fingerprint](EMBEDDING.md#the-same-finding-in-two-scans) (for `anomaly` and
  `correlate`, the `finding_info.uid` of the OCSF event), so a search tool can
  count each one once.
- A request whose answer was lost is sent again and can arrive twice.
- A run that fails after a command line error may leave the file of an earlier
  run. Skip `send` on exit code 2, as above.

### Incomplete reports

Whether a run is complete is the run's own verdict, the one behind exit code 3.
`scan`, `anomaly` and `correlate` write it into the run record of the OCSF file
as `unmapped.incomplete`, next to `unmapped.events`, the number of events the
run wrote:

| Command | Incomplete when |
| --- | --- |
| `scan` | An input or setting could not be read, a file was left out, or there was nothing to scan. Findings at or above `--fail-on` and `--allow-skipped` don't change this |
| `anomaly` | No records to judge. A run where some rules were not evaluated exits 0 and counts as complete here |
| `correlate` | An input was not read in full, or a rule was not evaluated or ran degraded |

On a cluster that runs both pods and Slurm, `correlate` is incomplete on every
run until you name the Slurm nodes with `--slurm-nodes`, also when nothing is
wrong, so the incomplete alert comes every time. `--allow-skipped` changes the
exit code, not this. See
[how to declare them](CORRELATE.md#not-applicable-is-not-the-same-as-missing).

A report is also incomplete when the file has no verdict (one from an older
release), does not end with exactly one run record, has lines that cannot be
read, holds more or fewer events than `unmapped.events` says, or is over a
limit. All three targets are told.

The number of things not judged is sent on its own and does not decide this:
a complete run can have some, for example under `--platform-namespaces`. Passed
rules are not sent, so the absence of a finding is never a statement that
something is fine.

### OpenTelemetry logs

`--otlp <url>` sends [OTLP/HTTP with JSON](https://opentelemetry.io/docs/specs/otlp/#otlphttp).
A URL without a path gets `/v1/logs`. gRPC and protobuf are not supported.

The resource has `service.name` `gpuwarden`, `service.version` and, with
`--cluster`, `k8s.cluster.name`. There is one log record for each finding, each
thing that was not judged, each note, and one for the run.

| Field | Value |
| --- | --- |
| `eventName` | `gpuwarden.finding`, `gpuwarden.not_judged`, `gpuwarden.note` or `gpuwarden.run` |
| `timeUnixNano` | Time of the event in the file |
| `severityNumber` | critical 21, high 17, medium 13, low 10. Not judged 13. Notes and the run 9 |
| `body` | The message |
| `gpuwarden.record.type`, `gpuwarden.command`, `gpuwarden.fingerprint`, `gpuwarden.title` | On every record |
| `gpuwarden.report.complete` | On every record, true or false |
| `gpuwarden.rule.id`, `gpuwarden.severity`, `gpuwarden.namespace`, `gpuwarden.remediation` | Findings |
| `gpuwarden.evidence` | Scan findings that have evidence |
| `gpuwarden.evidences` | Correlate findings: layer, reason, record count and references |
| `gpuwarden.resources`, `gpuwarden.details` | The resources and the `unmapped` object of the OCSF event |
| `gpuwarden.report.findings`, `gpuwarden.report.not_judged`, `gpuwarden.report.left_out` | The run record |

A collector that rejects some records answers with a partial success. `send`
reports that as not delivered (exit 4) and, as the specification asks, does not
send them again. An answer that is not an empty JSON object or one with
`partialSuccess` counts as not delivered too.

### Alertmanager

`--alertmanager <url>` posts to `/api/v2/alerts` of the
[API v2](https://github.com/prometheus/alertmanager/blob/main/api/v2/openapi.yaml).
Routing to mail, chat or a pager is Alertmanager's job.

- One `GPUWardenFinding` alert for each finding, with the labels `severity`,
  `rule`, `fingerprint`, `command` and, when known, `namespace` and `cluster`.
  The text is in the annotations.
- One `GPUWardenReportIncomplete` alert (`severity` `warning`) when the report
  is incomplete, with the number of things not judged in the `not_judged`
  annotation.
- Nothing for a complete report without findings. In Alertmanager a clean run
  therefore looks the same as no run. Watch the job that runs the scan, or the
  `gpuwarden_last_run_timestamp_seconds` [metric](#prometheus-output), to
  notice a run that stopped happening.

An answer with a body counts as not delivered, because Alertmanager sends none
and a login page answers 200 too. Alertmanager started with
`--alerts.per-alertname-limit` accepts the request and keeps only that many
alerts of one name, which `send` can't see. All finding alerts share one name.

`startsAt` is when the finding was first seen, which `anomaly` and `correlate`
know. For their findings it lies in the past, so Alertmanager doesn't wait
`group_wait` before the first notification, which may then hold only some of
them. The rest follows after `group_interval`. A scan doesn't know when a
finding was first seen, so its alerts start when they are sent. Alertmanager
keeps the earliest start of an alert that is still active.

An alert stays active for 24 hours (`--alert-ttl`) after it was last sent. Set
it to two or three times the time between runs. It has to be at least one
minute longer than `--max-time`. A "resolved" notification only
means the alert was not sent again. It does not prove a fix, for example when
the run that should have seen the finding was incomplete or failed. A later
complete run does not resolve the incomplete alert either; it expires.

Give `--cluster` when several clusters send to one Alertmanager. The same
manifest has the same fingerprint in each, so their alerts would merge.

Namespace and resource names come from tenants. Control characters are removed,
but the text is not escaped for any chat format. A notification template that
renders annotations as markup should escape them.

These are not the alerts of `deploy/prometheus/`, which are made from the
[metrics](#prometheus-output) and count findings by rule. Use one or both.

### Webhook

`--webhook <url>` posts a JSON document to the URL as given. A complete run
without findings is sent too, so you can tell it from no run. Any 2xx answer
counts as delivered. It is not the format of any chat product.

```json
{
  "schemaVersion": "1",
  "source": "gpuwarden",
  "version": "0.5.0",
  "command": "scan",
  "cluster": "prod",
  "sentAt": "2026-10-01T12:00:05Z",
  "runAt": "2026-10-01T12:00:00Z",
  "report": {"complete": false, "findings": 2, "notJudged": 1, "leftOut": 0},
  "part": 1,
  "parts": 1,
  "findings": [],
  "notJudged": [],
  "notes": []
}
```

The entries of `findings`, `notJudged` and `notes` are the
[OCSF events](#ocsf-output) of the file, unchanged. `notes` also holds the run
record. A large report comes in several requests with at most 500 events or
about 1 MiB each. `report` counts the whole run in every part.

### What was tested

In December 2026 the file of a scan of the broken example manifests (352
findings) was sent to an OpenTelemetry Collector contrib 0.167.0 over TLS with a
private CA and a bearer token: it wrote 352 findings with 352 different
fingerprints. Alertmanager 0.35.1 held 352 finding alerts and the incomplete
alert, still after a second send, and passed them to a webhook receiver. A
wrong token and a missing CA file were refused. A 97 MB file with 75,007
findings, from four pods with very many containers, reached Alertmanager and the
Collector whole. `anomaly` and `correlate` files
were only sent to test servers. No log backend behind a collector, no mail or
chat receiver and no proxy were tried. The Helm chart does not run `send`.

## Prometheus output

`scan`, `anomaly` and `correlate` take `--metrics <file>` and write the result
of the run in the Prometheus text format. The scheduled scan, the exporter and
the scanner image ran on a lab cluster through the [Helm chart](#what-was-tested),
and a plain Prometheus scraped them. On an OKD 4.20 lab cluster a plain
Prometheus 3.5.0 loaded the alert rules: `GPUWardenCriticalFinding` fired after a
bad CronJob was added and scanned, and cleared after it was removed and scanned
again. The other alerts were checked with `promtool`, and
`GPUWardenHighFinding` also fired there. The manifests in `deploy/prometheus/`
have not been applied, and nothing has run with a Prometheus Operator, with
OpenShift's own monitoring for user projects or with a node exporter.

| Metric | Labels | Meaning |
|---|---|---|
| `gpuwarden_findings` | `command`, `rule`, `severity` | Findings of the last run. 0 for a rule that ran over all its input and found nothing |
| `gpuwarden_namespace_findings` | the same and `tenant_namespace` | Only with `--metrics-namespaces`, only counts above 0 |
| `gpuwarden_rule_not_evaluated` | `command`, `rule` | The rule did not run for lack of input |
| `gpuwarden_rule_partial` | `command`, `rule` | The rule ran but did not judge everything, or, on a Slurm release that was not checked, its result is not confirmed (this case leaves `gpuwarden_run_complete` as it is) |
| `gpuwarden_rule_not_applicable` | `command`, `rule` | The rule is for another platform, or checks confidential computing and nothing claims it |
| `gpuwarden_input_newest_timestamp_seconds` | `command`, and `layer` for `correlate` (`scheduler` for pod records, `sacct`, `gpu`, `host`, `network`) | Time of the newest record read. `anomaly` and `correlate` only |
| `gpuwarden_run_complete` | `command` | 1 when all input was read, every applicable rule ran and no Slurm setting was left unjudged |
| `gpuwarden_last_run_timestamp_seconds` | `command` | When the last run wrote the file |

How it avoids looking clean:

- A run that fails still writes the file, with `gpuwarden_run_complete 0` and no
  finding counts. An incomplete run writes 0 there too, also with
  `--allow-skipped`, and so does any run that exits 2.
- A rule that did not run, or ran over part of its input, never reports 0.
- If the file cannot be written, the exit code is 2 (or stays 1 or 3).
  `--metrics` refuses a path that exists and is not a regular file, such as a
  symlink.
- A run that is killed writes nothing. The old file stays and the stale alert
  catches it.
- The file is replaced in one step, so a scrape never reads half of it.
- A fresh run over an old recording shows in the input time, not in the run
  time. Records dated more than five minutes ahead don't count for it.

### When `anomaly` calls a recording partial

`anomaly` looks at each node in each collection round (records with the same
node and time):

- A round has a pod that requests a GPU and no `gpu_usage` record.
- A GPU is in use (utilization, or 100 MiB of memory or more) and there is no
  `gpu_process` record.
- A round has usage or pod processes and no pod inventory.
- A node's records end more than five minutes before the newest record (longer
  if its rounds are far apart). This only applies to nodes that send pod or
  usage records.

The first three count when they last more than 4 rounds in a row, one minute at
the default interval, or when more than 4 rounds and more than 10% of the rounds
of a node are affected. A GPU pod that appears on a node without one gets 8
rounds to show usage. A node where every round lacks usage is partial however
short the recording is. So is a node with a GPU in use and no process record at
all, which is what an agent without hostPID looks like.

A recording whose times are all in the future is incomplete, since its age
can't be told.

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
   `deploy/prometheus/`. Without the Prometheus Operator CRDs, `kubectl apply`
   of the folder ends in an error for `05-servicemonitor.yaml` and
   `prometheusrule.yaml`. The other files are applied. Apply `01` to `04` one by
   one if you don't run the Operator.
4. Run the first scan by hand:
   `kubectl -n gpuwarden-system create job --from=cronjob/gpuwarden-scan first-scan`

A stock kube-prometheus may only look for targets in `default`, `kube-system`
and `monitoring`
([its manifests](https://github.com/prometheus-operator/kube-prometheus/blob/main/manifests/prometheus-roleSpecificNamespaces.yaml)).
Give its service account the same access in `gpuwarden-system`:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: prometheus-k8s
  namespace: gpuwarden-system
rules:
  - apiGroups: ["discovery.k8s.io"]
    resources: ["endpointslices"]
    verbs: ["get", "list", "watch"]
  - apiGroups: [""]
    resources: ["services", "pods"]
    verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: prometheus-k8s
  namespace: gpuwarden-system
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: prometheus-k8s
subjects:
  - kind: ServiceAccount
    name: prometheus-k8s
    namespace: monitoring
```

The Job shows as failed when there are findings or the scan is incomplete,
because the exit codes are unchanged. A live scan also reports on
`gpuwarden-system` itself, for example that it has no quota.

### Alerts

`prometheusrule.yaml` (and `promtool/rules.yaml` for a plain Prometheus) has:

| Alert | Fires when |
|---|---|
| `GPUWardenCriticalFinding` | a critical finding is open, or was in the last day |
| `GPUWardenHighFinding` | the same for high. `anomaly` and `correlate` rate nothing above high |
| `GPUWardenRunIncomplete` | the last run failed or was incomplete |
| `GPUWardenRulePartial` | a rule did not judge everything, also when the run counts as complete |
| `GPUWardenRunStale` | no new result for three hours |
| `GPUWardenInputStale` | the newest input record is over three hours old |
| `GPUWardenFollowStopped` | `correlate --follow` wrote no result for five minutes |
| `GPUWardenFollowBehind` | what `correlate --follow` has judged is over ten minutes old |
| `GPUWardenMetricsGone` | a result that was there in the last day is gone |
| `GPUWardenScanMissing` | there are no scan metrics at all |

A finding alert clears at once when a run writes 0 for it, which only happens
when the rule saw all its input. When the series is just gone (a failed run, a
rule that turned partial or stopped applying, no exporter), the last count
stands for one day. This has a cost. A finding you fixed while its rule is
partial or skipped keeps alerting for up to a day, and so does one under a rule
that only judges part of your cluster all the time, such as GPW-056 with an
image tagged `latest`. After the day, only the other alerts remain.

A rule can turn partial because of something a tenant does. Creating a
CiliumNetworkPolicy does it to GPW-010. Treat `GPUWardenRulePartial` as a loss
of coverage, not as noise.

`GPUWardenMetricsGone` compares all labels, so it works with several clusters,
hosts and commands in one Prometheus. It gives up after a day. If a source must
always be there, add an `absent()` rule for each one, for example:

```
absent(gpuwarden_last_run_timestamp_seconds{command="anomaly", instance="node-a:9100"})
```

`GPUWardenScanMissing` covers only "no scan anywhere".

Test the rules with
`cd deploy/prometheus/promtool && promtool test rules alerts.test.yaml`.

### Grafana dashboard

[`deploy/prometheus/grafana/gpuwarden.json`](../deploy/prometheus/grafana/gpuwarden.json)
is one dashboard. Import it in Grafana, or let the chart create a ConfigMap for
the dashboard sidecar:

```bash
helm upgrade gpuwarden charts/gpuwarden -n gpuwarden-system --reuse-values \
  --set grafanaDashboard.enabled=true
```

The ConfigMap is labeled `grafana_dashboard: "1"`, the
[default label of the Grafana chart's sidecar](https://github.com/grafana-community/helm-charts/blob/main/charts/grafana/values.yaml).
Change it with `grafanaDashboard.labels`. The sidecar has to search the
GPUWarden namespace (`sidecar.dashboards.searchNamespace`) and needs to read
ConfigMaps there, which this chart does not grant.

It shows, top to bottom: the state and age of the last run, findings by severity
and over time, the rules and namespaces with the most findings, and what was
skipped. Variables pick the data source, the command (`scan` by default), the
instance, and after how many seconds a result counts as old (10800).

The state is one of these:

| State | Meaning |
|---|---|
| NO DATA | No result, or one that was there in the last day is gone |
| INCOMPLETE OR FAILED | `gpuwarden_run_complete` is 0 |
| STALE | The run, or its newest input record, is older than the limit |
| Complete, but some rules are partial | The run counts as complete and `gpuwarden_rule_partial` has series |
| Complete | None of the above |

A count shows 0 only for a full, current result. Otherwise it shows UNKNOWN, or
what was last reported with a note that it is partial or old. The graph over
time has a gap there, and draws what was reported as a dashed line. An old or
incomplete count can be higher or lower than the truth.

Limits:

- With several instances selected, one bad result marks all counts.
- An instance that is gone for more than a day drops off the dashboard. The
  state shows NO DATA only when no instance at all has been seen for a day.
- Keep the `instance` label stable. The chart's `ServiceMonitor` does. If your
  scrape config names the pod address, a replaced exporter shows as a gone
  instance for a day.
- The namespace table needs `--metrics-namespaces`. See
  [what the metrics give away](#what-the-metrics-give-away) first.

It was tried with Grafana 13.3.4 and Prometheus 3.17.0, loaded by
`kiwigrid/k8s-sidecar` 2.18.1 from the chart's ConfigMap. Every panel query ran
through Grafana's `/api/ds/query` with a complete scan, an incomplete one (the
scanner account could not list NetworkPolicies), a failed one (a namespace that
does not exist), a gone exporter and a command that never ran. The stale case
and the complete case without a partial rule used a real result file with its
time and counts edited. The `anomaly` and `correlate` input times were not tried
with real data, and neither was an older Grafana. Several clusters with one
instance name, told apart by `cluster` or `namespace` labels, were only tried
with `promtool` on made-up series.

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
- Add `--platform=openshift` to the scan arguments in `02-cronjob.yaml`. With
  `auto`, a failed API discovery call can turn the scan into a Kubernetes scan,
  and the SCC rules then don't apply. A finding they had stays for a day, and no
  alert says the rules stopped.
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
- `anomaly` can't tell a broken source from a quiet one. It checks usage by
  node, not by pod. A GPU pod that DCGM can't attribute, as with time slicing,
  goes unnoticed while another pod on the node has a record; it reads as a lost
  source only when the node has none. A namespace with
  fewer samples than `--min-samples` makes the two baseline rules partial. A
  node removed from the cluster during the recording makes it partial.
- `anomaly` can't see a source that stops on a node with no GPU pod, or a whole
  Slurm node that goes quiet, or an agent that was down for a while in the
  middle of a recording.
- `GPUWardenInputStale` can fire on a healthy `correlate` setup: with no job
  starting or ending, no GPU in use or no traffic for three hours, that layer's
  newest record is old. A sacct job that still runs counts from its start, under `layer="sacct"`.
  Silence the layer or raise the limit.
- A Job started by hand can overlap the scheduled one. The one that finishes
  last wins, even if it read the cluster first, and its timestamp looks fresh.
- Both stale alerts are set for an hourly run. An `anomaly` or `correlate` file
  that you write once in a while will be reported as stale.
- A command line with a mistyped flag may stop before `--metrics` is read. Then
  nothing is written and only the stale alert tells you.
- A scan with `--namespace` writes only that scope, over whatever was in the file.
- A rule that does not judge namespaces guarded by Cilium policies, or a version
  it can't read, is `partial` while the run stays complete, as with the exit
  code.
- The exporter speaks plain HTTP with no authentication. The NetworkPolicy is
  the only guard, and it needs a network plugin that enforces it.
- If the node of the exporter can't take the scan pod, scans stop until it can.

## Helm chart

[`charts/gpuwarden`](../charts/gpuwarden) installs the scheduled scan with its
exporter, and the node agent if you ask for it. It was installed, upgraded and
removed on OKD 4.20, where every pod ran under `restricted-v2`, and on plain
Kubernetes ([what was tested](#what-was-tested)).

The release image, `ghcr.io/gustcol/gpuwarden`, has no `kubectl` in it, and the
scan needs one. So build and push a second image for the scan. This builds both
from source:

```bash
docker build -t REGISTRY/gpuwarden:dev .
docker build -t REGISTRY/gpuwarden-scanner:dev \
  --build-arg GPUWARDEN_IMAGE=REGISTRY/gpuwarden:dev \
  -f deploy/prometheus/Dockerfile.scanner .
docker push REGISTRY/gpuwarden:dev
docker push REGISTRY/gpuwarden-scanner:dev

kubectl create namespace gpuwarden-system
kubectl label namespace gpuwarden-system pod-security.kubernetes.io/enforce=restricted
helm install gpuwarden charts/gpuwarden -n gpuwarden-system \
  --set image.repository=REGISTRY/gpuwarden --set image.tag=dev \
  --set scan.image.repository=REGISTRY/gpuwarden-scanner --set scan.image.tag=dev
```

Use `image.digest` and `scan.image.digest` to pin the images. A digest wins over
a tag. [`values.yaml`](../charts/gpuwarden/values.yaml) describes the other
settings, and unknown keys are refused. Use the chart or the manifests in
`deploy/`, not both.

| Part | Default | What it may do |
|---|---|---|
| Scan CronJob | on | `get` and `list` on the kinds in `deploy/scanner-rbac.yaml`, cluster-wide. No Secrets |
| Exporter | with the scan | Nothing. It has no token |
| Agent (`agent.enabled`) | off | `get` and `list` on all pods and on three DRA kinds, and `get` on nodes unless `agent.nodeAccess` is false. See [RBAC scope](TELEMETRY.md#rbac-scope) |
| Agent with `agent.hostPID` | off | The same, plus root, `CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE` and the host PID namespace. It can read any file on the node. `agent.appArmorUnconfined` (off) also removes the AppArmor profile, see [the risk](TELEMETRY.md#hostpid-variant-opt-in) |

`serviceMonitor.enabled` and `prometheusRule.enabled` add the objects for the
Prometheus Operator, with the [alerts](#alerts) listed above. They need its
CRDs. The NetworkPolicies are on by default and let only the namespace in
`networkPolicy.monitoringNamespace` reach the metrics ports.

The agent with `hostPID` needs the namespace at the `privileged` Pod Security
level. The install notes show the command. The chart does not change namespaces.

On OpenShift the chart notices the SCC API, drops the fixed `fsGroup`, adds
`--platform=openshift` to the scan and uses
`openshift-user-workload-monitoring`. If you render without a cluster
(`helm template`, some GitOps tools), set `platform=openshift`. The scan, the
exporter and the default agent run under `restricted-v2`. The `hostPID` agent
needs an SCC, which the chart never creates: see
[hostPID variant](TELEMETRY.md#hostpid-variant-opt-in) and use the service
account name from the install notes.

`helm uninstall` removes everything the chart created, the volume claim and the
finished scan Jobs included. Whether the volume behind the claim is deleted
depends on the reclaim policy of its storage class. The namespace stays, with
any label or SCC you added yourself.

### What GPUWarden says about its own chart

A scan of the rendered chart reports these, and they are expected:

- GPW-017 (low) on the scan and agent pods: they mount a service account token,
  because both call the API. The exporter mounts none.
- With `agent.hostPID` also GPW-002, GPW-005 and GPW-012: host PID namespace,
  `SYS_PTRACE`, `DAC_READ_SEARCH` and root are what that option asks for.

It also lists some encryption settings as not judged, since rendered files don't
show them. The volume claim names no StorageClass. Set
`scan.persistence.storageClassName` if the result has to be on an encrypted one.
A live scan reports on the install namespace too, as on any other. On plain
Kubernetes it reported no ResourceQuota (GPW-011), and no default deny for
ingress (GPW-043) and egress (GPW-044): the chart's NetworkPolicies cover its
own pods, not the whole namespace.

`tools/chart-test.sh` runs the chart checks without a cluster.

### What was tested

On a two node [kind](https://kind.sigs.k8s.io/) 0.33.0 cluster with Kubernetes
1.35.8, containerd 2.3.4 and Helm 3.20.1, with images built from this repository
and the namespace at the `restricted` Pod Security level:

- Install, a scan started from the CronJob and one started by its schedule, and
  the metrics read from the exporter.
- The exporter and agent ports answered from the `monitoring` namespace and not
  from another one.
- Upgrades that changed the image tag, the schedule, scan arguments, the agent
  and the dashboard.
- Uninstall: the list of all objects in the cluster was the same as before the
  install, and the volume was gone.
- The agent, on a node labeled `nvidia.com/gpu.present=true` without a GPU. It
  wrote pod records and counted the errors for the DCGM exporter that was not
  there.
- The agent with `hostPID`: refused under `restricted`, running under
  `privileged`. It read the open files of some processes and reported 7 as
  unreadable: processes that don't run as root can't be read without
  `DAC_READ_SEARCH`.
- `serviceMonitor.enabled` without the Prometheus Operator CRDs makes the
  upgrade fail with "no matches for kind".

Not tested: the chart on a cluster with GPUs, the `ServiceMonitor` and
`PrometheusRule` objects with an Operator (OKD 4.20 accepted them, but nothing
read them), other network plugins, other storage classes and a
managed Kubernetes service.

## NVIDIA AI Cluster Runtime validator

[AI Cluster Runtime](https://github.com/NVIDIA/aicr) (AICR) checks a cluster
against a recipe and can run third-party validator containers.
`gpuwarden aicr` is GPUWarden's read-only scan in that form. It has run inside
AICR v1.5.0, on a one node kind cluster without GPUs ([what
ran](#what-ran-in-aicr)). NVIDIA has not reviewed or endorsed it.

### Set it up

1. Build the scanner image, which is GPUWarden plus the `kubectl` that a live
   scan needs, then push it:

   ```bash
   docker build -t gpuwarden .
   docker build -t <registry>/gpuwarden-scanner -f deploy/prometheus/Dockerfile.scanner .
   ```

   Keep `kubectl` within one minor version of your API server. These commands
   make an image for one architecture, the one of the machine that builds it.
   If your nodes are different, add `--platform linux/amd64` or
   `linux/arm64` to both.
2. Put the image digest into `deploy/aicr/validators/catalog.yaml`. The value
   there now is a placeholder, because releases publish no image with `kubectl`
   in it.
3. Add the check to your recipe, next to the checks it already lists. Having
   the entry in the catalog is not enough: a check the recipe doesn't name never
   runs, AICR marks a phase with no checks as skipped, and the run still exits
   0. Look for `gpuwarden-tenant-isolation` in the report. Make the recipe with
   `aicr recipe --data deploy/aicr` too: one made without it only logs a warning
   today, and AICR says it will fail from v2.0.0.

   ```yaml
   validation:
     conformance:
       checks:
         # keep the existing entries
         - gpuwarden-tenant-isolation
   ```

4. Run it:

   ```bash
   aicr validate --recipe recipe.yaml --data deploy/aicr --phase conformance
   ```

   AICR requires `registry.yaml` in a `--data` directory, so `deploy/aicr` has
   an empty one. If you already use `--data`, copy the catalog entry into your
   own directory.

Don't point the entry at an older GPUWarden image. It doesn't know the command,
exits 2, and AICR records that as **skipped**. The variables
`AICR_VALIDATOR_IMAGE_REGISTRY` and `AICR_VALIDATOR_IMAGE_TAG` rewrite this
image reference too (a digest pin keeps its digest).

### Exit codes

| Exit | AICR reads | When |
|---|---|---|
| 0 | passed | The platform is known, there is at least one tenant namespace, no rule was left without its input and no counted finding reached `--fail-on` |
| 1 | failed | At least one finding at or above `--fail-on`, even if other rules could not run |
| 3 | other, which blocks like failed | A rule could not read its input, the cluster could not be read, it is unknown whether the cluster is OpenShift, there is no tenant namespace to check, a `--tenant-namespaces` pattern matches no tenant, bad arguments, time limit or SIGTERM |
| 4 | other | The scan crashed or was killed |
| 2 | skipped | Never used |

This differs from `gpuwarden scan`, where 2 means the scan could not run.
Inside an AICR validator Job, any command other than `aicr` exits 3. There is
no `--allow-skipped` here. A kind that only exists on some clusters (a Cilium or
Kueue API, say) is not a gap when it is absent. Rules listed as "not judged" in
the evidence, such as a GPU driver of unknown version, do not change the exit
code, the same as in `scan`.

`aicr validate` itself exits 8 both for failed and for other. With
`--fail-on-error=false` it exits 0, so read the status in its report.

### Tenant and platform namespaces

The recipe doesn't say which namespaces belong to tenants, so you give them as
arguments in the catalog entry:

- `--platform-namespaces=a,b`: platform components, not tenants. The rules that
  compare or judge tenants leave them out. Without this, the components your
  recipe installs are judged as tenants, and the check will likely fail.
- `--tenant-namespaces=team-*`: only these count as tenants. A pattern that
  matches no tenant is named in the evidence and the result is incomplete, not
  passed, so a typo can't drop a tenant quietly.
- `--profile`, `--platform` and `--fail-on` work as they do in `scan`.

The first two don't stop the rules that look at a single namespace or pod. A
platform namespace, or one outside your pattern, without a NetworkPolicy still
gets GPW-010, which is high and fails the check by default. Only system
namespaces such as `kube-system` are left out.

A `--config` file can't be used, because AICR mounts no file of yours.
So `aicr` can't be told about confidential namespaces or handlers yet. Its
confidential computing rules run only when the cluster itself makes the claim,
through a runtime class, a node label or the GPU Operator.

### What it checks and what it doesn't

It runs the Kubernetes and OpenShift rules against the live cluster, with `get`
calls only. It does not read the AICR snapshot or recipe.

It does not run the active probes (`gpuwarden verify`), which create privileged
pods, and it does not run the Slurm rules, `agent`, `anomaly` or `correlate`. A
pass says the settings it could read look right. It doesn't prove that tenants
are isolated.

The run's own cluster-admin binding and ServiceAccount are left out. A binding
left behind by an earlier run is reported.

AICR creates the `aicr-validation` namespace without a NetworkPolicy, a
ResourceQuota or a Pod Security label, so GPW-010, GPW-011 and GPW-022 on that
namespace are not counted, and the evidence lists the ones left out. Everything
else found there counts, such as a privileged pod. AICR's own validator pods
set no `securityContext`, so expect GPW-012, GPW-013 (medium) and GPW-017 (low)
from them. They don't fail the default `--fail-on=high`, but a lower threshold
will fail on them. The namespace itself doesn't count as a tenant. In a
namespace you chose with `--namespace`, nothing is left out. With
`--validator-service-account-name`, your standing cluster-admin ServiceAccount
is reported, because it is one.

### Access rights

AICR binds every validator's ServiceAccount to `cluster-admin`, and with
`--validator-service-account-name` it refuses an account that has less. A
narrower role can't be used, so there is no RBAC file to copy here. The scan
only reads, but its token could do anything: treat the image like any other
cluster-admin workload, build it yourself and pin it by digest. If that is not
acceptable, run the scan outside AICR with the read-only role in
`deploy/scanner-rbac.yaml`.

### What ran in AICR

AICR v1.5.0 on kind with Kubernetes v1.37.0, with the scanner image built from
these files (`kubectl` v1.37.0), loaded into kind and named by tag. The recipe
came from `aicr recipe --service kind`, with the check added to it and the other
conformance checks skipped with `--skip-check`. AICR took the snapshot itself.

| Cluster state | Check status | `aicr` exit |
|---|---|---|
| A privileged pod in a tenant namespace | failed | 8 |
| Every namespace that isn't a system one has a NetworkPolicy, `--tenant-namespaces=team-*` | passed | 0 |
| The same, with a pattern that matches nothing | other (incomplete) | 8 |
| The same, with `cluster-admin` edited to leave out `networkpolicies` | other (incomplete) | 8 |

The edit of `cluster-admin` was made to take a right away in a throwaway
cluster. Not tried: a GPU cluster, a recipe with its components installed,
`--validator-service-account-name`, evidence bundles and the other phases.

### Evidence

The check prints the version, platform, scope counts, the IDs of the rules that
ran and didn't, what was not judged, and the number of findings per rule with
its severity and title. It leaves out object, namespace and node names, finding
messages, server addresses and CLI error text. The two exceptions are the name
`aicr-validation`, when findings on it are left out, and any
`--tenant-namespaces` pattern that matches nothing. The counts and rule IDs still
describe weak points of your cluster, so share them with that in mind.

AICR keeps the last 1000 lines and cuts lines at 512 characters. With its
default redaction, a signed evidence bundle drops this text and keeps the
pass or fail status.

## NVIDIA AI Cloud Validation Suite

The [AI Cloud Validation Suite](https://github.com/dsx-ai-factory/ai-cloud-validation)
(`isvctl`, Apache 2.0) runs a provider's step scripts and lets its own checks
read the JSON they print.
[`deploy/ai-cloud-validation`](../deploy/ai-cloud-validation) holds one step
script, `step.sh`, that runs `gpuwarden scan`, and two configs for it. It was
written against release v1.2.0 of the suite and tried only on saved test files.
**No provider has used it.** NVIDIA has not reviewed, approved or certified it.
This is a different project from the AI Cluster Runtime above.

### Run it

You need the suite, `sh`, `jq` and a `gpuwarden` binary, on `PATH` or named in
`GPUWARDEN`. From the suite's folder:

```bash
uv run isvctl test run -f <gpuwarden>/deploy/ai-cloud-validation/scan.yaml \
  --no-upload --set tests.settings.source=dir \
  --set tests.settings.input=/absolute/path/to/manifests
```

`source` is `dir`, `slurm-dir`, `fabric-dir` or `ufm-dir` for saved files, with
their folder in `input`. `live` and `slurm` read the cluster you are logged in
to, with the same read-only calls as `scan --live` and `scan --slurm`, and take
no `input`. The live sources were not run through the suite or the script.
`scan.yaml` also takes `scan_config` (a `--config` file), `scan_platform` and
`gpuwarden_version`, which fails the step when the binary is another version.
Set `scan_platform` only with `dir` or `live`.

`infiniband.yaml` is for a folder saved by `gpuwarden collect-ufm` (`ufm-dir`,
the default) or saved OpenSM files (`fabric-dir`).

The results name your objects and tenants. The suite can upload results to
its results service when it has credentials for it, so keep `--no-upload` unless
you mean to send them.

### What each check says

| Check | Pass | Fail | Skipped |
|---|---|---|---|
| `GpuwardenScanCheck` | No finding in what was read, and nothing was left unjudged | A finding of any severity, with rule ID, object and message (the first 50), or no result at all | Something was not read, not judged or not covered |
| `IbTenantIsolationCheck` (SDN04-04) | Never | A GPW-201 finding, or no result | Always otherwise |
| `IbKeysConfiguredCheck` (SDN04-05), for `p_key` and `management_key` | UFM data only: the scan is complete, has no GPW-202 finding, UFM reported `m_key` as set and has a partition besides the default | A GPW-202 finding, or no result | OpenSM files, an incomplete scan, or a value the saved data does not hold |

`GpuwardenScanCheck` is a name from these configs. It uses the suite's generic
`CrudOperationsCheck`, so the output words its one result, `no_isolation_finding`,
as an "operation". A pass means GPUWarden found nothing wrong in the settings it
read. It does not mean tenants are isolated.

The keys check passes on what UFM reported when the data was saved, not on what
switches and ports hold now. It covers two of the seven keys the suite lists.
The other five are reported as not read.

### Skipped counts as success

In v1.2.0 a skipped check does not fail the run. It ends with
`[PASS] All phases completed successfully` and exit code 0. Read the check
lines, not only the last one. In particular:

- `IbTenantIsolationCheck` is skipped on every run without a GPW-201 finding, and
  that run passes. It has not verified isolation.
- A scan with rules that were not judged or not covered, such as namespaces
  guarded by Cilium policies, shows `GpuwardenScanCheck` as skipped and the run
  still passes. `scan` itself exits 0 there too.

When the scan is incomplete (`scan` exit 3), the step also exits 3. The check
shows as skipped and the run fails. When there is no result (no binary, a crash,
another version, unreadable output, an empty manifest folder) the step exits 2 and the
check fails.

A step that exits 0 and prints no JSON passes the whole run, with its checks
skipped. `step.sh` never does that, but keep it in mind if you wrap it in a
script of your own: pass its exit code and its output through unchanged.

### Checks left out

- `TenantIsolationCheck` (SEC11-01) asks for two named tenants and probes of one
  against the other, over network, data, compute and storage. It runs only for
  virtual machines and bare metal. A scan of settings sends no such probe, so
  GPUWarden could never pass it.
- `K8sNetworkPolicyCheck` reads no step output. It creates its own pods and
  policies and measures them, which is a better test of enforcement than a scan.
- The DPU checks: GPUWarden reads BlueField mode and host restriction from
  saved files (`scan --bluefield-dir`, GPW-085 to 087), not through this tool.

A pass of `IbTenantIsolationCheck` needs a list of partitions that each belong
to one tenant. The scan does not export that list, and saved settings would not
show that the running subnet manager holds them.

### What was run

With suite v1.2.0 (commit `6eb8d8a4`), on Linux, in a container without network,
on the files in `test/fixtures` and copies of them with a file removed:

| Input | Checks | Suite exit |
|---|---|---|
| `bad` manifests, `slurm/bad` | failed | 1 |
| `good` manifests | skipped (Cilium, not judged, not covered) | 0 |
| `slurm/good` | passed | 0 |
| `ufm/good` | scan passed, isolation skipped, keys passed | 0 |
| `ufm/bad`, `fabric/bad` | all three failed | 1 |
| `ufm/good` without `ufm-smconf.json` | all skipped | 1 |
| `fabric/good` | scan passed, isolation skipped, keys skipped | 0 |
| No binary, broken report, wrong version, empty manifest folder, no input | failed | 1 |
| Empty InfiniBand folder | all skipped | 1 |

The repository's own tests run `step.sh` on fixtures without the suite.

## Node check

[`gpuwarden node-check`](GUIDE.md#node-check) runs where health checks already
run. The examples are in [`deploy/node-check`](../deploy/node-check) and expect
the binary at `/usr/local/bin/gpuwarden`.

Run the check as root. The `kvm-` checks only judge
[hosts that run virtual machines](GUIDE.md#kvm-hosts). Without root, an x86 node
with no GPU bound to VFIO gets the same answer from them as root. With such a
GPU, `kvm-acs` is UNKNOWN and says "not judged, needs root". Where KVM is built
into the kernel, a host that runs virtual machines can be UNKNOWN too.

They follow the documented contract of each tool. The scripts and the NHC
function are tested with stand-in binaries. The Slurm hooks and the NHC check
have also run in a [Slurm lab](GUIDE.md#what-has-run-on-a-real-slurm). The
[Node Problem Detector](#node-problem-detector) config has run in NPD v1.37.0
on a one node kind cluster. The [GCM health check](#inside-meta-gcm) has run
inside GCM, in a container with made-up node data.

| Slot | What the tool does with a failure | Example |
|---|---|---|
| Slurm [`HealthCheckProgram`](https://slurm.schedmd.com/slurm.conf.html#OPT_HealthCheckProgram) | Nothing unless the script acts; it is killed after 60 s | `slurm-healthcheck.sh` |
| Slurm [`Prolog` and `Epilog`](https://slurm.schedmd.com/prolog_epilog.html) | A non-zero exit drains the node; a failed Prolog also requeues the job | `slurm-prolog.sh`, `slurm-epilog.sh` |
| [LBNL NHC](https://github.com/mej/nhc) | A failed check marks the node offline, unless `MARK_OFFLINE=0` | `gpuwarden.nhc` |
| [Node Problem Detector](https://github.com/kubernetes/node-problem-detector) custom plugin | Exit 1 sets the condition, other non-zero codes mean unknown | `npd-gpuwarden.json` |
| Nagios compatible monitors | Exit 0 to 3 | the binary itself |

### Slurm

Copy the scripts to `/etc/slurm/gpuwarden/`, owned by root, and add the lines
from `slurm.conf.example`. The scripts write to syslog with the tag
`gpuwarden-node-check` and always exit 0. They wait at most 10 seconds for the
check, so a check stuck in the kernel doesn't hold up a job.

If you write your own Prolog or Epilog, make it exit 0 too. A non-zero exit
drains the node, and a tenant can cause one: any user's program that listens on
port 9400 on every address makes the result WARNING.

### NHC

Copy `gpuwarden.nhc` to the NHC scripts folder and add one line to `nhc.conf`:

```
* || check_gpuwarden_node
```

This only logs. Once the output is quiet on your nodes,
`* || check_gpuwarden_node --fail-on critical` lets NHC act on it. A setting
that is wrong on every node, such as missing device fencing, would then take
every node offline. Don't use `--fail-on warning` or `--fail-on unknown` here.
A tenant can cause both on purpose, for example by listening on port 9400, and
would take the node offline for everybody.

### Node Problem Detector

Pass `npd-gpuwarden.json` to `--config.custom-plugin-monitor`. The binary must
be in the NPD container, or on the host for an NPD service. The NPD image does
not have it, so build your own on top:

```dockerfile
FROM registry.k8s.io/node-problem-detector/node-problem-detector:v1.37.0
COPY gpuwarden /usr/local/bin/gpuwarden
```

The `gpuwarden` there is a Linux binary built with `CGO_ENABLED=0`. In a
DaemonSet, run the container with `hostPID`, `hostIPC` and `privileged`, mount
the node's `/` read only at `/host`, and keep `--root /host`. Give it `NODE_NAME`
from `spec.nodeName` and a ServiceAccount bound to the `system:node-problem-detector`
ClusterRole. The image's entrypoint turns on NPD's own log monitors, so add the
flag to the ones you use. For an NPD service on the host, remove the two
`--root` arguments.

The condition is `GPUIsolationProblem`:

| Status | Meaning |
|---|---|
| True | A check is at or above `--fail-on`: by default, only CRITICAL |
| False | No check is at that level and every check could be read |
| Unknown | Something could not be read, and no problem was found |

Alert on True and on Unknown. A WARNING leaves it False unless you add
`"--fail-on", "warning"` to the `args`. The reason is `GPUIsolationNodeCheck`
for False and Unknown, so read the status, not the reason. NPD's
`problem_gauge` metric is 0 for both False and Unknown, so it can't show that a
node is healthy. A True can turn into Unknown when a later run can't read what
it saw, or runs out of time.

Keep `skip_initial_status`. Without it NPD reports False each time it starts,
before the check has run, even over a problem it reported before. With it, a
new node has no such condition until the first run ends.

The checks that look at other processes need `hostPID` and enough privilege. On
a node with Slurm and no `privileged` they were UNKNOWN. Without `hostIPC` the
System V segments it sees are the container's own, so `leftover-shm` is UNKNOWN
unless it finds something else. On a node without Slurm these checks don't
apply, and the result can be OK without those settings. The `kvm-` checks on an
x86 node read the reference count of KVM, which needs no privilege. See
[KVM hosts](GUIDE.md#kvm-hosts) for what else they need.

What was run: NPD v1.37.0 with this config and binary in a privileged DaemonSet
on kind (Kubernetes v1.37.0), on a node without a GPU. The critical state was a
world writable `/dev/ipmi0` made inside the node, the unreadable one a link loop
in its place, and the warning a process listening on port 9400. It has not run
on a GPU node or as a host service.

### Confidential computing nodes

The hooks and examples need no change. On the nodes that should have SEV-SNP or
TDX, add `--expect-confidential`, for example
`* || check_gpuwarden_node --expect-confidential` in `nhc.conf`. Read
[what these checks can and can't show](GUIDE.md#confidential-computing-checks)
first, and don't let a tool drain nodes on them before the output is quiet.

### Inside Meta GCM

[`deploy/gcm/gpuwarden_check.py`](../deploy/gcm/gpuwarden_check.py) runs the
node check as a [GCM](https://github.com/facebookresearch/gcm) health check. It
uses GCM's check runtime, so the arguments, config file, logs, sinks, telemetry
record and exit codes are those of GCM's own checks. Meta has not reviewed or
endorsed it.

#### What it needs

GCM from source. Only commit `c8c4588` was tried. The released package on PyPI,
`gpucm` 0.0.2, is too old: it has no `gcm.health_checks.check_utils.runtime`,
and the check answers UNKNOWN and says so. Install it in its own Python
environment, here `/opt/gcm`. You need `git`, Python's `venv` module (the
`python3-venv` package on Debian and Ubuntu) and root to write `/opt/gcm`:

```bash
git clone https://github.com/facebookresearch/gcm.git && cd gcm
git checkout c8c45884bc7b7d4ad120bd6ce42a1c3f07e6b261
sudo python3 -m venv /opt/gcm
sudo /opt/gcm/bin/pip install -r requirements.txt
sudo /opt/gcm/bin/pip install --no-deps .
```

Use both `pip` commands. A plain `pip install .` takes a newer OpenTelemetry
that GCM does not import.

GCM's Debian package can't run the check. Its `health_checks` program has its
own Python built in and starts only GCM's command group
([`pyoxidizer.bzl`](https://github.com/facebookresearch/gcm/blob/c8c45884bc7b7d4ad120bd6ce42a1c3f07e6b261/pyoxidizer.bzl)).
We read that in the packaging source and did not build the package. Install
from source next to it.

#### Run it

GCM keeps its checks in a fixed list and loads none from outside. So the file
imports your installed GCM, adds one command to the `health_checks` group and
runs that group. Nothing in GCM changes, and GCM's own commands are still there
through it. The `health_checks` program itself doesn't get the new command.

Copy the file into a folder that only root can write to, keep the file owned by
root, and run it as root with `python3 -I`. Without `-I`, Python imports modules
from the script's folder and from `PYTHONPATH`.

```bash
sudo /opt/gcm/bin/python3 -I /usr/local/lib/gpuwarden/gpuwarden_check.py \
  check-gpuwarden CLUSTER nagios --log-folder /var/log/gpuwarden-gcm
sudo /opt/gcm/bin/python3 -I /usr/local/lib/gpuwarden/gpuwarden_check.py \
  check-gpuwarden CLUSTER app --log-folder /var/log/gpuwarden-gcm \
  --sink file -o file_path=/var/log/gpuwarden-gcm/results.jsonl
```

Always give an absolute `--log-folder` that only root can write to. GCM's
default, `healthchecks`, is relative to the current folder, and its log file
follows a symlink that someone else put there.

It runs `/usr/local/bin/gpuwarden`, or the program you name with `--gpuwarden`,
which has to be an absolute path. It passes on `--root`, `--slurm-conf-dir`,
`--min-uid`, `--allow-uid`, `--skip`, `--conf-compute-file`,
`--gpu-memory-file` and `--expect-confidential` from [node-check](GUIDE.md#node-check). In an `epilog`
it passes `SLURM_JOB_ID` as `--ending-job`.

There are two time limits. `--node-timeout` is node-check's own `--timeout`: 2s
unless set, at most 30s, and checks still running then are UNKNOWN. GCM's
`--timeout`, in whole seconds, is when the check stops waiting for the program
(300 unless set).

Settings can go in GCM's config file, `/etc/fb-healthchecks/config.toml` or the
one named with `--config`. The table name has a hyphen and the keys have
underscores:

```toml
[health_checks.check-gpuwarden]
log_folder = "/var/log/gpuwarden-gcm"
gpuwarden = "/usr/local/bin/gpuwarden"
# expect_confidential = true   # only on nodes that should have SEV-SNP or TDX
node_timeout = "10s"
```

GCM drops what it doesn't know without a word, so this check answers UNKNOWN
for:

- a key it doesn't have in its table;
- one of its own settings (`gpuwarden`, `skip`, `expect_confidential` and the
  others it passes on) directly under `[health_checks]` or above all tables;
- any other table with `gpuwarden` or `gpu-warden` in its name;
- a decimal number, or `true` or `false`, where a text or a whole number
  belongs;
- a `--config` file that is not there. A default config file that is missing is
  fine.

| Result | Exit code | When |
|---|---|---|
| OK | 0 | node-check says OK and at least one check ran |
| WARNING | 1 | node-check says WARNING |
| CRITICAL | 2 | node-check says CRITICAL |
| UNKNOWN | 3 | node-check says UNKNOWN, or there is no report to trust: no binary, a timeout, a crash, output that is cut or unreadable, an exit code that doesn't match the report, no check that ran, a usage error, a setting that would be ignored, no usable GCM |

As with GCM's other checks, `nagios` prints the state and the name only. `app`
and `--verbose-out` add the message. Characters outside ASCII are escaped.

Know this before you wire it up:

- In a Slurm Prolog or Epilog, always add `|| true`, or use the
  [hook scripts](#slurm) above instead. Keep it that way. Any non-zero exit
  drains the node, GCM has no switch to report without failing, and a tenant
  can cause one: any user's program that listens on port 9400 on every address
  makes the result WARNING, and a tenant can make it UNKNOWN too. With
  `|| true` the result still reaches the log and the sink, so alert from there.
  A refused setting, or a GCM that can't be imported, shows up only on stdout,
  with no record in the sink. So alert on missing records too.
- There is no GCM kill switch for it. Those are generated inside GCM.
- GCM's `--detach` is ignored here, also from the config file. In GCM it
  returns 0 before the check has run.
- If the sink can't be built, the check keeps its result and says on stderr
  that telemetry failed.
- GCM's Helm chart starts only the `health_checks` program, so it can't start
  this file. On Kubernetes, run `npd-gpuwarden.json` in the node's own Node
  Problem Detector or in a second one, with a different metrics port.

What was run: GCM at commit `c8c4588`, installed from its source with its locked
`requirements.txt`, on Python 3.12 in a container without a network. The real
`gpuwarden` binary judged made-up `/proc` and `/dev` trees and gave OK, WARNING,
CRITICAL and UNKNOWN through GCM's `file` sink. GCM has not run on a GPU node,
in a real Slurm Prolog or Epilog, under Nagios or with a network sink.
`tools/gcm-test.sh` repeats the tests.

### Reading GCM's data

GPUWarden does not read GCM's records. The per-GPU records that GCM's monitor
writes with its `file` sink carry no sample time, so they can't be joined with
anything, and their job fields come from the environment of a process on the
GPU, which the tenant controls; its Slurm job records add nothing to the `sacct`
and `scontrol` output that `correlate` already reads.

## DefectDojo

`scan --defectdojo <file>` writes DefectDojo's
[Generic Findings Import](https://docs.defectdojo.com/supported_tools/parsers/file/generic/)
JSON. Import and reimport were tested with
DefectDojo 3.6.200, using a Kubernetes manifest scan. It works for Kubernetes, OpenShift,
Slurm and InfiniBand scans. The test type in DefectDojo is
`GPUWarden Scan (Generic Findings Import)`.

The file name must end in `.json`. A path that is a symlink or anything else
than a regular file is refused. In a script, delete the old file first and stop
on any exit code but 0, 1 (findings) and 3 (incomplete): a mistyped flag exits 2
before GPUWarden can remove anything.

Run the scripts in a folder only you can write to, not in `/tmp`. GPUWarden
replaces only a file it wrote itself; any other file at the path is exit 2, and
so is one path for two outputs. The exports follow your umask (`umask 077` keeps
them private) and a file that exists keeps its mode. A scan killed while writing
can leave a `.gpuwarden-*.tmp` file in that folder. Delete it.

First upload. Keep the `test_id` from the answer:

```bash
rm -f gpuwarden.json
rc=0
gpuwarden scan --live --defectdojo gpuwarden.json || rc=$?
case $rc in 0|1|3) ;; *) exit "$rc" ;; esac
if [ ! -s gpuwarden.json ]; then
  echo "nothing uploaded: the scan wrote no file (exit $rc)" >&2
  exit 1
fi
curl -sS --fail-with-body -H "Authorization: Token $DD_TOKEN" "$DD_URL/api/v2/import-scan/" \
  -F scan_type="Generic Findings Import" -F file=@gpuwarden.json \
  -F product_type_name="Clusters" -F product_name="cluster-a" \
  -F engagement_name="GPUWarden" -F auto_create_context=true
```

Every later scan goes into the same test:

```bash
rm -f gpuwarden.json
rc=0
gpuwarden scan --live --defectdojo gpuwarden.json || rc=$?
case $rc in 0|1|3) ;; *) exit "$rc" ;; esac
if [ ! -s gpuwarden.json ]; then
  echo "nothing uploaded: the scan wrote no file (exit $rc)" >&2
  exit 1
fi
curl -sS --fail-with-body -H "Authorization: Token $DD_TOKEN" "$DD_URL/api/v2/reimport-scan/" \
  -F scan_type="Generic Findings Import" -F file=@gpuwarden.json -F test="$TEST_ID"
```

A reimport closes, by default, every finding in the test that the file no longer
lists (`close_old_findings`). A finding marked as false positive or risk accepted
stays that way.

### When there is no file

A missing finding must mean "checked and not found". So the file is not written,
and the scan exits 3 (or 1 when there are findings), if:

- a rule did not run, or ran on partial input, because something could not be
  read, such as a refused list or a cluster that doesn't say whether it is
  OpenShift;
- a rule ran but did not judge everything, for example namespaces guarded by
  Cilium policies, or a GPU node without a driver version label;
- a manifest file was skipped, or no objects were read.

Rules that don't apply (another platform, or `no-claim`) don't count.

### Accepting what a rule did not judge

A `not-judged` or `not-covered` note leaves the scan complete, but it stops the
DefectDojo file too: a tenant can turn a finding into "not judged" with an odd
value, and the next reimport would close it. Some of these notes never go away,
GPW-320 on a managed control plane for example. The refusal names the rules and
prints the flag that accepts them:

```bash
gpuwarden scan --live --defectdojo gpuwarden.json --accept-not-judged GPW-320,GPW-321
```

Accepting a rule means that a finding of that rule can be closed on reimport
without being fixed. List only rules you have looked at, not whatever the last
refusal printed. A rule that is not in the list still stops the file, an unknown
rule id is a usage error, and the file's description names what was accepted.
The other way out is `--defectdojo-partial` with `close_old_findings=false`,
which closes nothing.

`--allow-skipped` does not change this. A file left by an earlier scan at the
same path is removed, so a script can't upload it again.

Some clusters always have such a gap. `--defectdojo-partial` writes the file
anyway. Upload it with `-F close_old_findings=false` every time, and close fixed
findings by hand.

### Keep reimports safe

- Use one product per cluster. DefectDojo may mark equal findings of two
  clusters in one product as duplicates.
- Scan the same thing every time. Changing `--namespace`, `--platform`,
  `--platform-namespaces`, `--include-system`, `--rules`, `--config` or
  `--profile` can remove findings from the file, and DefectDojo closes them.
  Give a narrower scan its own test.
- A newer GPUWarden that retires or narrows a rule closes its old findings too.
- Don't add findings by hand to the test. A reimport closes them.

### What to expect

| DefectDojo field | Value |
| --- | --- |
| `title` | Rule id, kind, namespace and name. For a finding about the whole cluster, such as GPW-056, "on the cluster". DefectDojo changes the capitals |
| `description` | Rule id, object and fingerprint, with the exact names. No object for the whole cluster |
| `impact` | The finding's message, and for the whole cluster the object it was seen on |
| `severity` | `Critical`, `High`, `Medium` or `Low`, as the rule says |
| `mitigation` | The rule's remediation |
| `severity_justification` | Rule title and controls, the evidence level when the rule states one, and whether the finding is unconfirmed |
| `unique_id_from_tool` | The finding fingerprint |
| `vuln_id_from_tool` | Rule id |
| `date` | Day of the scan |
| `nb_occurences` | How many equal findings the scan had |

DefectDojo matches findings on title and description, which change only when
the fingerprint does. When it does, the old finding is closed and a new one
opens, and triage on the old one does not carry over. Another tenant, node or
pod showing up does not change it, unless the message lists who holds a role
or SCC and there is a new holder (see [EMBEDDING.md](EMBEDDING.md)). A reimport does not rewrite the text or severity of a finding it already
has. DefectDojo accepts files up to 100 MB by default, and the scan stops with
an error above that.

## OpenReports

`scan --openreports <file>` writes [OpenReports](https://github.com/openreports/reports-api)
objects (`openreports.io/v1alpha1`, release v0.2.1) as YAML: a `Report` for
each namespace with findings and a `ClusterReport`. The scanner only writes the
file. You apply it, with your own rights. Kubernetes and OpenShift scans only.

Install the two definitions once:

```bash
base=https://raw.githubusercontent.com/openreports/reports-api/v0.2.1/config/crd
kubectl apply -f $base/openreports.io_reports.yaml -f $base/openreports.io_clusterreports.yaml
```

Then, after each scan, replace the old objects with the new ones:

```bash
rm -f gpuwarden-reports.yaml
rc=0
gpuwarden scan --live --openreports gpuwarden-reports.yaml || rc=$?
case $rc in 0|1|3) ;; *) exit "$rc" ;; esac
label=app.kubernetes.io/managed-by=gpuwarden
if [ ! -s gpuwarden-reports.yaml ]; then
  echo "nothing applied: the scan wrote no file (exit $rc)" >&2
  exit 1
fi
# A scan that could not check everything must not replace the old results.
if grep -q 'result: "error"' gpuwarden-reports.yaml; then
  echo "nothing applied: the scan could not check everything (exit $rc)" >&2
  exit 1
fi
kubectl delete reports.openreports.io -A -l "$label" || exit
kubectl delete clusterreports.openreports.io -l "$label" || exit
kubectl apply --server-side -f gpuwarden-reports.yaml
```

A cluster that always has such a gap gets no new reports this way. The `error`
results in the file say what is missing.

Without the delete, the report of a namespace that is now clean keeps its old
findings.

With `--namespace`, the file holds the `Report` of that namespace and nothing
else, so delete only that one. In the script, add `--namespace "$ns"` to the
scan and replace the two `kubectl delete` lines with this one:

```bash
kubectl delete reports.openreports.io -n "$ns" -l "$label" || exit
```

Findings on cluster scoped objects and in other namespaces are not in that file.
A result named `outside-namespace` says how many of them this scan reported. A
full scan may find more, and only a scan without `--namespace` updates them.

| Result | Meaning |
| --- | --- |
| `fail` | A finding. `policy` is the rule id, `resources` the object |
| `pass` | The rule ran on everything it reads and found nothing. Not written with `--namespace`, when manifest files were skipped, when no objects were read, when objects in system namespaces were left out (a `--live` scan without `--include-system` leaves them out) or under a [declaration](#when-no-rule-passes) |
| `skip` | The rule does not apply (another platform, or no claim), did not judge everything, or says what a passing setting does not cover. Also `system-namespaces` when some were left out (then no rule passes), and `outside-namespace` with `--namespace` |
| `error` | The rule could not run, or files or objects were not read |

The objects are named `gpuwarden`, and `gpuwarden-2` and so on when one would
grow past about 512 KiB. Without `--namespace`, findings on cluster scoped
objects, and on namespace names that Kubernetes would refuse, are in the
`ClusterReport`. A `Report` can only be applied where its namespace exists.

Who can read reports in a tenant namespace can read what is weak there, so check
your roles first. Who can write them can change them, so treat them as a view
and keep the JSON report as the record.

[Policy Reporter](https://github.com/kyverno/policy-reporter) reads these
objects. Its own quick start:

```bash
helm repo add policy-reporter https://kyverno.github.io/policy-reporter
helm repo update
helm install policy-reporter policy-reporter/policy-reporter \
  -n policy-reporter --create-namespace --set ui.enabled=true
kubectl port-forward service/policy-reporter-ui 8082:8080 -n policy-reporter
```

See [what was tried in a viewer](#what-was-tried-in-a-viewer).

## PolicyReport (wgpolicyk8s.io)

Many viewers still read the older `wgpolicyk8s.io/v1alpha2` kinds and not
OpenReports. `scan --policyreport <file>` writes a `PolicyReport` for each
namespace with findings and a `ClusterPolicyReport`. The results, names, size
limits and rules for incomplete scans are the ones described for
[OpenReports](#openreports). The one difference in content is that these
objects have no `source` of their own, only one in each result.

Use one of the two formats in a cluster, not both. See below for why.

Install the definitions once. Skip this if the cluster has them already, for
example because Kyverno installed them:

```bash
base=https://raw.githubusercontent.com/kubernetes-sigs/wg-policy-prototypes/ed0ca5a1c7788055074c7500915b76fc4518ed33/policy-report/crd/wgpolicyk8s.io/v1alpha2
kubectl apply --server-side -f $base/wgpolicyk8s.io_policyreports.yaml -f $base/wgpolicyk8s.io_clusterpolicyreports.yaml
```

That file also serves `v1beta1` and stores objects as `v1beta1`, with the same
fields as `v1alpha2`. The output was checked against both. We have not tried it
with the definitions that Kyverno or other products install.

Then, after each scan:

```bash
rm -f gpuwarden-policyreports.yaml
rc=0
gpuwarden scan --live --policyreport gpuwarden-policyreports.yaml || rc=$?
case $rc in 0|1|3) ;; *) exit "$rc" ;; esac
label=app.kubernetes.io/managed-by=gpuwarden
if [ ! -s gpuwarden-policyreports.yaml ]; then
  echo "nothing applied: the scan wrote no file (exit $rc)" >&2
  exit 1
fi
# A scan that could not check everything must not replace the old results.
if grep -q 'result: "error"' gpuwarden-policyreports.yaml; then
  echo "nothing applied: the scan could not check everything (exit $rc)" >&2
  exit 1
fi
kubectl delete policyreports.wgpolicyk8s.io -A -l "$label" || exit
kubectl delete clusterpolicyreports.wgpolicyk8s.io -l "$label" || exit
kubectl apply --server-side -f gpuwarden-policyreports.yaml
```

With `--namespace`, do as described for OpenReports and delete only
`policyreports.wgpolicyk8s.io -n "$ns"`.

### Which viewers read what

This comes from reading the source of each release.

| Viewer | Reads | Results with source `gpuwarden` |
| --- | --- | --- |
| [Policy Reporter](https://github.com/kyverno/policy-reporter/tree/v3.11.2) 3.11.2 | Both groups, whichever is installed | Shown. The default source filter names Kyverno sources only |
| [Policy Reporter](https://github.com/kyverno/policy-reporter/tree/v2.20.2) 2.20.2 | `wgpolicyk8s.io` only | Shown |
| [Headlamp Kyverno plugin](https://github.com/headlamp-k8s/plugins/tree/kyverno-0.1.0/kyverno) 0.1.0 | `wgpolicyk8s.io/v1alpha2` only | Shown in the report lists and details |
| [Headlamp Kyverno plugin](https://github.com/headlamp-k8s/plugins/tree/kyverno-0.2.0-alpha/kyverno) 0.2.0-alpha | `wgpolicyk8s.io/v1alpha2` only | Shown in the report and violation pages. The pages for one Kyverno policy count only source `kyverno`, and the Overview page asks for Kyverno's own definitions |

The Headlamp plugin has not been run with GPUWarden.

### What was tried in a viewer

We used a throwaway `kind` cluster (Kubernetes 1.35.8), with the objects from
a scan of the broken manifests in `test/fixtures/bad` applied with
`kubectl apply --server-side`.

| Viewer | Format | What was seen |
| --- | --- | --- |
| Policy Reporter 3.11.2 (chart 3.11.2) | OpenReports | The REST API had as many results as the file for each status, counted separately for cluster and namespace results. The web UI showed findings, severities, and `pass` and `skip` rules |
| Policy Reporter 3.11.2 (chart 3.11.2) | PolicyReport | Same counts, this time with an unread manifest, so with an `error` result. Web UI not opened |
| Policy Reporter 2.20.1 (chart 2.24.1) | PolicyReport | Same counts. The web UI showed `fail`, `error` and `skip` results with their severities |

The API server returned every PolicyReport object with the results and summary
that were in the file.

With both formats applied at once, Policy Reporter 3.11.2 showed each result
once, not twice. But after the PolicyReport objects were deleted it showed
nothing at all, although the OpenReports objects were still there. So apply one
format only. If you switch, delete the old objects first, then apply the new
ones.

## OCSF output

`scan --ocsf <file>`, `anomaly --ocsf <file>` and `correlate --ocsf <file>`
write events of the [Open Cybersecurity Schema Framework](https://schema.ocsf.io/1.3.0/),
release 1.3.0, one JSON object per line. GPUWarden only writes the file.
Getting it into a product is your pipeline's job.

The same path can be used again: a file GPUWarden wrote is replaced, and any
other file is left alone with exit 2. This goes for `--openreports` and
`--policyreport` too. The file is checked record by record, so its size doesn't
matter, and one foreign record anywhere in it is enough to leave it alone.

```
gpuwarden scan --live --ocsf scan.jsonl
gpuwarden anomaly --in telemetry.jsonl --ocsf anomaly.jsonl
gpuwarden correlate --telemetry telemetry.jsonl --flows flows.jsonl --ocsf correlate.jsonl \
  --platform-namespaces gpu-operator
```

Why 1.3.0: Amazon Security Lake
[says](https://docs.aws.amazon.com/security-lake/latest/userguide/custom-sources.html)
its custom sources support "OCSF version 1.3 and earlier" (read on 2026-12-24).

| Command | Class | What gets a line |
| --- | --- | --- |
| `scan` | Compliance Finding (2003) | Each finding, and what each rule did: passed, not judged or not applicable |
| `anomaly` | Detection Finding (2004) | Each finding, each rule not judged in full, each other gap, and that it ran |
| `correlate` | Detection Finding (2004) | Each finding, each rule or layer not judged in full, and that it ran |

Each file holds one class, as a Security Lake custom source needs.

### Severity

| GPUWarden | `severity_id` | `severity` |
| --- | --- | --- |
| critical | 5 | Critical |
| high | 4 | High |
| medium | 3 | Medium |
| low | 2 | Low |
| Not a finding: what a rule did, a gap, or that a run happened | 1 | Informational |

A severity GPUWarden doesn't know would be 0, Unknown. A filter that drops
Informational events also drops the gaps, so keep them if you want to know what
was not checked.

### Status and resources

A finding has `status_id` 1, `status` `New`. GPUWarden keeps no record of what
you have reviewed, so every run says New again. Lines that are not findings
(what a rule did, a gap, that a run happened) have no `status_id`. In a scan,
whether a check passed is in `compliance.status_id`, below, not in `status_id`.

Each resource of a finding has a `uid` made of its type, what tells two of that
name apart, and its name: `Pod/<namespace>/<name>`, `Node/<name>`,
`GPU/<node>/<index>`, `Job/<id>`. So the same pod has one `uid` in all three
files. `correlate` also sets `resources[].owner.name` to the tenant on the pod
and the job, when it knows the tenant: the namespace, or for Slurm the account
or user. `scan` and `anomaly` set no owner.

### Not judged is not a pass

In a scan, `compliance.status_id` says what happened:

| `status_id` | `status` | `status_code` | Meaning |
| --- | --- | --- | --- |
| 3 | Fail | `fail` | A finding |
| 1 | Pass | `pass` | No finding, and nothing about the rule or the input was left unjudged |
| 2 | Warning | `not_judged` | Not run, not judged in full, or not covered. OCSF uses Warning for missing information |
| 99 | Not applicable | `not_applicable` | The rule is for another platform, or needs a claim you did not make |

No rule is reported as passed when an input was not read, when no object was
read, with `--namespace`, or when objects in system namespaces were left out. A
`--live` scan leaves those out unless you add `--include-system`, so it usually
reports no pass at all. OpenReports and PolicyReport follow the same rules for
a pass.

#### When no rule passes

Some options make rules look away, and GPUWarden has no list of which rules.
Under any of these, no rule is reported as passed. Each rule without a finding
is `not_judged` (`skip` in OpenReports) and names the option, and a
`declarations` line says the same once:

- `--platform-namespaces`, also when a `--profile`, a config file or a tenant
  map fills it
- `tenantNamespaces`, `confidentialHandlers` or `ordinaryHandlers` in a config
- `--system-namespaces`
- `--tenant-label` or a tenant map, when what the grouping took out could not be
  counted

Where the scan does have the list, only the rules on it lose their pass: those
with a finding kept out by `--slurm-namespaces`, and those where the tenant
grouping removed one.

Each scan file also has a line `gpuwarden/run/scan` with the number of rules,
findings and objects, so a scan with a small catalogue of your own does not look
like a full one. It is `status_id` 99 and `status_code` `run`.

A Detection Finding has no pass. A gap is a line with `status_code`
`not_judged`, `not_evaluated`, `degraded`, `not_applicable`, `unreadable`,
`absent`, `empty` or `note`, and the reason in `status_detail`. `anomaly`
writes one `degraded` or `not_evaluated` line for each rule that lacked some or
all of an input. An option that takes something out of what is reported, such
as `--host-allow`, `--known-peers`, `--platform-tenants`,
`--platform-namespaces` or `--ignore-namespaces`, gets a line too. Each file
also has a line with `status_code` `run` that lists
what was evaluated, so a run with no finding is not an empty file.

### Finding uid

`finding_info.uid` is the same from run to run for the same problem.

- A scan finding uses the report's `fingerprint`.
- An anomaly finding is hashed from its id, node, namespace, pod, subject and
  metric. A new score or count keeps the uid.
- A correlate finding is hashed from its id and the entities it names, the
  process id included. When a second finding of one run names the same ones, its
  start time is added. If the earlier one leaves the recording, the later one
  takes over its uid.
- What a rule did is `gpuwarden/<pass|skip|error>/<rule>`, a gap is
  `gpuwarden/<status_code>/<what it is about>`, and the run line is
  `gpuwarden/run/<command>`.

A time before 2000, or more than a day after the run, is replaced with the time
of the run. The recorded one is in `unmapped.original_time`, or
`original_start_time` and `original_end_time`.

The uid does not name the cluster. If you collect from several, add that in your
pipeline, or use `unmapped.cluster_context` of a live scan.

Every event is `activity_id` 1, Create. GPUWarden sends no Update or Close, and
a finding that goes away just stops showing up.

### Text from tenants

Names, messages and reasons can hold text that a tenant chose. Control,
direction and line separator characters become spaces and long text is cut.
The text only goes into free text fields. No URL field, `references` or
`observables` is written. A viewer may still turn an address inside a message
into a link, so treat such text as untrusted.

Events hold names of pods, namespaces and nodes, and lists of weak spots. Keep
the file as private as the report.

### Read the files with Tenzir

[Tenzir](https://github.com/tenzir/tenzir) is a pipeline engine that knows the
OCSF classes and fields. It is a command line tool, not a dashboard. It runs
from a container image on your machine, with no account and no network. The
engine is under the Apache 2.0 license since release 7.0.0. These steps were run
with Tenzir 7.0.0.

Write the three files into one folder, here `ocsf/`:

```sh
mkdir -p ocsf
gpuwarden scan --dir test/fixtures/bad --ocsf ocsf/scan.jsonl
go run ./tools/synth -out telemetry.jsonl
gpuwarden anomaly --in telemetry.jsonl --ocsf ocsf/anomaly.jsonl
go run ./tools/synth -scenario s2-obvious -seed 1 -dir synth
gpuwarden correlate --telemetry synth/telemetry.jsonl --sacct synth/sacct.txt \
  --flows synth/flows.jsonl --platform-tenants monitoring \
  --slurm-nodes 'slurm-node-[0-1]' --ocsf ocsf/correlate.jsonl
```

The scan exits 1, as it has findings.

OCSF writes a time as a number of milliseconds. Tenzir wants its own time type
and would set a plain number to `null`, so convert the times before
`ocsf_cast`. Put this in `load.tql`:

```
from_file "/data/*.jsonl" { read_ndjson }
time = from_epoch(time * 1ms)
if start_time? != null {
  start_time = from_epoch(start_time * 1ms)
  end_time = from_epoch(end_time * 1ms)
  finding_info.first_seen_time = from_epoch(finding_info.first_seen_time * 1ms)
  finding_info.last_seen_time = from_epoch(finding_info.last_seen_time * 1ms)
}
this = ocsf_cast(this)
this = ocsf_derive(this)
```

`ocsf_cast` holds each event to the class and version it names, and warns about
a field the class does not have or a required one that is missing.
`ocsf_derive` checks that each id goes with its caption.

Count the lines by class, severity and status:

```sh
tenzir() {
  docker run --rm -i --network none -v "$PWD/ocsf:/data:ro" \
    ghcr.io/tenzir/tenzir:v7.0.0@sha256:945bf8b7f054088a4cf130460b3a154847efd2f2dc35511b79aeefe4c91289db \
    run "$1"
}
tenzir "$(cat load.tql)
summarize class_name, severity, status?, compliance?.status?, status_code?, count=count()
sort class_name, severity"
```

List what was not judged:

```sh
tenzir "$(cat load.tql)
where compliance?.status_id? == 2 or status_code? in [\"not_judged\", \"not_evaluated\", \"degraded\", \"unreadable\", \"absent\", \"empty\"]
select class_name, title=finding_info.title"
```

In the first result, read a scan line by `compliance.status` and a detection
line without a `status` by `status_code`. A line with `compliance.status`
`Warning`, or one of the codes above, is not a pass.

### What was tested

The tests check every kind of line against a
[shortened copy](../pkg/ocsf/testdata/NOTICE) of the 1.3.0 class and object
definitions: known attributes only, required ones present, types and enum
values.

The files of all three commands, from the bad fixtures and synthetic telemetry,
were also checked with the official
[OCSF server](https://github.com/ocsf/ocsf-server) (commit `b573f34`) run
locally on the 1.3.0 schema, compiled with `ocsf-schema-compiler` 1.1.1: 435
events, 0 errors, 0 warnings. With the server's extra option to warn about
recommended attributes that are left out, it lists many, such as `observables`,
`confidence_id` on scan lines and `resources[].owner` where no owner is known.

Tenzir 7.0.0 read the same files with the steps above.

Not tried:

- No SIEM or data lake has ingested these files.
- Security Lake takes custom sources as Parquet files, partitioned by region,
  account and day. GPUWarden writes JSON lines. Converting and uploading is not
  built or tried.
- No OCSF profile is declared, so the `cloud` attributes are not set. Whether a
  product needs them was not checked.

## SARIF output

`gpuwarden scan --dir <manifests> --sarif <file>` writes SARIF 2.1.0, so GitHub
code scanning can show findings for manifests. A workflow to copy is in
[examples/gpuwarden-code-scanning.yml](examples/gpuwarden-code-scanning.yml).
It uses the composite action in [action.yml](../action.yml), which builds
GPUWarden from the source at the commit you pin. The workflow was tried once in a
pull request on GitHub: each finding showed up at the first line of its object, a
fixed one closed on its own, and an incomplete scan was not uploaded.

The action needs Go on the runner. `ubuntu-latest` has it and `ubuntu-slim`
does not. It does not install Go or change `PATH` or `GOTOOLCHAIN` for your other
steps. It builds with new module and build caches, so each run downloads the one
dependency again and checks it against `go.sum`. If the build fails, the step
exits 2. If the
runner's Go is older than `go.mod` asks for, Go downloads that toolchain and
checks it against the Go checksum database. The `directory` input has no
default, and should hold manifests only: a `tsconfig.json` with comments, a JSON
patch or an unrendered Helm template cannot be read, and each one makes the scan
incomplete. Files that are not Kubernetes objects, such as Helm values, are
ignored with a note. Scan rendered output, see the
[guide](GUIDE.md#yaml-that-means-something-else-to-kubectl).

The format follows GitHub's
[SARIF support for code scanning](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support)
and is tested against the
[OASIS schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json).

### Severity

| GPUWarden | SARIF `level` | `security-severity` | GitHub shows |
|---|---|---|---|
| critical | error | 9.5 | Critical |
| high | error | 8.0 | High |
| medium | warning | 5.5 | Medium |
| low | note | 2.0 | Low |

GitHub takes the security severity from the rule, not from the result. A few
findings are milder than their rule (some capabilities in GPW-005, an open
Kueue ClusterQueue in GPW-052). Their `level` says so, but GitHub shows the
rule's severity.

### Files and lines

An alert points at the line where the object starts, not at the field that is
wrong. That holds for each document of a multi-document file and each item of a
`List`. So when a pull request changes a field inside an existing object, the
alert may not be drawn on the diff: GitHub only does that when the alert's line
is part of the change. The alert is still listed for the pull request, and the
job fails.

Lines are counted the way Git counts them. YAML also ends a line at a lone
carriage return, U+0085, U+2028 and U+2029, and those are not counted.

Paths are relative to the root of the git repository that holds the `--dir`
directory, so a checkout into a subfolder of a workspace works. If no `.git` is
found there or above, the scan stops with exit 2. It also stops when `--dir` goes
through a symlink that sits in one repository and leads into another. With `actions/checkout` and
`path:`, give `upload-sarif` the same folder as `checkout_path`. If `--dir` is
inside a submodule, paths are relative to the submodule, which GitHub does not
match against the outer repository: scan from the outer repository's own files.

A file reached through a symlink inside `--dir` is reported under its real path,
and once. No absolute path is written, and no path outside `--dir`.

Names from manifests are escaped in messages, so they cannot form links or
mention a user: brackets get a backslash, and `://`, `www.` and a leading `@` are
written with `\u002f`, `\u002e` and `\u0040`. An
object with only `generateName` is shown as that prefix followed by `*`.

### Alert identity

An alert is identified by the finding's fingerprint, the same value as
`fingerprint` in the JSON report, together with the file. The fingerprint is
made from the rule, the object (API group, kind, namespace, name), the affected
namespace and the problem, see
[EMBEDDING.md](EMBEDDING.md#the-same-finding-in-two-scans). Line numbers are not
part of it, so an alert stays the same when its object moves within the file, or
when other objects and files come before it. It also stays when only changing
data in the message is different, such as the list of tenants that share a GPU.

Two findings of one rule in one file are two alerts, since they are about
different objects or problems. The same object written twice in one file is told
apart by order. An object with only a `generateName` has no name, so that prefix
is used too.

An alert closes and a new one opens when the file or the object is renamed.
GitHub also does that when the same result is
[reported in another file](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support),
whatever its fingerprint says. This matters for a problem of the whole cluster,
such as a vulnerable version (GPW-056), which is reported on one object that shows
it. Its fingerprint leaves out the file and the object, but when an object in
another file takes its place, expect GitHub to close the alert and open a new one.

GitHub reads only `primaryLocationLineHash`, so the identity is stored under that
name. The bare fingerprint is next to it as `gpuwarden/v1`, to match an alert
with the JSON report. The `upload-sarif` action computes its own
`primaryLocationLineHash`, sees that one is already there, keeps it and logs a
warning for each result.

### Incomplete scans

GitHub closes the alerts that are missing from a new upload, and it ignores the
SARIF `invocations` object. So:

- `invocations[0].executionSuccessful` is `false` when a file or object was not
  checked, a rule could not run, no Kubernetes object was found, no object is in
  the `--namespace` you named, or results were cut. A notification says why.
  This is also true with `--allow-skipped`, which only changes the exit code.
- What you left out with `--system-namespaces` or `--namespace`, and files that
  were ignored because they hold no Kubernetes object, are in notifications too.
  They do not make the scan incomplete.
- A rule that ran and could not judge something, or that says what a setting
  leaves open, gives a note or a warning. Rules for another platform, or for
  confidential computing that nothing claims, are listed as not applicable. None
  of these makes the scan incomplete. So a change to a value that can be read but
  that the rule does not know, such as an unknown StorageClass provisioner, can
  still close an alert. Look at the notes of a scan that closes one. A value of
  the wrong type makes the scan incomplete instead.
- Each file or object that was not checked is also a result (GPW-000, medium),
  so it is visible in GitHub.
- The example workflow uploads a branch scan only when it is complete. In a
  pull request it also uploads an incomplete one that has results.
- When the scan cannot run (exit 2), no file is written. If the command line was
  valid and `--dir` is a directory in a repository, an older file at the same
  path is removed first, but do not count on that: check the exit code. A directory where every manifest fails to parse is
  such a case.

If you upload the file with your own workflow, check `executionSuccessful`
first. A scan narrowed with `--namespace` or `--system-namespaces`, uploaded under
the same category as a full scan, closes the other alerts.

### Limits

- `--dir` only. `--live`, `--slurm`, `--slurm-dir`, `--fabric-dir` and
  `--ufm-dir` are refused, because their findings have no file and line.
- The output name must end in `.sarif` or `.sarif.json`.
- One category per scanned directory. If you scan two directories for the same
  commit, give each upload its own `category`.
- GitHub rejects a run with more than 25,000 results, so the rest are cut and
  the scan counts as incomplete. It displays at most 5,000, most severe first.
- Helm templates and Kustomize overlays are read as they are on disk. Render
  them first, and note that alerts then point at the rendered files, which have
  to be committed for GitHub to show them.
- The tool does not know about pull requests: it scans the whole directory.
