# Collect

`gpuwarden collect` runs several sources in one go and records how complete
each one is. It adds no converter of its own: a source is read by the same code
as [`gpuwarden events`](events-schema.md#saved-records) or
[`gpuwarden flows`](flows-schema.md).

```bash
gpuwarden collect --config collect.yaml --out /data/runs
```

## Configuration

```yaml
# Who collects, by default the host name. Set it in a cluster, where the
# host name is new on every run. Give two collectors two names.
collector: cluster-a
# How often this is meant to run. correlate --collection uses it to see a
# missing run between two others.
every: 1h
sources:
  - name: jobs              # lower case letters, digits and -; part of the file name
    type: kube
    live: true              # read the cluster; or give in: with saved files
    # namespaces: [team-a]  # only these, with live
  - name: slurm
    type: sacct
    in: [/data/in/sacct.txt]
    maxAge: 2h              # partial when the file is older
    options: {sacct-tz: UTC}
  - name: flows
    type: netobserv
    in: [/data/in/flows.jsonl]
    options:
      cluster-cidr: [192.0.2.0/24]
      external-cidr: ["0.0.0.0/0", "::/0"]
```

Unknown keys and options are refused.

A saved file must show that it is what it should be: a `sacct` header, a
line in the format of the log, a JSON object. A file of error text makes the
source `partial`, and so does a file of 0 bytes. When an export really is 0
bytes at times, such as the journal of a quiet hour, set `allowEmpty: true` on
the source. It covers 0 bytes only, never content that cannot be read, and the
manifest and the notes of `correlate` say when it was used.

Save only standard output, so that a quiet hour really is 0 bytes. `journalctl`
needs `-q`, or it writes `-- No entries --`
([source](https://github.com/systemd/systemd/blob/main/src/journal/journalctl-show.c)).
`ausearch` writes `<no matches>` to standard error
([source](https://github.com/linux-audit/audit-userspace/blob/master/src/ausearch.c)).

For `sshd-log` any syslog line counts, also one of another program. So a file
that holds only other lines is `ok` with 0 records. Check that what you save is
the log that `sshd` writes to.

| type | input | options |
|---|---|---|
| `sacct` | saved `sacct` output | `sacct-tz` |
| `kube` | the cluster (`live`), or saved `kubectl get pods,jobs -A -o json` | `audit` |
| `sshd-journal` | saved `journalctl -q -o json --all` | |
| `sshd-log` | saved `secure` or `auth.log` | `log-year`, `log-tz` |
| `ps` | saved `ps` output | `node`, `listpids` |
| `auditd` | saved `audit.log` | `node` |
| `rdma` | this node (`live: true`), see [RDMA records](CORRELATE.md#rdma-records) | `node`, `qp`, `cm-id`, `root` |
| `node` | this node's cgroups (`live: true` with `cgroup-root`), or saved `cadvisor` and `ss` answers | `node`, `cadvisor`, `ss`, `cluster-cidr`, `cgroup-root`, `interval`, `samples` |
| `netobserv` | saved NetObserv export | `cluster-cidr`, `external-cidr`, `known-backend`, `sampling`, `node-traffic`, `skew`, `service-limit-gib`, `max-records` |

A `node` source takes its input in `options`, not in `in`, and each `ss` file
is given as `time=file` ([node records](CORRELATE.md#node-records)). With
`cgroup-root` it waits `interval` between `samples`, and the sources after it
wait too. A `node` source is `partial` when no `cadvisor` series has two
samples, or when `cgroup-root` holds no cgroup of Kubernetes or Slurm. In the
first run that has the source, one saved scrape is normal: the source says
`needs a second scrape` and `collect` does not exit 3 for it.

The options are the flags of the same name of `events` and `flows`. `rdma`
needs the host PID namespace and `/sys` and `/proc` of the node, so run it by
hand on the node; the manifests here do not give a pod that.

## What a run writes

A folder `run-<time>-<id>` with one JSON lines file per source and
`manifest.json`. The folder is readable by its owner only, and so are the files.
It is given its name when the run has ended, so a run that was killed leaves no
run folder. Its temporary folder is removed by the next run.

The manifest lists every configured source with `status`:

- `ok`: the input was read in full. `records` can be 0: a source with nothing
  to report is not a failure.
- `partial`: something could not be read, judged or kept. The file name ends in
  `.jsonl.partial`, so `*.jsonl` does not pick it up.
- `failed`: there is no file.

`reason` is in fixed words. The details are in the log of the run, under the
name of the source.

One failing source does not stop the others. The exit code is 0 when every
source is `ok`, 3 when one failed or is partial, and 2 for a usage error, when
nothing could be written, or when another run is writing to the same folder.
`--allow-skipped` changes the exit code for partial sources only. It never
changes the manifest.

The manifest and its hashes catch accidents: a failed source, a cut or missing
file, a file added by hand. They do not protect against somebody who can write
to the folder, who can change both.

## Checking a collection

```bash
gpuwarden correlate --collection /data/runs/run-20260302T060700Z-1a2b3c4d \
                    --collection /data/runs/run-20260302T070700Z-5e6f7a8b
```

See [A collection](CORRELATE.md#a-collection). Two limits:

- A run that never started leaves nothing. Between two runs that were given,
  `every` shows it. Before the first or after the last one, only the covered
  time in the notes does.
- Every run converts whatever its saved files hold. `correlate` reads files
  with the same content once, and says which. When two runs give the same file,
  their export did not change between them; `maxAge` makes that source
  `partial`. Two exports that only overlap are read in full, and `correlate`
  sees those records twice.
- `every` is judged per collector and source. Two collectors with one name
  would hide each other's gaps.
- A host name that changes on every run, such as with `docker run --rm` from
  cron, makes every run look like a new collector. Without `every` that hides
  every gap. With it, each old name looks like a collector that stopped, so
  `correlate` exits 3 although no run is missing. Set `collector:` there.
- Renaming a source or a collector looks like losing the old one, and so does
  removing a node that has its own collector name. `correlate` exits 3 until
  the runs from before the change leave the time you give it. To end that,
  pass `--collection` only the runs from after the change, or move the older
  run folders out of the way. Keep them if you still need what they hold.
- The first scrape of a `node` source is only excused when no earlier run
  that you pass has the source.

## Keeping and removing

`--keep` (default 168h) removes older runs after a new one was written, and
never the newest run in which every source was `ok`. `--keep 0` removes
nothing. Only run folders of this command are touched, and links are not
followed. A run folder whose manifest cannot be read is left for you to look
at, and so keeps its files.

The files hold user names, pod names and addresses.

## In a cluster

`deploy/collect/` has a CronJob that reads pods and Jobs every hour:

```bash
kubectl apply -f deploy/agent/00-namespace.yaml
# Set the image in deploy/collect/04-cronjob.yaml first.
kubectl apply -f deploy/collect/
```

`kubectl apply -f` does not read `deploy/collect/namespaced/`. To read only
some namespaces, leave out the ClusterRole and its binding from
`01-rbac.yaml`, apply `namespaced/rbac.yaml` in each of them, and set
`namespaces:` in the configuration. Check the names: with the ClusterRole, a
namespace that does not exist reads as one without pods or Jobs.

The account has get and list on pods and Jobs. It cannot write, read Secrets or
logs, or exec into a pod. A pod spec does show environment values written in
it, so treat the account as one that can read them. `gpuwarden` asks for one
page at a time and drops everything but the fields it uses before it keeps a
page. The answer of the API server is never written to disk.

The first line of an error of `kubectl` goes to the log as it is. If you run
`collect` by hand with a login plugin, check that it prints no token there.

The live read has a time limit. The converters of saved files have none of
their own; the deadline of the Job bounds them.

The other sources need files that something else saves into a volume you add.
Do not give this pod host paths, the host PID namespace, audit or login logs,
Slurm credentials, or `nodes/proxy`, which allows
[more than it looks](https://kubernetes.io/docs/concepts/security/rbac-good-practices/#access-to-proxy-subresource-of-nodes).

## Memory

In a `kind` cluster with 20,010 made-up Pending pods and 5,001 suspended Jobs,
the CronJob of `deploy/collect/` peaked at 229 MiB of its 1 GiB and finished in
about 16 seconds. That is one measured run. With 5,000 pods and 1,000 Jobs it
used at most 125 MiB. These pods never ran, so their status was almost empty.
Real ones are often larger.

## Not tried

The manifests ran on `kind` clusters only. They have not run on OpenShift or on
a cluster with thousands of real pods. The saved-file readers have the same
limits as under [saved records](events-schema.md#saved-records).
