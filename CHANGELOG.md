# Changelog

Changes that users notice. Each release has a dated section, and its text is
the text of the GitHub release. The version rules are in
[docs/RELEASING.md](docs/RELEASING.md#version-numbers).

## Unreleased

## 0.7.0 - 2026-12-31

### Before you upgrade

- `node-check` now judges NVIDIA GPUs bound to VFIO without
  `--gpu-memory-file`. A host that passes GPUs to virtual machines can go from
  exit 0 to WARNING (two such GPUs in one IOMMU group, or one without a group).
  Any host with a PCI device that can't be read can go to UNKNOWN, whether it
  has a GPU or not. With the file, two passthrough GPUs in one group are a
  WARNING too, where they were a note on an OK result. If both go to the same
  virtual machine this is fine: skip the check with `--skip gpu-iommu`.
- On a KVM host with an old NVIDIA vGPU Manager, `node-check` now reports
  WARNING. A scan can show a new GPW-056 finding for such a manager too.
- `node-check` has new checks for hosts that run KVM virtual machines or have
  an NVIDIA GPU bound to VFIO. Such a host can go from exit 0 to:
  - WARNING: kernel samepage merging on or merged pages left (some
    distributions turn it on with QEMU), a CPU flaw that a guest can use and
    that is not mitigated (as with `mitigations=off`), unsafe VFIO module
    settings, ACS off above a passthrough GPU, a PCIe switch port without ACS
    above one with a device beside it in another IOMMU group (some switches are
    like this as delivered), a passthrough GPU that Linux
    can't reset, or libvirt's TCP port without TLS and without GSSAPI only.
  - CRITICAL: a VFIO group or device file open to every user, libvirt's socket
    open to every user with authentication off, or its TCP port without TLS or
    authentication. The first is reported on any host.
  - UNKNOWN (exit 3): a CPU flaw whose text `node-check` does not know (a text
    in which the kernel says "Unknown" is only named in the message); on a
    host with a GPU bound to VFIO, a run without root, which can't read the
    PCIe configuration; where KVM is built into the kernel (as on arm64), a
    run that can't read the files of a hypervisor process. On x86 a run
    without root judges the other checks as root does.

  Leave a check out with `--skip`, for example `--skip kvm-ksm`.

### Added

- The NVIDIA vGPU Manager is compared with NVIDIA's own rows for it, which have
  other numbers than the ordinary driver. `node-check` has a new check,
  `vgpu-manager`, that knows such a host from `/sys`. GPW-056 reads the version
  from the GPU Operator's manager pods, DaemonSet or ClusterPolicy, and, in a
  cluster inside vGPU machines, the version of the host below from a node
  label. A version that can't be read is listed as not judged, and so is a node
  labeled for vGPU with no manager in sight. A scan can't see a manager
  installed by hand on a node without such a label; run `node-check` there. A
  node that runs a manager pod in a proven platform namespace is no longer
  compared with the ordinary driver list, and a note names it. A driver finding
  about a node labeled for vGPU says so and stays. None of this has been tried
  on a real vGPU host
  ([what is judged](docs/GUIDE.md#vgpu-manager)).
- `node-check`: `kvm-acs`, `kvm-gpu-reset`, `kvm-cpu-mitigations`,
  `kvm-vfio-params`, `kvm-ksm`, `kvm-libvirt-socket` and `kvm-vfio-device`
  check a KVM host. They are not applicable on nodes without virtual machines,
  VFIO devices or libvirt.
- `gpuwarden scan --libvirt-dir` and `scan --proxmox-dir` check the saved
  settings of the virtual machines of one KVM host: IOMMU groups and writable
  disks shared by two tenants, confinement and user of QEMU, an open QEMU
  monitor, 3D graphics, machine types, extra QEMU options and open VNC or SPICE
  (GPW-401 to 409). An optional `vms.txt` names the VMs of the host, so that a
  VM that was not saved is noticed. See [KVM and Proxmox hosts](docs/GUIDE.md#kvm-and-proxmox-hosts).
  They were tried on made-up files only, not on files from a real host.
- `gpuwarden verify b8` checks whether a pod of a tenant can read the metadata
  service of the machine below it at `169.254.169.254`, on the OpenStack, EC2
  and NoCloud style paths. It says which paths answered and whether an answer
  looks like user data, a password or a key, and never keeps or shows what was
  in it. It runs only when you name it. A service that answers and gives
  nothing to read, such as EC2 IMDSv2 without a token, makes the probe
  inconclusive. It has run against a fake service on a `kind` cluster, not on
  any cloud. ([B8](docs/VERIFY.md#b8-cloud-metadata))
- A lab script for shared GPUs, `lab/gpu/shared-usage.sh`: which pod
  dcgm-exporter names under time slicing and MPS, and what the agent and
  `correlate` get from it
  ([lab notes](docs/GPU-LAB.md#shared-gpu-usage)). Two runs on one A100: with
  virtual GPUs the exporter read 0 for both pods while the GPU was busy, and a
  value per pod needed the pod UID option, `hostPID` and the right to list pods.
  That last setup was measured with an exporter pod written by hand. The
  script's own step for it has not run on a GPU yet
  ([results](docs/GPU-LAB.md#shared-gpu-results)).
- `gpuwarden correlate --follow` reads agent telemetry as it arrives and raises
  XLR-001 findings within minutes. Kubernetes only, and only XLR-001. New
  alerts, `GPUWardenFollowStopped` and `GPUWardenFollowBehind`, fire when the
  follower stops or falls behind. Size it by the records of the window, see
  docs/CORRELATE.md; a run that does not fit says what to set. The default
  limit is 1.5 million records. Not tried on a real cluster.
- `gpuwarden correlate` takes `--from` and `--to` with `--telemetry`, to judge
  one stretch of a recording.

### Changed

- `node-check`: `gpu-iommu` judges GPUs bound to VFIO from `/sys` alone, warns
  when two of them share an IOMMU group, and says why when it looks at nothing.
- In the GPU lab scripts, a Ctrl-C, TERM or hangup no longer cuts a step's
  clean-up off: the step ends, the steps that always run, as `restore`, still
  run, and further signals are ignored. A step that cannot confirm that a node
  label is back, or that something it made is gone, is not a PASS. `restore` of
  the shared GPU script waits for its namespaces to be gone, and with no saved
  settings it looks before it says that nothing was changed. A second run of a
  script refuses while one works, also when both start at once, and after a
  `kill -9` while the steps of the earlier one still work.
- `gpuwarden correlate` needs less memory on large recordings: it no longer
  copies the process and state records to say how far the host view covers.

### Fixed

- `gpuwarden events --from node` with `--interval 1s` could leave out the CPU use
  records and end incomplete when the wall clock was set back between two reads
  of the cgroup tree. The time between the reads is now taken from a clock that
  does not step.
- XLR-030 added the bytes of one transfer twice when two input files held it,
  and a quiet connection was then not reported, with no note. A connection that
  is quiet when input files (or socket polling) that overlap in time are counted
  once is now a low finding with both numbers, and the rule is degraded. Join
  the files of one export that overlap in time before you pass them. The note
  about records without a byte count now says how many lack one.

## 0.6.0 - 2026-12-28

### Before you upgrade

- If you run the agent with `--slurm-node`, update the `gpuwarden` that reads
  its records first. 0.5.0 and earlier do not know the records of a GPU without
  a pod, and their `anomaly` reports ordinary jobs as a jump in a namespace with
  no name.
- With `--slurm-node`, `correlate` also judges GPU load. A long training job at
  full load is flat: it is named in a note and is not a finding, unless the same
  job also talks to a listed pool. A health check that runs after every job, or
  every few minutes, can add up to an XLR-001 finding. Name its program with
  `--host-allow` to have it rated low. The finding stays, so use
  `--fail-on medium` if it must not fail a run.
- An NVIDIA daemon that started after the recording did, such as after a
  restart, is left out on a Slurm node only when the agent confirmed it: the
  node's file at that path, outside every job and pod, run by root or by a
  system account in the daemon's own service. A daemon in a container or in a
  service with another name can be a finding until you name it with
  `--host-allow`. Recordings made by an older agent confirm nothing, so they can
  show such a finding too.
  ([Which setups](docs/CORRELATE.md#a-slurm-node-without-scontrol)).
- XLR-002 can name no job where it named one before, for a contact close to the
  start or end of a job. The flat load of that job is then not joined with it,
  so a medium finding can become a low one, and a run with `--fail-on medium`
  may no longer fail for it.
  ([The terms](docs/GUIDE.md#what-a-match-gives)).

### Added

- `gpuwarden flows --from hubble` reads a saved Cilium Hubble flow export and
  writes contacts for `correlate --flows`. Hubble counts no bytes, so the new
  record type `contact` has none, and XLR-003 is not evaluated on them.
- `gpuwarden events --from tetragon` reads saved Tetragon process events.
  Command lines, working directories and environment variables are not read.
  A `proc` event has a new field `end`.
- `gpuwarden agent --slurm-node` records GPU use on nodes without Kubernetes,
  with no pod known. `gpuwarden correlate` judges a flat load in it (XLR-002),
  puts it on a Slurm job only when the job cgroup of every process on the GPU
  says so, and uses it for XLR-001. A flat load of a job alone is a note with
  the job and tenant. Without `--host-pid` the agent records no processes, and a
  flat load while jobs hold the node is a note too. Load on a GPU that no job
  process explains, while a job holds the node, is a note with the GPU and the
  time. The load is judged for each GPU whoever held it, so jobs one after
  another do not hide it. For XLR-001, utilization alone counts only when it is
  at 10% or more for 5 minutes within any 10. Shorter pieces of load add up when
  they make 5 minutes within an hour. Such a load is a finding of its own, and
  NVIDIA's daemons that held the GPU are named in it as present, not as the
  cause. A daemon that is a finding itself and held every GPU of such a load
  from its start to its end is one finding with it, rated as the higher of the
  two would be alone. While no load is unexplained they are only named in a
  note, also after a restart. See [Slurm nodes](docs/TELEMETRY.md#slurm-nodes).
- With `--slurm-node` the agent also looks at the other threads and the mapped
  devices of the processes of Slurm jobs, counts unread processes for each job,
  and records the job step and the process start time. It gives the device
  number of a GPU that a job process only maps, and counts the process as unread
  when it cannot. See [the closer look](docs/TELEMETRY.md#the-closer-look-at-pods).
- The agent's `gpu_process` records carry the process's user ID (`uid`) and
  mount namespace number (`mountNs`), and with `--host-pid` the node's `proc`
  `source_state` record carries that of PID 1 (`hostMountNs`). Numbers only, no
  user name. On a Slurm node a `uid` can point to one
  person, so treat the records like job accounting
  ([fields](docs/telemetry-schema.md#user-id-and-mount-namespace)).
- The agent's `gpu_process` records name the systemd service of a process
  (`systemdUnit`) when its cgroup is directly in `system.slice`. XLR-001 uses it
  and `uid` to confirm NVIDIA's daemons
  ([which daemon runs where](docs/telemetry-schema.md#systemd-unit)).

### Changed

- XLR-001 also gives a note in place of a finding for NVIDIA's daemons on a
  Slurm node with no GPU job whose agent records usage (`--slurm-node`). There,
  and beside a GPU job, a daemon that started later counts too when the agent
  confirmed it. One that is there from the start and not confirmed is a finding
  on a node without a job once short pieces of load on its GPU add up to 5
  minutes.
  [All conditions](docs/CORRELATE.md#a-slurm-node-without-scontrol).
- A `gpu_process` record of a process that ends, or whose PID is taken again,
  while the agent reads it no longer has `comm` or `exe`, so `--host-allow`
  can't match it in that round.
- XLR-002 names a job from listed flows by new rules. A job that starts or ends
  within 30 seconds of another one is now named when each listed peer was
  reached well inside it. A contact only just before a job starts or after it
  ends no longer names that job or its tenant. Short jobs right beside other
  jobs stay without a name.
  [The terms](docs/GUIDE.md#what-a-match-gives).

### Fixed

- XLR-030 dropped a finding about a quiet connection when one record of it had
  no byte counts, as of a second source that counts none. The records with both
  counts are now judged by themselves, the finding says how many records it did
  not count, and the rule is degraded. A record with one count still adds its
  bytes. When only that puts a connection over the limit, there is no finding,
  and the rule is now degraded and says why.
- Some lab scripts could delete things that they had not created, after a lookup
  that failed or was refused, or when the name was taken. This is about the
  scripts under `lab/`, not the `gpuwarden` program. Among them:
  `lab/gpu/two-schedulers.sh` could delete the Slinky `nodesets` definition and
  with it every NodeSet, and `lab/gpu/two-node.sh` with a cluster of your own
  could delete `gpuwarden-system` or a Kueue, Volcano or DRA install. That
  script now takes only a kind cluster in `LAB_CLUSTER_KUBECONFIG`, and its
  steps no longer replace a toolkit setting, a MIG layout or a node label that
  was there, and write each node label back as it was. `slurm-mig.sh` now stops
  when MIG is on already. After its MIG steps `two-node.sh` waits until the
  node offers its whole GPUs again, and fails with the node's name when it
  cannot confirm that. Also changed: `kind-demo.sh`, `idle-xid.sh`, `b2-shm-probe.sh`,
  `hpc-containers.sh`, `nebius/run-tests.sh`, `k8s-abuse/down.sh` and two test
  scripts. A script now deletes only what it made or what carries its mark.
  What was there before is left, also what an older copy of a script made
  without a mark, and the command to delete it is printed.
- `deploy/slurm/gpuwarden-sacct-export.sh` removed any old directory of the
  caller named `.export.??????` in the output directory. Its work directories
  are now named `.gpuwarden-export.??????`, and only those are removed. A
  leftover under the old name is named in a message and left.
- `gpuwarden correlate` could give different output for the same input: a
  finding listed other example records from one run to the next, and a note that
  names only some programs could name others. Findings, severities and
  fingerprints were not affected.

## 0.5.0 - 2026-12-27

### Before you upgrade

- The agent can now read its Node by default: `deploy/agent/02-rbac.yaml` and the
  Helm chart add `get` on `nodes`. RBAC cannot limit that to one node. It closes a
  gap in 0.4.0, where a running pod that asked for a GPU name its node does not
  offer could hide its GPU use, so ANM-001 can report pods it missed. To
  keep the old behavior, set `agent.nodeAccess=false` in the chart or delete the
  rule. `helm upgrade --reuse-values` keeps node access off, so set it to `true`
  there ([what the agent sees](docs/TELEMETRY.md#what-it-sees)).
- `correlate` without `--platform-namespaces` prints a `hint` line when
  DaemonSet pods hold GPU devices without requesting one (`hints` in the JSON).
  A program that checks the report against the old schema, which allows no
  other field, needs the new one. No finding or exit code changes.
- On a shared GPU where dcgm-exporter gives 0 for every pod it names and writes
  the load on a line without a pod, the agent no longer records those zeros as
  values. `anomaly` and `correlate` say in a note that they did not judge such
  pods. XLR-003 can rate a large transfer of such a pod one step lower
  than in 0.4.0, so `--fail-on` can pass where it failed. A note on the
  finding says why. `correlate` exits 3 only when such a pod talks to a listed pool
  ([zeros that are not a measurement](docs/TELEMETRY.md#zeros-that-are-not-a-measurement)).
  Recordings made by an older agent are read as before.
- `gpuwarden scan` and `verify` now exit 2 for a flag they used to ignore. A
  command line that passed can fail. Remove the flag; it changed nothing.
  - A scan of Slurm, InfiniBand, NFS, Lustre, NVLink or BlueField input refuses
    `--namespace`, `--include-system`, `--platform`, `--openshift`,
    `--platform-namespaces`, `--slurm-namespaces`, `--profile`,
    `--metrics-namespaces` and, outside Slurm, `--system-namespaces`.
  - `--ssh-admins` needs `--slurm-dir`, `--cli` needs `--live` and
    `--defectdojo-partial` needs `--defectdojo`, whatever the source.
  - `verify --docker` refuses the flags about a cluster, such as `--context` and
    `--node`, and `verify` on a cluster refuses `--gpu` and
    `--apparmor-unconfined`.

  A flag left at its default is still accepted, and so is the same setting in a
  `--config` file. The AI Cloud Validation step fails in the same way when
  `scan_platform` is set for a source other than `dir` or `live`.
- GPW-009 can report a container it did not before. A resource claim now
  excuses `NVIDIA_VISIBLE_DEVICES` only when the container is certain to get
  an NVIDIA GPU from it. A claim for a driver you added with `gpuDrivers` no
  longer excuses it, since the variable hands out NVIDIA GPUs. A scan that
  passed can fail ([how claims count](docs/GUIDE.md#rules)).
- `gpuwarden correlate` has a new rule, XLR-040, that reads heartbeat
  records. On a recording without any, made by an older agent, it is listed as
  "not evaluated" and the exit code does not change. When some nodes of the
  input send heartbeats and others don't, the rule is `degraded`, names the
  nodes without them, and the run exits 3. That can happen while you upgrade
  the agents of a cluster one by one.
- XLR-040 makes a run that exited 0 exit 3 only when something is missing: a
  source not read in full for more than 3 minutes (longer for a slow
  interval), a reboot followed by more than 30 minutes without the agent, a
  node with telemetry and no heartbeat for that time, or records that were
  copied or lost. A single failed scrape, an exporter without utilization and
  an agent run by a timer with `--once` only add a note.
- A node added in mid-recording only adds a note if its first heartbeat has
  number 1 and no job or telemetry record of it is older by more than the limit
  of a pause. Such a record makes the run exit 3. Flows from before the agent
  started there are only named in the note. Files that start at different
  times for different nodes also exit 3 when the later ones begin with a number
  above 1.
- On a Slurm node without `--scontrol-jobs`, `gpuwarden correlate` now reports
  a process in no job cgroup that holds a GPU while a job holds the node
  (XLR-001, medium). It used to be silent. A process of a job that `sacct`
  gives no GPU gets a note. Where no job cgroup was recognized on a node, host processes seen in 3
  or more rounds are now not judged and the run exits 3. NVIDIA's daemons at
  their usual paths get a note while a GPU job holds the node. At other times
  they are a finding: name them with `--host-allow`
  ([details](docs/CORRELATE.md#a-slurm-node-without-scontrol)). Checked on
  recordings from two lab nodes with an A100 each, made with a development build
  of the agent.
- `gpuwarden agent` now refuses an `--interval` of 0 or less, or over 24h.
- XLR-002 with `--lists`: a pod that keeps talking to listed pools while its
  GPU is busy is now medium, also when the load has dips. It was low. Short
  pods of one namespace on one node are counted together,
  also when they come back in batches with pauses between.
- XLR-002 is `degraded`, and the run exits 3, when GPU load can't be judged:
  a pod with a GPU goes 30 minutes without a utilization value, the collection
  interval is over 3 minutes, or pods that talk to listed pools have no values. A pod
  that holds a GPU device without requesting one, as a GPU exporter does, is
  only named in a note unless it talks to a listed pool. So is a
  pod on a shared GPU that the exporter does not name: a miner there with a pool
  on none of your lists is not found.
- Read recordings of the new agent with the same release or a newer one. An
  older `anomaly` counts a heartbeat as a record, so it can report a file that
  holds nothing but heartbeats as checked, with exit 0.

### Added

- A lab kit for a real Slurm cluster on four rented machines, two of them with a
  GPU (`lab/gpu/slurm-drive.sh`,
  [how to run it](docs/GPU-LAB.md#slurm-cluster)). It ran once on two nodes with
  an A100 each.
- A lab under `lab/k8s-abuse/` acts out four abuse cases on a kind cluster,
  keeps the recordings and lists what `gpuwarden correlate` caught
  ([results](lab/k8s-abuse/README.md)).
- `gpuwarden correlate` has a new rule, XLR-007, for stolen accounts: a job at
  an unusual hour or size shortly after a login from a new source. It reads
  `--events` files, keeps a small history with `--baseline` and takes your
  `--known-sources` and `--login-domain`
  ([how it works](docs/CORRELATE.md#stolen-accounts-xlr-007)).
  Alone it rates `low`; with a finding of XLR-001 to 003 on the same job or user
  it rates `medium`. Tried on synthetic data only.
- `gpuwarden events --from kube` also writes a login event for the create
  requests of the audit log that have a source address.
- New rule GPW-092 (low): vLLM or SGLang with prompt caching on that two or
  more tenants may call, so response times can show one what another sent. It
  also covers servers in platform namespaces, and reports each server once.
  Where GPW-066 already reports the server, its message now says it instead
  ([shared prompt cache](docs/GUIDE.md#shared-prompt-cache-gpw-092)).
- The list of known flaws has GHSA-v4m4-rqwx-8x3x for vLLM 0.22.0 to 0.32,
  which matters where requests carry `cache_salt`.
- Two rules for Slurm: GPU shards without a device memory limit on 26.11
  (GPW-123), and a `namespace.yaml` that leaves `/tmp` or `/dev/shm` shared
  (GPW-124). `gpuwarden scan --slurm-dir` reads `namespace.yaml`, and a site
  with `namespace/linux` that does not save it now gets an incomplete scan. See
  [Slurm isolation settings](docs/GUIDE.md#slurm-isolation-settings).
- `gpuwarden scan --lustre-dir` also reads saved output of
  `aws fsx describe-file-systems`, and GPW-083 checks the root squash of Amazon
  FSx for Lustre. See [Lustre on AWS](docs/GUIDE.md#lustre-on-aws). Built from
  AWS's documentation and not run on a real AWS file system.
- GPW-091 (medium) reports tenants whose private images another tenant can
  start from a node: pods with `imagePullSecrets` on a cluster where a kubelet
  does not check credentials and `AlwaysPullImages` is not seen.
  `--kubelet-config` reads saved kubelet settings, with `--dir` or `--live`
  ([how it judges](docs/GUIDE.md#private-images-reused-across-tenants-gpw-091)).
- `gpuwarden verify b6` can pass where the network refuses blocked connections
  instead of dropping them. A control pod in `gpuwarden-e4` on the same node reads
  the exporter and watches the port while the tenant's client runs, so a closed
  port still never passes.
  Your exporter policy has to let that namespace in for the run. See
  [B6](docs/VERIFY.md#b6-gpu-metrics).
- `gpuwarden scan --bluefield-dir` reads saved output of `mlxprivhost` and
  `mlxconfig` and reports BlueField cards that trust their host (GPW-085), are
  in NIC mode (GPW-086) or leave RShim to a restricted host (GPW-087). Not
  tried on a real card. See [BlueField cards](docs/GUIDE.md#bluefield-cards).
- `gpuwarden collect` runs the `events` and `flows` converters and a read-only
  read of pods and Jobs from one configuration file, and writes a folder per
  run with a manifest of what is complete (`docs/COLLECT.md`). Manifests in
  `deploy/collect/` grant get and list on pods and Jobs only.
- `gpuwarden events --from node` counts it as not judged, and so exits 3, when
  no `--cadvisor` series has two samples or `--cgroup-root` holds no cgroup of
  Kubernetes or Slurm. Before, both gave no record without saying why.
- `gpuwarden correlate --collection <run folder>` reads such a run, its event
  files too, and exits 3 when a source failed, is partial or is missing.
- With a collection, XLR-007 and XLR-030 are always listed. Without a login or
  node source they read `not evaluated`, which alone does not change the exit
  code. A source that a collector loses between runs marks the run incomplete.
- `gpuwarden correlate` reads input files with the same content once, and says
  which. Before, a file given twice was counted twice.
- Text of a `kubectl` error in a log is escaped and cut at 300 bytes.
- `gpuwarden scan --slurm-dir` reads `pam.d`, `sshd_config` and `access.conf`
  saved from a compute node and reports logins without a job (GPW-120), sessions
  that can run outside the job (GPW-121) and a `pam_slurm_adopt` that lets users
  in when it fails (GPW-122, low). `--ssh-admins` names the admin groups. See
  [SSH logins on compute nodes](docs/GUIDE.md#ssh-logins-on-compute-nodes).
- The agent writes a `heartbeat` record every round, with a sequence number, a
  run id, the node's boot id, its version, a hash of its settings and the state
  of each source (`ok`, `partial`, `error` or `off`). `correlate` reports a pause, a restart after a pause, a
  changed setting and copied records as XLR-040 (rated low). The records are
  not signed: see [what a heartbeat proves](docs/CORRELATE.md#agent-heartbeat-xlr-040).
- XLR-002 GPU evidence says how much GPU memory the load used
  ([GPU miners](docs/CORRELATE.md#gpu-miners)). When regular flows mostly send,
  as a push to a tracker does, a note gives both counts and how many workloads
  and namespaces do so, to check before you name the peer in `--known-peers`.
  Name only an address that is yours alone: behind a CDN or a hosted service, a
  miner on the same address drops to low too. A
  peer on both that option and your pool list still counts, with a note.
- `gpuwarden scan --nvlink-dir` checks the saved NVLink partitions of one
  NVLink domain of a rack-scale system: whether one partition holds GPUs of two
  tenants (GPW-088), and whether tenant GPUs are in the default partition
  (GPW-089). See [NVLink partitions](docs/GUIDE.md#nvlink-partitions). It was
  tried on simulated output only, not on a real system.
- `gpuwarden send` delivers the file that `scan`, `anomaly` and `correlate`
  write with `--ocsf` to an OpenTelemetry collector (OTLP/HTTP logs), to
  Prometheus Alertmanager or to a webhook. Nothing is sent without a target.
  Over its size limit it shares the room among namespaces and Slurm accounts,
  so that the findings of one don't push out those of another.
  See [Sending findings](docs/INTEGRATIONS.md#sending-findings).
- The run record of an `--ocsf` file says in `unmapped.incomplete` whether the
  run was incomplete, and in `unmapped.events` how many events it wrote.
- `gpuwarden events` turns saved records into events: jobs from `sacct` and
  from Kubernetes API output, who created them from the audit log, accepted SSH
  logins, and process starts with their Slurm job. XLR-007 reads the jobs and
  logins, and no rule reads the process starts yet. See
  [Saved records](docs/events-schema.md#saved-records).
- `gpuwarden events --from rdma` reads the RDMA port counters of a node and the owner
  of each queue pair from saved `rdma resource show -j` output, and `correlate
  --rdma` runs three new rules on them: resources tied to no job or pod
  (XLR-020), partition and memory access errors (XLR-021) and link errors
  (XLR-022). See [RDMA records](docs/CORRELATE.md#rdma-records). Tried on
  made-up data only, on no RDMA device.
- `correlate --ocsf` now also writes a "not evaluated" event for each of the
  three rules when `--rdma` is not given.
- `gpuwarden scan --lustre-dir` checks settings saved from Lustre metadata
  servers: whether root on a client is root on the file system (GPW-083), and
  whether the server trusts the user IDs a client sends (GPW-084). See
  [Lustre servers](docs/GUIDE.md#lustre-servers). The scan is incomplete when
  a file does not hold the whole command output or a setting can't be judged,
  such as an ID offset or capabilities set with `enable_cap_mask`.
- `gpuwarden events --from node` writes records of one node: CPU use per pod and
  Slurm job (saved kubelet metrics or a cgroup v2 tree), bytes sent per pod,
  and connections from saved `ss` output. `gpuwarden correlate --events` reads
  them. See [node records](docs/CORRELATE.md#node-records). Not tried on a
  production node.
- New rule XLR-030: a pod or Slurm job without a GPU that keeps its CPUs at
  their limit and has a connection to a pool on your list, or a long quiet one
  to outside. Where no limit is known, a core or more for that long counts with
  the same connections. A static pod that contacts a listed pool is a low
  XLR-002 finding on its node. XLR-030 runs only with `--events`. A data preparation job that keeps an
  idle connection to a tracker is reported too, as low.
- A flow record can carry the DNS name of its peer (`peerName`), which is
  matched against your pool list.

### Changed

- `correlate` no longer shows a DNS name from the input unless it is on your
  pool list or in `--known-peers`. Other names are counted and read
  `unlisted-name`. A listed name is shown in lower case, and an address without
  its IPv6 zone.
- A flow record without `bytesOut` or `bytesIn` now means "unknown", not 0.
  When no record says what was sent, XLR-003 is not evaluated. XLR-002 no
  longer checks a flow without both counts for regular small traffic, and says
  how many there were.
- Every `correlate --ocsf` run without `--events` has two more events, which
  say that XLR-007 and XLR-030 were not evaluated.
- `gpuwarden events --from kube` no longer exits 3 for pods and Jobs with DRA
  claims. Their `gpus` stays -1, which means unknown, and they are counted in a
  note.
- `gpuwarden attest verify` has now checked a real NVIDIA token, with claims
  version 4.0, from a rented VM with a confidential GPU. The code did not need a
  change. See [the lab notes](docs/GPU-LAB.md#session-3-confidential-gpu-vm).
- The node agent takes a `kubepods` name for a pod only where kubelet puts
  pods. A name below a service, a scope or a container's cgroup gives the new
  `cgroup: unjudged`: ANM-006 reports the process at medium, and `correlate`
  names no owner for it. This is how a cluster inside a Docker container looks
  from its host. A name below the node's `user.slice` is
  ignored. A Slurm job process keeps its job even if it made such a name below
  its cgroup.
  Upgrade the analyzer before the agents: an older one reads `unjudged` as a
  host process, which rates lower and `--host-allow` can hide.

### Fixed

- In 0.4.0 the agent could run out of memory when a cluster has very many or
  very large DRA claims. Upgrading fixes it. The agent now limits what it keeps,
  first for each pod and claim and then for the round, and it reads from the API
  server for at most 30 seconds in a round. A pod it read only in
  part is marked on its record, never counted as a pod without a GPU, and named
  by `anomaly`, which also says when a finding may be rated too low for that
  reason. A pod that a cut list never reached has no record. If something can't be read, the agent logs why and writes a
  `source_state` record, also when it can't list the pods, `anomaly` says so in
  a note, and XLR-040 reports a gap when it lasts. An answer that is not a
  list is an error, not an empty list. A round
  with only a part of the pod list, or none, proves nothing about a pod that is
  not in it: `anomaly` and `correlate` make no finding from its absence and say
  what they did not judge. Upgrade `anomaly` and
  `correlate` together with the agents.
- XLR-001 no longer reports the processes of a Slurm job whose `sacct` row shows
  `gres/shard` or `gres/mps`, or whose `scontrol` record shows shards, as use on
  a node whose jobs were allocated no GPU. Where the accounting records neither,
  the finding now says so and how to settle it.
- `gpuwarden verify b6` no longer passes when an egress NetworkPolicy in
  `tenant-b` is what keeps the client from the exporter. Where an egress policy
  selects the client and none allows all egress, the result is "could not tell".
- `gpuwarden verify b6` no longer passes on dropped connections to an exporter
  on the host network. The node may let its own pods in and drop other nodes.
- XLR-001 gives a note in place of a finding for NVIDIA's daemons
  (`nvidia-persistenced`, `nv-hostengine`, `dcgm-exporter`, `nv-fabricmanager`
  at their `/usr/bin` paths) in two cases only: on a Kubernetes node where pods
  use every GPU the daemon holds, and on a Slurm node beside a GPU job without
  `--scontrol-jobs`. On a node with a free GPU the finding stays, as in 0.4.0,
  because the agent does not record the use of a GPU without a pod yet; name the
  daemon with `--host-allow` there. A GPU that has no usage records for a few
  minutes, such as between two pods or while the exporter is down, counts as free
  for that time. The daemon must also have run from the start
  of the recording, one process under its path, and a Slurm node needs agent
  heartbeats. [All conditions](docs/CORRELATE.md#a-slurm-node-without-scontrol).
- The HTML report writes control characters, bidirectional overrides and other
  invisible format characters from scanned names as `\uXXXX`. Before, a name
  could put a raw escape sequence into the file or show in another order. The
  zero width joiner and non-joiner stay between characters outside ASCII, which
  some scripts and emoji need. Next to ASCII or at the end of a name they are
  written out too, also with marks in between. So are variation selectors,
  U+034F and the blank letters U+115F, U+1160, U+2800, U+3164 and U+FFA0 after
  an ASCII character or at the start of a name. A keycap emoji shows that way.
  Old Hangul stays as it is, and so does braille text, except for a braille
  blank at the start of a name or right after an ordinary space.
- `node-check` no longer follows an `Include` line that Slurm refuses, such as
  an indented one or one with words after the file name. It could report `gpu-fencing`
  as OK from a file Slurm would not load. It is now UNKNOWN.
- A `cgroup.conf` with an `Include` line is no longer judged as if the line were
  not there. A `ConstrainDevices`, `ConstrainCores` or `ConstrainRAMSpace` that
  the included file can change now makes the scan incomplete (exit 3), unless
  `scontrol show config` prints the value. Before, GPW-100 and GPW-111 could
  report a setting that was on, or pass one that was off.
  `node-check` now reads the included files of `slurm.conf`, `cgroup.conf` and
  `job_container.conf`, so `gpu-fencing` and `cc-disk` see what they set. Where
  it can't read or trust one, a value before that line no longer counts and the
  check reports UNKNOWN.
  GPW-103 is rated high, not medium, when an `Include` can change
  `ConstrainDevices`, so an accepted GPW-103 can come back with a new
  fingerprint and turn a passing run into exit 1.
- The HTML report keeps a zero width joiner or non-joiner that stands between a
  Khmer letter and a Khmer vowel sign or other mark. It writes
  out the Khmer inherent vowels U+17B4 and U+17B5 after an ASCII character, and
  always the code points that are invisible by default and have no character.
- The JSON report, and the JSON of `verify`, `node-check`, `correlate` and
  `anomaly`, write DEL, C1 and bidirectional control characters as `\uXXXX`.
  The values a program reads are the same.
- GPW-080 names the tenant namespaces that a NetworkPolicy lets in by their
  name also when their Namespace objects are not read, as in a scan with
  `--namespace` or of files. It notes there that a selector by label may let in
  more. A scan of a whole cluster also names a namespace that does not exist
  yet: whoever creates it is let in.
- XLR-005 reported healthy pods on a time sliced or MPS GPU: dcgm-exporter
  names one pod per shared GPU, and the other pods looked like telemetry that
  contradicts the processes. This needs the hostPID agent. 0.4.0 has the bug.
  Such pods are now named in a note instead
  ([when](docs/CORRELATE.md#shared-gpus-and-xlr-005)). Reproduced and checked
  on made-up records. The rule has not run on a real shared GPU.
- The agent could count a pod as holding a GPU when it did not, which can hide
  GPU use. In 0.4.0 this could happen for pods that had not started and for some
  DRA claims and DRA-backed extended resources. Now a GPU request counts once
  the pod has started, or when the exporter or the process scan names it. A DRA
  claim counts only when a container takes it and its allocation holds an NVIDIA
  GPU on this node for this pod. An unsure claim is
  unresolved and gives ANM-007. A claim that was removed or replaced under a
  running pod gives it nothing from the second round on
  ([how](docs/TELEMETRY.md#anomaly-model)).
- A DeviceClass counts as NVIDIA when one of its selectors names the driver,
  also when the others say something else.
- A Lustre scan now says when a saved AWS list holds no Lustre file system next
  to the output of `lctl`, and recognizes a file with a byte order mark as the AWS
  list it is, whatever its name.
- GPW-047 no longer reports a pod that gets its NVIDIA GPU through a resource
  claim and has no GPU resource request. The admission policies still report
  such a pod. Not tried on a real DRA driver.
- GPW-009 no longer accepts every claim with a GPU class in it as a reason for
  `NVIDIA_VISIBLE_DEVICES`. A container that took only another device of the
  claim, or whose claim could be met by another device, was not reported.
- `--ocsf`, `--openreports` and `--policyreport` recognize their own file at any
  size. Before, one over 256 MiB, which tenants could cause with enough
  workloads, made every later run stop with exit 2. Every record in the file is
  still checked, whatever its size.
- The lab script for confidential GPUs took the driver's `not-ready` for ready,
  so it did not set the ready state.
- `correlate --sacct` read the last row of a cut file, so `gres/gpu=16` could
  count as 1. A last row without a line break is now left out and the report is
  incomplete, unless the row can be proven whole
  ([which rows](docs/CORRELATE.md#a-cut-sacct-file)).
- A `sacct` file in which no row could be read showed the scheduler layer as
  empty. It is now unreadable.
- `scan --slurm-dir` and `scan --fabric-dir` now say so when the last line of a
  saved `scontrol` output, `partitions.conf` or `opensm.conf` may be cut off.

## 0.4.0 - 2026-12-25

This release makes live scans of large clusters fit in less memory, gives
`gpuwarden correlate` a margin for GPU shares and a check against Slurm's own
metrics, and fixes a node check that could look healthy before it had run. Much
of the work was trying existing parts for real: 22 GPU rules and the node agent
on two rented A100 VMs, and the network rules on OpenShift (OKD 4.20). There are
no new rules. This is still early software, and nothing has been validated in
production.

### Before you upgrade

- If you use Node Problem Detector, copy the new
  `deploy/node-check/npd-gpuwarden.json`. The old file reports a node as healthy
  before the first check has run.
- `node-check` in a container without `hostIPC` now reports `leftover-shm` as
  UNKNOWN. Set `hostIPC: true` to have it judged.
- If you use the admission policies, apply them again. The new ones also catch
  pod annotations that name an NVIDIA device. If yours deny and not only report,
  look at the reports first, because such pods are then refused.

### Added

- `correlate`: the lists file can state an accepted margin over each tenant's
  GPU share, for all tenants or one by one (`gpuShares.marginPercent`,
  `gpuShares.tenantMarginPercent`). A tenant over its share but within the
  margin is named in a note. Without a margin nothing changes.
- `correlate --slurm-metrics` reads saved metrics of slurmctld (Slurm 25.11 or
  newer) and says when the `sacct` output lacks running jobs. Equal counts are
  no proof that the output is complete.
- The GPW-009 admission policies report pod annotations that name an NVIDIA
  device (`cdi.k8s.io/`, `nvidia.cdi.k8s.io`), also when one is added to a
  running pod. The scan did this already.
- `lab/gpu/two-node.sh` checks the GPU rules and the agent on two rented VMs with
  one GPU each. It ran on two A100 VMs: 22 rules told the bad example from the
  good one, and the agent's records matched the jobs.
- The docs show how to read the OCSF files with Tenzir, and how to get a
  NetObserv export for `gpuwarden flows`.

### Changed

- A live scan reads pods, Jobs, ReplicaSets and ConfigMaps a page at a time,
  unless the server URL has a path. In a lab with made-up pods, 25,000 finish
  within the chart's 1 GiB, where a scan of 20,000 was killed before. 30,000 did
  not finish, and 40,000 need 2 GiB.
- If the list of pods stops part way, a live scan still reports the other kinds.
  It says that the pods are missing and never exits 0, also not with
  `--allow-skipped`.
- OCSF events: a finding has `status_id` 1, New. The resources of `anomaly` and
  `correlate` events have a `uid` in the form `scan` uses, so the same pod can
  be matched across files. `correlate` names the tenant as the owner of the pod
  and the job.
- `correlate`: the note on tenants without an agreed GPU share names up to 50 of
  them, most GPU-hours first, instead of three.

### Fixed

- The Node Problem Detector config no longer reports a node as healthy before
  the first check has run, and its default reason no longer reads as a pass.
  Copy the new `deploy/node-check/npd-gpuwarden.json` if you use it.
- `node-check` reports `leftover-shm` as UNKNOWN when it can't tell that it sees
  the node's System V segments, as in a container without `hostIPC`. It said OK
  before.
- `lab/slurm/collect.sh` copies the plugin stack and the Apptainer,
  SingularityCE and Enroot config files. Without them GPW-115 to GPW-119 could
  not be judged from its output.

## 0.3.1 - 2026-12-24

This release is for large clusters. 0.3.0 and earlier could be killed for using
too much memory before they gave a result, and were slower than they had to be.
The rules and the reports are the same as in 0.3.0. Nothing has to change on
your side when you upgrade.

Tried on saved files with made-up pods, not on a live cluster of that size.

### Changed

- `gpuwarden` keeps to the memory limit of its container (cgroup v2). It aims to
  stay under three quarters of it. With 1 GiB, the default of the chart, a scan
  of saved files with 40,000 made-up pods was killed before and finishes now.
  Close to the limit it is slower. `GOMEMLIMIT` still wins if you set it.
- Large scans are faster. With 40,000 made-up pods one took 9 seconds instead
  of 14 on the same machine, with the same report. GPW-062 walked every node for
  each container that asks for a GPU. With 10,000 nodes and 10,000 such
  containers that alone took 27 seconds.

## 0.3.0 - 2026-12-24

This release closes two ways in which 0.2.0 could look better than it should: a
tenant could hide a missing GPU quota, and two of the exports could report a
rule as passed that had looked away. It also adds ten rules, 119 in all, a probe
for shared GPUs, reports of idle GPUs and GPU driver faults, OCSF output and
three more frameworks for `gpuwarden controls`. This is still early software,
and nothing has been validated in production.

If you use 0.2.0, upgrade and scan again.

### Before you upgrade

- Apply `deploy/scanner-rbac.yaml` again, or upgrade the chart. A live scan now
  also lists the `Accounting` and `RestApi` objects of the Slinky operator and
  the objects of KubeVirt, where they are installed. Without the right the scan
  is incomplete.
- A recording shorter than an hour counts ANM-008 as not evaluated in
  `--metrics`, so such a run is no longer complete.
- ANM-008 and ANM-009 can make `anomaly --fail-on low` or `--fail-on medium`
  exit 1 where it did not before.
- `node-check`: without `--gpu-memory-file` no node changes its state or exit
  code. The two new checks show as `not_applicable`, so the count in the one
  line output grows by two.
  With the option, expect new warnings: on GPUs that have ECC turned off, as
  workstation cards can, and on hosts that run with `iommu=pt`. Try it on a few
  nodes before you let `--fail-on warning` act on it. The GCM check has the same
  option.

### Security

- `--openreports` and `--policyreport` could report a rule as passed although
  the scan had not judged everything it covers. This happened when objects in
  system namespaces were left out, and under a declaration that makes rules
  look away: `--platform-namespaces`, a `--profile` or tenant map that declares
  platform namespaces, `tenantNamespaces`, `--system-namespaces`,
  `--slurm-namespaces`, `--tenant-label`, `--tenant-map`,
  `confidentialHandlers` or `ordinaryHandlers`. With a mistyped
  `tenantNamespaces` pattern a failing rule turned into a pass. Such rules are
  now reported as skipped, with the reason. Read your reports again if you
  relied on a `pass` from 0.2.0 or earlier.
- A sharing config in a tenant namespace could rename GPUs to `cpu`, so that an
  ordinary CPU quota counted as a GPU quota and GPW-052 reported nothing. Only
  the platform's sharing configs now decide which quota is a GPU quota. If your
  device plugin runs outside those namespaces, name its namespace with
  `--platform-namespaces`.
- GPW-009 now reports, as medium, a pod annotation that asks for an NVIDIA GPU
  (`cdi.k8s.io/` and `nvidia.cdi.k8s.io`). Only nodes set up to act on it give
  the GPU. On the one setup tried, k3s with the GPU Operator and its NRI plugin
  not running, it gave none. Earlier versions did not read it.
- GPW-009 now follows a claim on the device list path to its PersistentVolume,
  so a volume that points at `/dev/null` is seen. Grant the scan
  PersistentVolumes and claims, or the rule is reported as partial.
- GPW-009 and GPW-047 now say what they could not judge in a manifest that
  names no namespace. Before, such a pod looked clean, for example one that
  takes `NVIDIA_VISIBLE_DEVICES` from a Secret.

### Added

- Three rules for Slurm clusters that run in Kubernetes. GPW-078 reports who
  outside the cluster's namespace can read the Secrets with the Slurm auth key
  and the JWT key. GPW-079 reports who can exec or attach there, add debug
  containers, change or create pods or workloads, change the ConfigMaps Slinky
  loads, or reach the kubelet through `nodes/proxy`. GPW-080 reports slurmctld, slurmdbd
  and slurmrestd when pods of other namespaces can reach them. They also run for
  namespaces declared with `--slurm-namespaces`. No Secret is read or listed.
- GPW-081 reports a GPU node where Slurm jobs can use GPUs that Kubernetes
  gives to other pods: a Slurm worker pod can open GPUs it did not request, and
  the node still offers them. It also reports a slurm-bridge node where a pod
  holds a GPU that the bridge did not place.
- GPW-082 reports NVIDIA passthrough GPUs, listed in KubeVirt's
  `permittedHostDevices`, that ordinary pods of a tenant namespace can ask for.
  There is one finding for each device.
- `--ocsf <file>` for `scan`, `anomaly` and `correlate` writes OCSF 1.3.0
  events, one JSON object per line: Compliance Findings for a scan, Detection
  Findings for the other two. What was not judged is listed as such. No SIEM or
  data lake has ingested the files yet.
- `anomaly` reports a pod that holds GPUs and leaves them idle for an hour as
  waste, at low severity (ANM-008). `--idle-after` and `--idle-util` change the
  thresholds. Time without utilization samples is not judged.
- The agent records the last GPU driver fault code (Xid) from dcgm-exporter in
  a new `gpu_xid` record, and `anomaly` reports a new fault with the pods that
  held the GPU (ANM-009). It does not say which of them caused it. A fault that
  follows a gap in the data is low severity and says so.
- The JSON field `notEvaluated` of `anomaly` lists every rule that could not be
  evaluated, with a reason.
- DCGM has no Xid value before a GPU's first fault. ANM-009 then says so in the
  notes, in the JSON field `notEvaluated` and in
  `gpuwarden_rule_not_evaluated`, and does not make the run incomplete.
- `gpuwarden verify b7` checks whether one tenant of a time-sliced or MPS shared
  GPU can read another's marker, and with `--allow-fault` whether its invalid
  memory access reaches the other. It runs only when named, and faults nothing
  unless it has seen that no other process or GPU pod uses the GPU. On a node
  where another pod holds a GPU it starts nothing, unless `--allow-busy-gpu` asks
  for the memory part alone. A PASS does not prove that freed memory is cleared.
  In one run on one A100, no marker was found; the fault stayed in its own
  tenant with time slicing and reached the other tenant with MPS.
- `scan --platform-subjects User:name,Group:name` (`platformSubjects` in the
  config file, `PlatformSubjects` in `pkg/scan`) declares users and groups that
  belong to the platform. Without it `--tenant-label` could not be used on k3s,
  where parts of the control plane sign in as users of their own. Only the
  tenant label check reads it.
- `node-check --gpu-memory-file` reads saved `nvidia-smi --query-gpu` output and
  adds two checks. `gpu-memory` warns when ECC is off on a GPU that has it, when
  the mode is about to change, when row remapping failed or waits for a reset,
  when page retirement waits, and on uncorrectable errors since the driver was
  loaded. `gpu-iommu` warns when a GPU has no IOMMU group or is in pass-through.
  ECC does not stop every published Rowhammer attack, and an OK does not say so.
- GPW-056 judges the containerd and CRI-O versions of GPU nodes. A build that
  may carry a distribution's own fixes is listed as not judged, not reported.
- GPW-056 also judges DCGM, DCGM Exporter, Ray, Kubeflow Pipelines, Kubeflow
  Model Registry, KubeVirt and NVSentinel by their image tags, and the advisory
  list has new SGLang and Triton entries.
- `node-check` has a `checkpoint-restore` check: it warns when containerd is set
  to restore containers from checkpoint images.
- `gpuwarden anomaly` and `gpuwarden correlate` take `--platform-namespaces`. A
  DaemonSet pod in a declared namespace that holds a GPU device and requests no
  GPU, such as the NVIDIA device plugin or DCGM exporter, is named in a note
  instead of a high finding (ANM-002, or the host part of XLR-001). Every other
  rule still runs for it, so you no longer need `--ignore-namespaces` for these
  pods. Nothing is recognized without the declaration. Without it the finding
  stays, and its text now names the option.
- `scan --slurm-dir` reads the config files of the container tools on Slurm
  nodes: `apptainer.conf`, `singularity.conf`, `enroot.conf` and
  `plugstack.conf`, all optional. New rules report kernel mounts of images that
  users wrote (GPW-115, GPW-116), Enroot directories that all users share
  (GPW-117, GPW-118) and a Pyxis runtime path under a shared directory
  (GPW-119). A packaged `apptainer.conf` gets a `low` GPW-116: by default the
  kernel still mounts the file system inside an encrypted SIF image. See
  [Container tools on the nodes](docs/GUIDE.md#container-tools-on-the-nodes).
- `gpuwarden controls --framework` takes three more names
  ([controls](docs/CONTROLS.md)). `secnumcloud` maps requirements of ANSSI
  SecNumCloud 3.2. `dora` maps provisions of Articles 28 and 30 of Regulation
  (EU) 2022/2554 and points of Delegated Regulation (EU) 2024/1774, and never
  says who is in scope. `fedramp20x` shows, under each SP 800-53 control, the
  FedRAMP 20x Key Security Indicators that FedRAMP relates to it. `all` now
  includes them.

### Changed

- A negative GPU utilization from dcgm-exporter is a missing value.
- GPW-054 knows the ResourceClaim status permissions of Kubernetes 1.36. It now
  reports a tenant that can write `resourceclaims/binding`, and a group with
  node verbs on `resourceclaims/driver`. On a live cluster older than 1.36, or
  with the feature gate off, it reports `resourceclaims/status` writes.
- On a live cluster, GPW-054 no longer reports `resourceclaims/driver` grants
  that give nothing there: plain verbs from 1.36, any verb before.
- When a tenant label is refused, the reason writes out the
  `--platform-namespaces` and `--platform-subjects` values that would be needed.
  It never suggests a namespace, user or group that the scan can see is a
  tenant's.
- A scan of GPU nodes that report no container runtime now lists it under
  "Versions not judged".

### Fixed

- `docs/verify.schema.json` rejected reports with a B6 result or a MIG device.

## 0.2.0 - 2026-12-24

This release fixes ways in which 0.1.0 could miss a tenant that uses a GPU it
shouldn't have. It also reads more of a cluster: Slurm on Kubernetes, storage
that tenants share and NFS export lists. There are 109 rules now, up from 99.
This is still early software, and nothing has been validated in production.

If you use 0.1.0, upgrade and scan again.

### Before you upgrade

- Apply `deploy/scanner-rbac.yaml` again, or upgrade the chart, which updates its
  own role. A live scan now lists PersistentVolumes, CSIDrivers and, where a
  Slurm operator is installed, its objects. Without any one of these rights the
  scan is incomplete and exits 3, or 1 if it has failing findings.
- New rules, and stricter GPW-009 and GPW-047, can turn a passing scan into a
  failing one.
- If you run the hostPID agent, read its entry under Security first. It needs a
  new capability.

### Security

**The scan**

- A tenant who can create pods could keep GPW-009 and GPW-047 quiet by
  requesting a GPU resource that doesn't exist on a pod with `nodeName`.
  Kubernetes starts such a pod. A request now counts only when it can be handed
  out: with `nodeName` the node has to offer it, and without it the name has to
  be one that the device plugin, a sharing config of a platform namespace or a
  live node offers. If you installed the device plugin with renamed resources in
  a namespace of your own, name it with `--platform-namespaces`.
- GPW-009 didn't see `NVIDIA_VISIBLE_DEVICES` set through a ConfigMap or a field
  of the pod, or GPUs asked for through volume mounts, which matters where
  NVIDIA's container toolkit accepts device lists from mounts. It also accepted
  an AMD or Intel request as a reason for the variable. What it can't read, such
  as a Secret, is now listed as not judged.
- One container with a GPU kept GPW-047 quiet for the whole pod. Containers
  without a request that may still get the GPU are now reported as low.
- GPW-018 didn't know the Podman socket, so a pod that mounts it was reported
  only as a host path (GPW-006, medium). It is now critical, like the sockets of
  Docker, containerd and CRI-O. This covers `/run/podman`, `/run/user` and the
  rootless folder of each user in it.

**The telemetry agent**

- The agent counted made-up GPU names and AMD or Intel requests as GPU requests,
  which could hide ANM-001. It now counts NVIDIA GPUs only. By default it can't
  read its Node and takes well-formed names on trust, so a request that the node
  can't serve can still hide ANM-001. `agent.nodeAccess` in the chart closes
  this. It is off by default because it adds `get` on `nodes`.
- The opt-in hostPID agent (`deploy/agent/optional/hostpid.yaml`, or
  `agent.hostPID` in the chart) could miss GPU use. It didn't see processes that
  don't run as root or some other ways a pod can hold a GPU, took other pods for
  host processes with the cgroupfs driver on cgroup v2, and a tenant could make
  it run out of memory, after which the node recorded nothing. The default agent
  doesn't run this scan and isn't affected.

  If you use it: apply the new manifest or upgrade the chart, upgrade the agent
  together with `anomaly` and `correlate`, apply the SCC file again on OpenShift,
  and don't read "no finding" from earlier recordings as clean. The agent now
  also adds `CAP_DAC_READ_SEARCH`, which lets the pod read any file it can reach
  on the node, so weigh that first. Its CPU limit is now 500m.
  `helm upgrade --reuse-values` keeps the old limit of 100m, so add
  `--set agent.resources.limits.cpu=500m` or use `--reset-then-reuse-values`.
  [Some ways are still not covered](docs/TELEMETRY.md#no-unreadable-process-is-not-a-complete-view).

### Added

**Slurm on Kubernetes**

- A Kubernetes scan judges Slurm clusters run by the Slinky slurm-operator or
  Soperator. It reads `slurm.conf`, `cgroup.conf` and `gres.conf` from their
  ConfigMaps and applies the Slurm rules. Secrets are never read, and what a
  ConfigMap doesn't show is listed as not judged
  ([how](docs/GUIDE.md#slurm-on-kubernetes)). Tried with Slinky 1.3.1 on kind.
  Soperator was read from its source only.
- `--slurm-namespaces` (config key `slurmNamespaces`) declares namespaces that
  hold a Slurm cluster and no Kubernetes tenant. There GPW-011, 034, 039 and 045
  don't report, and GPW-012 and 013 skip privileged containers, which GPW-004
  still reports. The report lists what was quieted. The declaration isn't checked against RBAC.

**Storage**

- Five rules on storage that tenants share
  ([what they read](docs/GUIDE.md#shared-storage-gpw-068-to-gpw-072)): volumes of
  two tenants on one directory (GPW-068), a shared file system driver that allows
  inline volumes (GPW-069), the WEKA plugin in NFS mode (GPW-070), a Storage
  Scale driver that doesn't verify certificates (GPW-071), and a tenant's path or
  volume that reaches the kubelet's volume directories (GPW-072). They were tried
  on made-up objects only. With declared platform namespaces, GPW-068 and GPW-072
  are not fully judged.
- `gpuwarden scan --nfs-dir` reads the saved output of `exportfs -v` from a Linux
  NFS server: root access for clients that aren't declared administration hosts
  (GPW-073), exports to everyone or to very wide networks (GPW-074), `insecure`
  (GPW-075), `sec=sys` (GPW-076), and a directory that gives more than a stricter
  export inside it (GPW-077). Tried on the list of one Linux NFS server in a test
  VM.

**Tenants with several namespaces**

- `scan --tenant-label <key>` and `--tenant-map <file>` say which namespaces
  belong to one tenant, as with Capsule. The rules that compare tenants then stop
  reporting traffic and access inside a tenant. A label is used only in a live
  scan, and only when tenants can't write it. The report says what was grouped
  and how many findings that took out. Not tried on a live cluster or with a real
  Capsule. In the config file the keys are `tenantLabel` and `tenantMap`.

**Controls**

- `gpuwarden controls` shows which rules and probes are evidence toward NIST
  SP 800-234, SP 800-53 Rev 5 and the Kubernetes AI Conformance requirement
  `secure_accelerator_access`, and what each one leaves open. With
  `--results scan.json` and `--verify verify.json` it says for each control what
  speaks against it, what ran and found nothing, and what wasn't judged
  ([controls](docs/CONTROLS.md)).
- `--framework` adds points of NIS2 Implementing Regulation (EU) 2024/2690 and
  criteria of BSI C5:2026, and can show the ISO/IEC 27001:2022 identifiers from
  NIST's crosswalk. The map is this project's own reading. It isn't legal advice
  and never says that a control is met.

**Other tools**

- `deploy/policies/` holds GPW-001, 007, 008, 009 and 047 as
  ValidatingAdmissionPolicies, Kyverno policies and Compliance Operator custom
  rules. They only report by default. The first two were tried on kind, the third
  hasn't been run by the operator
  ([policies](docs/GUIDE.md#admission-and-compliance-policies)).
- `gpuwarden scan --policyreport <file>` writes `PolicyReport` and
  `ClusterPolicyReport` objects for viewers that don't read OpenReports. Tried in
  Policy Reporter 2.20.1 and 3.11.2. Apply one of the two formats, not both.
- A Grafana dashboard, `deploy/prometheus/grafana/gpuwarden.json`. A missing,
  failed, incomplete or old result shows as such, never as zero findings. The
  Helm chart can install it (`grafanaDashboard.enabled`, off by default).
- The Helm chart has been run on plain Kubernetes, in a lab without GPUs
  ([what was tested](docs/INTEGRATIONS.md#what-was-tested)).

**Reports and recordings**

- The JSON report records `scope.namespace`, the value of `--namespace`, and
  `check` for each rule in `catalogue.rules`. A Kubernetes or OpenShift report
  now always has a `scope` object.
- Recordings of the hostPID agent say whether every process was read, in
  `source_state` records with the pods concerned. `anomaly` and `correlate` treat a host view with a gap
  as incomplete, and `anomaly` exits 3 on a recording that holds nothing but
  state records.
- The chart value `agent.appArmorUnconfined`, off by default. On nodes with
  AppArmor the hostPID agent can't read host processes and some pods. It now
  records that, and this value runs it without a profile
  ([the risk](docs/TELEMETRY.md#nodes-with-apparmor)).

### Changed

- With `--namespace`, `--openreports` writes only the `Report` of that namespace
  and no `ClusterReport`. It says how many findings are left out and holds the
  rules that were skipped or couldn't run.
- GPW-041 also names tenant namespaces that neither of two mutating webhooks
  selects, when the two split pods by scheduler name.

### Fixed

- Applying the OpenReports file of a `--namespace` scan could drop findings from
  other namespaces and from the `ClusterReport`.
- The report files now say when system namespaces were left out, as a `skip`
  result named `system-namespaces`.
- With two report files, one that can't be written no longer leaves the other
  already replaced.
- The agent counted nothing when it could list a process's files but was refused
  the links. It now counts such a process as unreadable, and no longer counts a
  process that exited during the scan.
- GPW-032 and GPW-041 no longer report two webhooks that split pods by scheduler
  name and are otherwise the same. The advice of GPW-032 now covers a webhook that
  needs its condition, such as slurm-bridge's.
- GPU names that a live node offers, such as `nvidia.com/vgpu`, and the DRA name
  `deviceclass.resource.kubernetes.io/gpu.nvidia.com` no longer give false
  GPW-009 and GPW-047 findings.

## 0.1.0 - 2026-12-23

The first release. GPUWarden checks whether tenants on a shared GPU cluster are
really kept apart. It reads Kubernetes, OpenShift, Slurm and InfiniBand settings
and says what lets one tenant reach another. This is early software: it has run
on lab clusters and rented machines, and nothing has been validated in
production.

If you built GPUWarden from source before this release, read the Security part
first and scan again.

### Security

- Anyone who could create objects in a namespace could hide findings. An object
  that named another one as its controller was left out of the report when both
  had the same rule and message, even if it ran a different image or was not a
  workload at all, such as a RayCluster, a RoleBinding or a
  NetworkAttachmentDefinition. That is how a second binding of `cluster-admin`
  to `system:authenticated` could go unreported. The other object's finding was
  still reported. An object is now merged only when its pod spec was read and
  compared. Every build from source before this release is affected; scan again if
  you rely on earlier reports.
- `gpuwarden verify b1` could report PASS on a MIG GPU although writer and reader
  had used different slices. It now compares the MIG devices and is inconclusive
  without a match. Repeat the probe if you relied on it for MIG.

### Added

**Scan**

- `gpuwarden scan`: 99 rules for Kubernetes, OpenShift, Slurm and InfiniBand. It
  reads a live cluster (not for InfiniBand) or saved files, changes nothing, and
  writes text, JSON or a single HTML page. A check it could not run is listed as
  skipped, and an incomplete scan exits 3 instead of passing for a clean one.
- The rules cover pod and namespace isolation, GPU sharing and MIG, the GPU
  Operator, GPU metrics exporters, inference servers, secondary networks, vGPU
  limits, admission webhooks, versions with known flaws, encryption settings and
  confidential computing. `gpuwarden rules` lists them all.
- InfiniBand partitions and subnet manager settings come from saved OpenSM files
  (`--fabric-dir`) or from NVIDIA UFM (`gpuwarden collect-ufm`, GET requests
  only).
- `scan --dir` trusts nothing the files say about the cluster, reads manifests
  the way `kubectl` does, and is incomplete when a file has more than one
  meaning.
- Findings of a pod merge into its workload only when the pod runs the same
  thing. A pod that differs in scheduling or compute is named on the workload's
  finding, in `differingPods`. Clusters where a service mesh or a webhook changes
  every pod get a finding per pod.

**Probes and nodes**

- `gpuwarden verify`: probes that act as one tenant and try to reach another
  through GPU memory (B1), shared memory (B2), scratch files (B3), the network
  (B4), a GPU it never asked for (B5) or the GPU metrics exporter (B6). Each has
  a control that must leak first; without it the result is inconclusive. For lab
  clusters only: it creates pods, some privileged.
- B6 looks twice, right after the tenant's pod starts and again 30 seconds
  later. On k3s a tenant's own egress policy started late on new pods, so they
  could read the metrics for a moment. That is a LEAK. An ingress policy on the
  exporter blocked it from the first try.
- `gpuwarden node-check`: isolation checks on one GPU node, for Slurm's health
  check, Prolog and Epilog, Node Health Check, Node Problem Detector and Meta
  GCM. It also reads the setup of AMD SEV-SNP, Intel TDX and the NVIDIA GPU CC
  mode. That is what the node reports, not an attestation.
- `gpuwarden attest`: checks an AMD SEV-SNP report and an NVIDIA attestation
  token offline against your own nonce. No NVIDIA root is built in: you name the
  certificate to trust.

**Recordings**

- `gpuwarden agent` and `gpuwarden anomaly`: record which pod or Slurm job uses
  each GPU on a node, then look for GPU use that nobody requested.
- `gpuwarden correlate`: joins scheduler, GPU, network and host records and looks
  for signs of data leaving, hidden mining and tenants that hold more GPUs than
  agreed. It names a job or tenant only when the records prove it. Experimental.
- `deploy/slurm/gpuwarden-sacct-export.sh` saves one `sacct` export a day for it,
  and `gpuwarden flows` converts NetObserv flow logs.

**Fits into other tools**

- Output as SARIF with a GitHub Action, DefectDojo import files, OpenReports
  objects and Prometheus metrics (`--metrics`, `gpuwarden exporter`).
- `gpuwarden aicr`, a validator for NVIDIA AI Cluster Runtime, and a step for
  NVIDIA's AI Cloud Validation Suite.
- `pkg/scan`, a Go package to run the Kubernetes and OpenShift rules in your own
  program. See [docs/EMBEDDING.md](docs/EMBEDDING.md).
- A Helm chart in `charts/gpuwarden` for the scheduled scan, its exporter and the
  node agent.
- Downloads for linux and darwin (amd64 and arm64) with signed checksums and an
  SBOM, a multi-arch container image, and a krew manifest so it can run as
  `kubectl gpuwarden`.
- `lab/gpu`: scripts that test GPUWarden on a GPU machine you rent. See
  [docs/GPU-LAB.md](docs/GPU-LAB.md).

### What has been tested

| Part | Tested on | Still open |
|---|---|---|
| Kubernetes and OpenShift rules | Every rule on examples, most of them live on k3s and OKD 4.20 lab clusters, a few GPU rules on a k3s node with an A100 | Most GPU rules on a cluster with GPUs |
| Slurm rules and node hooks | Slurm 25.11.9 and 24.11.5 in a lab without GPUs. One node with an A100 for GPU access without a request | A production cluster, a real cron or systemd setup |
| GPU memory probe | NVIDIA RTX A6000 in Docker, A100 80 GB on one k3s node with and without MIG | Several GPUs or nodes |
| Shared memory, scratch and network probes | k3s and OKD 4.20 | Managed GPU clouds |
| Unrequested GPU probe | k3s with one A100: a pod with the `nvidia` RuntimeClass got the GPU with the default runtime setting, and not with it off | Other platforms |
| GPU metrics probe | k3s with an A100 and the GPU Operator, k3s and OKD 4.20 with a stand-in exporter: a leak without an ingress policy on the exporter | A pass on k3s, see below |
| `agent` | One GPU host, and as a DaemonSet on one k3s node with an A100 | Several GPU nodes |
| `correlate` | Synthetic records, and `sacct` and `scontrol` output of the Slurm lab | Real GPU and network records |
| InfiniBand rules, `collect-ufm` | Saved files, OpenSM on the ibsim simulator, and a simulated UFM | A real fabric, a real UFM |
| `attest` | An AMD SEV-SNP report from a rented confidential VM, and made-up NVIDIA tokens | A real NVIDIA token, a confidential GPU |
| Helm chart | OKD 4.20 | Plain Kubernetes |
| GitHub Action, DefectDojo | A pull request, DefectDojo 3.6.200 | |
| OpenReports, NetObserv, AI Cluster Runtime, AI Cloud Validation Suite, GCM | Test files, made-up data or a container | The real thing |

### Known limits

- `correlate` misses the slow leak and the paused variant in its own synthetic
  evaluation, and reports a planned agent outage as an attack. See
  [docs/CORRELATE.md](docs/CORRELATE.md).
- MIG was tested with the GPU memory probe, not with the agent.
- B6 is inconclusive, not a pass, where the network refuses a connection instead
  of dropping it, because a closed port looks the same. The policy controller
  built into k3s does that.
- The network rules read what objects and saved files declare, not what a switch
  or subnet manager enforces.
- The tests above ran on builds from before the release and were not repeated with
  the published downloads. Installing through krew has not been tried against a
  published release, and GPUWarden is not in the krew index yet.
