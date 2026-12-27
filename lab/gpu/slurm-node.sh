#!/usr/bin/env bash
# One machine of the Slurm lab: slurm-cluster.sh runs this on the controller and,
# over SSH, on the login node and the two GPU nodes. Run as root.
#   slurm-node.sh words                     what names this machine (for sanitize)
#   slurm-node.sh prep ROLE NAME            ROLE: ctl, login or gpu
#   slurm-node.sh gpu-env                   PyTorch and dcgm-exporter
#   slurm-node.sh slurm-install             Slurm from a tar on stdin
#   slurm-node.sh pam-on | pam-keep | pam-off | pam-show
#   slurm-node.sh pool-start ADDRESS PORT [NAME]
#   slurm-node.sh rec-start [cpu] | rec-stop | rec-tar
#   slurm-node.sh smoke-check JOB | raw-check JOB DIR
#   slurm-node.sh dev-facts LABEL | holders LABEL | clock
#   slurm-node.sh cpu-sample                (the loop rec-start runs)
set -euo pipefail
NODE_KIT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$NODE_KIT/lib.sh"
# shellcheck source=common.sh
. "$KIT_DIR/common.sh"
# shellcheck source=gpu.sh
. "$KIT_DIR/gpu.sh"
# shellcheck source=slurm.sh
. "$KIT_DIR/slurm.sh"

export STEP_DIR="${STEP_DIR:-$LAB_HOME/node-step}"
FAKE_GPU="${FAKE_GPU:-0}"
REC=/var/lib/gpuwarden-rec
JOB_OUT=/var/tmp/gpw-job
VENV="$LAB_HOME/venv"
PAM_DIR="${PAM_DIR:-/etc/pam.d}"
PAM_REVERT_S="${PAM_REVERT_S:-180}"
TENANTS="tenant-a:3001 tenant-b:3002"
# The agent's own counters, on loopback only.
AGENT_METRICS=127.0.0.1:9402
# collect-node can come from another build than the agent.
GPUWARDEN_NODE="${GPUWARDEN_NODE:-$BIN/gpuwarden-node}"
[ -x "$GPUWARDEN_NODE" ] || GPUWARDEN_NODE="$GPUWARDEN"

node_words() {
  local v line
  for v in "$(hostname)" "$(hostname -f 2>/dev/null || true)"; do
    case "$v" in gpw-* | "") ;; *) printf '%s\t<host>\n' "$v" ;; esac
  done
  for v in /etc/machine-id /sys/class/dmi/id/product_uuid /sys/class/dmi/id/product_serial; do
    line="$(cat "$v" 2>/dev/null || true)"
    [ -z "$line" ] || printf '%s\t<id>\n' "$line"
  done
  if driver_works; then
    "$NVIDIA_SMI" --query-gpu=uuid,serial --format=csv,noheader | tr ',' '\n' | tr -d ' ' | sed 's/$/\t<gpu-id>/'
  fi
}

node_prep() { # ROLE NAME
  local role="$1" name="$2" t user uid
  local pkgs=(munge libmunge2 curl ca-certificates iproute2 pciutils wireguard-tools nftables jq conntrack python3
    openssh-client libhwloc15 libnuma1 libdbus-1-3 libbpf1 libjson-c5)
  case "$role" in
    ctl) pkgs+=(build-essential pkg-config bzip2 libmunge-dev libdbus-1-dev libhwloc-dev libbpf-dev libjson-c-dev
      libmariadb-dev libpam0g-dev mariadb-server) ;;
    gpu) pkgs+=(python3-venv) ;;
    login) ;;
    *) die "unknown role: $role" ;;
  esac
  systemctl stop unattended-upgrades apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
  hostname "$name" 2>/dev/null || true
  hostnamectl set-hostname "$name" 2>/dev/null || true
  timedatectl set-timezone UTC 2>/dev/null || ln -sf /usr/share/zoneinfo/UTC /etc/localtime
  apt_install "${pkgs[@]}"
  install -d -m 0755 "$LAB_HOME" /etc/slurm /var/spool/slurmd /var/spool/slurmctld /var/log/slurm "$REC"
  install -d -m 1777 "$JOB_OUT"
  # The names Slurm and the tenants use are the tunnel addresses.
  # Written in place: the file can be a mount.
  t="$(grep -v '# gpuwarden-lab$' /etc/hosts || true)"
  printf '%s\n' "$t" >/etc/hosts
  for t in "1 gpw-ctl" "2 gpw-login" "3 gpw-gpu1" "4 gpw-gpu2"; do
    printf '10.231.0.%s %s # gpuwarden-lab\n' "${t% *}" "${t#* }" >>/etc/hosts
  done
  for t in $TENANTS; do
    user="${t%:*}" uid="${t#*:}"
    id "$user" >/dev/null 2>&1 || useradd -m -u "$uid" -s /bin/bash "$user"
  done
}

# Without a GPU, a file that opens but has no driver behind it.
node_gpu_device() {
  if [ "$FAKE_GPU" = 1 ]; then [ -e /dev/nvidia0 ] || mknod -m 0666 /dev/nvidia0 c 1 7; return 0; fi
  driver_works || return 1
  # A job of a tenant cannot load the module that CUDA needs before it exists.
  ! have nvidia-modprobe || nvidia-modprobe -u -c 0
  [ -e /dev/nvidia0 ]
}

node_gpu_env() {
  if [ "$FAKE_GPU" = 1 ]; then
    node_gpu_device
    node_unit gpw-dcgm /usr/bin/python3 -I "$KIT_DIR/labnet.py" fake-dcgm 9400
    until_ok 30 curl -fsS -o /dev/null http://127.0.0.1:9400/metrics || die "the fake exporter does not answer"
    echo "FAKE GPU: a device file without a driver, and a made-up DCGM exporter"
    return 0
  fi
  driver_works || die "nvidia-smi does not work: run the driver step"
  node_gpu_device || die "no GPU device file"
  [ -x "$VENV/bin/python" ] || run python3 -m venv "$VENV"
  run "$VENV/bin/pip" install --quiet "torch==$TORCH_VERSION" --index-url "$TORCH_INDEX"
  chmod -R a+rX "$VENV"
  "$VENV/bin/python" -I -c 'import torch; assert torch.cuda.is_available(), "no CUDA"; print(torch.__version__, torch.cuda.get_device_name(0))'
  # The recordings also sample nvidia-smi, so they do not depend on the exporter.
  local rc=0
  set +e
  (set -e; node_dcgm)
  rc=$?
  set -e
  [ "$rc" = 0 ] || { echo "LOUD: NO DCGM EXPORTER (exit $rc): GPU samples come from nvidia-smi only"; return 0; }
  echo "PyTorch and dcgm-exporter are up"
}
node_dcgm() {
  local debs=() name sha
  if ! have nvidia-ctk; then
    while read -r name sha; do
      fetch "$NCT_BASE/${name}_${NCT_VERSION}_amd64.deb" "$sha" "$DL/${name}_${NCT_VERSION}_amd64.deb"
      debs+=("$DL/${name}_${NCT_VERSION}_amd64.deb")
    done <<<"$NCT_DEBS"
    run apt-get install -y -q -o DPkg::Lock::Timeout=300 "${debs[@]}"
  fi
  have docker || apt_install docker.io
  run nvidia-ctk runtime configure --runtime=docker
  run systemctl restart docker
  docker rm -f gpw-dcgm >/dev/null 2>&1 || true
  run docker run -d --name gpw-dcgm --restart unless-stopped --gpus all --cap-add SYS_ADMIN \
    -p 127.0.0.1:9400:9400 "$IMAGE_DCGM_EXPORTER" -c 5000
  until_ok 120 dcgm_answers || {
    echo "dcgm-exporter does not answer: one restart"
    run docker restart gpw-dcgm || true
    until_ok 120 dcgm_answers || { docker logs gpw-dcgm 2>&1 | tail -n 20; die "dcgm-exporter serves no DCGM metric"; }
  }
}
# Any DCGM line: with MIG on there is no utilization metric.
dcgm_answers() { curl -fsS http://127.0.0.1:9400/metrics 2>/dev/null | grep '^DCGM_' >/dev/null; }

# node_unit NAME CMD...: a background service that is started again from scratch.
node_unit() {
  local name="$1"
  shift
  systemctl stop "$name.service" 2>/dev/null || true
  systemctl reset-failed "$name.service" 2>/dev/null || true
  run systemd-run --quiet --collect --unit="$name" "$@"
}

node_slurm_install() {
  tar -xz -C / --no-same-owner
  # shellcheck disable=SC2016  # $PATH is expanded by the shell that reads it
  printf 'export PATH=%s/bin:$PATH\n' "$SLURM_PREFIX" >/etc/profile.d/gpuwarden-slurm.sh
  "$SLURM_PREFIX/sbin/slurmd" -V
}

# --- pam_slurm_adopt on a compute node ---
# The files it changes are kept first, and come back by themselves unless
# pam-keep says that root can still log in.
pam_restore() {
  local f
  for f in sshd common-session; do
    [ ! -f "$LAB_HOME/pam-before/$f" ] || cp -p "$LAB_HOME/pam-before/$f" "$PAM_DIR/$f"
  done
}
node_pam_on() {
  local so
  so="$(find /usr/lib -name pam_slurm_adopt.so -print -quit)"
  [ -n "$so" ] || die "pam_slurm_adopt.so is not installed: run slurm-deploy"
  if [ ! -d "$LAB_HOME/pam-before" ]; then
    mkdir -p "$LAB_HOME/pam-before"
    cp -p "$PAM_DIR/sshd" "$PAM_DIR/common-session" "$LAB_HOME/pam-before/"
  fi
  pam_restore
  run systemd-run --quiet --collect --unit=gpw-pam-revert --on-active="$PAM_REVERT_S" \
    /bin/sh -c "cp -p $LAB_HOME/pam-before/sshd $PAM_DIR/sshd; cp -p $LAB_HOME/pam-before/common-session $PAM_DIR/common-session"
  # https://slurm.schedmd.com/pam_slurm_adopt.html: pam_systemd moves the
  # session out of the job's cgroup, and systemd-logind has to stay out too.
  sed -i 's/^\([^#].*pam_systemd\.so.*\)/# gpuwarden-lab: \1/' "$PAM_DIR/common-session"
  # Root is let through before the module asks Slurm.
  sed -i '/^@include common-account/a account    sufficient   pam_succeed_if.so quiet uid eq 0\naccount    required     pam_slurm_adopt.so' "$PAM_DIR/sshd"
  grep -q pam_slurm_adopt "$PAM_DIR/sshd" || die "no '@include common-account' line in $PAM_DIR/sshd"
  systemctl stop systemd-logind 2>/dev/null || true
  systemctl mask systemd-logind 2>/dev/null || true
}
node_pam_keep() { run systemctl stop gpw-pam-revert.timer; }
node_pam_off() {
  systemctl stop gpw-pam-revert.timer 2>/dev/null || true
  pam_restore
  systemctl unmask systemd-logind 2>/dev/null || true
  systemctl start systemd-logind 2>/dev/null || true
}
node_pam_show() {
  local f
  for f in sshd common-account common-session; do
    printf '### %s\n' "$f"
    cat "$PAM_DIR/$f"
  done
}

# --- recording on a GPU node ---
node_rec_start() { # [cpu]: a node without a GPU has no agent
  local role="${1:-gpu}"
  node_rec_stop >/dev/null 2>&1 || true
  set_aside "$REC" /var/lib/gpuwarden-rec-old
  install -d -m 0755 "$REC" "$REC/ss" "$REC/cnode"
  : >"$REC/agent.jsonl"
  : >"$REC/conntrack.log"
  : >"$REC/cpu.tsv"
  : >"$REC/dcgm.tsv"
  : >"$REC/smi.tsv"
  : >"$REC/gpu-procs.tsv"
  : >"$REC/cgroup.tsv"
  node_gpu_facts
  node_dev_facts rec-start
  # The build step wrote what the agent must be.
  if [ "$role" != cpu ] && [ -s "$LAB_HOME/agent.sha256" ]; then
    [ "$(sha256sum "$GPUWARDEN" | cut -d' ' -f1)" = "$(cat "$LAB_HOME/agent.sha256")" ] || die "$GPUWARDEN is not the binary of the build step"
  fi
  run sysctl -q -w net.netfilter.nf_conntrack_acct=1 || die "cannot turn connection byte counting on"
  # Connections are only tracked, and seen, when a rule asks for their state.
  nft list table inet gpw_lab >/dev/null 2>&1 || die "no lab firewall here: run the network step"
  # A newer agent also records GPU use with no pod, when told the node is Slurm's.
  local slurm_flag=()
  if "$GPUWARDEN" agent --help 2>&1 | grep -- '-slurm-node' >/dev/null; then slurm_flag=(--slurm-node); fi
  [ "$role" = cpu ] || node_unit gpw-agent "$GPUWARDEN" agent --host-pid --kube off "${slurm_flag[@]}" --interval 10s --listen "$AGENT_METRICS" \
    --node "$(hostname)" --dcgm-url http://127.0.0.1:9400/metrics --out "$REC/agent.jsonl"
  node_unit gpw-conntrack /bin/sh -c "exec conntrack -E -p tcp -o timestamp,extended >>$REC/conntrack.log 2>$REC/conntrack.err"
  node_unit gpw-cpu /bin/bash "$KIT_DIR/slurm-node.sh" cpu-sample
  if has_collect_node; then node_unit gpw-cnode /bin/bash "$KIT_DIR/slurm-node.sh" cnode-loop
  else echo "this gpuwarden has no collect-node: only the raw cgroup files and ss output are kept"; fi
  [ "$role" = cpu ] || node_unit gpw-proc /usr/bin/python3 -I "$KIT_DIR/slurm-procs.py" --out "$REC/procs.jsonl"
  sleep 12
  systemctl is-active gpw-conntrack gpw-cpu || die "a recorder stopped: journalctl -u gpw-conntrack -u gpw-cpu"
  [ "$role" != cpu ] || return 0
  systemctl is-active gpw-agent || die "the agent stopped: journalctl -u gpw-agent"
  [ "$(ss -Hltn "sport = :${AGENT_METRICS##*:}" | awk '{print $4}')" = "$AGENT_METRICS" ] || die "the agent's /metrics does not listen on $AGENT_METRICS only"
  # Without the raw /proc lists the recording cannot be checked.
  systemctl is-active gpw-proc || die "the /proc recorder stopped: journalctl -u gpw-proc"
  # The agent writes nothing on a node with nothing to report, so only the
  # samples can be checked here.
  [ -s "$REC/dcgm.tsv" ] || [ -s "$REC/smi.tsv" ] || die "no GPU sample from the DCGM exporter or nvidia-smi"
}
# For each GPU, at the start of every recording and so after every reboot.
node_gpu_facts() {
  local f
  {
    printf '== %s boot=%s\n' "$(date -u +%FT%TZ)" "$(boot_id)"
    if have "$NVIDIA_SMI"; then
      "$NVIDIA_SMI" -L
      "$NVIDIA_SMI" --query-gpu=index,uuid,pci.bus_id --format=csv,noheader
    fi
    for f in /proc/driver/nvidia/gpus/*/information; do
      [ ! -r "$f" ] || { printf -- '-- %s\n' "$f"; cat "$f"; }
    done
  } >>"$REC/gpu-facts.txt" 2>&1 || true
}
# The device files, once per step: a job is matched to them by dev and inode.
node_dev_facts() { # LABEL
  local f
  mkdir -p "$REC"
  {
    printf '== %s %s boot=%s\n' "$(date -u +%FT%TZ)" "$1" "$(boot_id)"
    for f in /dev/nvidia* /dev/nvidia-caps/*; do
      [ -e "$f" ] || continue
      ls -lid "$f"
      stat -c '%n %d %i %t %T' "$f"
    done
  } >>"$REC/devices.txt" 2>&1 || true
}
# Who holds a GPU right now, inside a job or not.
node_holders() { # LABEL
  mkdir -p "$REC"
  printf '{"label": "%s"}\n' "$1" >>"$REC/holders.jsonl"
  python3 -I "$KIT_DIR/slurm-procs.py" --all-holders --once --budget 30 --out "$REC/holders.jsonl"
}
node_clock() {
  printf '== %s %s\n' "$(hostname)" "$(date -u +%FT%TZ)"
  if have chronyc && chronyc tracking 2>/dev/null; then return 0; fi
  timedatectl timesync-status 2>/dev/null || timedatectl show 2>/dev/null || echo "no clock source can be asked"
}
# Every 10 seconds, raw input that the agent of this version does not record:
# the CPU time of each job cgroup, the exporter's own lines (the agent writes GPU
# usage only for Kubernetes pods) and the age and memory of GPU processes.
node_cpu_sample() {
  local f job now pid mem uuid tick=0
  while :; do
    now="$(date -u +%FT%TZ)"
    [ $((tick % 3)) != 0 ] || node_tree_sample "$now"
    tick=$((tick + 1))
    while IFS= read -r f; do
      job="${f%/cpu.stat}"
      printf '%s\t%s\t%s\n' "$now" "${job##*/}" "$(awk '$1 == "usage_usec" {print $2}' "$f")"
    done < <(find /sys/fs/cgroup -name cpu.stat -regex '.*slurmstepd\.scope/job_[0-9]+/cpu\.stat' 2>/dev/null) >>"$REC/cpu.tsv"
    # What the agent says its own /proc scan cost and left out.
    { curl -fsS --max-time 2 "http://$AGENT_METRICS/metrics" 2>/dev/null || true; } |
      sed -n "s/^gpuwarden_agent_proc_\(scan_seconds\|budget_skipped_processes\)/$now\t&/p" >>"$REC/agent-metrics.tsv"
    { curl -fsS --max-time 5 http://127.0.0.1:9400/metrics 2>/dev/null || true; } |
      sed -n "s/,Hostname=\"[^\"]*\"//; s/^DCGM_FI_/$now\tDCGM_FI_/p" >>"$REC/dcgm.tsv"
    if have "$NVIDIA_SMI"; then
      { "$NVIDIA_SMI" --query-gpu=index,utilization.gpu,memory.used,power.draw,uuid --format=csv,noheader,nounits 2>/dev/null || true; } |
        sed "s/^/$now\t/" >>"$REC/smi.tsv"
      # time, pid, MiB, age in seconds, job, GPU, whole cgroup path.
      while IFS=', ' read -r pid mem uuid; do
        [ -n "$pid" ] || continue
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$now" "$pid" "$mem" "$(ps -o etimes= -p "$pid" | tr -d ' ')" \
          "$(sed -n 's/.*\/\(job_[0-9]*\)\/.*/\1/p' "/proc/$pid/cgroup" 2>/dev/null | head -n 1)" \
          "$uuid" "$(sed -n 's/^0:://p' "/proc/$pid/cgroup" 2>/dev/null)"
      done < <("$NVIDIA_SMI" --query-compute-apps=pid,used_memory,gpu_uuid --format=csv,noheader,nounits 2>/dev/null) >>"$REC/gpu-procs.tsv"
    fi
    sleep 10
  done
}
# Every 30 seconds, for rules on CPU use and connections: the cgroup files of each
# job, and the sockets with their cgroups. No process names (no ss -p).
node_tree_sample() { # TIME
  local d f
  printf '%s\troot\tcpuset.cpus.effective\t%s\n' "$1" "$(cat /sys/fs/cgroup/cpuset.cpus.effective 2>/dev/null)" >>"$REC/cgroup.tsv"
  while IFS= read -r d; do
    for f in cpu.stat cpu.max cpuset.cpus.effective; do
      [ ! -r "$d/$f" ] || sed "s|^|$1\t${d#/sys/fs/cgroup/}\t$f\t|" "$d/$f" >>"$REC/cgroup.tsv"
    done
  done < <(find /sys/fs/cgroup -type d -regex '.*slurmstepd\.scope/job_[0-9]+' 2>/dev/null)
  ss -tniO --cgroup >"$REC/ss/$1.txt" 2>/dev/null || rm -f "$REC/ss/$1.txt"
}
# A gpuwarden that has collect-node reads the cgroups itself, and only live. It
# writes at the end of a run, so run it ten minutes at a time.
has_collect_node() { "$GPUWARDEN_NODE" collect-node --help >/dev/null 2>&1; }
node_cnode_loop() {
  local began
  while :; do
    began=$SECONDS
    # One file a minute: it is written at the end of a run, and a stop loses that run.
    "$GPUWARDEN_NODE" collect-node --node "$(hostname)" --cgroup-root /sys/fs/cgroup --interval 60s --samples 2 \
      --allow-skipped --out "$REC/cnode/$(date -u +%Y%m%dT%H%M%SZ).jsonl" ||
      # A minute with no job to report also ends in an error: start the next one
      # at once. Only a run that failed early waits, so that it does not spin.
      [ $((SECONDS - began)) -ge 30 ] || sleep 30
  done
}

# The raw files a review of a recording needs. A missing one is found now, not
# after the machines are gone. DIR is $REC, or made-up files in a test.
node_raw_check() { # JOB DIR
  local job="$1" d="$2" bad=0 f mine
  gone() { echo "MISSING: $1"; bad=1; }
  grep -E 'GPU-[0-9a-fA-F]{8}-' "$d/gpu-facts.txt" >/dev/null 2>&1 || gone "gpu-facts.txt has no GPU UUID"
  grep '^-- /proc/driver/nvidia/gpus/' "$d/gpu-facts.txt" >/dev/null 2>&1 || gone "gpu-facts.txt has nothing from /proc/driver/nvidia/gpus"
  grep -E '^/dev/nvidia0 [0-9]+ [0-9]+ ' "$d/devices.txt" >/dev/null 2>&1 || gone "devices.txt has no device and inode of /dev/nvidia0"
  # The lines of this job's processes.
  mine="$(grep "/job_${job}[/\"]" "$d/procs.jsonl" 2>/dev/null || true)"
  grep '"fds": \["/dev/nvidia' <<<"$mine" >/dev/null || gone "procs.jsonl has no process of job $job with /dev/nvidia in fds"
  grep '"maps": \["[^]]*/dev/nvidia' <<<"$mine" >/dev/null ||
    echo "LOUD: no process of job $job has a /dev/nvidia line in maps: a finding in itself, keep the recording"
  for f in smi.tsv gpu-procs.tsv; do
    grep 'GPU-' "$d/$f" >/dev/null 2>&1 || gone "$f has no GPU UUID"
  done
  [ -s "$d/agent-metrics.tsv" ] || gone "agent-metrics.tsv is empty"
  return "$bad"
}

# What the short job of the smoke step has to have left behind.
node_smoke_check() { # JOB
  local job="$1" bad=0 exporter=0
  miss() { echo "MISSING: $1"; bad=1; }
  grep ' GPU-OPEN$' "$JOB_OUT/$job.out" >/dev/null 2>&1 ||
    miss "the job did not open the GPU: $(tail -n 3 "$JOB_OUT/$job.out" 2>/dev/null | tr '\n' ' ')"
  ! grep DCGM_FI_DEV_GPU_UTIL "$REC/dcgm.tsv" >/dev/null 2>&1 || exporter=1
  # The recordings go on without the exporter: they are worth more than nothing.
  [ "$exporter" = 1 ] || echo "LOUD: NO DCGM EXPORTER: nvidia-smi samples only, and the agent records no GPU usage"
  if [ "$FAKE_GPU" = 1 ]; then
    echo "FAKE_GPU: the load, the raw GPU files and the agent's gpu_process record are not checked"
  else
    awk '/DCGM_FI_DEV_GPU_UTIL/ && $NF > 0 {f = 1} END {exit !f}' "$REC/dcgm.tsv" 2>/dev/null ||
      awk -F', *' '$2 > 0 {f = 1} END {exit !f}' "$REC/smi.tsv" 2>/dev/null ||
      miss "no GPU utilization above zero from the exporter or nvidia-smi"
    grep '"type":"gpu_process"' "$REC/agent.jsonl" 2>/dev/null | grep "\"slurmJob\":\"$job\"" >/dev/null ||
      miss "no gpu_process record of job $job from the agent"
    node_raw_check "$job" "$REC" || bad=1
  fi
  if [ "$exporter" = 1 ] && "$GPUWARDEN" agent --help 2>&1 | grep -- '-slurm-node' >/dev/null; then
    grep '"noPod":true' "$REC/agent.jsonl" >/dev/null 2>&1 || miss "no GPU usage record from the agent"
  fi
  [ "$bad" != 0 ] || echo "job $job: the GPU was opened, and the records are there"
  return "$bad"
}

# What recorded: the node, the version and the checksum of the binary.
node_binary() {
  local b
  for b in "$GPUWARDEN" "$GPUWARDEN_NODE"; do
    printf '%s\t%s\t%s\t%s\n' "$(hostname)" "${b##*/}" "$("$b" version 2>&1 | head -n 1)" "$(sha256sum "$b" | cut -d' ' -f1)"
    [ "$GPUWARDEN_NODE" != "$GPUWARDEN" ] || break
  done
}

# The open connections, then stop.
node_rec_dump() {
  conntrack -L -p tcp -o extended >"$REC/conntrack.table" 2>/dev/null || die "cannot read the connection table"
}
node_rec_stop() {
  node_rec_dump || true
  systemctl stop gpw-agent gpw-conntrack gpw-cpu gpw-cnode gpw-proc 2>/dev/null || true
}
node_rec_tar() {
  node_rec_dump || true
  # Files that are still being written: tar says so with exit 1.
  tar -C / -cz var/lib/gpuwarden-rec var/tmp/gpw-job || [ $? = 1 ]
}

node_pool_start() { # ADDRESS PORT [NAME]
  local name="${3:-pool}"
  : >>"$LAB_HOME/$name.log"
  node_unit "gpw-$name" /usr/bin/python3 -I "$KIT_DIR/labnet.py" pool "$1" "$2" "$LAB_HOME/$name.log"
  sleep 2
  systemctl is-active "gpw-$name" || die "the listener did not start"
}

[ "${BASH_SOURCE[0]}" = "$0" ] || return 0
mkdir -p "$LAB_HOME" "$STEP_DIR"
chmod 755 "$LAB_HOME"
umask 022
cmd="${1:-}"
[ -n "$cmd" ] || die "which part? see the head of this file"
shift
case "$cmd" in
  words) node_words ;;
  binary) node_binary ;;
  smoke-check) node_smoke_check "$@" ;;
  raw-check) node_raw_check "$@" ;;
  dev-facts) node_dev_facts "$@" ;;
  holders) node_holders "$@" ;;
  clock) node_clock ;;
  prep) node_prep "$@" ;;
  gpu-device) node_gpu_device ;;
  gpu-env) node_gpu_env ;;
  slurm-install) node_slurm_install ;;
  pam-on) node_pam_on ;;
  pam-keep) node_pam_keep ;;
  pam-off) node_pam_off ;;
  pam-show) node_pam_show ;;
  pool-start) node_pool_start "$@" ;;
  rec-start) node_rec_start "$@" ;;
  rec-stop) node_rec_stop ;;
  rec-tar) node_rec_tar ;;
  cpu-sample) node_cpu_sample ;;
  cnode-loop) node_cnode_loop ;;
  *) die "unknown part: $cmd" ;;
esac
