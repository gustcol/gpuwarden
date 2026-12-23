#!/usr/bin/env bash
# shellcheck disable=SC2329,SC2034  # steps are called by name; lib.sh reads the variables
# Session 2: a VM with one A100 80 GB. k3s, GPU Operator, the test plan of
# docs/NEBIUS.md, telemetry, Slurm on the same node, and MIG last.
# usage: sudo lab/gpu/session2-a100.sh --deadline 4h     (--help for the rest)
set -euo pipefail
SESSION=session2-a100
SESSION_TITLE="Session 2: A100 VM (k3s, GPU Operator, Slurm, MIG)"
SESSION_SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
# shellcheck source=lib.sh
. "$(dirname "$SESSION_SCRIPT")/lib.sh"
# shellcheck source=common.sh
. "$KIT_DIR/common.sh"
# shellcheck source=gpu.sh
. "$KIT_DIR/gpu.sh"
# shellcheck source=k8s.sh
. "$KIT_DIR/k8s.sh"
# shellcheck source=migcross.sh
. "$KIT_DIR/migcross.sh"
# shellcheck source=slurm.sh
. "$KIT_DIR/slurm.sh"

step preflight     110 -                  gate   "is this VM usable"
step prereqs       600 -                  -      "distribution packages"
step driver       1200 -                  -      "NVIDIA driver (keeps the one that is there)"
step mig-check      90 driver             -      "can MIG be turned on in this VM"
step fetch         600 -                  -      "pinned downloads, in parallel"
step build         900 fetch              -      "build gpuwarden"
step t0            120 build              -      "T0 offline scans"
step toolkit       300 fetch              -      "NVIDIA container toolkit"
step k3s           600 fetch,prereqs      -      "k3s, one node"
step images        900 k3s                -      "pull the CUDA and busybox images"
step gpu-operator 1500 k3s,driver,toolkit -      "GPU Operator and dcgm-exporter"
step t1            300 build,k3s          -      "T1 baseline scan"
step t2            300 build,k3s          -      "T2 two tenants, no tenant findings"
step t3            600 build,k3s          -      "T3 broken pods, positive control"
step t4            900 build,k3s          -      "T4 verify b2 b3 b4"
step b1            900 build,gpu-operator -      "T5 verify b1, 8 GiB"
step b1-full      1500 b1                 -      "T5 verify b1, the whole GPU"
step b5            600 build,gpu-operator -      "T5 verify b5"
step b5-hardened   600 build,gpu-operator -      "b5 with the env variable ignored"
step telemetry    1500 build,gpu-operator -      "T6 agent with DCGM, load, anomaly"
step time-slicing  900 build,gpu-operator -      "GPW-048 with time slicing"
step gpu-metrics   900 build,gpu-operator -      "GPW-067 and verify b6"
step t7            600 k3s                -      "T7 cleanup"
step slurm-install 900 fetch,build        -      "Slurm on this node"
step slurm-gpu     600 slurm-install      -      "ConstrainDevices off and on, GPW-100"
step slurm-epilog  300 slurm-gpu          -      "node-check in a job epilog"
step mig          1800 mig-check,gpu-operator - "MIG (last)"
step mig-cross     1500 mig-check,gpu-operator  -      "two MIG slices: can one read the other"
step versions       60 -                  always "versions"
step sanitize      120 -                  always "copy without host names, addresses and ids"

step_preflight() {
  local ram port
  pf_base 60
  pf_gpu
  ram="$(awk '/^MemTotal:/ {printf "%d", $2/1024/1024}' /proc/meminfo)"
  [ "$ram" -ge "${MIN_RAM_GIB:-30}" ] || pf_bad "needs ${MIN_RAM_GIB:-30} GiB of memory, has $ram"
  [ -d /run/systemd/system ] || pf_bad "needs systemd"
  [ -f /sys/fs/cgroup/cgroup.controllers ] || pf_bad "needs cgroup v2"
  if [ ! -f "$LAB_HOME/k3s-installed" ]; then
    if have k3s || have kubelet; then pf_bad "Kubernetes is already on this machine; the kit wants a fresh VM"; fi
    for port in 6443 10250; do
      if ss -ltnH "sport = :$port" 2>/dev/null | grep . >/dev/null; then pf_bad "port $port is taken"; fi
    done
  fi
  if [ ! -f "$LAB_HOME/slurm-installed" ] && { have slurmd || have slurmctld; }; then
    pf_bad "Slurm is already on this machine; the kit wants a fresh VM"
  fi
  pf_reach https://go.dev https://github.com https://get.helm.sh https://helm.ngc.nvidia.com/nvidia/index.yaml \
    https://nvidia.github.io/libnvidia-container/stable/deb/amd64/Packages https://download.schedmd.com https://nvcr.io/v2/
  pf_done
}

step_prereqs() {
  # An upgrade in the background could swap the driver under the tests.
  systemctl stop unattended-upgrades apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
  apt_install jq make pciutils curl ca-certificates git bzip2
  pass
}

# MIG mode, current and wanted.
mig_now() { gpu_query mig.mode.current; }
mig_mode() { # 0|1
  local want=Disabled
  [ "$1" = 0 ] || want=Enabled
  rc_of "$NVIDIA_SMI" -i 0 -mig "$1"
  if [ "$(mig_now)" != "$want" ] && [ "$(gpu_query mig.mode.pending)" = "$want" ]; then rc_of "$NVIDIA_SMI" --gpu-reset -i 0; fi
  [ "$(mig_now)" = "$want" ]
}

# A VM may get the GPU without the right to change its MIG mode. Find out now.
step_mig_check() {
  local cur available=no stuck=0 svc restart=()
  rm -f "$LAB_HOME/mig-available"
  cur="$(mig_now)"
  case "$cur" in
    Enabled|Disabled) ;;
    *) pass "MIG NOT available: this GPU does not support it ($cur)" ;;
  esac
  # These hold the GPU, and a held GPU cannot be reset.
  for svc in nvidia-dcgm dcgm nvidia-persistenced; do
    if systemctl is-active --quiet "$svc" 2>/dev/null; then restart+=("$svc"); systemctl stop "$svc" || true; fi
  done
  if mig_mode 1; then available=yes; fi
  # Never leave it on: with MIG on and no instances, CUDA finds no device.
  mig_mode 0 || { [ "$(mig_now)" = Disabled ] || stuck=1; }
  for svc in "${restart[@]}"; do systemctl start "$svc" || true; done
  [ "$stuck" = 0 ] || fail "MIG mode is stuck on; CUDA will not work until it is off (nvidia-smi -i 0 -mig 0, then a GPU reset or reboot)"
  if [ "$available" = yes ]; then
    : >"$LAB_HOME/mig-available"
    pass "MIG available"
  fi
  pass "MIG NOT available in this VM (it needs a GPU reset or reboot that is not allowed): the mig step will not run"
}

step_fetch() {
  local pids=() name sha
  fetch "$K3S_BASE/k3s" "$K3S_SHA" "$DL/k3s" & pids+=($!)
  fetch "$K3S_BASE/k3s-airgap-images-amd64.tar" "$K3S_AIRGAP_SHA" "$DL/k3s-airgap-images-amd64.tar" & pids+=($!)
  fetch "$K3S_INSTALL_URL" "$K3S_INSTALL_SHA" "$DL/k3s-install.sh" & pids+=($!)
  fetch "$HELM_URL" "$HELM_SHA" "$DL/helm.tar.gz" & pids+=($!)
  fetch "$GPU_OPERATOR_URL" "$GPU_OPERATOR_SHA" "$DL/gpu-operator.tgz" & pids+=($!)
  fetch "$SLURM_URL" "$SLURM_SHA" "$DL/slurm-$SLURM_VERSION.tar.bz2" & pids+=($!)
  if [ -z "${GPUWARDEN_BIN:-}" ]; then fetch "$GO_URL" "$GO_SHA" "$DL/go$GO_VERSION.tar.gz" & pids+=($!); fi
  while read -r name sha; do
    fetch "$NCT_BASE/${name}_${NCT_VERSION}_amd64.deb" "$sha" "$DL/${name}_${NCT_VERSION}_amd64.deb" & pids+=($!)
  done <<<"$NCT_DEBS"
  wait_all "${pids[@]}" || fail "a download failed or had the wrong checksum"
  pass "${#pids[@]} files, checksums match"
}

run_session "$@"
