#!/usr/bin/env bash
# MIG on one GPU node, apart from the cluster: two instances, one load, and what
# the exporter, the agent and /proc show. slurm-drive.sh HOSTS mig starts it,
# with a limit of one hour; it needs only that node. Run as root, as the last
# thing that node is used for. It turns MIG off again.
set -euo pipefail
# shellcheck source=slurm-node.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/slurm-node.sh"
REC=/root/gpw-mig
SHARE=/root/gpw-mig-share
# The smallest instance of an A100 and an H100.
MIG_PROFILE="${MIG_PROFILE:-19}"

say() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$REC/steps.txt"; }
mig_mode() { "$NVIDIA_SMI" -i 0 --query-gpu=mig.mode.current --format=csv,noheader 2>/dev/null; }

mig_restore() {
  trap - EXIT
  node_dev_facts end
  systemctl stop gpw-agent gpw-proc 2>/dev/null || true
  docker rm -f gpw-dcgm >/dev/null 2>&1 || true
  "$NVIDIA_SMI" mig -i 0 -dci >>"$REC/mig.txt" 2>&1 || true
  "$NVIDIA_SMI" mig -i 0 -dgi >>"$REC/mig.txt" 2>&1 || true
  "$NVIDIA_SMI" -i 0 -mig 0 >>"$REC/mig.txt" 2>&1 || true
  say "MIG mode at the end: $(mig_mode || echo unknown)"
  mig_share
}
# A copy without host names, addresses and ids.
mig_share() {
  node_words >"$LAB_HOME/private-words"
  rm -rf "$SHARE"
  if python3 -I "$KIT_DIR/sanitize.py" "$REC" "$SHARE" --words "$LAB_HOME/private-words"; then say "shareable copy in $SHARE"
  else rm -rf "$SHARE"; say "the shared copy still held an identifier and was removed"; fi
}

mig_run() {
  local bin="$LAB_HOME/given-gpuwarden" uuid lines i
  set_aside "$REC" /root/gpw-mig-old
  set_aside "$SHARE" /root/gpw-mig-old
  install -d -m 0700 "$REC"
  [ -x "$bin" ] || die "the MIG step needs GPUWARDEN_BIN"
  [ "$(sha256sum "$bin" | cut -d' ' -f1)" = "${GPUWARDEN_SHA256:-}" ] || die "the binary is not the one of GPUWARDEN_SHA256"
  say "driver, packages, PyTorch and exporter"
  bash "$KIT_DIR/node.sh" driver
  node_prep gpu gpw-gpu1
  node_gpu_env
  mkdir -p "$BIN"
  install -m 0755 "$bin" "$GPUWARDEN"
  "$GPUWARDEN" version >"$REC/binary.txt" 2>&1
  printf '%s\n' "$GPUWARDEN_SHA256" >>"$REC/binary.txt"
  node_gpu_facts
  node_dev_facts before-mig

  trap mig_restore EXIT
  # Nothing may hold the GPU while the mode changes.
  docker rm -f gpw-dcgm >/dev/null 2>&1 || true
  systemctl stop nvidia-persistenced 2>/dev/null || true
  "$NVIDIA_SMI" -i 0 -mig 1 >"$REC/mig.txt" 2>&1 || true
  [ "$(mig_mode)" = Enabled ] || "$NVIDIA_SMI" -i 0 --gpu-reset >>"$REC/mig.txt" 2>&1 || true
  if [ "$(mig_mode)" != Enabled ]; then
    say "THE MACHINE REFUSES MIG (mode: $(mig_mode || echo unknown)): see mig.txt. Nothing else is recorded."
    return 0
  fi
  if ! "$NVIDIA_SMI" mig -i 0 -cgi "$MIG_PROFILE,$MIG_PROFILE" -C >>"$REC/mig.txt" 2>&1; then
    say "no two instances of profile $MIG_PROFILE: see mig.txt for what the GPU offers"
    "$NVIDIA_SMI" mig -i 0 -lgip >>"$REC/mig.txt" 2>&1 || true
    return 0
  fi
  "$NVIDIA_SMI" -L >"$REC/nvidia-smi-L.txt" 2>&1
  cat /proc/driver/nvidia-caps/mig-minors >"$REC/mig-minors.txt" 2>&1 || true
  node_dev_facts mig-on
  uuid="$(sed -n 's/.*(UUID: \(MIG-[^)]*\)).*/\1/p' "$REC/nvidia-smi-L.txt" | head -n 1)"
  [ -n "$uuid" ] || { say "nvidia-smi -L lists no instance"; return 0; }

  if (set -e; node_dcgm); then say "exporter up with MIG"; else say "NO EXPORTER with MIG on: docker logs in exporter.log"; fi
  node_unit gpw-agent "$GPUWARDEN" agent --host-pid --kube off --slurm-node --interval 10s --listen "$AGENT_METRICS" \
    --node "$(hostname)" --dcgm-url http://127.0.0.1:9400/metrics --out "$REC/agent.jsonl"
  node_unit gpw-proc /usr/bin/python3 -I "$KIT_DIR/slurm-procs.py" --all-holders --out "$REC/procs.jsonl"
  say "one load on one instance"
  local py="$VENV/bin/python" len=$((600 / ${CASE_SCALE:-1}))
  [ "$FAKE_GPU" != 1 ] || { py=python3; export GPW_FAKE_GPU=1; }
  CUDA_VISIBLE_DEVICES="$uuid" "$py" "$KIT_DIR/workload.py" train --seconds "$len" >"$REC/load.txt" 2>&1 &
  local load=$!
  for ((i = 0; i < len / 10; i++)); do
    sleep 10
    lines="$(curl -fsS --max-time 5 http://127.0.0.1:9400/metrics 2>/dev/null || true)"
    printf '== %s\n%s\n' "$(date -u +%FT%TZ)" "$lines" >>"$REC/exporter.txt"
  done
  wait "$load" || say "the load did not end well: see load.txt"
  docker logs gpw-dcgm >"$REC/exporter.log" 2>&1 || true
  say "recorded"
}

mkdir -p "$LAB_HOME" "$STEP_DIR"
mig_run
