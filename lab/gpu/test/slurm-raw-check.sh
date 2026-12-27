#!/usr/bin/env bash
# The parts of the Slurm lab that only a real GPU would reach, on made-up files:
# the raw file check of the smoke step, and the one restart of a dcgm-exporter
# that does not answer. Changes nothing outside its temporary folder.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
bad=0
ok() { echo "ok   $1"; }
no() { echo "FAIL $1"; bad=1; }

made_up() { # DIR
  mkdir -p "$1"
  printf '== now\nGPU 0: A100 (UUID: GPU-11111111-2222-3333-4444-555555555555)\n-- /proc/driver/nvidia/gpus/0000:01:00.0/information\nModel: A100\n' >"$1/gpu-facts.txt"
  printf '/dev/nvidia0 5 123 c3 0\n' >"$1/devices.txt"
  printf '{"pid": 1, "cgroup": "system.slice/slurmstepd.scope/job_7/step_batch/user/task_0", "fds": ["/dev/nvidia0"], "maps": ["7f0-7f1 rw-s 0 00:05 123 /dev/nvidia0"]}\n' >"$1/procs.jsonl"
  printf 'now\t0, 90, 100, 200, GPU-11111111-2222-3333-4444-555555555555\n' >"$1/smi.tsv"
  printf 'now\t1\t100\t10\tjob_7\tGPU-11111111-2222-3333-4444-555555555555\t/x\n' >"$1/gpu-procs.tsv"
  printf 'now\tgpuwarden_agent_proc_scan_seconds 0.01\n' >"$1/agent-metrics.tsv"
}
check() { LAB_HOME="$T/home" bash "$HERE/slurm-node.sh" raw-check 7 "$1" >"$T/out" 2>&1; }

made_up "$T/good"
if check "$T/good" && ! grep -q . "$T/out"; then ok "complete files pass"; else no "complete files: $(cat "$T/out")"; fi
for f in gpu-facts.txt devices.txt procs.jsonl smi.tsv gpu-procs.tsv agent-metrics.tsv; do
  for how in missing empty; do
    made_up "$T/$f-$how"
    if [ "$how" = missing ]; then rm "$T/$f-$how/$f"; else : >"$T/$f-$how/$f"; fi
    if ! check "$T/$f-$how" && grep -q "^MISSING: .*$f\|^MISSING: $f" "$T/out"; then ok "$f $how fails"; else no "$f $how: $(cat "$T/out")"; fi
  done
done
made_up "$T/other-job"
sed -i 's/job_7\//job_70\//' "$T/other-job/procs.jsonl"
if ! check "$T/other-job"; then ok "the fds of another job do not count"; else no "another job counted"; fi
made_up "$T/no-maps"
sed -i 's/"maps": \[.*\]/"maps": []/' "$T/no-maps/procs.jsonl"
if check "$T/no-maps" && grep -q '^LOUD: ' "$T/out"; then ok "no maps line is loud and passes"; else no "no maps: $(cat "$T/out")"; fi

# node_dcgm with made-up docker: it answers only after a restart, or never.
dcgm() { # RESTARTS_NEEDED
  LAB_HOME="$T/home" NEED="$1" LOG="$T/docker.log" bash -c '
    . "$1/slurm-node.sh"
    have() { true; }
    nvidia-ctk() { :; }
    systemctl() { :; }
    run() { "$@"; }
    docker() { echo "$1" >>"$LOG"; }
    until_ok() { shift; "$@"; }
    dcgm_answers() { [ "$(grep -c "^restart" "$LOG")" -ge "$NEED" ]; }
    node_dcgm' _ "$HERE" >"$T/out" 2>&1
}
: >"$T/docker.log"
if dcgm 1 && [ "$(grep -c '^restart' "$T/docker.log")" = 1 ]; then ok "one restart brings the exporter up"; else no "restart: $(cat "$T/out")"; fi
: >"$T/docker.log"
if ! dcgm 2 && [ "$(grep -c '^restart' "$T/docker.log")" = 1 ]; then ok "a dead exporter is restarted once, then given up"; else no "give up: $(cat "$T/out")"; fi
[ "$bad" = 0 ]
