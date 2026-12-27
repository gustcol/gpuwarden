# shellcheck shell=bash
# Short recordings that answer questions about the agent and the machine, each
# in extra/<name>/ and apart from the main recordings, so that one that fails
# takes nothing else with it. They read; where one needs another slurm.conf it
# puts the good one back. Source from slurm-cluster.sh.

# extra_start NAME NODE...
extra_start() {
  local n
  EXTRA="$RESULTS/extra/$1" EXTRA_NODES="${*:2}" EXTRA_FROM="$(date -u +%FT%T)"
  set_aside "$EXTRA" "$RESULTS/extra-old"
  mkdir -p "$EXTRA"
  cancel_leftovers
  trap extra_end EXIT
  for n in $EXTRA_NODES; do
    node "$n" slurm-node.sh rec-start || fail "the recorders did not start on $n"
    node "$n" slurm-node.sh dev-facts "$1" || note "$n: no device facts"
  done
}
# Also runs when the step fails or is stopped: the good configuration comes back,
# the recorders stop, and what they wrote is fetched.
extra_end() {
  local n f d
  trap - EXIT
  cancel_leftovers
  if [ -f "$EXTRA/conf-changed" ]; then
    if (push_conf good); then rm -f "$EXTRA/conf-changed"
    else note "THE GOOD CONFIGURATION IS NOT BACK: run slurm-deploy again"; fi
  fi
  for n in $EXTRA_NODES; do
    node "$n" slurm-node.sh rec-stop || note "could not stop the recorders on $n"
    d="$EXTRA/raw-private/$n"
    mkdir -p "$d" "$EXTRA/$n"
    if node "$n" slurm-node.sh rec-tar >"$d.tgz" 2>>"$STEP_DIR/pull.log" && tar -xzf "$d.tgz" -C "$d"; then
      for f in agent.jsonl agent-metrics.tsv dcgm.tsv smi.tsv gpu-procs.tsv procs.jsonl holders.jsonl devices.txt gpu-facts.txt cgroup.tsv; do
        [ ! -f "$d/var/lib/gpuwarden-rec/$f" ] || cp "$d/var/lib/gpuwarden-rec/$f" "$EXTRA/$n/"
      done
      [ ! -d "$d/var/tmp/gpw-job" ] || cp -R "$d/var/tmp/gpw-job" "$EXTRA/$n/jobs"
    else
      note "could not fetch the recording of $n"
    fi
    rm -f "$d.tgz"
  done
  printf 'sacct -a -D -X -S %s -E now (UTC)\n' "$EXTRA_FROM" >"$EXTRA/sacct-period.txt"
  sacct -a -D -X -P -S "$EXTRA_FROM" -E now -o JobID,User,Account,Partition,State,Start,End,NodeList,AllocTRES,Cluster >"$EXTRA/sacct.txt" 2>&1 || note "no sacct output"
}
extra_conf() { : >"$EXTRA/conf-changed"; push_conf "$1"; }
mark() { printf '%s\t%s\n' "$(utc)" "$*" >>"$EXTRA/times.tsv"; }
# What scontrol says now, without command and submit lines.
extra_snapshot() {
  mkdir -p "$EXTRA/scontrol"
  scontrol -d show job --json 2>/dev/null | python3 -I -c 'import json,sys
data = json.load(sys.stdin)
for job in data.get("jobs", []):
    for key in ("submit_line", "command", "script", "comment"):
        job.pop(key, None)
json.dump(data, sys.stdout)' >"$EXTRA/scontrol/$(date -u +%Y%m%dT%H%M%S).json" || note "no scontrol output"
}
# extra_job NAME USER NODE SECONDS CMD SBATCH_OPTIONS...: submit, mark, and set ID.
extra_job() {
  local name="$1"
  shift
  ID="$(submit "$@")" || { note "$name: not submitted"; EXTRA_BAD=1; return 1; }
  mark "submitted $name job $ID on $2"
}
# extra_wait SECONDS JOB...
extra_wait() {
  local limit="$1" id
  shift
  for id in "$@"; do
    [ -n "$id" ] || continue
    until_ok $((limit + 240)) job_gone "$id" || { scancel "$id" || true; note "job $id did not end"; EXTRA_BAD=1; }
    sleep 3
    mark "ended job $id: $(sacct -n -X -P -j "$id" -o State | sort -u | tr '\n' ' ')"
  done
}
extra_verdict() {
  [ "$EXTRA_BAD" = 0 ] || fail "not all of it ran: see the notes and extra/"
  pass "$1"
}

# Which devices a CUDA process opens, confined and not, and who else holds them.
# shellcheck disable=SC2046  # the job options are words
step_extra_access() {
  local mode name prefix len ID
  EXTRA_BAD=0
  len="$(secs 90)"
  [ "$len" -ge 30 ] || len=30
  extra_start access gpu1
  node gpu1 slurm-node.sh holders idle || { note "no list of GPU holders"; EXTRA_BAD=1; }
  for mode in confined unconfined; do
    [ "$mode" = confined ] || extra_conf unconfined
    for name in plain visible-0; do
      prefix=""
      [ "$name" = plain ] || prefix="CUDA_VISIBLE_DEVICES=0 "
      extra_job "$mode-$name" tenant-a gpu1 "$len" "$prefix$(wl train --seconds "$len")" $(gpu_job gpu1) || continue
      sleep $((len / 2))
      node gpu1 slurm-node.sh holders "$mode-$name" || EXTRA_BAD=1
      extra_snapshot
      extra_wait "$len" "$ID"
    done
  done
  extra_end
  extra_verdict "device access confined and unconfined, with and without CUDA_VISIBLE_DEVICES, and the holders"
}

# shellcheck disable=SC2046  # the job options are words
step_extra_loads() {
  local a="" b="" len short ID mem
  EXTRA_BAD=0
  len="$(secs 300)" short="$(secs 90)"
  [ "$len" -ge 30 ] || len=30
  [ "$short" -ge 20 ] || short=20
  extra_start loads gpu1 gpu2
  node login slurm-node.sh pool-start 10.231.1.1 3333 || note "no pool stand-in"
  # One flat load, and beside it an array of short tasks, one after the other.
  extra_job flat tenant-b gpu1 "$len" "$(wl miner --seconds "$len" --pool "$POOL")" $(gpu_job gpu1) && a="$ID"
  extra_job array tenant-a gpu2 $((short * 4)) "$(wl train --seconds "$short")" $(gpu_job gpu2) --array=1-4%1 && b="$ID"
  sleep $((len / 3))
  extra_snapshot
  extra_wait $((short * 4)) "$a" "$b"
  # An srun step beside the batch step of the same job.
  a="" b=""
  extra_job srun-beside-batch tenant-a gpu2 "$len" \
    "$SLURM_PREFIX/bin/srun --overlap --ntasks=1 bash -c '$(wl train --seconds "$len")' & $(wl train --seconds "$len"); wait" $(gpu_job gpu2) && a="$ID"
  sleep $((len / 2))
  extra_snapshot
  extra_wait "$len" "$a"
  # Two jobs on one GPU, as shards.
  extra_conf shard
  a="" b=""
  # Both must fit on the node at once: a third of its memory each, as gpu_job.
  mem=$(($(hw_of gpu1 RealMemory) / 3))
  extra_job shared-1 tenant-a gpu1 "$len" "$(wl train --seconds "$len")" --gres=shard:1 --cpus-per-task=1 --mem="$mem"M && a="$ID"
  extra_job shared-2 tenant-a gpu1 "$len" "$(wl bursty --seconds "$len")" --gres=shard:1 --cpus-per-task=1 --mem="$mem"M && b="$ID"
  sleep $((len / 2))
  job_running "$a" && job_running "$b" || { note "the two jobs did not run at the same time"; EXTRA_BAD=1; }
  node gpu1 slurm-node.sh holders shared || EXTRA_BAD=1
  extra_snapshot
  extra_wait "$len" "$a" "$b"
  extra_end
  extra_verdict "a flat load, an array, srun beside batch and two jobs on one GPU are recorded"
}

# shellcheck disable=SC2046  # the job options are words
step_extra_idle() {
  local n len idle tail ID
  EXTRA_BAD=0
  len="$(secs 60)" idle="$(secs 1200)" tail="$(secs 180)"
  [ "$len" -ge 20 ] || len=20
  extra_start idle gpu1 gpu2
  mark "idle from here, no jobs"
  sleep "$idle"
  mark "idle to here"
  # How long the exporter keeps a value after a job.
  extra_job after-job tenant-a gpu1 "$len" "$(wl train --seconds "$len")" $(gpu_job gpu1) && extra_wait "$len" "$ID"
  sleep "$tail"
  # Diagnostics: a load that no job asked for.
  mark "dcgmi diag starts"
  if [ "$FAKE_GPU" = 1 ]; then mark "FAKE_GPU: no dcgmi diag"
  else
    on gpu1 timeout 600 docker exec gpw-dcgm sh -c 'nv-hostengine >/dev/null 2>&1; dcgmi diag -r 1; rc=$?; nv-hostengine -t >/dev/null 2>&1; exit $rc' >"$EXTRA/dcgmi-diag.txt" 2>&1 ||
      note "dcgmi diag did not run or did not pass: see extra/idle/dcgmi-diag.txt"
  fi
  mark "dcgmi diag ended"
  sleep "$tail"
  extra_conf prolog
  for n in 1 2; do
    extra_job "prolog-$n" tenant-a gpu1 "$len" "$(wl train --seconds "$len")" $(gpu_job gpu1) && extra_wait "$len" "$ID"
    sleep $((tail / 3))
  done
  extra_end
  extra_verdict "idle nodes, the time after a job, diagnostics and a prolog between jobs are recorded"
}

# A job with thousands of sleeping processes. They end by themselves, and the
# job's memory and process limits keep the node alive.
# shellcheck disable=SC2046  # the job options are words
step_extra_procs() {
  local len count ID
  EXTRA_BAD=0
  len="$(secs 180)"
  [ "$len" -ge 60 ] || len=60
  count="${PROCS_N:-3000}"
  [ "$FAKE_GPU" != 1 ] || count=300
  extra_start procs gpu1
  extra_job many-processes tenant-a gpu1 $((len + 60)) \
    "ulimit -u $((count + 1000)) 2>/dev/null; for i in \$(seq $count); do sleep $len & done; $(wl open --seconds "$len"); wait" $(gpu_job gpu1) && {
    sleep $((len / 2))
    extra_snapshot
    node gpu1 slurm-node.sh holders many-processes || EXTRA_BAD=1
    extra_wait $((len + 60)) "$ID"
  }
  sleep 15
  extra_end
  note "rounds of the /proc recorder that were not finished: $(grep -c 'NOT FINISHED' "$EXTRA/gpu1/procs.jsonl" 2>/dev/null || true)"
  note "agent counters, last lines: $(tail -n 2 "$EXTRA/gpu1/agent-metrics.tsv" 2>/dev/null | tr '\t\n' '  ')"
  extra_verdict "a job of $count processes is recorded: does the agent skip any, and what does source_state say"
}
