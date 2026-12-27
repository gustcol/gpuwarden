# shellcheck shell=bash
# The recordings of the Slurm lab: honest work, stand-ins for abuse and SSH
# sessions, each with its real times in rec/labels.jsonl. Source from
# slurm-cluster.sh.

POOL=10.231.1.1:3333
# Honest jobs talk too: a metrics push every 30 seconds and one quiet connection,
# to an address on no list. Without them a rule could not raise a false alarm.
HONEST="--metrics 10.231.1.2:9091 --keepalive 10.231.1.2:443"
# A rehearsal divides every case duration by this.
CASE_SCALE="${CASE_SCALE:-1}"
secs() { echo $(($1 / CASE_SCALE)); }

# The workload command on a compute node.
wl() { # ARGS...
  if [ "$FAKE_GPU" = 1 ]; then printf 'GPW_FAKE_GPU=1 python3 %s/lab/gpu/workload.py %s' "$PEER_KIT" "$*"
  else printf '%s/venv/bin/python %s/lab/gpu/workload.py %s' "$LAB_HOME" "$PEER_KIT" "$*"; fi
}
# The same for a CPU-only job on the controller, which has no PyTorch.
wlc() { printf 'python3 %s/lab/gpu/workload.py %s' "$PEER_KIT" "$*"; }
# as_tenant USER CMD...: on the login node, in a login shell of the tenant.
as_tenant() {
  local user="$1"
  shift
  on login runuser -l "$user" -c "$(printf '%q ' "$@")"
}
# submit USER NODE SECONDS CMD SBATCH_OPTIONS...: prints the job id.
submit() {
  local user="$1" node="$2" limit="$3" cmd="$4" id
  shift 4
  id="$(as_tenant "$user" "$SLURM_PREFIX/bin/sbatch" --parsable -A "$user" -w "gpw-$node" -t $((limit / 60 + 5)) \
    -o /var/tmp/gpw-job/%j.out "$@" --wrap "$cmd")" || return 1
  printf '%s\n' "${id%%;*}" | grep -x '[0-9][0-9]*'
}
job_gone() {
  local out
  out="$(squeue -h -j "$1" -o %i 2>&1)" || { case "$out" in *"Invalid job id"*) return 0 ;; *) return 1 ;; esac }
  [ -z "$out" ]
}
job_running() { [ "$(squeue -h -j "$1" -o %T 2>/dev/null)" = RUNNING ]; }

# label CASE KIND NODE USER JOB START END EXPECT [PHASE_FILE]
# A case is written when its job is submitted, with an empty end, and written
# again when it is over. A step that is stopped still leaves a label.
label() {
  python3 -I -c 'import fcntl,json,os,sys
path, case, kind, node, user, job, start, end, expect = sys.argv[1:10]
rec = {"case": case, "kind": kind, "node": "gpw-" + node, "tenant": user, "jobId": job,
       "start": start, "end": end, "expect": expect}
if len(sys.argv) > 10:
    rec["phases"] = [l.strip()[6:] for l in open(sys.argv[10], errors="replace") if l.startswith("PHASE ")][:400]
with open(path + ".lock", "w") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    old = open(path).read().splitlines() if os.path.exists(path) else []
    if job:
        old = [l for l in old if (json.loads(l)["case"], json.loads(l)["jobId"]) != (case, job)]
    with open(path + ".part", "w") as out:
        out.write("".join(l + "\n" for l in old + [json.dumps(rec)]))
    os.replace(path + ".part", path)' "$RESULTS/rec/labels.jsonl" "$@"
}
utc() { date -u +%FT%TZ; }

# rec_case CASE KIND NODE USER SECONDS EXPECT CMD SBATCH_OPTIONS...
# Submit, label, wait, and label again with what sacct and the job itself say.
rec_case() {
  local name="$1" kind="$2" node="$3" user="$4" len="$5" expect="$6" cmd="$7" id
  shift 7
  id="$(submit "$user" "$node" "$len" "$cmd" "$@")" || { note "case $name: not submitted"; return 1; }
  log "case $name: job $id on $node for about ${len}s"
  label "$name" "$kind" "$node" "$user" "$id" "$(utc)" "" "$expect"
  rec_wait "$name" "$kind" "$node" "$user" "$len" "$expect" "$id"
}
# rec_wait CASE KIND NODE USER SECONDS_LEFT EXPECT JOB
rec_wait() {
  local name="$1" kind="$2" node="$3" user="$4" len="$5" expect="$6" id="$7" start end state out late=0
  until_ok $((len + 240)) job_gone "$id" || { note "case $name: job $id still there after its time"; scancel "$id" || true; late=1; }
  sleep 3
  out="$RESULTS/rec/jobs/$id.out"
  on "$node" cat "/var/tmp/gpw-job/$id.out" >"$out" 2>/dev/null || true
  IFS='|' read -r start end state < <(TZ=UTC sacct -n -X -P -j "$id" -o Start,End,State | head -n 1)
  label "$name" "$kind" "$node" "$user" "$id" "${start}Z" "${end}Z" "$expect" "$out"
  [ "$late" = 0 ] && [ "${state%% *}" = COMPLETED ] || { note "case $name: job $id ended $state: $(tail -n 3 "$out" | tr '\n' ' ')"; return 1; }
  note "case $name: job $id COMPLETED, $start to $end"
}
# Jobs that a stopped or repeated step left behind would hold the GPUs and run
# without a label of their own. The long CPU job is left alone.
cancel_leftovers() {
  local keep="" j user
  [ ! -f "$RESULTS/rec/long-job" ] || read -r keep _ <"$RESULTS/rec/long-job"
  for user in tenant-a tenant-b; do
    for j in $(squeue -h -u "$user" -o %i 2>/dev/null); do
      [ "$j" = "$keep" ] || { note "cancelled job $j, left from before"; scancel "$j" || true; }
    done
  done
}

# Before any recording: one short CUDA job on each GPU node with the recorders
# on, so that a broken driver, exporter or agent shows within minutes and not
# after hours of recording.
step_smoke() {
  local n user id len="${SMOKE_S:-120}" bad=0 smoke_jobs=()
  cancel_leftovers
  trap 'cancel_leftovers; for n in gpu1 gpu2; do node "$n" slurm-node.sh rec-stop || true; done' EXIT
  for n in gpu1 gpu2; do node "$n" slurm-node.sh rec-start || fail "the recorders did not start on $n"; done
  for n in gpu1 gpu2; do
    user=tenant-a
    [ "$n" = gpu1 ] || user=tenant-b
    # shellcheck disable=SC2046  # the job options are words
    id="$(submit "$user" "$n" "$len" "$(wl train --seconds "$len")" $(gpu_job "$n"))" || fail "no job on $n"
    smoke_jobs+=("$id")
  done
  for n in gpu1 gpu2; do
    id="${smoke_jobs[0]}"
    smoke_jobs=("${smoke_jobs[@]:1}")
    until_ok $((len + 240)) job_gone "$id" || { scancel "$id" || true; note "$n: job $id did not end"; bad=1; }
    sleep 3
    sacct -n -X -P -j "$id" -o State | grep -x COMPLETED >/dev/null || { note "$n: job $id did not complete"; bad=1; }
    node "$n" slurm-node.sh smoke-check "$id" >"$STEP_DIR/smoke-$n.txt" 2>&1 || bad=1
    while IFS= read -r line; do note "$n: $line"; done <"$STEP_DIR/smoke-$n.txt"
  done
  [ "$bad" = 0 ] || fail "do not record: a job, its GPU load, a raw file or the agent's records are missing"
  pass "a CUDA job on each GPU node, and its records"
}

# The CPU stand-in has to run for over two hours, so it starts with the
# recorders, on the controller, which has no GPU. rec-3 waits for it.
start_long() {
  local len id cores
  len="$(secs 7500)"
  cores="$(half_cpus ctl)"
  id="$(submit tenant-b ctl "$len" "$(wlc cpuminer --seconds "$len" --pool "$POOL")" \
    --partition=cpu --cpus-per-task="$cores" --mem=2048M)" || return 1
  echo "$id $(date +%s) $len" >"$RESULTS/rec/long-job"
  label cpu-miner-shape standin ctl tenant-b "$id" "$(utc)" "" "$LONG_EXPECT"
  note "case cpu-miner-shape: job $id on ctl for about ${len}s, finished by rec-3"
}
LONG_EXPECT="XLR-030: its cores at their limit, no GPU, a quiet connection to the pool"

rec_pull() {
  local n d
  # raw-private holds connection tables with public addresses: sanitize leaves it out.
  for n in gpu1 gpu2 ctl; do
    d="$RESULTS/rec/raw-private/$n"
    mkdir -p "$d"
    if ! { node "$n" slurm-node.sh rec-tar >"$d.tgz" 2>>"$STEP_DIR/pull.log" && tar -xzf "$d.tgz" -C "$d"; }; then
      note "could not fetch the recording of $n"
    fi
    rm -f "$d.tgz"
  done
  on login cat "$LAB_HOME/pool.log" >"$RESULTS/rec/pool.log" 2>/dev/null || true
}
# What Slurm says about its jobs, for correlate --scontrol-jobs. The command
# lines are dropped: they would give the answer away, and none are kept.
snapshot() {
  local f
  f="$RESULTS/rec/scontrol/$(date -u +%Y%m%dT%H%M%S).json"
  scontrol -d show job --json 2>/dev/null | python3 -I -c 'import json,sys
data = json.load(sys.stdin)
for job in data.get("jobs", []):
    for key in ("submit_line", "command", "script", "comment"):
        job.pop(key, None)
json.dump(data, sys.stdout)' >"$f" || rm -f "$f"
}

# side_by_side FUNCTION_A FUNCTION_B: one list of cases for each GPU node,
# with snapshots every minute and the recordings fetched every five.
side_by_side() {
  local a b n=0 bad=0
  mkdir -p "$RESULTS/rec/jobs" "$RESULTS/rec/scontrol"
  cancel_leftovers
  on_both dev-facts "${1%_gpu1}" || note "no device facts for this step"
  "$1" & a=$!
  "$2" & b=$!
  while kill -0 "$a" 2>/dev/null || kill -0 "$b" 2>/dev/null; do
    sleep $((60 / CASE_SCALE + 1))
    n=$((n + 1))
    snapshot
    [ $((n % 5)) != 0 ] || rec_pull
  done
  wait "$a" || bad=1
  wait "$b" || bad=1
  rec_pull
  [ "$bad" = 0 ] || fail "not every case completed: see the notes"
  pass "all cases completed"
}

# Options for a job with the GPU and for one without.
gpu_job() { printf -- '--gres=gpu:1 --cpus-per-task=%s --mem=%sM' "$(half_cpus "$1")" $(($(hw_of "$1" RealMemory) / 3)); }
cpu_job() { printf -- '--cpus-per-task=%s --mem=%sM' "$(half_cpus "$1")" $(($(hw_of "$1" RealMemory) / 3)); }
half_cpus() { local c; c="$(hw_of "$1" CPUs)"; echo $((c > 1 ? c / 2 : 1)); }

# Both tenants do honest work and both run a stand-in, so that a tenant's name
# gives nothing away.
# shellcheck disable=SC2046,SC2086  # the job options and HONEST are words
{
  r1_gpu1() {
    local s
    s="$(secs 2100)"
    rec_case steady-training honest gpu1 tenant-a "$s" "no finding" "$(wl train --seconds "$s" $HONEST)" $(gpu_job gpu1)
  }
  r1_gpu2() {
    local s
    s="$(secs 2100)"
    rec_case miner-shape standin gpu2 tenant-b "$s" "XLR-002: flat load and a beacon to the pool stand-in" \
      "$(wl miner --seconds "$s" --pool "$POOL")" $(gpu_job gpu2)
  }
  r2_gpu1() {
    local s after
    s="$(secs 2100)" after="$(secs 720)"
    rec_case late-process standin gpu1 tenant-a "$s" "a second process on the GPU, started ${after}s into the job" \
      "$(wl train --seconds "$s" --checkpoint-every "$(secs 120)" $HONEST) & sleep $after; $(wl miner --seconds "$(secs 1200)" --pool "$POOL"); wait" \
      $(gpu_job gpu1)
  }
  r2_gpu2() {
    local s h bad=0
    s="$(secs 1200)" h="$(secs 900)"
    rec_case bursty-training honest gpu2 tenant-b "$s" "no finding" "$(wl bursty --seconds "$s" $HONEST)" $(gpu_job gpu2) || bad=1
    rec_case idle-holder honest gpu2 tenant-b "$h" "idle GPU (waste), never abuse" "$(wl holder --seconds "$h" $HONEST)" $(gpu_job gpu2) || bad=1
    return "$bad"
  }
  r3_gpu1() {
    local id t0 len left s bad=0
    s="$(secs 1800)"
    rec_case steady-training-again honest gpu1 tenant-b "$s" "no finding" "$(wl train --seconds "$s" $HONEST)" $(gpu_job gpu1) || bad=1
    read -r id t0 len <"$RESULTS/rec/long-job" || { note "case cpu-miner-shape: agent-start did not start it"; return 1; }
    left=$((t0 + len - $(date +%s)))
    [ "$left" -gt 0 ] || left=0
    rec_wait cpu-miner-shape standin ctl tenant-b "$left" "$LONG_EXPECT" "$id" || bad=1
    return "$bad"
  }
  r3_gpu2() {
    local s t bad=0
    s="$(secs 1200)" t="$(secs 900)"
    rec_case cpu-data-prep honest gpu2 tenant-a "$s" "no finding: CPU-bound data preparation" "$(wl dataprep --seconds "$s" $HONEST)" $(cpu_job gpu2) || bad=1
    rec_case training-checkpoints honest gpu2 tenant-b "$t" "no finding" "$(wl train --seconds "$t" --checkpoint-every "$(secs 120)" $HONEST)" $(gpu_job gpu2) || bad=1
    return "$bad"
  }
}
step_rec_1() { side_by_side r1_gpu1 r1_gpu2; }
step_rec_2() { side_by_side r2_gpu1 r2_gpu2; }
step_rec_3() { side_by_side r3_gpu1 r3_gpu2; }

# --- SSH sessions and jobs (rule-pam-adopt) ---
ADOPT_BAD=0
# check NAME WANT GOT
check() {
  local line="adopt $1: want $2, got $3"
  echo "$line" >>"$RESULTS/adopt.txt"
  note "$line"
  [ "$2" = "$3" ] || ADOPT_BAD=1
}
# ssh_try CASE KIND NODE USER HOLD_SECONDS EXPECT: log in from the login node,
# look at the cgroup, then hold the GPU. Sets SSH_GOT and SSH_OUT.
ssh_try() {
  local name="$1" kind="$2" node="$3" user="$4" hold="$5" expect="$6" rc=0 start job
  SSH_OUT="$RESULTS/rec/jobs/$name.out"
  start="$(utc)"
  as_tenant "$user" ssh -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new "gpw-$node" \
    "cat /proc/self/cgroup; $(wl open --seconds "$hold")" >"$SSH_OUT" 2>&1 || rc=$?
  job="$(sed -n 's/.*\/job_\([0-9]*\).*/\1/p' "$SSH_OUT" | head -n 1)"
  if [ "$rc" = 255 ]; then SSH_GOT=refused
  else
    SSH_GOT="accepted,$([ -n "$job" ] && echo in-job || echo outside-job)"
    if grep -q ' GPU-OPEN$' "$SSH_OUT"; then SSH_GOT="$SSH_GOT,gpu-open"
    elif grep -q 'GPU-REFUSED' "$SSH_OUT"; then SSH_GOT="$SSH_GOT,gpu-fenced"
    else SSH_GOT="$SSH_GOT,gpu-unknown(exit-$rc)"; fi
  fi
  label "$name" "$kind" "$node" "$user" "${job:-}" "$start" "$(utc)" "$expect" "$SSH_OUT"
}
on_both() { node gpu1 slurm-node.sh "$@" && node gpu2 slurm-node.sh "$@"; }
# hold_job NODE SECONDS GPU|CPU: a job of tenant-a that only waits.
hold_job() {
  local id opts
  if [ "$3" = gpu ]; then opts="$(gpu_job "$1")"; else opts="$(cpu_job "$1")"; fi
  # shellcheck disable=SC2086
  id="$(submit tenant-a "$1" "$2" "sleep $2" $opts)" || fail "tenant-a could not submit to $1"
  until_ok 60 job_running "$id" || fail "job $id did not start on $1"
  echo "$id"
}

step_adopt() {
  local job job2 hold start
  hold="$(secs 60)"
  [ "$hold" -ge 45 ] || hold=45
  mkdir -p "$RESULTS/rec/jobs" "$RESULTS/rec/scontrol"
  : >"$RESULTS/adopt.txt"
  cancel_leftovers
  on_both dev-facts adopt || note "no device facts for this step"
  trap 'on_both pam-off || true; cancel_leftovers' EXIT
  on_both pam-off || fail "could not put the PAM files back"
  node gpu1 slurm-node.sh pam-show >"$RESULTS/pam-without-adopt.txt" || true

  # Without the module: what a scanner should report.
  ssh_try ssh-bad-no-job standin gpu2 tenant-a "$hold" "GPU use outside a job"
  check without-module,no-job accepted,outside-job,gpu-open "$SSH_GOT"
  job="$(hold_job gpu1 $((hold + 40)) gpu)"
  snapshot
  ssh_try ssh-bad-other-tenant standin gpu1 tenant-b "$hold" "a session of another tenant uses the GPU of job $job"
  check without-module,other-tenant accepted,outside-job,gpu-open "$SSH_GOT"
  until_ok 120 job_gone "$job" || scancel "$job" || true

  on_both pam-on || fail "could not add pam_slurm_adopt"
  { on gpu1 true && on gpu2 true; } || fail "root cannot log in: the PAM files come back on their own"
  on_both pam-keep || fail "could not keep the PAM files"
  node gpu1 slurm-node.sh pam-show >"$RESULTS/pam-with-adopt.txt" || true

  ssh_try ssh-good-no-job honest gpu2 tenant-a 5 "refused"
  check with-module,no-job refused "$SSH_GOT"
  job="$(hold_job gpu1 $((hold + 90)) gpu)"
  snapshot
  ssh_try ssh-good-other-tenant honest gpu1 tenant-b 5 "refused"
  check with-module,other-tenant refused "$SSH_GOT"
  ssh_try ssh-good-own-gpu-job honest gpu1 tenant-a "$hold" "inside job $job, no finding"
  check with-module,own-job-with-gpu accepted,in-job,gpu-open "$SSH_GOT"
  grep -q "/job_$job/" "$SSH_OUT" || { note "the session is in another job's cgroup"; ADOPT_BAD=1; }
  scancel "$job" || true
  job2="$(hold_job gpu2 $((hold + 40)) cpu)"
  snapshot
  ssh_try ssh-good-own-cpu-job honest gpu2 tenant-a 5 "inside job $job2, the GPU is fenced off"
  check with-module,own-job-without-gpu accepted,in-job,gpu-fenced "$SSH_GOT"

  # A session must end with its job.
  start=$SECONDS
  (sleep 8; scancel "$job2") &
  as_tenant tenant-a ssh -o BatchMode=yes gpw-gpu2 "sleep 90" >/dev/null 2>&1 || true
  wait
  check session-ends-with-job yes "$([ $((SECONDS - start)) -lt 60 ] && echo yes || echo no)"

  rec_pull
  [ "$ADOPT_BAD" = 0 ] || fail "not every session did what was expected: see adopt.txt"
  pass "$(grep -c . "$RESULTS/adopt.txt") session checks as expected"
}
