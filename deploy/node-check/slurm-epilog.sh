#!/usr/bin/env bash
# Slurm Epilog: log what a job may have left behind. A non-zero exit from an
# Epilog drains the node, so this always exits 0. It kills only its own check
# when that takes too long, and deletes nothing of anyone's.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
bin=${GPUWARDEN_BIN:-/usr/local/bin/gpuwarden}
logger=${GPUWARDEN_LOGGER:-logger}
wait=${GPUWARDEN_WAIT:-10} # seconds
run=${GPUWARDEN_RUN:-/run}

# A process stuck in the kernel, on a file system that does not answer, does
# not die even from SIGKILL. So the output goes to a file, and after the wait
# the script goes on without it. While such a process is there, no other check
# is started.
line='' killed=''
stuck=$run/gpuwarden-node-check.stuck
started() { # the start time of a process that still runs, or nothing
  local stat fields
  { read -r stat </proc/"$1"/stat; } 2>/dev/null || return 0
  read -r -a fields <<<"${stat##*) }"
  [[ ${fields[0]} == Z ]] || echo "${fields[19]}"
}
old='' since=''
{ read -r old since <"$stuck"; } 2>/dev/null
if [[ $old && $since && $(started "$old") == "$since" ]]; then
  line="not run: an earlier node check (pid $old) is still stuck"
elif ! out=$(mktemp "$run/gpuwarden.XXXXXX"); then
  line="not run: could not create a file in $run"
else
  "$bin" node-check --always-exit-zero --ending-job "${SLURM_JOB_ID:-}" </dev/null >"$out" 2>&1 &
  pid=$!
  since=$(started "$pid")
  for ((i = 0; i < wait * 10; i++)); do
    [[ $(jobs -rp) ]] || break
    sleep 0.1
  done
  if [[ $(jobs -rp) ]]; then
    killed="not finished: killed after $wait s"
    kill -KILL "$pid" 2>/dev/null
    sleep 0.5
    if [[ $since && $(started "$pid") == "$since" ]]; then
      echo "$pid $since" >"$stuck"
    fi
  fi
  line=$(head -c 4096 "$out")
  rm -f "$out"
  [[ -z $killed ]] || line=$killed${line:+", it had written: $line"}
fi
timeout -k 1 5 "$logger" -t gpuwarden-node-check -- "epilog job ${SLURM_JOB_ID:-?}: ${line:-no output}"
exit 0
