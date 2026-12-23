#!/usr/bin/env bash
# Slurm Prolog: log the state of the node before a job starts. A non-zero exit
# from a Prolog drains the node and requeues the job, so this always exits 0.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
bin=${GPUWARDEN_BIN:-/usr/local/bin/gpuwarden}
logger=${GPUWARDEN_LOGGER:-logger}
wait=${GPUWARDEN_WAIT:-10} # seconds

# A process stuck in the kernel, on a file system that does not answer, does
# not die even from SIGKILL. So the output goes to a file, and after the wait
# the script goes on without it.
line=''
if out=$(mktemp); then
  "$bin" node-check --always-exit-zero </dev/null >"$out" 2>&1 &
  pid=$!
  for ((i = 0; i < wait * 10; i++)); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
  done
  kill -KILL "$pid" 2>/dev/null
  line=$(head -c 4096 "$out")
  rm -f "$out"
fi
timeout -k 1 5 "$logger" -t gpuwarden-node-check -- "prolog job ${SLURM_JOB_ID:-?}: ${line:-no output}"
exit 0
