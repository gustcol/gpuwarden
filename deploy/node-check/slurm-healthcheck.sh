#!/usr/bin/env bash
# Slurm HealthCheckProgram. Logs the node check and nothing else: it never
# drains a node. If you already run LBNL NHC, use gpuwarden.nhc instead.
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
case $line in
  "GPUWARDEN OK"*) ;;
  *) timeout -k 1 5 "$logger" -t gpuwarden-node-check -- "${line:-node check gave no output}" ;;
esac
exit 0
