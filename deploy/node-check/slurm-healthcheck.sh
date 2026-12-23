#!/usr/bin/env bash
# Slurm HealthCheckProgram. Logs the node check and nothing else: it never
# drains a node. If you already run LBNL NHC, use gpuwarden.nhc instead.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
bin=${GPUWARDEN_BIN:-/usr/local/bin/gpuwarden}
logger=${GPUWARDEN_LOGGER:-logger}

line=$(timeout -k 1 10 "$bin" node-check --always-exit-zero 2>&1)
case $line in
  "GPUWARDEN OK"*) ;;
  *) "$logger" -t gpuwarden-node-check -- "${line:-node check gave no output}" ;;
esac
exit 0
