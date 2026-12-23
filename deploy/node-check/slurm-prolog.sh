#!/usr/bin/env bash
# Slurm Prolog: log the state of the node before a job starts. A non-zero exit
# from a Prolog drains the node and requeues the job, so this always exits 0.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
bin=${GPUWARDEN_BIN:-/usr/local/bin/gpuwarden}
logger=${GPUWARDEN_LOGGER:-logger}

line=$(timeout -k 1 10 "$bin" node-check --always-exit-zero 2>&1)
"$logger" -t gpuwarden-node-check -- "prolog job ${SLURM_JOB_ID:-?}: ${line:-no output}"
exit 0
