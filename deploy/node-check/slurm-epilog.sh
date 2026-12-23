#!/usr/bin/env bash
# Slurm Epilog: log what a job may have left behind. A non-zero exit from an
# Epilog drains the node, so this always exits 0. It kills and deletes nothing.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
bin=${GPUWARDEN_BIN:-/usr/local/bin/gpuwarden}
logger=${GPUWARDEN_LOGGER:-logger}

line=$(timeout -k 1 10 "$bin" node-check --always-exit-zero --ending-job "${SLURM_JOB_ID:-}" 2>&1)
"$logger" -t gpuwarden-node-check -- "epilog job ${SLURM_JOB_ID:-?}: ${line:-no output}"
exit 0
