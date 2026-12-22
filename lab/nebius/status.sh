#!/usr/bin/env bash
# Show the state of the lab cluster and node group, and how long it has been up.
#
# usage: lab/nebius/status.sh [-h|--help]
# Read-only. Prints a loud warning when the lab has been up longer than MAX_HOURS.
# Exit codes: 0 fine, 1 over MAX_HOURS, 2 the state could not be read.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() { sed -n '2,6p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }
case "${1:-}" in
  "") ;;
  -h|--help) usage; exit 0 ;;
  *) usage >&2; die "unknown argument: $1" ;;
esac

need jq
[ -x "$NEBIUS_BIN" ] || die "nebius CLI not found at $NEBIUS_BIN"
require_vars PROJECT_ID

cid="$(cluster_id)" || { log "cannot read the cluster state (not verified)"; exit 2; }
if [ -z "$cid" ]; then
  echo "cluster $CLUSTER_NAME: absent"
else
  echo "cluster $CLUSTER_NAME: $(cluster_state || echo unknown) ($cid)"
  if ng="$(ng_json "$cid")"; then
    if [ -n "$ng" ]; then
      printf 'node group %s: %s\n' "$NODEGROUP_NAME" "$(printf '%s\n' "$ng" | jq -r '.status.state // "unknown"')"
    else
      echo "node group $NODEGROUP_NAME: absent"
    fi
  else
    log "cannot read the node group (not verified)"
  fi
  if [ -f "$KUBECONFIG_FILE" ]; then
    kc get nodes -o wide 2>&1 | sed 's/^/  /' || true
  fi
fi

secs="$(elapsed_seconds)"
if [ -z "$secs" ]; then
  echo "elapsed: unknown (no start time recorded; up.sh writes it)"
  exit 0
fi
echo "elapsed: $(fmt_hm "$secs") of ${MAX_HOURS}h"
if [ "$secs" -gt $((MAX_HOURS * 3600)) ]; then
  {
    echo
    echo "################################################################"
    echo "#  OVER BUDGET: the lab has been up $(fmt_hm "$secs"), the limit is ${MAX_HOURS}h."
    echo "#  It is billing right now. Run lab/nebius/down.sh."
    echo "################################################################"
  } >&2
  exit 1
fi
