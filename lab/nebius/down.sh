#!/usr/bin/env bash
# Delete the lab cluster and its node groups, then verify nothing with the prefix is left.
#
# usage: lab/nebius/down.sh [--dry-run] [-h|--help]
#   --dry-run   list what would be deleted and print the delete commands, delete nothing
#               (it still lists, which is a read-only call)
#
# Only resources whose name starts with NAME_PREFIX are touched. Node groups go first, then the cluster.
# A prefixed cluster that holds a node group without the prefix is refused (exit 1, nothing in it deleted),
# because deleting the cluster would delete that group too.
# Removes state/kubeconfig. Run it every time, even when up.sh failed half way.
# Exit codes: 0 clean, 1 something is left or a delete failed, 3 the check itself could not be done
# (a failed listing is "not verified", not "clean").
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() { sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
  shift
done

need jq
[ -x "$NEBIUS_BIN" ] || die "nebius CLI not found at $NEBIUS_BIN"
require_vars PROJECT_ID

FAILED=0
T_START=$SECONDS

log "== looking for clusters named $NAME_PREFIX-*"
if ! CLUSTERS="$(list_clusters)"; then
  log "NOT VERIFIED: cannot list clusters. Nothing was deleted. Check the CLI login and run again, or use the console."
  exit 3
fi

if [ -z "$CLUSTERS" ]; then
  log "no cluster with this prefix"
else
  while IFS=$'\t' read -r cid cname; do
    [ -n "$cid" ] || continue
    guard_name "$cname"
    log "== cluster $cname ($cid)"
    if ! GROUPS_OUT="$(list_nodegroups "$cid")"; then
      log "error: cannot list node groups of $cname; deleting the cluster anyway would be blind, skipping it"
      FAILED=1
      continue
    fi
    # Deleting a cluster deletes every node group in it. Refuse, before anything is deleted, when one of
    # them does not carry our prefix: it is somebody else's.
    if ! FOREIGN="$(list_foreign_nodegroups "$cid")"; then
      log "error: cannot list all node groups of $cname to check their names; refusing to delete it"
      FAILED=1
      continue
    fi
    if [ -n "$FOREIGN" ]; then
      log "error: refusing to delete cluster $cname: it holds node group(s) whose name does not start with $NAME_PREFIX:"
      while IFS=$'\t' read -r fid fname; do
        [ -n "$fid" ] || continue
        log "   $fid  '$fname'"
      done <<FOREIGN_EOF
$FOREIGN
FOREIGN_EOF
      log "   Move or delete those yourself, then run this again. Nothing in $cname was deleted."
      FAILED=1
      continue
    fi
    while IFS=$'\t' read -r gid gname; do
      [ -n "$gid" ] || continue
      guard_name "$gname"
      if delete_checked node-group "$gid"; then
        if [ "$DRY_RUN" != 1 ]; then wait_gone node-group "$gid" "$DELETE_TIMEOUT_MIN" || FAILED=1; fi
      else
        FAILED=1
      fi
    done <<GROUPS_EOF
$GROUPS_OUT
GROUPS_EOF
    if delete_checked cluster "$cid"; then
      if [ "$DRY_RUN" != 1 ]; then wait_gone cluster "$cid" "$DELETE_TIMEOUT_MIN" || FAILED=1; fi
    else
      FAILED=1
    fi
  done <<CLUSTERS_EOF
$CLUSTERS
CLUSTERS_EOF
fi

if [ "$DRY_RUN" = 1 ]; then
  echo "Dry run: nothing was deleted."
  exit 0
fi

# the kubeconfig is useless now, and it holds a way to reach the API
if [ -f "$KUBECONFIG_FILE" ]; then
  rm -f "$KUBECONFIG_FILE"
  log "removed $KUBECONFIG_FILE"
fi

log "== verifying that nothing with the prefix remains"
rc=0
verify_clean || rc=$?
if [ "$rc" -eq 0 ] && [ "$FAILED" -eq 0 ]; then
  secs="$(elapsed_seconds)"
  if [ -n "$secs" ]; then
    echo "clean. The lab lived $(fmt_hm "$secs") (budget ${MAX_HOURS}h)."
    printf 'LAST_RUN_START_UTC=%s\nLAST_RUN_SECONDS=%s\nLAST_RUN_STOP_UTC=%s\n' \
      "$(state_get START_UTC)" "$secs" "$(date -u +%FT%TZ)" >"$STATE_DIR/last-run.env"
  else
    echo "clean."
  fi
  rm -f "$IDS_FILE"
  echo "Now check the billing page of the project once, to be sure nothing else is running."
  exit 0
fi
log "down.sh finished in $((SECONDS - T_START))s and the project is NOT confirmed clean."
[ "$rc" -ne 0 ] && exit "$rc"
exit 1
