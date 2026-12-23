#!/usr/bin/env bash
# Shared helpers for the Nebius lab kit. Source it, do not run it.
# usage: . "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
#
# Rules this file enforces for every script that sources it:
#   - values come from the environment or lab/nebius/.env.local, never from files in git
#   - only resources whose name starts with NAME_PREFIX can be deleted
#   - kubectl only ever talks to lab/nebius/state/kubeconfig, never to ~/.kube/config
#   - a failed listing is "not verified", never "empty"
# Written for bash 3.2 too (macOS): no mapfile, no associative arrays.
set -euo pipefail

NEB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC2034  # used by the scripts that source this file
REPO_ROOT="$(cd "$NEB_DIR/../.." && pwd)"
# NEB_STATE_DIR and NEB_RESULTS_ROOT let another kit (lab/gpu) run the steps against its own cluster.
STATE_DIR="${NEB_STATE_DIR:-$NEB_DIR/state}"
# shellcheck disable=SC2034  # used by run-tests.sh
RESULTS_ROOT="${NEB_RESULTS_ROOT:-$NEB_DIR/results}"
KUBECONFIG_FILE="$STATE_DIR/kubeconfig"
IDS_FILE="$STATE_DIR/ids.env"

# .env.local first, so it can override config.env. config.env only fills what is still unset.
if [ -f "$NEB_DIR/.env.local" ]; then
  # shellcheck source=/dev/null
  . "$NEB_DIR/.env.local"
fi
# shellcheck source=config.env
. "$NEB_DIR/config.env"

umask 077

log() { printf '%s\n' "$*" >&2; }
die() { log "error: $*"; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "missing tool: $1"; }

# require_vars NAME...: each must be set and non-empty
require_vars() {
  local v missing=""
  for v in "$@"; do
    [ -n "${!v:-}" ] || missing="$missing $v"
  done
  [ -z "$missing" ] || die "required but empty:$missing (set them in the environment or in lab/nebius/.env.local)"
}

# --- names ---
# NAME_PREFIX is the only thing standing between a typo and somebody else's cluster, so be strict.
validate_prefix() {
  case "$NAME_PREFIX" in
    *[!a-z0-9-]*|-*|*-) die "NAME_PREFIX must be lowercase letters, digits and dashes, not starting or ending with a dash" ;;
  esac
  [ "${#NAME_PREFIX}" -ge 6 ] || die "NAME_PREFIX is too short (at least 6 characters): a short prefix matches too much"
}
validate_prefix
CLUSTER_NAME="$NAME_PREFIX-cluster"
NODEGROUP_NAME="$NAME_PREFIX-gpu"

# guard_name NAME: die unless NAME is the prefix or starts with "<prefix>-"
guard_name() {
  case "$1" in
    "$NAME_PREFIX"|"$NAME_PREFIX"-*) return 0 ;;
  esac
  die "refusing to touch '$1': name does not start with $NAME_PREFIX"
}
has_prefix() {
  case "$1" in
    "$NAME_PREFIX"|"$NAME_PREFIX"-*) return 0 ;;
  esac
  return 1
}

# --- kubeconfig ---
canon() {
  local d b
  d="$(dirname "$1")"; b="$(basename "$1")"
  if [ -d "$d" ]; then printf '%s/%s' "$(cd "$d" && pwd -P)" "$b"; else printf '%s' "$1"; fi
}

# If the caller's shell already points KUBECONFIG at the default file, stop before anything runs.
if [ -n "${KUBECONFIG:-}" ] && [ "$(canon "$KUBECONFIG")" = "$(canon "$HOME/.kube/config")" ]; then
  die "KUBECONFIG points at ~/.kube/config. This kit never uses it. Unset KUBECONFIG and retry."
fi
# From here on every kubectl/gpuwarden call uses the lab file, whatever the shell had.
export KUBECONFIG="$KUBECONFIG_FILE"

# guard_kubeconfig: run before any kubectl. Fails if KUBECONFIG is unset, is the default file,
# lists several files, or is not the lab file.
guard_kubeconfig() {
  [ -n "${KUBECONFIG:-}" ] || die "KUBECONFIG is unset"
  case "$KUBECONFIG" in *:*) die "KUBECONFIG lists several files" ;; esac
  [ "$(canon "$KUBECONFIG")" != "$(canon "$HOME/.kube/config")" ] || die "KUBECONFIG is ~/.kube/config"
  [ "$(canon "$KUBECONFIG")" = "$(canon "$KUBECONFIG_FILE")" ] || die "KUBECONFIG is not the lab kubeconfig"
  [ -f "$KUBECONFIG_FILE" ] || die "no kubeconfig at $KUBECONFIG_FILE (run up.sh first)"
}

# kc ARGS...: kubectl against the lab cluster only
kc() {
  guard_kubeconfig
  kubectl --kubeconfig "$KUBECONFIG_FILE" "$@"
}

# --- state ---
init_state() { mkdir -p "$STATE_DIR"; chmod 700 "$STATE_DIR"; }

# state_set KEY VALUE: keep one KEY=VALUE per line in state/ids.env
state_set() {
  local key="$1" val="$2" tmp
  init_state
  tmp="$(mktemp "$STATE_DIR/ids.XXXXXX")"
  { [ -f "$IDS_FILE" ] && grep -v "^$key=" "$IDS_FILE" || true; printf '%s=%s\n' "$key" "$val"; } >"$tmp"
  mv "$tmp" "$IDS_FILE"
}
# state_get KEY: prints the value, or nothing
state_get() {
  [ -f "$IDS_FILE" ] || return 0
  sed -n "s/^$1=//p" "$IDS_FILE" | tail -n 1
}

# --- nebius CLI ---
# nb ARGS...: the CLI with our profile (if any). The only way scripts call it.
nb() {
  if [ -n "$NEBIUS_PROFILE" ]; then
    "$NEBIUS_BIN" --profile "$NEBIUS_PROFILE" "$@"
  else
    "$NEBIUS_BIN" "$@"
  fi
}

DRY_RUN="${DRY_RUN:-0}"
# NO_NB=1 makes any read call die. up.sh sets it with --dry-run, which must not call the CLI at all.
NO_NB="${NO_NB:-0}"

# nb_mut ARGS...: a call that creates or deletes something. With DRY_RUN=1 it only prints the command.
nb_mut() {
  if [ "$DRY_RUN" = 1 ]; then
    local out="DRY-RUN: nebius" a
    if [ -n "$NEBIUS_PROFILE" ]; then out="$out --profile $(printf '%q' "$NEBIUS_PROFILE")"; fi
    for a in "$@"; do out="$out $(printf '%q' "$a")"; done
    printf '%s\n' "$out"
    return 0
  fi
  nb "$@"
}

# nb_get ARGS...: JSON of a get call. Prints nothing if the resource does not exist (NotFound),
# returns 1 on any other error (so "could not look" is never the same as "absent").
nb_get() {
  [ "${NO_NB:-0}" != 1 ] || die "internal error: nb_get while NO_NB=1"
  local out rc=0 err
  err="$(mktemp)"
  out="$(nb "$@" --format json 2>"$err")" || rc=$?
  if [ "$rc" -eq 0 ]; then
    printf '%s\n' "$out"
  elif grep -q 'NotFound' "$err"; then
    :
  else
    cat "$err" >&2; rm -f "$err"; return 1
  fi
  rm -f "$err"
}

# nb_list ARGS...: JSON of a list call; any failure returns 1
nb_list() {
  [ "${NO_NB:-0}" != 1 ] || die "internal error: nb_list while NO_NB=1"
  nb "$@" --format json
}

cluster_json()  { nb_get mk8s cluster get-by-name --parent-id "$PROJECT_ID" --name "$CLUSTER_NAME"; }
cluster_id()    { cluster_json | jq -r '.metadata.id // empty'; }
cluster_state() { cluster_json | jq -r '.status.state // empty'; }
ng_json()       { nb_get mk8s node-group get-by-name --parent-id "$1" --name "$NODEGROUP_NAME"; }
ng_id()         { ng_json "$1" | jq -r '.metadata.id // empty'; }
ng_state()      { ng_json "$1" | jq -r '.status.state // empty'; }

# list_clusters: "id<TAB>name" of clusters in the project whose name has our prefix. A failing call returns 1.
list_clusters() {
  local out
  out="$(nb_list mk8s cluster list --parent-id "$PROJECT_ID" --all)" || return 1
  printf '%s\n' "$out" | jq -r --arg p "$NAME_PREFIX" '
    .items[]? | select((.metadata.name // "") as $n | ($n == $p) or ($n | startswith($p + "-")))
    | [.metadata.id, .metadata.name] | @tsv'
}

# list_foreign_nodegroups CLUSTER_ID: id and name of every node group in the cluster whose name does
# NOT start with the prefix. Deleting the cluster would delete these too, so down.sh refuses when
# there are any. Prints nothing when there are none; returns 1 when the listing fails.
list_foreign_nodegroups() {
  local out
  out="$(nb_list mk8s node-group list --parent-id "$1" --all)" || return 1
  printf '%s\n' "$out" | jq -r --arg p "$NAME_PREFIX" '
    .items[]? | select((.metadata.name // "") as $n | ($n == $p or ($n | startswith($p + "-"))) | not)
    | [.metadata.id, (.metadata.name // "")] | @tsv'
}
# list_nodegroups CLUSTER_ID: "id<TAB>name" of node groups of that cluster whose name has our prefix
list_nodegroups() {
  local out
  out="$(nb_list mk8s node-group list --parent-id "$1" --all)" || return 1
  printf '%s\n' "$out" | jq -r --arg p "$NAME_PREFIX" '
    .items[]? | select((.metadata.name // "") as $n | ($n == $p) or ($n | startswith($p + "-")))
    | [.metadata.id, .metadata.name] | @tsv'
}

# id_gone KIND ID: 0 = confirmed absent, 1 = still there, 2 = the lookup itself failed
id_gone() {
  local out
  out="$(nb_get mk8s "$1" get --id "$2")" || return 2
  [ -z "$out" ]
}

# delete_checked KIND ID: read the name first and refuse unless it has our prefix, then delete
delete_checked() {
  local kind="$1" id="$2" name
  name="$(nb_get mk8s "$kind" get --id "$id" | jq -r '.metadata.name // empty')" || die "cannot read $kind $id, not deleting it"
  [ -n "$name" ] || die "cannot read the name of $kind $id, not deleting it"
  guard_name "$name"
  log "   deleting $kind $name"
  nb_mut mk8s "$kind" delete --id "$id"
}

# wait_gone KIND ID TIMEOUT_MIN: returns 0 once gone, 1 on timeout or when the lookup keeps failing
wait_gone() {
  local kind="$1" id="$2" tmo=$(($3 * 60)) t0=$SECONDS rc fails=0
  while [ $((SECONDS - t0)) -lt "$tmo" ]; do
    rc=0; id_gone "$kind" "$id" || rc=$?
    case "$rc" in
      0) return 0 ;;
      2) fails=$((fails + 1)); [ "$fails" -lt 5 ] || { log "error: cannot look up $kind $id"; return 1; } ;;
      *) fails=0 ;;
    esac
    log "   $kind still there, waiting"
    sleep 15
  done
  log "error: $kind $id still exists after $3 minutes"
  return 1
}

# verify_clean: nothing with our prefix may remain. Returns 0 clean, 1 leftovers (listed), 3 not verified.
verify_clean() {
  local cl ng cid left=0 unverified=0 line
  if ! cl="$(list_clusters)"; then
    log "NOT VERIFIED: could not list clusters, so nothing can be said about leftovers"
    return 3
  fi
  if [ -n "$cl" ]; then
    left=1
    log "LEFTOVER clusters (id, name):"
    printf '%s\n' "$cl" | sed 's/^/  /' >&2
    while IFS=$'\t' read -r cid line; do
      [ -n "$cid" ] || continue
      if ng="$(list_nodegroups "$cid")"; then
        [ -z "$ng" ] || { log "LEFTOVER node groups in $line (id, name):"; printf '%s\n' "$ng" | sed 's/^/  /' >&2; }
      else
        log "NOT VERIFIED: could not list node groups of $line"; unverified=1
      fi
    done <<EOF
$cl
EOF
  fi
  # Anything else in the project that still bills. Informational: node instances are named by Nebius,
  # not by us, so they cannot be matched by prefix. In a dedicated project this should be empty.
  if ! nb compute instance list --parent-id "$PROJECT_ID" --all --format json >"$STATE_DIR/.inst.json" 2>/dev/null; then
    log "warning: could not list compute instances (not verified). Check the console."
  else
    local n
    n="$(jq -r '[.items[]?] | length' "$STATE_DIR/.inst.json" 2>/dev/null || echo "?")"
    [ "$n" = 0 ] || log "warning: the project still has $n compute instance(s). Not necessarily ours (names are set by Nebius): check the console."
  fi
  rm -f "$STATE_DIR/.inst.json"
  if [ "$left" = 1 ]; then return 1; fi
  if [ "$unverified" = 1 ]; then return 3; fi
  return 0
}

# --- time ---
# elapsed_seconds: seconds since up.sh recorded the start, or empty when unknown
elapsed_seconds() {
  local s
  s="$(state_get START_EPOCH)"
  [ -n "$s" ] || return 0
  printf '%s' $(($(date +%s) - s))
}
fmt_hm() { printf '%dh%02dm' $(($1 / 3600)) $((($1 % 3600) / 60)); }
