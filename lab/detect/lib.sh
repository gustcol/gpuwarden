#!/usr/bin/env bash
# Lab guard for the detection tests. Source it, do not run it.
# usage: . "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
#
# Every script that sends a positive control sources this file and calls the
# guards before it does anything:
#   detect_require_lab NAMESPACE...   approval, kubeconfig, context, namespaces
#   detect_require_sink ADDRESS       the sink is inside LAB_CIDRS
#   detect_cleanup NAMESPACE...       delete only what the lab scripts labeled
#
# Settings, all from the environment, none with a default:
#   GPUWARDEN_LAB=1           the operator says this run is against the lab
#   GPUWARDEN_KUBECONFIG=...  absolute path of the lab kubeconfig, never the default one
#   GPUWARDEN_CONTEXT=...     a context that exists in that file
#   LAB_CIDRS=...             comma separated IPv4 CIDRs of the lab, for the sink
#
# A missing or odd value is a refusal. A refused guard exits the calling script
# with status 1, so a script without `set -e` cannot carry on by accident.
#
# After detect_require_lab passes, call kubectl like this:
#   kubectl --kubeconfig "$DETECT_KUBECONFIG" --context "$DETECT_CONTEXT" -n tenant-a ...
# and put the label "$DETECT_LABEL" on every object you create, or
# detect_cleanup will leave it behind.
#
# What this cannot know: whether the cluster behind the kubeconfig really is a
# lab. That rests on the person who sets the three variables.
#
# NOT RUN AGAINST A REAL CLUSTER. Only lib_selftest.sh, with a stub kubectl.
# Written for bash 3.2 too (macOS): no mapfile, no associative arrays.

if [ "${BASH_SOURCE[0]:-}" = "$0" ]; then
  echo "error: lib.sh is meant to be sourced, not run" >&2
  exit 1
fi
set -euo pipefail

# The label that marks objects made by the lab scripts. Fixed on purpose.
DETECT_LABEL="gpuwarden.brainiacs/detect=true"

# Until a guard passes, a stray kubectl must find nothing, not ~/.kube/config.
export KUBECONFIG=/dev/null
DETECT_KUBECONFIG=""
DETECT_CONTEXT=""

detect_die() {
  printf 'refused: %s\n' "$*" >&2
  exit 1
}

_detect_require_approval() {
  [ "${GPUWARDEN_LAB:-}" = 1 ] || detect_die "GPUWARDEN_LAB is not 1"
}

_detect_check_kubeconfig() {
  local file="${GPUWARDEN_KUBECONFIG:-}" default rc
  [ -n "$file" ] || detect_die "GPUWARDEN_KUBECONFIG is empty or unset"
  case "$file" in *[[:cntrl:]]*) detect_die "GPUWARDEN_KUBECONFIG has control characters" ;; esac
  case "$file" in /*) ;; *) detect_die "GPUWARDEN_KUBECONFIG is not an absolute path" ;; esac
  case "$file" in *:*) detect_die "GPUWARDEN_KUBECONFIG has a colon, which kubectl reads as a list of files" ;; esac
  [ -f "$file" ] || detect_die "GPUWARDEN_KUBECONFIG is not a file"
  [ -r "$file" ] && [ -s "$file" ] || detect_die "GPUWARDEN_KUBECONFIG is empty or not readable"

  # Without HOME there is no telling which file is the default one.
  case "${HOME:-}" in /*) ;; *) detect_die "HOME is not set to an absolute path" ;; esac
  default="$HOME/.kube/config"
  case "$file" in */.kube/config) detect_die "GPUWARDEN_KUBECONFIG is a default kubeconfig path" ;; esac
  if [ -e "$default" ]; then
    # -ef follows links and also catches hard links and other letter case.
    [ ! "$file" -ef "$default" ] || detect_die "GPUWARDEN_KUBECONFIG is the default kubeconfig under another name"
    rc=0
    cmp -s -- "$file" "$default" || rc=$?
    [ "$rc" -ne 0 ] || detect_die "GPUWARDEN_KUBECONFIG is a copy of the default kubeconfig"
    [ "$rc" -eq 1 ] || detect_die "cannot compare GPUWARDEN_KUBECONFIG with the default kubeconfig"
  fi
}

_detect_check_context() {
  local LC_ALL=C context="${GPUWARDEN_CONTEXT:-}" known line
  [ -n "$context" ] || detect_die "GPUWARDEN_CONTEXT is empty or unset"
  case "$context" in
    -*) detect_die "GPUWARDEN_CONTEXT starts with a dash" ;;
    *[!A-Za-z0-9._@:/-]*) detect_die "GPUWARDEN_CONTEXT has spaces, quotes or other unexpected characters" ;;
  esac
  command -v kubectl >/dev/null 2>&1 || detect_die "kubectl is not installed"
  # Reads the file only, contacts no cluster.
  known="$(command kubectl --kubeconfig "$GPUWARDEN_KUBECONFIG" config get-contexts -o name)" ||
    detect_die "kubectl cannot list the contexts of the kubeconfig"
  while IFS= read -r line; do
    [ "$line" != "$context" ] || return 0
  done <<<"$known"
  detect_die "GPUWARDEN_CONTEXT is not a context in that kubeconfig"
}

_detect_check_namespaces() {
  local ns
  [ "$#" -gt 0 ] || detect_die "no target namespace given"
  for ns in "$@"; do
    case "$ns" in
      tenant-a | tenant-b | gpuwarden-e4) ;;
      *) detect_die "namespace '$ns' is not tenant-a, tenant-b or gpuwarden-e4" ;;
    esac
  done
}

# detect_require_lab NAMESPACE...: pass every namespace the script will touch.
# shellcheck disable=SC2034  # DETECT_* are read by the scripts that source this file
detect_require_lab() {
  export KUBECONFIG=/dev/null
  DETECT_KUBECONFIG=""
  DETECT_CONTEXT=""
  _detect_require_approval
  _detect_check_namespaces "$@"
  _detect_check_kubeconfig
  _detect_check_context
  DETECT_KUBECONFIG="$GPUWARDEN_KUBECONFIG"
  DETECT_CONTEXT="$GPUWARDEN_CONTEXT"
  export KUBECONFIG="$DETECT_KUBECONFIG"
}

# _detect_ipv4 ADDRESS: sets _detect_ip to the address as a number. Returns 1
# unless it is four plain decimal numbers. A leading zero is refused because
# some tools read it as octal.
_detect_ipv4() {
  local LC_ALL=C octet='(0|[1-9][0-9]{0,2})' re i
  re="^$octet\\.$octet\\.$octet\\.$octet\$"
  [[ "$1" =~ $re ]] || return 1
  _detect_ip=0
  for i in 1 2 3 4; do
    [ "${BASH_REMATCH[$i]}" -le 255 ] || return 1
    _detect_ip=$((_detect_ip * 256 + BASH_REMATCH[i]))
  done
}

# _detect_within ADDRESS_NUMBER BASE_NUMBER BITS
_detect_within() {
  local size=$((1 << (32 - $3)))
  [ $(($1 / size)) -eq $(($2 / size)) ]
}

# _detect_parse_cidr CIDR: sets _detect_base and _detect_bits, or refuses.
# Only private, shared (100.64/10) and documentation ranges can be a lab.
_detect_parse_cidr() {
  local LC_ALL=C cidr="$1" bits range rbits
  case "$cidr" in */*) ;; *) detect_die "LAB_CIDRS entry '$cidr' has no prefix length" ;; esac
  bits="${cidr#*/}"
  case "$bits" in
    [1-9] | [12][0-9] | 3[0-2]) ;;
    *) detect_die "LAB_CIDRS entry '$cidr' has a bad prefix length" ;;
  esac
  _detect_ipv4 "${cidr%%/*}" || detect_die "LAB_CIDRS entry '$cidr' is not an IPv4 CIDR"
  _detect_base=$_detect_ip
  _detect_bits=$bits
  [ $((_detect_base % (1 << (32 - bits)))) -eq 0 ] ||
    detect_die "LAB_CIDRS entry '$cidr' has host bits set"
  for range in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 \
    192.0.2.0/24 198.51.100.0/24 203.0.113.0/24; do
    rbits="${range#*/}"
    _detect_ipv4 "${range%/*}"
    if [ "$bits" -ge "$rbits" ] && _detect_within "$_detect_base" "$_detect_ip" "$rbits"; then
      return 0
    fi
  done
  detect_die "LAB_CIDRS entry '$cidr' reaches outside private address space"
}

# detect_require_sink ADDRESS: one IPv4 address, no host name and no port.
detect_require_sink() {
  [ "$#" -eq 1 ] || detect_die "detect_require_sink takes exactly one address"
  local sink="$1" sink_ip rest entry found=0
  _detect_require_approval
  _detect_ipv4 "$sink" || detect_die "sink '$sink' is not a plain IPv4 address"
  sink_ip=$_detect_ip
  rest="${LAB_CIDRS:-}"
  [ -n "$rest" ] || detect_die "LAB_CIDRS is empty or unset"
  # Check every entry, also after a match: one bad entry spoils the list.
  rest="$rest,"
  while [ -n "$rest" ]; do
    entry="${rest%%,*}"
    rest="${rest#*,}"
    _detect_parse_cidr "$entry"
    if _detect_within "$sink_ip" "$_detect_base" "$_detect_bits"; then
      found=1
    fi
  done
  [ "$found" = 1 ] || detect_die "sink '$sink' is not inside LAB_CIDRS"
}

# detect_cleanup NAMESPACE...: delete the labeled objects in those namespaces.
# Runs the lab guard again. Namespaces themselves and cluster-wide objects are
# never deleted. Returns 1 if any delete failed, after trying all of them.
detect_cleanup() {
  detect_require_lab "$@"
  local ns failed=0
  local kinds="cronjobs.batch,jobs.batch,deployments.apps,daemonsets.apps,pods"
  kinds="$kinds,services,configmaps,secrets,networkpolicies.networking.k8s.io"
  kinds="$kinds,rolebindings.rbac.authorization.k8s.io,roles.rbac.authorization.k8s.io,serviceaccounts"
  for ns in "$@"; do
    if ! command kubectl --kubeconfig "$DETECT_KUBECONFIG" --context "$DETECT_CONTEXT" \
      --namespace "$ns" delete "$kinds" --selector "$DETECT_LABEL" --ignore-not-found; then
      echo "warning: cleanup failed in namespace $ns" >&2
      failed=1
    fi
  done
  return "$failed"
}
