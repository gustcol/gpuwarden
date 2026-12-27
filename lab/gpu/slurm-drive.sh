#!/usr/bin/env bash
# The operator's side of slurm-cluster.sh: copy the kit to four machines, run
# the steps on the controller, and fetch the results while and after each one.
# Needs only ssh, scp and tar. See docs/GPU-LAB.md#slurm-cluster.
#
#   slurm-drive.sh HOSTS setup            copy the kit, make the key between machines
#   slurm-drive.sh HOSTS run STEP...      run steps in this order
#   slurm-drive.sh HOSTS all              every step
#   slurm-drive.sh HOSTS fetch            fetch the results now
#   slurm-drive.sh HOSTS mig              MIG on GPU1 alone, at the very end (not in all)
#
# HOSTS is a file with CTL=, LOGIN=, GPU1= and GPU2= (addresses), and optionally
# ADMIN_CIDRS= (default: the address the controller sees you come from),
# RESULTS_DIR=, GPUWARDEN_BIN= (a linux/amd64 agent built elsewhere) with
# GPUWARDEN_SHA256=, GPUWARDEN_NODE_BIN= (only for collect-node) with
# GPUWARDEN_NODE_SHA256=, DEADLINE=5h, and for a rehearsal FAKE_GPU=1 CASE_SCALE=20.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
usage() { sed -n '2,18p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }
die() { printf 'error: %s\n' "$*" >&2; exit 2; }

[ $# -ge 2 ] || { usage >&2; exit 2; }
HOSTS="$1"
shift
CTL="" LOGIN="" GPU1="" GPU2="" ADMIN_CIDRS="" RESULTS_DIR="" GPUWARDEN_BIN="" GPUWARDEN_SHA256="" GPUWARDEN_NODE_BIN="" GPUWARDEN_NODE_SHA256="" DEADLINE="5h" FAKE_GPU=0 CASE_SCALE=1 LAB_NO_TMPFS=0 SSH_KEY="" LAB_PREFLIGHT_NO_REACH=0
# shellcheck source=/dev/null
. "$HOSTS"
if [ "${1:-}" = mig ]; then [ -n "$GPU1" ] || die "$HOSTS needs GPU1"
else [ -n "$CTL" ] && [ -n "$LOGIN" ] && [ -n "$GPU1" ] && [ -n "$GPU2" ] || die "$HOSTS needs CTL, LOGIN, GPU1 and GPU2"; fi
RESULTS_DIR="${RESULTS_DIR:-$HERE/results/slurm-cluster}"

OPTS=(-o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new -o ControlPath=none -o ServerAliveInterval=30)
[ -z "$SSH_KEY" ] || OPTS+=(-i "$SSH_KEY")
# shellcheck disable=SC2029  # the command is built here on purpose
r() { local host="$1"; shift; ssh "${OPTS[@]}" "root@$host" "$@"; }

# A lost connection (ssh exits 255) is not an answer. It is tried again, 40 times
# 15 s apart. While the firewall of the network step counts down (NET_UNTIL, a
# value of SECONDS), it is tried every 5 s until then.
NET_UNTIL="" ANSWER=""
again() { # TRIES_SO_FAR
  if [ -n "$NET_UNTIL" ]; then
    [ "$SECONDS" -lt "$NET_UNTIL" ] || return 1
    sleep "${RETRY_S:-5}"
  else
    [ "$1" -lt 40 ] || return 1
    sleep "${RETRY_S:-15}"
  fi
  echo "no answer, trying again" >&2
}
# ask HOST COMMAND: the output is left in ANSWER.
ask() {
  local rc try=0
  while :; do
    rc=0
    ANSWER="$(r "$1" "$2")" || rc=$?
    [ "$rc" = 255 ] || return "$rc"
    try=$((try + 1))
    again "$try" || return 255
  done
}
# shellcheck disable=SC2016  # printed as written
NET_LOST='The firewall of the network step is not kept: it removes itself three minutes after it loaded. Run "all" again once the connection is back.'

LAB_HOME=/opt/gpuwarden-lab
KIT=/opt/gpuwarden-kit
REMOTE=/root/gpw-results

give() { # HOST FILE NAME
  scp "${OPTS[@]}" -q "$2" "root@$1:$LAB_HOME/$3"
  r "$1" "chmod 755 $LAB_HOME/$3"
}
setup() {
  local host key admin commit
  commit="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || cat "$ROOT/COMMIT" 2>/dev/null || echo unknown)"
  for host in "$CTL" "$LOGIN" "$GPU1" "$GPU2"; do
    echo "copying the kit to $host"
    # macOS tar would add its own metadata files.
    COPYFILE_DISABLE=1 tar -C "$ROOT" --exclude=results --exclude=state --exclude=__pycache__ --exclude='./.?*' -cz . |
      r "$host" "mkdir -p $KIT $LAB_HOME/bin && tar -xz --no-same-owner -C $KIT && chmod -R a+rX $KIT && echo $commit >$KIT/COMMIT"
  done
  r "$CTL" "rm -f $LAB_HOME/given-gpuwarden $LAB_HOME/given-gpuwarden-node"
  [ -z "$GPUWARDEN_BIN" ] || give "$CTL" "$GPUWARDEN_BIN" given-gpuwarden
  [ -z "$GPUWARDEN_NODE_BIN" ] || give "$CTL" "$GPUWARDEN_NODE_BIN" given-gpuwarden-node
  # A throwaway key on the controller, so that it can reach the other three.
  key="$(r "$CTL" '[ -s /root/.ssh/id_ed25519 ] || ssh-keygen -q -t ed25519 -N "" -C gpw-lab -f /root/.ssh/id_ed25519; cat /root/.ssh/id_ed25519.pub')"
  for host in "$LOGIN" "$GPU1" "$GPU2"; do
    r "$host" "grep -qF '$key' /root/.ssh/authorized_keys 2>/dev/null || { mkdir -p -m 700 /root/.ssh; echo '$key' >>/root/.ssh/authorized_keys; }"
    r "$CTL" "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new root@$host true" || die "the controller cannot reach $host"
  done
  admin="$ADMIN_CIDRS"
  if [ -z "$admin" ]; then
    # shellcheck disable=SC2016  # expanded on the controller
    admin="$(r "$CTL" 'echo "${SSH_CONNECTION%% *}"')"
    case "$admin" in *:*) die "you reach the controller over IPv6: set ADMIN_CIDRS to your IPv4 address" ;; esac
  fi
  r "$CTL" "umask 077; cat >$LAB_HOME/cluster.env" <<ENV
CTL_PUB=$CTL
LOGIN_PUB=$LOGIN
GPU1_PUB=$GPU1
GPU2_PUB=$GPU2
ADMIN_CIDRS=$admin
GPUWARDEN_SHA256=$GPUWARDEN_SHA256
GPUWARDEN_NODE_SHA256=$GPUWARDEN_NODE_SHA256
FAKE_GPU=$FAKE_GPU
CASE_SCALE=$CASE_SCALE
LAB_NO_TMPFS=$LAB_NO_TMPFS
export LAB_PREFLIGHT_NO_REACH=$LAB_PREFLIGHT_NO_REACH
ENV
  echo "ready; SSH will be limited to $admin and the four machines"
}

FETCH_LOST=0
fetch_results() {
  local lost=0
  mkdir -p "$RESULTS_DIR"
  if r "$CTL" "[ ! -d $REMOTE ] || tar -C $REMOTE -cz . || [ \$? = 1 ]" >"$RESULTS_DIR.tgz" 2>/dev/null; then
    [ ! -s "$RESULTS_DIR.tgz" ] || tar -xzf "$RESULTS_DIR.tgz" -C "$RESULTS_DIR" 2>/dev/null || lost=1
  else lost=1; fi
  if r "$CTL" "[ ! -d $REMOTE-share ] || tar -C $REMOTE-share -cz ." >"$RESULTS_DIR.tgz" 2>/dev/null; then
    [ ! -s "$RESULTS_DIR.tgz" ] || { mkdir -p "$RESULTS_DIR-share" && tar -xzf "$RESULTS_DIR.tgz" -C "$RESULTS_DIR-share"; } || lost=1
  else lost=1; fi
  rm -f "$RESULTS_DIR.tgz"
  FETCH_LOST="$lost"
  [ "$lost" = 0 ] || { echo "could not fetch the results (the next fetch tries again)"; return 1; }
}

# Steps run as one service on the controller, so a dropped connection here does
# not stop them, and the next one does not wait for this machine.
start_unit() { # LIST
  local token rc try=0
  token="$$-$(date +%s)-$RANDOM"
  while :; do
    rc=0
    # The token says whether a try whose answer got lost did start the unit.
    r "$CTL" "grep -qx '$token' /root/gpw-step.token 2>/dev/null && exit 0
      systemctl reset-failed gpw-step 2>/dev/null
      given=; [ ! -x $LAB_HOME/given-gpuwarden ] || given=--setenv=GPUWARDEN_BIN=$LAB_HOME/given-gpuwarden
      [ ! -x $LAB_HOME/given-gpuwarden-node ] || given=\"\$given --setenv=GPUWARDEN_NODE_BIN=$LAB_HOME/given-gpuwarden-node\"
      systemd-run --quiet --unit=gpw-step --setenv=HOME=/root \$given bash $KIT/lab/gpu/slurm-cluster.sh --results $REMOTE --deadline $DEADLINE --only $1 && echo '$token' >/root/gpw-step.token" || rc=$?
    [ "$rc" != 0 ] || return 0
    try=$((try + 1))
    [ "$rc" = 255 ] && again "$try" ||
      die "could not start $1 (is another step still running? ssh root@$CTL systemctl status gpw-step)${NET_UNTIL:+. $NET_LOST}"
  done
}
run_group() { # STEP...
  local list step line rc
  list="$(IFS=,; echo "$*")"
  echo "== $list ($(date -u +%H:%M:%SZ))"
  start_unit "$list"
  while :; do
    sleep "${POLL_S:-15}"
    rc=0
    r "$CTL" "systemctl is-active -q gpw-step" 2>/dev/null || rc=$?
    case "$rc" in
      0) ;;
      255) echo "no answer from the controller, waiting (the steps go on there)"; continue ;;
      *) break ;;
    esac
    fetch_results || true
  done
  fetch_results || true
  for step in "$@"; do
    line="$(grep "^| $step |" "$RESULTS_DIR/summary.md" 2>/dev/null || true)"
    printf '%s\n' "${line:-$step: no result line, see: ssh root@$CTL journalctl -u gpw-step}"
  done
}

# The firewall stays only if a new login from here works on all four.
keep_network() {
  local host
  for host in "$CTL" "$LOGIN" "$GPU1" "$GPU2"; do
    ask "$host" true || { echo "cannot log in to $host. $NET_LOST"; return 1; }
  done
  run_group network-keep
}

# Asked of every machine itself, not of a saved status.
firewall_on() {
  local host rc
  for host in "$CTL" "$LOGIN" "$GPU1" "$GPU2"; do
    rc=0
    ask "$host" "env LAB_HOME=$LAB_HOME bash $KIT/lab/gpu/node.sh firewall-check" || rc=$?
    [ "$rc" != 255 ] || die "cannot ask $host whether its firewall is on: nothing more was started. Run \"all\" again once the connection is back."
    [ "$rc" = 0 ] || { echo "$host is not behind the kit's firewall"; return 1; }
  done
}

# A step that does not pass here ends the run (slurm-cluster.sh: flag gate).
GATES="preflight driver build slurm-build smoke"
SUMMARY=""
# The controller's own table, not a copy here that may be from other machines.
# A table that cannot be read is never an empty one: that would run steps again.
read_summary() {
  local rc=0
  ask "$CTL" "[ ! -e $REMOTE/summary.md ] || cat $REMOTE/summary.md" || rc=$?
  [ "$rc" = 0 ] || die "cannot read the results from the controller (exit $rc): nothing more was started.${NET_UNTIL:+ $NET_LOST}"
  SUMMARY="$ANSWER"
}
verdict() { sed -n "s/^| $1 |[^|]*| \([^|]*\) |.*/\1/p" <<<"$SUMMARY"; }
has() { case " $1 " in *" $2 "*) return 0 ;; esac; return 1; }
# after_group STEP...: stop when a gate among them did not pass.
after_group() {
  local s gate="" first=""
  read_summary
  for s in "$@"; do
    [ "$(verdict "$s")" = PASS ] || { first="${first:-$s}"; ! has "$GATES" "$s" || gate="$s"; }
  done
  [ -n "$gate" ] || return 0
  s="$([ "$(verdict network-keep)" = PASS ] || echo "; no firewall is kept yet")"
  echo "STOPPED at $first ($(verdict "$first")$s): fix it, then \"slurm-drive.sh $HOSTS all\" again, which skips the steps that are done (notes: $RESULTS_DIR/summary.md)"
  exit 1
}
# What "all" still has to run. The checks and the firewall run every time. A
# recording step runs only between agent-start and agent-stop.
pending() {
  local s todo=() record=0
  read_summary
  for s in $ALL; do
    case "$s" in
      preflight | build | network | judge | versions | sanitize) ;;
      agent-start | agent-stop) continue ;;
      *) [ "$(verdict "$s")" != PASS ] || continue ;;
    esac
    case "$s" in adopt | rec-*) record=1 ;; esac
    todo+=("$s")
  done
  [ "$(verdict agent-start)" = PASS ] && [ "$(verdict agent-stop)" = PASS ] || record=1
  for s in $ALL; do
    if has "${todo[*]}" "$s"; then echo "$s"
    elif [ "$record" = 1 ]; then case "$s" in agent-start | agent-stop) echo "$s" ;; esac
    fi
  done
}

ALL="preflight prereqs driver build network gpu-env slurm-build slurm-deploy tenants smoke extra-access scan-rules agent-start adopt rec-1 rec-2 rec-3 agent-stop extra-loads extra-idle extra-procs judge versions sanitize"
# The controller runs the steps in the kit's order, as one service. This machine
# is needed again only to keep the firewall, so the list is cut there.
run_steps() {
  local s kept=0 group=() bad=() all="${ALL_RUN:-0}"
  for s in "$@"; do
    # keep is part of network: the rules would be gone before the next step.
    if [ "$s" = network-keep ]; then
      [ "${kept:-0}" = 1 ] && continue
      [ "${#group[@]}" = 0 ] || { run_group "${group[@]}"; after_group "${group[@]}"; }
      group=()
      keep_network || true
      continue
    fi
    group+=("$s")
    if [ "$s" = network ]; then
      run_group "${group[@]}"
      # The rules loaded just now and go away in 180 s unless they are kept.
      NET_UNTIL=$((SECONDS + ${NET_S:-150}))
      after_group "${group[@]}"
      group=()
      if [ "$(verdict network)" = PASS ] && keep_network; then kept=1; fi
      NET_UNTIL=""
      [ "$all" = 0 ] || firewall_on || die "the firewall is not on: these machines are open, fix it or delete them"
    fi
  done
  [ "${#group[@]}" = 0 ] || { run_group "${group[@]}"; after_group "${group[@]}"; }
  read_summary
  for s in "$@"; do
    [ "$(verdict "$s")" = PASS ] || bad+=("$s ($(verdict "$s"))")
  done
  echo "results: $RESULTS_DIR"
  [ "$FETCH_LOST" = 0 ] || echo "THE LAST FETCH FAILED: run \"slurm-drive.sh $HOSTS fetch\" before you delete anything"
  echo "DELETE THE MACHINES WHEN YOU ARE DONE. These scripts never delete them."
  [ "${#bad[@]}" = 0 ] || { echo "DID NOT PASS: ${bad[*]}"; exit 1; }
}

# One node and one hour, apart from the cluster: MIG.
mig() {
  local host="$GPU1" commit rc=0
  [ -n "$GPUWARDEN_BIN" ] && [ -n "$GPUWARDEN_SHA256" ] || die "mig needs GPUWARDEN_BIN and GPUWARDEN_SHA256"
  commit="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || cat "$ROOT/COMMIT" 2>/dev/null || echo unknown)"
  COPYFILE_DISABLE=1 tar -C "$ROOT" --exclude=results --exclude=state --exclude=__pycache__ --exclude='./.?*' -cz . |
    r "$host" "mkdir -p $KIT $LAB_HOME/bin && tar -xz --no-same-owner -C $KIT && chmod -R a+rX $KIT && echo $commit >$KIT/COMMIT"
  r "$host" "rm -f $LAB_HOME/given-gpuwarden"
  give "$host" "$GPUWARDEN_BIN" given-gpuwarden
  r "$host" "systemctl is-active -q gpw-mig || { systemctl reset-failed gpw-mig 2>/dev/null; systemd-run --quiet --unit=gpw-mig -p RuntimeMaxSec=3600 --setenv=HOME=/root --setenv=LAB_HOME=$LAB_HOME --setenv=GPUWARDEN_SHA256=$GPUWARDEN_SHA256 --setenv=FAKE_GPU=$FAKE_GPU --setenv=CASE_SCALE=$CASE_SCALE bash $KIT/lab/gpu/slurm-mig.sh; }" ||
    die "could not start the MIG step on $host"
  while :; do
    sleep "${POLL_S:-15}"
    rc=0
    r "$host" "systemctl is-active -q gpw-mig" 2>/dev/null || rc=$?
    case "$rc" in 0) ;; 255) echo "no answer, waiting (the step goes on there)" ;; *) break ;; esac
  done
  mkdir -p "$RESULTS_DIR-mig"
  r "$host" "journalctl -u gpw-mig --no-pager | tail -n 40; cat /root/gpw-mig/steps.txt" || true
  r "$host" "tar -C /root -cz \$(cd /root && ls -d gpw-mig gpw-mig-share 2>/dev/null)" | tar -xz -C "$RESULTS_DIR-mig" || die "could not fetch /root/gpw-mig from $host"
  echo "results: $RESULTS_DIR-mig (only gpw-mig-share may be shared)"
  echo "DELETE THE MACHINE WHEN YOU ARE DONE. These scripts never delete it."
}

cmd="$1"
shift
# shellcheck disable=SC2086  # ALL is a list of step names
case "$cmd" in
  setup) setup ;;
  all) left="$(pending)"; ALL_RUN=1 run_steps $left ;;
  run) [ $# -gt 0 ] || die "name a step"; run_steps "$@" ;;
  fetch) fetch_results ;;
  mig) mig ;;
  *) usage >&2; exit 2 ;;
esac
