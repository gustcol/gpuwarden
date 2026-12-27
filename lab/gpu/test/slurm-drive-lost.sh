#!/usr/bin/env bash
# slurm-drive.sh when SSH drops: a made-up ssh answers for four machines. No
# machine and no network are used. See docs/GPU-LAB.md#slurm-cluster.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
mkdir "$T/bin"

# FAIL names the kind of command that exits 255, FAIL_N how often, and with
# FAIL_AFTER only once that step was started.
cat >"$T/bin/ssh" <<'SSH'
#!/usr/bin/env bash
cmd="${*: -1}"
case "$cmd" in
  *systemd-run*) kind=start ;;
  *summary.md*) kind=summary ;;
  *is-active*) kind=active ;;
  *firewall-check*) kind=check ;;
  *tar\ -C*) kind=fetch ;;
  true) kind=login ;;
  *) kind=other ;;
esac
armed=1
[ -z "${FAIL_AFTER:-}" ] || grep -qx "$FAIL_AFTER" "$T/started" 2>/dev/null || armed=0
if [ "$armed" = 1 ] && [[ " ${FAIL:-} " == *" $kind "* ]]; then
  n="$(cat "$T/n-$kind" 2>/dev/null || echo 0)"
  [ "$n" -ge "${FAIL_N:-1000000}" ] || { echo $((n + 1)) >"$T/n-$kind"; exit 255; }
fi
case "$kind" in
  start)
    list="${cmd##*--only }"
    for s in $(tr , ' ' <<<"${list%% *}"); do
      echo "$s" >>"$T/started"
      echo "| $s | 0s | PASS | made up |" >>"$T/summary"
    done ;;
  summary) cat "$T/summary" 2>/dev/null || true ;;
  active) exit 3 ;;
  # As node.sh: not on while the rules still remove themselves.
  check) grep -qx network-keep "$T/started" 2>/dev/null || exit 1 ;;
esac
exit 0
SSH
chmod 755 "$T/bin/ssh"
printf 'CTL=192.0.2.1\nLOGIN=192.0.2.2\nGPU1=192.0.2.3\nGPU2=192.0.2.4\nRESULTS_DIR=%s/results\n' "$T" >"$T/hosts"

bad=0
drive() { # ENV... -- ARGS...
  local env=()
  while [ "$1" != -- ]; do env+=("$1"); shift; done
  shift
  rm -f "$T/started" "$T/summary" "$T"/n-*
  RC=0
  env T="$T" PATH="$T/bin:$PATH" POLL_S=0 RETRY_S=0 ${env[@]+"${env[@]}"} bash "$HERE/../slurm-drive.sh" "$T/hosts" "$@" >"$T/out" 2>&1 || RC=$?
}
started() { grep -qx "$1" "$T/started" 2>/dev/null; }
check() { # NAME CONDITION...
  local name="$1"
  shift
  if "$@"; then echo "ok   $name"; else echo "FAIL $name (exit $RC)"; tail -n 8 "$T/out"; bad=1; fi
}
said() { grep -qF "$1" "$T/out"; }
nothing_started() { [ ! -s "$T/started" ]; }
not() { ! "$@"; }

drive -- all
check "no table yet: every step runs" test "$RC" = 0
check "no table yet: the last step ran" started sanitize

drive FAIL=summary -- all
check "table never readable, all: non-zero exit" test "$RC" != 0
check "table never readable, all: nothing started" nothing_started
check "table never readable, all: says why" said "cannot read the results from the controller"

drive FAIL=summary -- run preflight
check "table never readable, run: non-zero exit" test "$RC" != 0

drive FAIL=summary FAIL_N=3 -- all
check "table readable at the fourth try" test "$RC" = 0

drive 'FAIL=summary login start' FAIL_N=3 FAIL_AFTER=network -- all
check "short loss after network: the run goes on" test "$RC" = 0
check "short loss after network: the firewall is kept" started network-keep

drive FAIL=summary FAIL_AFTER=network NET_S=2 -- all
check "long loss after network, table: non-zero exit" test "$RC" != 0
check "long loss after network, table: keep not sent" not started network-keep
check "long loss after network, table: says so" said "is not kept: it removes itself"

drive FAIL=login FAIL_AFTER=network NET_S=2 RETRY_S=1 -- all
check "long loss after network, login: non-zero exit" test "$RC" != 0
check "long loss after network, login: keep not sent" not started network-keep
check "long loss after network, login: nothing after it" not started gpu-env
check "long loss after network, login: says so" said "is not kept: it removes itself"

drive FAIL=check -- all
check "firewall cannot be asked: non-zero exit" test "$RC" != 0
check "firewall cannot be asked: nothing after it" not started gpu-env
check "firewall cannot be asked: says so" said "cannot ask"

drive FAIL=fetch -- run preflight
check "results cannot be fetched: warned" said "THE LAST FETCH FAILED"
drive FAIL=fetch -- fetch
check "fetch: non-zero exit when it fails" test "$RC" != 0

exit "$bad"
