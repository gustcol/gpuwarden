#!/usr/bin/env bash
# Self test for lib.sh. Needs no cluster: kubectl is a stub on a temporary
# PATH, and HOME and every kubeconfig are temporary files.
#
# usage: lab/detect/lib_selftest.sh
# Runs under the bash that starts it, so also try: /bin/bash lab/detect/lib_selftest.sh
# DETECT_LIB=<path> tests another copy of lib.sh.
# Exit codes: 0 all passed, 1 at least one failed.
#
# SC2015: ok() cannot fail, so `test && ok || bad` is safe here.
# SC2016: the snippets are single quoted so the child shell expands them.
# shellcheck disable=SC2015,SC2016
set -euo pipefail

LIB="${DETECT_LIB:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh}"
[ -f "$LIB" ] || { echo "error: no library at $LIB" >&2; exit 1; }

# TMP is made here, so removing it removes only what this test created.
TMP="$(mktemp -d "${TMPDIR:-/tmp}/detect-selftest.XXXXXX")"
trap 'rm -rf -- "$TMP"' EXIT
TMP="$(cd "$TMP" && pwd -P)"

mkdir -p "$TMP/bin" "$TMP/nokube" "$TMP/home/.kube" "$TMP/lab dir \"q\" 'q'" "$TMP/other/.kube"
CALLS="$TMP/calls"

# The stub logs each call, one argument per "<...>", and never talks to anything.
cat >"$TMP/bin/kubectl" <<'STUB'
#!/bin/sh
{ for a in "$@"; do printf '<%s>' "$a"; done; printf '\n'; } >>"$STUB_CALLS"
case "$*" in
  *"config get-contexts -o name"*)
    [ -z "${STUB_LIST_FAIL:-}" ] || exit 1
    printf 'lab-admin\ndefault/api-lab:6443/system:admin\n' ;;
  *" delete "*)
    case "$*" in *"--namespace ${STUB_DELETE_FAIL:-none} "*) exit 1 ;; esac ;;
  *) echo "stub: unexpected call" >&2; exit 9 ;;
esac
STUB
chmod +x "$TMP/bin/kubectl"
# A PATH that has what the guard needs, but no kubectl.
ln -s "$(command -v cmp)" "$TMP/nokube/cmp"

DEFAULT="$TMP/home/.kube/config"
GOOD="$TMP/lab dir \"q\" 'q'/lab kubeconfig"
echo "default-file" >"$DEFAULT"
echo "lab-file" >"$GOOD"
echo "other-default" >"$TMP/other/.kube/config"
: >"$TMP/empty"
echo "lab-file-2" >"$TMP/a:b"
echo "lab-file-3" >"$TMP/-dash"
cp "$DEFAULT" "$TMP/copy"
ln -s "$DEFAULT" "$TMP/symlink"
ln -s "$TMP/symlink" "$TMP/symlink2"
ln "$DEFAULT" "$TMP/hardlink"
ln -s "$TMP/home/.kube" "$TMP/kubedir"

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL: %s\n' "$*" >&2; }

# Environment of the next run: a good one, which each case then changes.
reset_env() {
  E_LAB=1
  E_KUBECONFIG="$GOOD"
  E_CONTEXT="lab-admin"
  E_CIDRS="10.20.0.0/16,192.0.2.0/24"
  E_HOME="$TMP/home"
  E_PATH="$TMP/bin:/usr/bin:/bin"
  E_EXTRA="STUB_NOTHING=1"
  UNSET=""
}

# run SNIPPET ARGS...: source the library in a clean environment, then run SNIPPET.
# Sets RC and OUT.
run() {
  local snippet="$1" pair
  shift
  local envs=()
  for pair in "GPUWARDEN_LAB=$E_LAB" "GPUWARDEN_KUBECONFIG=$E_KUBECONFIG" \
    "GPUWARDEN_CONTEXT=$E_CONTEXT" "LAB_CIDRS=$E_CIDRS" "HOME=$E_HOME"; do
    case " $UNSET " in *" ${pair%%=*} "*) ;; *) envs[${#envs[@]}]="$pair" ;; esac
  done
  : >"$CALLS"
  RC=0
  OUT="$(cd "$TMP" && env -i "${envs[@]}" "PATH=$E_PATH" "STUB_CALLS=$CALLS" "$E_EXTRA" \
    "$BASH" -c '. "$1"; shift; '"$snippet" selftest "$LIB" "$@" 2>&1)" || RC=$?
}

# A refusal needs status 1, the expected reason, no delete call, and nothing
# run after the guard (the calling script must have exited).
refused() {
  local name="$1" reason="$2"
  if [ "$RC" -ne 1 ]; then
    bad "$name: status $RC, want 1: $OUT"
  elif [[ "$OUT" != *"refused: "*"$reason"* ]]; then
    bad "$name: wrong reason, want '$reason': $OUT"
  elif [[ "$OUT" == *AFTER* ]]; then
    bad "$name: the script carried on after the refusal"
  elif grep -q '<delete>' "$CALLS"; then
    bad "$name: kubectl delete was called"
  else
    ok
  fi
}
allowed() {
  if [ "$RC" -eq 0 ] && [[ "$OUT" == *AFTER* ]]; then ok; else bad "$1: status $RC: $OUT"; fi
}

# `set +e` shows that the refusal does not depend on the caller's shell options.
LAB='set +e; detect_require_lab "$@"; echo AFTER'
SINK='set +e; detect_require_sink "$@"; echo AFTER'
CLEAN='set +e; detect_cleanup "$@"; echo "AFTER rc=$?"'

# lab NAME REASON VAR VALUE: one setting changed, lab guard and cleanup must refuse.
lab_case() {
  reset_env
  printf -v "$3" '%s' "$4"
  run "$LAB" tenant-a
  refused "lab: $1" "$2"
  run "$CLEAN" tenant-a
  refused "cleanup: $1" "$2"
}
unset_case() {
  reset_env
  UNSET="$1"
  run "$LAB" tenant-a
  refused "lab: $1 unset" "$2"
}

# --- allowed ---
reset_env
run 'detect_require_lab "$@"; echo "AFTER k=$KUBECONFIG d=$DETECT_KUBECONFIG c=$DETECT_CONTEXT"' \
  tenant-a tenant-b gpuwarden-e4
allowed "lab: good settings, path with spaces and quotes"
[[ "$OUT" == *"k=$GOOD d=$GOOD c=lab-admin"* ]] && ok || bad "lab: exported values: $OUT"
grep -qF "<--kubeconfig><$GOOD><config><get-contexts>" "$CALLS" && ok || bad "lab: context lookup did not name the file"

reset_env
E_CONTEXT="default/api-lab:6443/system:admin"
run "$LAB" tenant-b
allowed "lab: OpenShift style context"

reset_env
run 'echo "AFTER k=$KUBECONFIG"'
[[ "$OUT" == *"AFTER k=/dev/null" ]] && ok || bad "source: KUBECONFIG not neutralized: $OUT"
reset_env
E_EXTRA="KUBECONFIG=$DEFAULT"
run 'echo "AFTER k=$KUBECONFIG"'
[[ "$OUT" == *"AFTER k=/dev/null" ]] && ok || bad "source: inherited KUBECONFIG kept: $OUT"
reset_env
E_EXTRA="DETECT_LABEL=app=anything"
run 'echo "AFTER $DETECT_LABEL"'
[[ "$OUT" == *"AFTER gpuwarden.brainiacs/detect=true" ]] && ok || bad "source: label taken from the environment"

RC=0
OUT="$("$BASH" "$LIB" 2>&1)" || RC=$?
[ "$RC" -eq 1 ] && [[ "$OUT" == *sourced* ]] && ok || bad "lib.sh run directly: status $RC: $OUT"

# --- approval ---
for v in "" 0 true yes " 1" "1 " 11 -1 '"1"'; do
  lab_case "GPUWARDEN_LAB='$v'" "GPUWARDEN_LAB is not 1" E_LAB "$v"
done
unset_case GPUWARDEN_LAB "GPUWARDEN_LAB is not 1"

# --- kubeconfig ---
unset_case GPUWARDEN_KUBECONFIG "empty or unset"
unset_case HOME "HOME is not set"
lab_case "empty" "empty or unset" E_KUBECONFIG ""
lab_case "relative" "not an absolute path" E_KUBECONFIG "lab kubeconfig"
lab_case "leading dash" "not an absolute path" E_KUBECONFIG "-dash"
lab_case "flag" "not an absolute path" E_KUBECONFIG "--kubeconfig=$GOOD"
lab_case "quoted path" "not an absolute path" E_KUBECONFIG "\"$GOOD\""
lab_case "newline" "control characters" E_KUBECONFIG "$GOOD"$'\n'
lab_case "list" "colon" E_KUBECONFIG "$GOOD:$DEFAULT"
lab_case "colon in name" "colon" E_KUBECONFIG "$TMP/a:b"
lab_case "missing" "not a file" E_KUBECONFIG "$TMP/nope"
lab_case "directory" "not a file" E_KUBECONFIG "$TMP/home"
lab_case "trailing space" "not a file" E_KUBECONFIG "$GOOD "
lab_case "/dev/null" "not a file" E_KUBECONFIG /dev/null
lab_case "empty file" "empty or not readable" E_KUBECONFIG "$TMP/empty"
lab_case "default" "default kubeconfig path" E_KUBECONFIG "$DEFAULT"
lab_case "another default" "default kubeconfig path" E_KUBECONFIG "$TMP/other/.kube/config"
lab_case "symlink to default" "under another name" E_KUBECONFIG "$TMP/symlink"
lab_case "symlink chain" "under another name" E_KUBECONFIG "$TMP/symlink2"
lab_case "hard link" "under another name" E_KUBECONFIG "$TMP/hardlink"
lab_case "linked directory" "under another name" E_KUBECONFIG "$TMP/kubedir/config"
lab_case "dotted path" "under another name" E_KUBECONFIG "$TMP/home/.kube/./config"
lab_case "copy of default" "copy of the default" E_KUBECONFIG "$TMP/copy"
lab_case "empty HOME" "HOME is not set" E_HOME ""
lab_case "relative HOME" "HOME is not set" E_HOME "home"

reset_env
E_HOME="$TMP/empty-home"
run "$LAB" tenant-a
allowed "lab: no default kubeconfig on this machine"

# --- context ---
unset_case GPUWARDEN_CONTEXT "GPUWARDEN_CONTEXT is empty"
lab_case "context empty" "GPUWARDEN_CONTEXT is empty" E_CONTEXT ""
lab_case "context leading dash" "starts with a dash" E_CONTEXT "--server=x"
lab_case "context space" "unexpected characters" E_CONTEXT "lab admin"
lab_case "context quote" "unexpected characters" E_CONTEXT "lab-admin'"
lab_case "context newline" "unexpected characters" E_CONTEXT $'lab-admin\nprod'
lab_case "context glob" "unexpected characters" E_CONTEXT "lab-*"
lab_case "context unknown" "not a context" E_CONTEXT "prod-admin"
lab_case "context prefix only" "not a context" E_CONTEXT "lab"
lab_case "context list fails" "cannot list the contexts" E_EXTRA "STUB_LIST_FAIL=1"
lab_case "no kubectl" "kubectl is not installed" E_PATH "$TMP/nokube"

# --- namespaces ---
for ns in "" default kube-system tenant tenant-c Tenant-a "tenant-a " "tenant-a tenant-b" \
  '"tenant-a"' "-A" "--all-namespaces" "tenant-*" $'tenant-a\nkube-system'; do
  reset_env
  run "$LAB" "$ns"
  refused "lab: namespace '$ns'" "is not tenant-a"
  run "$CLEAN" tenant-a "$ns"
  refused "cleanup: namespace '$ns' after a good one" "is not tenant-a"
done
reset_env
run "$LAB"
refused "lab: no namespace" "no target namespace"
run "$CLEAN"
refused "cleanup: no namespace" "no target namespace"

# A refusal leaves nothing usable behind, even after an earlier pass.
reset_env
run 'trap '\''echo "k=$KUBECONFIG d=[$DETECT_KUBECONFIG]"'\'' EXIT
  detect_require_lab tenant-a; detect_require_lab default; echo AFTER'
refused "lab: second call with a bad namespace" "is not tenant-a"
[[ "$OUT" == *"k=/dev/null d=[]"* ]] && ok || bad "lab: values kept after a refusal: $OUT"

# --- sink ---
sink_ok() {
  reset_env
  E_CIDRS="$2"
  run "$SINK" "$1"
  allowed "sink: $1 in '$2'"
}
sink_no() {
  reset_env
  E_CIDRS="$2"
  run "$SINK" "$1"
  refused "sink: '$1' in '$2'" "$3"
}
sink_ok 10.20.0.0 10.20.0.0/16
sink_ok 10.20.255.255 10.20.0.0/16
sink_ok 192.0.2.7 10.20.0.0/16,192.0.2.0/24
sink_ok 192.0.2.7 192.0.2.7/32
sink_ok 172.31.255.255 172.16.0.0/12
sink_ok 100.64.0.1 100.64.0.0/10
sink_ok 10.255.255.255 10.0.0.0/8

sink_no 10.21.0.0 10.20.0.0/16 "not inside"
sink_no 10.19.255.255 10.20.0.0/16 "not inside"
sink_no 192.0.2.8 192.0.2.7/32 "not inside"
sink_no 8.8.8.8 10.0.0.0/8 "not inside"
for a in "" " 10.0.0.1" "10.0.0.1 " "10.0.0" "10.0.0.1.2" "10.0.0.256" "10.0.0.01" \
  "0x0a.0.0.1" "10.0.0.1/32" "10.0.0.1:80" "sink.example" "-10.0.0.1" '"10.0.0.1"' \
  "10.0.0.1'" "2001:db8::1" $'10.0.0.1\n8.8.8.8' "a[\$(echo x)]"; do
  sink_no "$a" 10.0.0.0/8 "not a plain IPv4"
done
sink_no 10.0.0.1 "" "LAB_CIDRS is empty"
sink_no 10.0.0.1 10.0.0.0 "no prefix length"
sink_no 10.0.0.1 10.0.0.0/ "bad prefix length"
sink_no 10.0.0.1 10.0.0.0/0 "bad prefix length"
sink_no 10.0.0.1 10.0.0.0/33 "bad prefix length"
sink_no 10.0.0.1 10.0.0.0/08 "bad prefix length"
sink_no 10.0.0.1 10.0.0.0/8/8 "bad prefix length"
sink_no 10.0.0.1 "10.0.0.0/8 " "bad prefix length"
sink_no 10.0.0.1 " 10.0.0.0/8" "not an IPv4 CIDR"
sink_no 10.0.0.1 '"10.0.0.0/8"' "bad prefix length"
sink_no 10.0.0.1 "-n/8" "not an IPv4 CIDR"
sink_no 10.0.0.1 "10.0.0.0/8," "no prefix length"
sink_no 10.0.0.1 ",10.0.0.0/8" "no prefix length"
sink_no 10.0.0.1 "10.0.0.0/8,,192.0.2.0/24" "no prefix length"
sink_no 10.0.0.1 "10.0.0.0/8 192.0.2.0/24" "bad prefix length"
sink_no 10.0.0.1 "10.0.0.0/8,junk" "no prefix length"
sink_no 10.0.0.1 "10.0.0.1/8" "host bits set"
sink_no 10.0.0.1 "0.0.0.0/1" "outside private"
sink_no 8.8.8.8 "8.8.8.0/24" "outside private"
sink_no 10.0.0.1 "10.0.0.0/7" "outside private"
sink_no 11.0.0.1 "10.0.0.0/7,10.0.0.0/8" "outside private"
sink_no 172.32.0.1 "172.0.0.0/8" "outside private"
sink_no 10.0.0.1 "10.0.0.0/8,8.8.8.0/24" "outside private"

reset_env
E_LAB=0
run "$SINK" 10.20.0.1
refused "sink: not approved" "GPUWARDEN_LAB is not 1"
reset_env
UNSET=LAB_CIDRS
run "$SINK" 10.20.0.1
refused "sink: LAB_CIDRS unset" "LAB_CIDRS is empty"
reset_env
run "$SINK"
refused "sink: no address" "exactly one address"
run "$SINK" 10.20.0.1 8.8.8.8
refused "sink: two addresses" "exactly one address"

# --- cleanup ---
reset_env
run "$CLEAN" tenant-a gpuwarden-e4
allowed "cleanup: good settings"
[[ "$OUT" == *"AFTER rc=0"* ]] && ok || bad "cleanup: status: $OUT"
[ "$(grep -c '<delete>' "$CALLS")" = 2 ] && ok || bad "cleanup: want two delete calls: $(cat "$CALLS")"
for ns in tenant-a gpuwarden-e4; do
  line="$(grep "<--namespace><$ns>" "$CALLS" || true)"
  [[ "$line" == "<--kubeconfig><$GOOD><--context><lab-admin><--namespace><$ns><delete><"*"><--selector><gpuwarden.brainiacs/detect=true><--ignore-not-found>" ]] &&
    ok || bad "cleanup: call for $ns: $line"
done
deletes="$(grep '<delete>' "$CALLS")"
grep -qE '<--all|<-A>|namespaces|clusterrole|<nodes' <<<"$deletes" && bad "cleanup: too broad" || ok

reset_env
E_EXTRA="STUB_DELETE_FAIL=tenant-a"
run "$CLEAN" tenant-a tenant-b
[[ "$OUT" == *"AFTER rc=1"* ]] && [ "$(grep -c '<delete>' "$CALLS")" = 2 ] && ok ||
  bad "cleanup: a failed delete must be reported and the rest still tried: $OUT"

printf '%d passed, %d failed (bash %s)\n' "$PASS" "$FAIL" "$BASH_VERSION"
[ "$FAIL" -eq 0 ]
