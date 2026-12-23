#!/usr/bin/env bash
# shellcheck disable=SC2329,SC2034  # steps are called by name; lib.sh reads the variables
# Session 1: a confidential CPU VM (AMD SEV-SNP guest, 4 vCPU). Never reboots it.
# usage: sudo lab/gpu/session1-cpu-cc.sh --deadline 2h     (--help for the rest)
set -euo pipefail
SESSION=session1-cpu-cc
SESSION_TITLE="Session 1: confidential CPU VM (SEV-SNP)"
SESSION_SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
# shellcheck source=lib.sh
. "$(dirname "$SESSION_SCRIPT")/lib.sh"
# shellcheck source=common.sh
. "$KIT_DIR/common.sh"
# shellcheck source=snp.sh
. "$KIT_DIR/snp.sh"

step preflight     110 -            gate   "is this VM usable"
step fetch         600 -            -      "download snpguest and Go"
step build         900 -            -      "build gpuwarden"
step node-check    120 build        -      "node-check in the guest"
step snp-report    300 fetch,build  -      "SNP report over a fresh nonce, certificates"
step snp-verify    180 snp-report   -      "gpuwarden attest verify, offline"
step snp-negative  180 snp-report   -      "wrong nonce, changed byte, wrong policy"
step snp-sweep     300 snp-report   -      "change every byte of the report in turn (BYTE_SWEEP=1)"
step versions       60 -            always "versions"
step sanitize      120 -            always "copy without host names, addresses and ids"

step_preflight() {
  pf_base 5
  pf_sev_guest
  pf_reach https://go.dev https://github.com https://kdsintf.amd.com/vcek/v1/Genoa/cert_chain https://proxy.golang.org
  pf_done
}

step_fetch() {
  local pids=()
  fetch "$SNPGUEST_URL" "$SNPGUEST_SHA" "$DL/snpguest-$SNPGUEST_VERSION" & pids+=($!)
  if [ -z "${GPUWARDEN_BIN:-}" ]; then fetch "$GO_URL" "$GO_SHA" "$DL/go$GO_VERSION.tar.gz" & pids+=($!); fi
  wait_all "${pids[@]}" || fail "a download failed or had the wrong checksum"
  mkdir -p "$BIN"
  install -m 0755 "$DL/snpguest-$SNPGUEST_VERSION" "$BIN/snpguest"
  pass "snpguest $SNPGUEST_VERSION"
}

step_node_check() {
  local j="$STEP_DIR/node-check.json" state
  rc_of "$GPUWARDEN" node-check --format json >"$j"
  note "node-check exit $RC (0 ok, 1 warning, 2 critical, 3 unknown)"
  "$GPUWARDEN" node-check --expect-confidential || true
  state="$(python3 -I -c 'import json,sys
print(next((c["state"] for c in json.load(open(sys.argv[1]))["checks"] if c["id"] == "cc-cpu-guest"), "absent"))' "$j")" \
    || fail "node-check gave no readable JSON"
  note "cc-cpu-guest: $state"
  case "$state" in
    ok) pass "node-check sees the SEV-SNP guest" ;;
    unknown) cant "node-check could not tell whether this is a confidential guest" ;;
    *) fail "node-check does not report an SEV-SNP guest on a VM that has $SEV_GUEST_DEV" ;;
  esac
}

# Optional: each of the 1184 bytes changed alone must be refused.
step_snp_sweep() {
  [ "${BYTE_SWEEP:-0}" = 1 ] || cant "optional and not asked for: sudo env BYTE_SWEEP=1 ... --only snp-sweep"
  local d
  d="$(evidence_dir)"
  snp_ensure_fresh "$d"
  rc_of offline python3 -I "$KIT_DIR/sweep.py" "$GPUWARDEN" "$d" >"$STEP_DIR/sweep.txt"
  cat "$STEP_DIR/sweep.txt"
  [ "$RC" = 0 ] || fail "$(tail -n 1 "$STEP_DIR/sweep.txt")"
  pass "$(tail -n 1 "$STEP_DIR/sweep.txt")"
}

run_session "$@"
