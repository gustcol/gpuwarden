# shellcheck shell=bash
# SEV-SNP report collection and offline verification, for sessions 1 and 3.
# Source after lib.sh and common.sh.

evidence_dir() { printf '%s/evidence' "$RESULTS"; }

# Bits 2 to 4 of the byte at 0x48 say which key signed the report: 0 VCEK, 1 VLEK.
report_signing_key() {
  python3 -I -c 'import sys; print((open(sys.argv[1],"rb").read()[0x48] >> 2) & 7)' "$1"
}
report_measurement() {
  python3 -I -c 'import sys; print(open(sys.argv[1],"rb").read()[0x90:0xC0].hex())' "$1"
}
flip_byte() { # SRC DEST OFFSET
  python3 -I -c 'import sys
b = bytearray(open(sys.argv[1], "rb").read())
b[int(sys.argv[3], 0)] ^= 1
open(sys.argv[2], "wb").write(b)' "$1" "$2" "$3"
}

# snp_collect DIR: fresh nonce, report over it, and the signing certificate.
# Evidence from an earlier run is kept under a timestamped name, never deleted.
snp_collect() {
  local d="$1" key p i ok=0
  set_aside "$d"
  mkdir -p "$d/certs"
  "$GPUWARDEN" attest nonce --out "$d/nonce.json" --report-data "$d/request.bin" >"$d/nonce.hex"
  rc_of "$SNPGUEST" report "$d/report.bin" "$d/request.bin"
  [ "$RC" = 0 ] || fail "snpguest report failed (exit $RC). Is $SEV_GUEST_DEV usable?"
  [ "$(wc -c <"$d/report.bin")" -eq 1184 ] || fail "the report is not 1184 bytes"
  key="$(report_signing_key "$d/report.bin")"
  if [ "$key" = 0 ]; then
    # AMD's key service limits how often it answers.
    for i in 1 2 3; do
      rc_of "$SNPGUEST" fetch vcek pem "$d/certs" "$d/report.bin"
      if [ "$RC" = 0 ]; then ok=1; break; fi
      [ "$i" = 3 ] || sleep "${KDS_RETRY_SECONDS:-20}"
    done
    if [ "$ok" = 0 ]; then
      for p in genoa milan turin; do
        rc_of "$SNPGUEST" fetch vcek pem "$d/certs" "$d/report.bin" --processor-model "$p"
        if [ "$RC" = 0 ]; then ok=1; note "VCEK fetched only with --processor-model $p"; break; fi
      done
    fi
  else
    note "the report is signed with a VLEK (key field $key): the certificate comes from the host"
  fi
  if [ "$ok" = 0 ]; then
    rc_of "$SNPGUEST" certificates pem "$d/certs"
    [ "$RC" = 0 ] || cant "no certificate: AMD's key service did not give one and the host offers none"
    note "certificate taken from the host (snpguest certificates)"
  fi
  [ -n "$(ls -A "$d/certs")" ] || cant "the certificate folder is empty"
}

# A report carries no time: verify accepts its nonce for an hour. Collect again
# when a step is repeated later.
snp_ensure_fresh() {
  local d="$1" age
  if [ -s "$d/report.bin" ] && [ -s "$d/nonce.json" ]; then
    age=$(($(date +%s) - $(stat -c %Y "$d/nonce.json")))
    [ "$age" -ge 2400 ] || return 0
    note "the nonce is ${age}s old, collecting a new report"
  fi
  snp_collect "$d"
}

# offline CMD...: without a network when the kernel lets us.
offline() {
  if unshare -n true 2>/dev/null; then
    unshare -n "$@"
  else
    log "no network namespace available: running with the network up (verify opens no connection)"
    "$@"
  fi
}

VERIFY_RC=0
# attest_verify NAME ARGS...: output in $STEP_DIR/NAME.txt and .json, code in VERIFY_RC.
attest_verify() {
  local name="$1"; shift
  VERIFY_RC=0
  rm -f "$STEP_DIR/$name.json"
  offline "$GPUWARDEN" attest verify "$@" --json "$STEP_DIR/$name.json" >"$STEP_DIR/$name.txt" 2>&1 || VERIFY_RC=$?
  log "--- attest verify ($name): exit $VERIFY_RC"
  cat "$STEP_DIR/$name.txt"
}

# expect_reject NAME REASON ARGS...: the check must exit 1 and fail for that reason.
NEG_BAD=0
expect_reject() {
  local name="$1" reason="$2"; shift 2
  attest_verify "$name" "$@"
  if [ "$VERIFY_RC" = 1 ] && grep -Eq "^ +failed +.*\($reason\)" "$STEP_DIR/$name.txt"; then
    note "$name: refused ($reason), as expected"
  else
    note "$name: expected exit 1 with $reason, got exit $VERIFY_RC"
    NEG_BAD=1
  fi
}

# snp_policy FILE [MEASUREMENT]: a policy that fits the report's signing key.
snp_policy() {
  local d key fields=""
  d="$(evidence_dir)"
  key="$(report_signing_key "$d/report.bin")"
  [ -z "${2:-}" ] || fields="\"measurements\": [\"$2\"]"
  if [ "$key" = 1 ]; then fields="${fields:+$fields, }\"allowVlek\": true"; fi
  [ -n "$fields" ] || fields='"allowSmt": true'
  printf '{"version": 1, "maxAge": "1h", "snp": {%s}}\n' "$fields" >"$1"
}

step_snp_report() {
  local d
  d="$(evidence_dir)"
  snp_collect "$d"
  "$SNPGUEST" display report "$d/report.bin" 2>/dev/null | grep -E -i 'version|vmpl|policy|debug|smt|migrat' || true
  pass "report and certificate collected with a fresh nonce"
}

step_snp_verify() {
  local d
  d="$(evidence_dir)"
  snp_ensure_fresh "$d"
  snp_policy "$STEP_DIR/policy.json"
  attest_verify verify --nonce "$d/nonce.json" --snp-report "$d/report.bin" --certs "$d/certs" --policy "$STEP_DIR/policy.json"
  case "$VERIFY_RC" in
    0) ;;
    3) cant "attest verify could not judge something (exit 3), see verify.txt" ;;
    *) fail "attest verify exit $VERIFY_RC: $(grep -E '^ +failed' "$STEP_DIR/verify.txt" | head -n 3 | tr -s ' ' | tr '\n' ';')" ;;
  esac
  # The same report must also pass a policy that names its own measurement.
  snp_policy "$STEP_DIR/policy-measurement.json" "$(report_measurement "$d/report.bin")"
  attest_verify verify-measurement --nonce "$d/nonce.json" --snp-report "$d/report.bin" --certs "$d/certs" --policy "$STEP_DIR/policy-measurement.json"
  [ "$VERIFY_RC" = 0 ] || fail "with its own measurement in the policy: exit $VERIFY_RC"
  pass "verified offline (exit 0), with and without a measurement policy"
}

step_snp_negative() {
  local d t
  d="$(evidence_dir)"
  snp_ensure_fresh "$d"
  t="$STEP_DIR"
  NEG_BAD=0
  "$GPUWARDEN" attest nonce --out "$t/other-nonce.json" >/dev/null
  expect_reject wrong-nonce nonce-mismatch --nonce "$t/other-nonce.json" --snp-report "$d/report.bin" --certs "$d/certs"
  flip_byte "$d/report.bin" "$t/changed.bin" 0x90
  expect_reject changed-byte bad-signature --nonce "$d/nonce.json" --snp-report "$t/changed.bin" --certs "$d/certs"
  snp_policy "$t/policy-bad.json" "$(printf '0%.0s' $(seq 1 96))"
  expect_reject wrong-policy measurement-mismatch --nonce "$d/nonce.json" --snp-report "$d/report.bin" --certs "$d/certs" --policy "$t/policy-bad.json"
  rm -f "$t/changed.bin"
  [ "$NEG_BAD" = 0 ] || fail "a bad input was not refused the way it should be"
  pass "wrong nonce, one changed byte and wrong policy were all refused"
}
