#!/usr/bin/env bash
# shellcheck disable=SC2329,SC2034  # steps are called by name; lib.sh reads the variables
# Session 3: a confidential GPU VM (RTX PRO 6000 in an SEV-SNP guest). Never
# reboots it and never unloads the NVIDIA driver (in CC mode the GPU would need a
# reset before the driver loads again).
# usage: sudo lab/gpu/session3-gpu-cc.sh --deadline 3h     (--help for the rest)
set -euo pipefail
SESSION=session3-gpu-cc
SESSION_TITLE="Session 3: confidential GPU VM (SEV-SNP and NVIDIA CC)"
SESSION_SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
# shellcheck source=lib.sh
. "$(dirname "$SESSION_SCRIPT")/lib.sh"
# shellcheck source=common.sh
. "$KIT_DIR/common.sh"
# shellcheck source=snp.sh
. "$KIT_DIR/snp.sh"
# shellcheck source=gpu.sh
. "$KIT_DIR/gpu.sh"
export LAB_CC=1

NRAS_JWKS="${NRAS_JWKS:-https://nras.attestation.nvidia.com/.well-known/jwks.json}"

step preflight       110 -                        gate   "is this VM usable"
step fetch           600 -                        -      "download snpguest, Go, nvattest"
step build           900 -                        -      "build gpuwarden"
step driver         1200 -                        -      "NVIDIA driver (keeps the one that is there)"
step persistence     120 driver                   -      "persistence mode, needed in CC mode"
step cc-state        120 persistence              -      "nvidia-smi conf-compute: CC on"
step nvattest        300 fetch,driver             -      "install nvattest"
step node-check      120 build,cc-state           -      "node-check with the CC state, before ready"
step snp-report      300 fetch,build              -      "SNP report over a fresh nonce, certificates"
step gpu-attest      600 nvattest,snp-report      -      "GPU attestation with the same nonce"
step attest-verify   180 gpu-attest               -      "offline: GPU token and CPU report"
step attest-negative 240 attest-verify            -      "wrong nonce, changed byte, wrong policy"
step ready-state     180 attest-verify            -      "set the GPU ready state, node-check again"
step versions         60 -                        always "versions"
step sanitize        120 -                        always "copy without host names, addresses and ids"

step_preflight() {
  pf_base 20
  pf_sev_guest
  pf_gpu
  pf_reach https://go.dev https://github.com https://developer.download.nvidia.com https://nras.attestation.nvidia.com/.well-known/jwks.json https://kdsintf.amd.com/vcek/v1/Genoa/cert_chain
  pf_done
}

nvattest_sha() { case "$(ubuntu_tag)" in 2204) echo "$NVATTEST_SHA_2204" ;; 2404) echo "$NVATTEST_SHA_2404" ;; *) return 1 ;; esac; }
nvattest_deb() { echo "nvat-local-repo-ubuntu$(ubuntu_tag)-${NVATTEST_VERSION}_1.0-1_amd64.deb"; }

step_fetch() {
  local pids=() sha
  sha="$(nvattest_sha)" || fail "no nvattest pin for Ubuntu $(os_release VERSION_ID)"
  fetch "$SNPGUEST_URL" "$SNPGUEST_SHA" "$DL/snpguest-$SNPGUEST_VERSION" & pids+=($!)
  fetch "$NVATTEST_BASE/$(nvattest_deb)" "$sha" "$DL/$(nvattest_deb)" & pids+=($!)
  if [ -z "${GPUWARDEN_BIN:-}" ]; then fetch "$GO_URL" "$GO_SHA" "$DL/go$GO_VERSION.tar.gz" & pids+=($!); fi
  wait_all "${pids[@]}" || fail "a download failed or had the wrong checksum"
  mkdir -p "$BIN"
  install -m 0755 "$DL/snpguest-$SNPGUEST_VERSION" "$BIN/snpguest"
  pass "snpguest $SNPGUEST_VERSION, nvattest $NVATTEST_VERSION"
}

step_nvattest() {
  if [ "$NVATTEST" != nvattest ] || have nvattest; then
    run "$NVATTEST" version && pass "nvattest is there"
  fi
  run dpkg -i "$DL/$(nvattest_deb)"
  # apt reads the key as an unprivileged user.
  install -m 0644 "/var/nvat-local-repo-ubuntu$(ubuntu_tag)-$NVATTEST_VERSION"/nvat-*-keyring.gpg /usr/share/keyrings/
  apt_install nvattest
  run nvattest version
  pass "nvattest $NVATTEST_VERSION installed"
}

step_persistence() {
  if pgrep -a nvidia-persiste 2>/dev/null | grep -- '--uvm-persistence-mode' >/dev/null; then pass "nvidia-persistenced already runs with --uvm-persistence-mode"; fi
  # In CC mode, when the last client closes the GPU the driver drops the session
  # keys, and only a GPU reset brings it back. So hold the device open while the
  # daemon restarts.
  local dev="${NVIDIA_DEV:-/dev/nvidia0}" hold
  [ -e "$dev" ] || cant "$dev is not there: not restarting nvidia-persistenced without holding the GPU open"
  exec {hold}<>"$dev" || cant "$dev cannot be opened: the GPU may need a reset (NVIDIA's CC deployment guide)"
  if [ -f /usr/lib/systemd/system/nvidia-persistenced.service ] || [ -f /lib/systemd/system/nvidia-persistenced.service ]; then
    mkdir -p /etc/systemd/system/nvidia-persistenced.service.d
    printf '[Service]\nExecStart=\nExecStart=/usr/bin/nvidia-persistenced --user nvidia-persistenced --uvm-persistence-mode --verbose\n' \
      >/etc/systemd/system/nvidia-persistenced.service.d/uvm.conf
    run systemctl daemon-reload
    run systemctl restart nvidia-persistenced
  else
    run nvidia-persistenced --uvm-persistence-mode
  fi
  sleep 3
  pgrep -a nvidia-persiste | grep -- '--uvm-persistence-mode' >/dev/null || fail "nvidia-persistenced is not running in UVM persistence mode"
  pass "persistence mode on"
}

# cc_snapshot FILE: what node-check reads with --conf-compute-file.
cc_snapshot() {
  { "$NVIDIA_SMI" conf-compute -q; "$NVIDIA_SMI" conf-compute -d; } >"$1"
}

step_cc_state() {
  local f="$STEP_DIR/conf-compute.txt" state
  cc_snapshot "$f" || cant "nvidia-smi conf-compute failed: this GPU or driver has no confidential mode"
  cat "$f"
  state="$("$NVIDIA_SMI" conf-compute -f)"
  run "$NVIDIA_SMI" conf-compute -grs
  note "$state; $("$NVIDIA_SMI" conf-compute -grs)"
  case "$state" in
    *"CC status: ON"*) pass ;;
    *) fail "the GPU is not in CC mode" ;;
  esac
}

# node_states FILE: "<cc-cpu-guest> <cc-gpu-state>"
node_states() {
  python3 -I -c 'import json,sys
c = {x["id"]: x["state"] for x in json.load(open(sys.argv[1]))["checks"]}
print(c.get("cc-cpu-guest", "absent"), c.get("cc-gpu-state", "absent"))' "$1"
}

# node-check only trusts a saved file when no other user owns it or a folder on
# the way, so it is written under /run and copied to the results.
run_node_check() { # NAME
  local f="/run/gpuwarden-lab/$1-conf-compute.txt"
  install -d -m 0755 /run/gpuwarden-lab
  (umask 022; cc_snapshot "$f")
  cp "$f" "$STEP_DIR/"
  rc_of "$GPUWARDEN" node-check --expect-confidential --conf-compute-file "$f" --format json >"$STEP_DIR/$1.json"
  cat "$STEP_DIR/$1.json"
}

step_node_check() {
  local cpu gpu
  run_node_check before
  read -r cpu gpu <<<"$(node_states "$STEP_DIR/before.json")" || fail "node-check gave no readable JSON"
  note "cc-cpu-guest: $cpu, cc-gpu-state: $gpu"
  [ "$cpu" = ok ] || fail "node-check does not report the SEV-SNP guest"
  case "$gpu" in
    warning) pass "node-check reports the CC state on and the GPU not ready" ;;
    ok) pass "node-check reports the GPU ready already, before any attestation" ;;
    unknown) cant "node-check could not read the CC state from nvidia-smi output; keep before-conf-compute.txt" ;;
    *) fail "cc-gpu-state is $gpu" ;;
  esac
}

# anchor_from_jwks JWKS TOKEN OUT: the intermediate of the key that signed the
# overall token. This is trust in the TLS connection made just now, see the doc.
anchor_from_jwks() {
  python3 -I - "$1" "$2" "$3" <<'PY'
import base64, json, sys, textwrap
jwks = json.load(open(sys.argv[1]))["keys"]
token = json.load(open(sys.argv[2]))["detached_eat"][0][1]
head = token.split(".")[0]
kid = json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))["kid"]
chain = next(k["x5c"] for k in jwks if k.get("kid") == kid)
body = "\n".join(textwrap.wrap(chain[1], 64))
open(sys.argv[3], "w").write("-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n")
PY
}

step_gpu_attest() {
  local d f
  d="$(evidence_dir)"
  snp_ensure_fresh "$d"
  for f in token.json jwks.json nvidia-anchor.pem; do set_aside "$d/$f" "$d/previous"; done
  rc_of "$NVATTEST" --format json attest --device gpu --verifier remote --nonce "$(cat "$d/nonce.hex")" >"$d/token.json"
  note "nvattest exit $RC"
  python3 -I -c 'import json,sys; assert json.load(open(sys.argv[1]))["detached_eat"]' "$d/token.json" 2>/dev/null \
    || cant "nvattest gave no token (exit $RC): is NVIDIA's service reachable? See output.log"
  run curl --fail --silent --show-error --retry 3 --max-time 60 -o "$d/jwks.json" "$NRAS_JWKS"
  if [ -n "${NVIDIA_ROOT:-}" ]; then
    cp "$NVIDIA_ROOT" "$d/nvidia-anchor.pem"
    note "anchor: the certificate given in NVIDIA_ROOT"
  else
    anchor_from_jwks "$d/jwks.json" "$d/token.json" "$d/nvidia-anchor.pem" || fail "no certificate chain for the token's key in the key set"
    note "anchor: taken from NVIDIA's key set just now (trust on first use)"
  fi
  [ "$RC" = 0 ] || fail "nvattest reports a failed attestation (exit $RC)"
  pass "token received"
}

token_args() {
  local d
  d="$(evidence_dir)"
  printf '%s\n' --snp-report "$d/report.bin" --certs "$d/certs" --nras-token "$d/token.json" \
    --nvidia-keys "$d/jwks.json" --nvidia-root "$d/nvidia-anchor.pem"
}
full_policy() { # FILE GPUS
  local snp
  snp_policy "$1.snp"
  snp="$(python3 -I -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["snp"]))' "$1.snp")"
  printf '{"version": 1, "maxAge": "1h", "snp": %s, "nvidia": {"gpus": %s}}\n' "$snp" "$2" >"$1"
  rm -f "$1.snp"
}

step_attest_verify() {
  local d args
  d="$(evidence_dir)"
  mapfile -t args < <(token_args)
  full_policy "$STEP_DIR/policy.json" "$(gpu_count)"
  attest_verify verify --nonce "$d/nonce.json" "${args[@]}" --policy "$STEP_DIR/policy.json"
  case "$VERIFY_RC" in
    0) pass "CPU report and GPU token verified offline" ;;
    3) cant "something was not judged or is missing, see verify.txt" ;;
    *) fail "attest verify exit $VERIFY_RC: $(grep -E '^ +failed' "$STEP_DIR/verify.txt" | head -n 3 | tr -s ' ' | tr '\n' ';')" ;;
  esac
}

step_attest_negative() {
  local d args t="$STEP_DIR"
  d="$(evidence_dir)"
  mapfile -t args < <(token_args)
  NEG_BAD=0
  "$GPUWARDEN" attest nonce --out "$t/other-nonce.json" >/dev/null
  # Each piece alone: with both, the CPU report's mismatch would be enough.
  expect_reject wrong-nonce-cpu nonce-mismatch --nonce "$t/other-nonce.json" --snp-report "$d/report.bin" --certs "$d/certs"
  expect_reject wrong-nonce-gpu nonce-mismatch --nonce "$t/other-nonce.json" --nras-token "$d/token.json" \
    --nvidia-keys "$d/jwks.json" --nvidia-root "$d/nvidia-anchor.pem"
  python3 -I -c 'import json,sys
d = json.load(open(sys.argv[1]))
tok = d["detached_eat"][0][1].split(".")
tok[2] = ("B" if tok[2][0] != "B" else "C") + tok[2][1:]
d["detached_eat"][0][1] = ".".join(tok)
json.dump(d, open(sys.argv[2], "w"))' "$d/token.json" "$t/changed-token.json"
  expect_reject changed-byte bad-signature --nonce "$d/nonce.json" --nras-token "$t/changed-token.json" \
    --nvidia-keys "$d/jwks.json" --nvidia-root "$d/nvidia-anchor.pem"
  full_policy "$t/policy-bad.json" "$(($(gpu_count) + 1))"
  expect_reject wrong-policy wrong-gpu-count --nonce "$d/nonce.json" "${args[@]}" --policy "$t/policy-bad.json"
  [ "$NEG_BAD" = 0 ] || fail "a bad input was not refused the way it should be"
  pass "wrong nonce, one changed byte and wrong policy were all refused"
}

is_ready() {
  local s
  s="$("$NVIDIA_SMI" conf-compute -grs | tr '[:upper:]' '[:lower:]')"
  case "$s" in *"not ready"*) return 1 ;; *ready*) return 0 ;; esac
  return 1
}

step_ready_state() {
  local cpu gpu
  if is_ready; then
    note "the GPU was already marked ready before this step (the image or the provider set it)"
  else
    run "$NVIDIA_SMI" conf-compute -srs 1
  fi
  is_ready || fail "the GPU does not report the ready state after -srs 1"
  run_node_check after
  read -r cpu gpu <<<"$(node_states "$STEP_DIR/after.json")" || fail "node-check gave no readable JSON"
  note "ready state set; node-check cc-gpu-state: $gpu"
  case "$gpu" in
    ok) pass ;;
    unknown) cant "node-check could not read the CC state; keep after-conf-compute.txt" ;;
    *) fail "node-check reports cc-gpu-state $gpu on a ready GPU" ;;
  esac
}

run_session "$@"
