# shellcheck shell=bash
# Step runner for the GPU lab kit. A session script sources this file, declares
# its steps with `step`, then calls `run_session "$@"`.
#
# A step is a function step_<name> (dashes become underscores). It ends with one
# of: pass, fail, cant. A step that returns without calling pass is never PASS.
# Each step runs in its own shell under `timeout`, so it can be repeated alone.
# shellcheck disable=SC2034  # many variables here are read by the files that source this one

set -euo pipefail
# Package installs must not restart services in the middle of a run.
export NEEDRESTART_MODE=l DEBIAN_FRONTEND=noninteractive

KIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$KIT_DIR/../.." && pwd)"
# shellcheck source=pins.sh
. "$KIT_DIR/pins.sh"

LAB_HOME="${LAB_HOME:-/opt/gpuwarden-lab}"
DL="$LAB_HOME/dl"
BIN="$LAB_HOME/bin"
NVIDIA_SMI="${NVIDIA_SMI:-nvidia-smi}"
SNPGUEST="${SNPGUEST:-$BIN/snpguest}"
NVATTEST="${NVATTEST:-nvattest}"
GPUWARDEN="${GPUWARDEN:-$BIN/gpuwarden}"
SEV_GUEST_DEV="${SEV_GUEST_DEV:-/dev/sev-guest}"

E_FAIL=10
E_CANT=20

log() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 2; }
have() { command -v "$1" >/dev/null 2>&1; }

# --- inside a step ---
note() { log "note: $*"; printf '%s\n' "$*" >>"$STEP_DIR/notes"; }
pass() { [ $# -eq 0 ] || note "$*"; : >"$STEP_DIR/passed"; exit 0; }
fail() { note "$*"; exit "$E_FAIL"; }
cant() { note "$*"; exit "$E_CANT"; }

# run CMD...: echo, then run. For the logs. The echo goes to stderr, so the
# command's own output can be redirected to a file.
run() { printf '+ %s\n' "$*" >&2; "$@"; }

# rc_of CMD...: run it and set RC to its exit code, without stopping the step.
RC=0
rc_of() { RC=0; printf '+ %s\n' "$*" >&2; "$@" || RC=$?; }

# fetch URL SHA256 DEST: keep a file that already has the right sum.
fetch() {
  local url="$1" sha="$2" dest="$3"
  if [ -f "$dest" ] && printf '%s  %s\n' "$sha" "$dest" | sha256sum -c --status; then
    log "have $(basename "$dest")"
    return 0
  fi
  mkdir -p "$(dirname "$dest")"
  # NVIDIA's chart host answers a plain curl with a JSON note, so name a client.
  curl --fail --silent --show-error --location --retry 3 --connect-timeout 20 \
    --user-agent "Helm/3.19.0" --output "$dest.part" "$url" || { log "download failed: $url"; return 1; }
  if ! printf '%s  %s\n' "$sha" "$dest.part" | sha256sum -c --status; then
    log "checksum mismatch: $url (got $(sha256sum "$dest.part" | cut -c1-64), want $sha)"
    rm -f "$dest.part"
    return 1
  fi
  mv "$dest.part" "$dest"
  log "got $(basename "$dest")"
}

# wait_all PID...: fail when any of them failed.
wait_all() {
  local p bad=0
  for p in "$@"; do wait "$p" || bad=1; done
  return "$bad"
}

# until_ok SECONDS CMD...: retry every 5 seconds.
until_ok() {
  local end=$((SECONDS + $1)); shift
  until "$@"; do
    [ "$SECONDS" -lt "$end" ] || return 1
    sleep 5
  done
}

os_release() { sed -n "s/^$1=//p" "${OS_RELEASE:-/etc/os-release}" | tr -d '"'; }
ubuntu_tag() { os_release VERSION_ID | tr -d .; }

# --- time ---
fmt_hm() { printf '%dh%02dm%02ds' $(($1 / 3600)) $((($1 % 3600) / 60)) $(($1 % 60)); }

# parse_duration 90m|2h|2.5h|5400 -> seconds
parse_duration() {
  local v="$1"
  case "$v" in
    *h) awk -v n="${v%h}" 'BEGIN { if (n+0 <= 0) exit 1; printf "%d", n*3600 }' ;;
    *m) awk -v n="${v%m}" 'BEGIN { if (n+0 <= 0) exit 1; printf "%d", n*60 }' ;;
    *[!0-9]*|'') return 1 ;;
    *) printf '%s' "$v" ;;
  esac
}

# The clock starts when the VM booted, which is close to when the bill started.
boot_epoch() {
  if [ -n "${KIT_START_EPOCH:-}" ]; then printf '%s' "$KIT_START_EPOCH"; return; fi
  if [ -r /proc/uptime ]; then
    printf '%s' $(($(date +%s) - $(cut -d. -f1 /proc/uptime)))
  else
    date +%s
  fi
}

# Seconds used: since boot, or since the first run when that is longer (some
# guests report a short uptime).
used_s() {
  local now boot since first=""
  now="$(date +%s)"
  boot=$((now - $(boot_epoch)))
  [ -z "${RESULTS:-}" ] || first="$(cat "$RESULTS/first-start" 2>/dev/null || true)"
  since=$((now - ${first:-$now}))
  if [ "$since" -gt "$boot" ]; then printf '%s' "$since"; else printf '%s' "$boot"; fi
}

DEADLINE_S=0
time_line() {
  local used
  used="$(used_s)"
  if [ "$DEADLINE_S" -gt 0 ]; then
    if [ "$used" -lt "$DEADLINE_S" ]; then
      log "time: $(fmt_hm "$used") used since boot, $(fmt_hm $((DEADLINE_S - used))) left of $(fmt_hm "$DEADLINE_S")"
    else
      log "time: $(fmt_hm "$used") used since boot, OVER the $(fmt_hm "$DEADLINE_S") deadline by $(fmt_hm $((used - DEADLINE_S)))"
    fi
  else
    log "time: $(fmt_hm "$used") used since boot (no --deadline set)"
  fi
}
past_deadline() { [ "$DEADLINE_S" -gt 0 ] && [ "$(used_s)" -ge "$DEADLINE_S" ]; }

delete_reminder() {
  cat <<'MSG'

  ############################################################
  #  DELETE THE VM WHEN YOU ARE DONE.                        #
  #  These scripts never delete it. It bills until you do.   #
  #  Copy the results off first, then delete it in the       #
  #  provider's console, disks and public IP included.       #
  ############################################################
MSG
}

# The scripts run under sudo: give the results back to the person who ran them.
give_back() {
  [ -n "${SUDO_USER:-}" ] || return 0
  local d
  for d in "$KIT_DIR/results" "$RESULTS" "$RESULTS-share"; do
    [ ! -d "$d" ] || chown -R "$SUDO_USER" "$d"
  done
}

# --- steps ---
STEP_NAMES=()
STEP_LIMITS=()
STEP_NEEDS=()
STEP_FLAGS=()
STEP_TITLES=()

# step NAME LIMIT_SECONDS NEEDS(comma list or -) FLAG(gate|always|-) TITLE
step() {
  STEP_NAMES+=("$1"); STEP_LIMITS+=("$2"); STEP_NEEDS+=("$3"); STEP_FLAGS+=("$4"); STEP_TITLES+=("$5")
}

# The commit of the kit: GPUWARDEN_COMMIT, a COMMIT file at the top of an
# archive, or git.
repo_commit() {
  if [ -n "${GPUWARDEN_COMMIT:-}" ]; then printf '%s\n' "$GPUWARDEN_COMMIT"
  elif [ -s "$REPO_ROOT/COMMIT" ]; then head -n 1 "$REPO_ROOT/COMMIT"
  else git -C "$REPO_ROOT" -c safe.directory="$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown
  fi
}

# One sum over the files the steps run, to tell edited copies apart.
kit_hash() {
  (cd "$REPO_ROOT" && find lab/gpu lab/nebius lab/e2-tenants.yaml -type f \
    ! -path 'lab/gpu/results/*' ! -path '*/results/*' ! -path '*/state/*' ! -path '*/__pycache__/*' -print0 |
    LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -c1-64)
}

step_index() {
  local i
  for i in "${!STEP_NAMES[@]}"; do
    if [ "${STEP_NAMES[$i]}" = "$1" ]; then printf '%s' "$i"; return 0; fi
  done
  return 1
}
stamp() { date -u +%Y%m%dT%H%M%S.%N; }

# set_aside PATH [INTO]: rename what is there with a timestamp, so that running
# something again never destroys evidence or results.
set_aside() {
  local into
  [ -e "$1" ] || return 0
  into="${2:-$(dirname "$1")}"
  mkdir -p "$into"
  mv -n "$1" "$into/$(basename "$1").$(stamp)"
}

step_dir() { printf '%s/steps/%02d-%s' "$RESULTS" "$(step_index "$1")" "$1"; }
step_verdict() { sed -n 's/^verdict=//p' "$(step_dir "$1")/status" 2>/dev/null || true; }

usage() {
  cat <<HELP
usage: sudo lab/gpu/$(basename "$SESSION_SCRIPT") [options]
  --deadline 4h      print time used and left; start no new step after it (90m, 2h, 2.5h, seconds)
  --only a,b         run just these steps
  --skip a,b         run all but these
  --from a           run this step and every later one
  --results DIR      results folder (default lab/gpu/results/$SESSION)
  --list             list the steps and their time limits
  --dry-run          list the steps and downloads, touch nothing
  --delete-reminder  print the reminder and exit
HELP
}

list_steps() {
  local i
  printf '%-16s %8s  %-24s %s\n' step limit needs title
  for i in "${!STEP_NAMES[@]}"; do
    printf '%-16s %7ss  %-24s %s\n' "${STEP_NAMES[$i]}" "${STEP_LIMITS[$i]}" "${STEP_NEEDS[$i]}" "${STEP_TITLES[$i]}"
  done
}

write_summary() {
  local f="$RESULTS/summary.md" i name dir verdict secs rc nt
  {
    echo "# $SESSION_TITLE"
    echo
    echo "- gpuwarden commit: $(repo_commit)"
    echo "- kit files sha256: $(kit_hash)"
    echo "- written: $(date -u +%FT%TZ)"
    echo
    echo "| Step | What | Verdict | Exit | Seconds | Notes |"
    echo "| --- | --- | --- | --- | --- | --- |"
    for i in "${!STEP_NAMES[@]}"; do
      name="${STEP_NAMES[$i]}"
      dir="$(step_dir "$name")"
      verdict="$(step_verdict "$name")"
      secs=""; rc=""; nt="not run"
      if [ -n "$verdict" ]; then
        secs="$(sed -n 's/^seconds=//p' "$dir/status")"
        rc="$(sed -n 's/^exit=//p' "$dir/status")"
        nt="$(tr '\n|' '  ' <"$dir/notes" 2>/dev/null || true)"
      else
        verdict="COULD NOT TELL"
      fi
      echo "| $name | ${STEP_TITLES[$i]} | $verdict | $rc | $secs | $nt |"
    done
    echo
    echo "PASS: the step ran and did what was expected. FAIL: it ran and something is wrong, which can be the"
    echo "cluster, the kit or GPUWarden. COULD NOT TELL: it did not run, timed out, or a person has to read it."
  } >"$f"
}

set_status() { # NAME VERDICT EXIT SECONDS
  local dir
  dir="$(step_dir "$1")"
  printf 'verdict=%s\nexit=%s\nseconds=%s\nended=%s\n' "$2" "$3" "$4" "$(date -u +%FT%TZ)" >"$dir/status"
}

boot_id() { cat "${BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}" 2>/dev/null || echo unknown; }
preflight_ok() {
  [ "$(step_verdict preflight)" = PASS ] && [ "$(cat "$RESULTS/preflight-boot" 2>/dev/null)" = "$(boot_id)" ]
}

# The DCGM exporter container, only when it carries the label of this kit.
dcgm_rm() {
  local label
  label="$(docker inspect -f '{{index .Config.Labels "gpw-lab"}}' gpw-dcgm 2>/dev/null)" || return 0
  if [ "$label" != slurm ]; then
    echo "container gpw-dcgm has no label of this kit and is left. Remove it, if it is yours: docker rm -f gpw-dcgm" >&2
    return 0
  fi
  docker rm -f gpw-dcgm >/dev/null 2>&1 || true
}
# H: the folder gets owner and mode changes, so it must be the kit's own.
MARKER=.gpuwarden-lab-results
claim_folder() { # DIR
  if [ -e "$1" ] && [ ! -d "$1" ]; then die "$1 is not a folder"; fi
  if [ -d "$1" ] && [ ! -e "$1/$MARKER" ] && [ -n "$(ls -A "$1")" ]; then
    die "$1 is not empty and is not a results folder of this kit: name a new or empty one"
  fi
}

end_hold() { ! declare -F gpu_release_at_end >/dev/null || gpu_release_at_end; }

run_one() {
  local i="$1" name limit needs flag dir need t0 rc=0 verdict missing="" grace
  name="${STEP_NAMES[$i]}"; limit="${STEP_LIMITS[$i]}"; needs="${STEP_NEEDS[$i]}"; flag="${STEP_FLAGS[$i]}"
  dir="$(step_dir "$name")"
  set_aside "$dir" "$RESULTS/previous"
  mkdir -p "$dir"; : >"$dir/notes"
  log ""
  log "== $name: ${STEP_TITLES[$i]} (limit ${limit}s)"
  time_line
  if [ "$flag" != always ] && past_deadline; then
    STEP_DIR="$dir" note "not started: past the deadline"
    set_status "$name" "COULD NOT TELL" - 0
    return 0
  fi
  if [ "$needs" != - ]; then
    for need in $(printf '%s' "$needs" | tr , ' '); do
      [ "$(step_verdict "$need")" = PASS ] || missing="$missing $need"
    done
  fi
  # Nothing changes a machine that no preflight has looked at since it booted.
  if [ "$name" != preflight ] && [ "$flag" != always ] && ! preflight_ok; then
    STEP_DIR="$dir" note "not run: needs a PASS from preflight since this boot (run it with --only preflight)"
    set_status "$name" "COULD NOT TELL" - 0
    return 0
  fi
  if [ -n "$missing" ]; then
    STEP_DIR="$dir" note "not run: needs a PASS from$missing"
    set_status "$name" "COULD NOT TELL" - 0
    return 0
  fi
  t0=$SECONDS
  # After its limit a step still has this long to undo what it changed: turning
  # MIG off again takes minutes, and 20s would leave it on.
  case "$name" in mig | mig-cross | mig-state) grace=720 ;; extra-*) grace=300 ;; time-slicing | sharing | dra | hami) grace=300 ;; *) grace=30 ;; esac
  set +e
  STEP_DIR="$dir" RESULTS="$RESULTS" timeout -k "$grace" "$limit" bash "$SESSION_SCRIPT" --run-step "$name" </dev/null 2>&1 | tee "$dir/output.log"
  rc=${PIPESTATUS[0]}
  set -e
  case "$rc" in
    0) if [ -f "$dir/passed" ]; then verdict=PASS; else verdict="COULD NOT TELL"; STEP_DIR="$dir" note "the step ended without a result"; fi ;;
    "$E_CANT") verdict="COULD NOT TELL" ;;
    124|137) verdict="COULD NOT TELL"; STEP_DIR="$dir" note "stopped at the time limit of ${limit}s" ;;
    "$E_FAIL") verdict=FAIL ;;
    *) verdict=FAIL; STEP_DIR="$dir" note "a command failed, exit $rc (see output.log)" ;;
  esac
  set_status "$name" "$verdict" "$rc" $((SECONDS - t0))
  if [ "$name" = preflight ] && [ "$verdict" = PASS ]; then boot_id >"$RESULTS/preflight-boot"; fi
  log "-- $name: $verdict in $((SECONDS - t0))s"
}

csv_has() { case ",$1," in *",$2,"*) return 0 ;; esac; return 1; }

# run_session "$@": parse the options and run the steps.
run_session() {
  local only="" skip="" from="" dry=0 list=0 i name started=1 n_fail=0 n_cant=0 v
  if [ "${1:-}" = --run-step ]; then
    # Installers need the usual umask: a keyring or a config only root can read
    # breaks apt and daemons. The results folder stays private by itself.
    umask 022
    cd "$REPO_ROOT"
    # So that the EXIT traps run when the time limit stops the step.
    trap 'exit 143' TERM
    # Session 3: keep the GPU open before the step's first nvidia-smi.
    if [ "${LAB_CC:-0}" = 1 ] && declare -F gpu_hold >/dev/null; then gpu_hold; fi
    "step_$(printf '%s' "$2" | tr - _)"
    exit 0
  fi
  RESULTS="${RESULTS:-}"
  while [ $# -gt 0 ]; do
    case "$1" in
      --deadline) [ $# -ge 2 ] || die "--deadline needs a value"; DEADLINE_S="$(parse_duration "$2")" || die "bad --deadline: $2"; shift ;;
      --only) [ $# -ge 2 ] || die "--only needs a list"; only="$2"; shift ;;
      --skip) [ $# -ge 2 ] || die "--skip needs a list"; skip="$2"; shift ;;
      --from) [ $# -ge 2 ] || die "--from needs a step"; from="$2"; shift ;;
      --results) [ $# -ge 2 ] || die "--results needs a folder"; RESULTS="$2"; shift ;;
      --list) list=1 ;;
      --dry-run) dry=1 ;;
      --delete-reminder) delete_reminder; exit 0 ;;
      -h|--help) usage; exit 0 ;;
      *) usage >&2; die "unknown argument: $1" ;;
    esac
    shift
  done
  for name in $(printf '%s,%s,%s' "$only" "$skip" "$from" | tr , ' '); do
    step_index "$name" >/dev/null || die "unknown step: $name (see --list)"
  done
  if [ "$list" = 1 ]; then list_steps; exit 0; fi
  if [ "$dry" = 1 ]; then
    echo "Dry run: nothing is installed, downloaded or written."
    list_steps
    echo
    echo "Pinned downloads (lab/gpu/pins.sh):"
    grep -E '^[A-Z0-9_]+(_VERSION|_SHA[A-Z0-9_]*|_PINNED)=' "$KIT_DIR/pins.sh" | sed 's/^/  /'
    exit 0
  fi

  RESULTS="${RESULTS:-$KIT_DIR/results/$SESSION}"
  umask 077
  claim_folder "$RESULTS"
  claim_folder "$RESULTS-share"
  mkdir -p "$RESULTS/steps" "$LAB_HOME"
  : >"$RESULTS/$MARKER"
  RESULTS="$(cd "$RESULTS" && pwd)"
  chmod 700 "$RESULTS"
  export RESULTS LAB_HOME
  [ -f "$RESULTS/first-start" ] || date +%s >"$RESULTS/first-start"
  # Keep the deadline for a later run of a single step.
  if [ "$DEADLINE_S" -gt 0 ]; then
    echo "$DEADLINE_S" >"$RESULTS/deadline"
  elif [ -f "$RESULTS/deadline" ]; then
    DEADLINE_S="$(cat "$RESULTS/deadline")"
  fi
  [ -z "$from" ] || started=0

  for i in "${!STEP_NAMES[@]}"; do
    name="${STEP_NAMES[$i]}"
    [ "$name" != "$from" ] || started=1
    [ "$started" = 1 ] || continue
    if [ -n "$only" ] && ! csv_has "$only" "$name"; then continue; fi
    if csv_has "$skip" "$name"; then continue; fi
    run_one "$i"
    write_summary
    v="$(step_verdict "$name")"
    case "$v" in PASS) ;; FAIL) n_fail=$((n_fail + 1)) ;; *) n_cant=$((n_cant + 1)) ;; esac
    if [ "${STEP_FLAGS[$i]}" = gate ] && [ "$v" != PASS ]; then
      log ""
      if [ -n "${GATE_STOP_MSG:-}" ]; then log "$GATE_STOP_MSG"
      else
        log "STOP: this machine is not usable for this session. Fix what the note says and run the"
        log "script again, or delete the VM now."
      fi
      sed 's/^/  /' "$(step_dir "$name")/notes"
      end_hold
      give_back
      delete_reminder
      exit 3
    fi
  done

  write_summary
  log ""
  cat "$RESULTS/summary.md"
  time_line
  log "results: $RESULTS"
  end_hold
  give_back
  delete_reminder
  [ "$n_fail" -eq 0 ] || exit 1
  [ "$n_cant" -eq 0 ] || exit 4
  exit 0
}
