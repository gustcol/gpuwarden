#!/usr/bin/env bash
# Collect the files that `gpuwarden scan --slurm-dir` reads, on a Slurm login node or controller.
#
# usage: lab/slurm/collect.sh [--force] <output-dir>
#        lab/slurm/collect.sh -h|--help
#   <output-dir>  where to write the files (created if missing, never under /etc)
#   --force       overwrite files that are already there
#
# Read only: it runs `scontrol show config`, `scontrol show partition -a -o` and `scontrol show node -a -o`,
# and copies config files it can read. It submits no job and writes nothing outside <output-dir>.
# The files hold host names: keep them out of git and out of tickets unless you cleaned them.
#
# Files written (the names the scanner expects):
#   scontrol-show-config.txt  scontrol-show-partition.txt  scontrol-show-node.txt  cgroup.conf  gres.conf
#   and, where this host has them: plugstack.conf, plugstack.conf.d/, apptainer.conf, conf.d/,
#   singularity.conf, enroot.conf, enroot.conf.d/
# The container tool files are those of this host. Run it on a GPU node, or on a host with the same
# files as the GPU nodes.
# Then, on your own machine: bin/gpuwarden scan --slurm-dir <output-dir>
# Exit codes: 0 collected, 1 usage error, 3 some files missing or unreadable (the scan will skip rules).
set -euo pipefail

usage() { sed -n '2,19p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

FORCE=0
OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --force) FORCE=1 ;;
    -*) usage >&2; echo "error: unknown option: $1" >&2; exit 1 ;;
    *) [ -z "$OUT" ] || { usage >&2; echo "error: only one output directory" >&2; exit 1; }; OUT="$1" ;;
  esac
  shift
done
[ -n "$OUT" ] || { usage >&2; echo "error: output directory missing" >&2; exit 1; }
command -v scontrol >/dev/null 2>&1 || { echo "error: scontrol not found. Run this on a Slurm login node or controller." >&2; exit 1; }

# never write into /etc, however the path is spelled: resolve the parent before creating anything
PARENT="$(dirname "$OUT")"
[ -d "$PARENT" ] || { echo "error: $PARENT does not exist" >&2; exit 1; }
OUT="$(cd "$PARENT" && pwd -P)/$(basename "$OUT")"
case "$OUT" in
  /etc|/etc/*|/private/etc|/private/etc/*) echo "error: refusing to write under /etc" >&2; exit 1 ;;
esac
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd -P)"
case "$OUT" in
  /etc|/etc/*|/private/etc|/private/etc/*) echo "error: refusing to write under /etc" >&2; exit 1 ;;
esac
umask 077

TMO=""
if command -v timeout >/dev/null 2>&1; then TMO="timeout 30"; fi

MISSING=0
TOOL_MISSING=0
SCONTROL_FAILED=0
FIRST_ERR=""
say() { printf '%s\n' "$*"; }

# put FILE CMD...: run the command, keep the output only if it succeeded and is not empty
put() {
  local name="$1"; shift
  local dest="$OUT/$name" tmp
  if [ -e "$dest" ] && [ "$FORCE" != 1 ]; then
    say "skip   $name (exists, use --force to overwrite)"
    return 0
  fi
  tmp="$(mktemp "$OUT/.tmp.XXXXXX")"
  local rc=0 why
  # shellcheck disable=SC2086  # $TMO is "timeout 30" or empty
  $TMO "$@" >"$tmp" 2>"$tmp.err" || rc=$?
  if [ "$rc" -eq 0 ] && [ -s "$tmp" ]; then
    mv "$tmp" "$dest"
    say "wrote  $name ($(wc -l <"$dest" | tr -d ' ') lines, from: $*)"
  else
    # the real reason: what the command printed on stderr, else why we think it failed
    why="$(head -n 1 "$tmp.err" 2>/dev/null || true)"
    if [ -z "$why" ]; then
      if [ "$rc" -eq 124 ]; then why="timed out after 30 seconds"
      elif [ "$rc" -ne 0 ]; then why="exit status $rc, no message"
      else why="the command printed nothing"; fi
    fi
    say "FAILED $name: $* ($why)"
    MISSING=$((MISSING + 1))
    SCONTROL_FAILED=$((SCONTROL_FAILED + 1))
    [ -n "$FIRST_ERR" ] || FIRST_ERR="$why"
    rm -f "$tmp"
  fi
  rm -f "$tmp.err"
}

put scontrol-show-config.txt scontrol show config
put scontrol-show-partition.txt scontrol show partition -a -o
put scontrol-show-node.txt scontrol show node -a -o

# cgroup.conf and gres.conf live next to slurm.conf; the config says where that is
CONF=""
if [ -s "$OUT/scontrol-show-config.txt" ]; then
  CONF="$(awk -F'=' '$1 ~ /^[[:space:]]*SLURM_CONF[[:space:]]*$/ {sub(/^[[:space:]]+/, "", $2); sub(/[[:space:]]+$/, "", $2); print $2; exit}' "$OUT/scontrol-show-config.txt")"
fi
CONFDIR="/etc/slurm"
if [ -n "$CONF" ] && [ "$CONF" != "(null)" ]; then CONFDIR="$(dirname "$CONF")"; fi
say "config directory: $CONFDIR"

copy_conf() {
  local name="$1" src="$CONFDIR/$1" dest="$OUT/$1"
  if [ -e "$dest" ] && [ "$FORCE" != 1 ]; then
    say "skip   $name (exists, use --force to overwrite)"
    return 0
  fi
  if [ -r "$src" ] && [ -f "$src" ]; then
    cp "$src" "$dest"
    say "copied $name from $src"
  else
    say "MISSING $name: $src is not readable here"
    MISSING=$((MISSING + 1))
  fi
}
copy_conf cgroup.conf
copy_conf gres.conf

# Config files of the container tools and of the plugin stack. A host without a tool has no file, which
# is not an error. A file that is there and cannot be read is.
copy_file() {
  local src="$1" name="$2" dest="$OUT/$2"
  if [ -e "$dest" ] && [ "$FORCE" != 1 ]; then
    say "skip   $name (exists, use --force to overwrite)"
  elif [ -r "$src" ] && [ -f "$src" ]; then
    cp "$src" "$dest"
    say "copied $name from $src"
  else
    say "MISSING $name: $src is not readable here"
    MISSING=$((MISSING + 1))
    TOOL_MISSING=$((TOOL_MISSING + 1))
  fi
}
# copy_dir SRC NAME PATTERN: the files of a .d directory that match PATTERN.
copy_dir() {
  local src="$1" name="$2" pattern="$3" f
  [ -d "$src" ] || return 0
  if [ ! -r "$src" ] || [ ! -x "$src" ]; then
    say "MISSING $name/: $src cannot be listed here"
    MISSING=$((MISSING + 1))
    TOOL_MISSING=$((TOOL_MISSING + 1))
    return 0
  fi
  # shellcheck disable=SC2231  # the pattern has to expand
  for f in "$src"/$pattern; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    mkdir -p "$OUT/$name"
    copy_file "$f" "$name/${f##*/}"
  done
}
# first_dir FILE DIR...: the first directory that has FILE or FILE's drop-in directory.
first_dir() {
  local file="$1" sub="$2" d
  shift 2
  for d in "$@"; do
    if [ -e "$d/$file" ] || { [ -n "$sub" ] && [ -d "$d/$sub" ]; }; then
      printf '%s' "$d"
      return 0
    fi
  done
}
# tool_conf FILE SUB DIR...: copy FILE and the *.conf files of SUB from the first DIR that has them.
tool_conf() {
  local file="$1" sub="$2" d
  shift 2
  d="$(first_dir "$file" "$sub" "$@")"
  [ -n "$d" ] || return 0
  if [ -e "$d/$file" ] || [ -L "$d/$file" ]; then copy_file "$d/$file" "$file"; fi
  if [ -n "$sub" ]; then copy_dir "$d/$sub" "$sub" '*.conf'; fi
}

STACK=""
if [ -s "$OUT/scontrol-show-config.txt" ]; then
  STACK="$(awk -F'=' '$1 ~ /^[[:space:]]*PlugStackConfig[[:space:]]*$/ {sub(/^[[:space:]]+/, "", $2); sub(/[[:space:]]+$/, "", $2); print $2; exit}' "$OUT/scontrol-show-config.txt")"
fi
if [ -z "$STACK" ] || [ "$STACK" = "(null)" ]; then STACK="$CONFDIR/plugstack.conf"; fi
if [ -e "$STACK" ] || [ -L "$STACK" ]; then
  copy_file "$STACK" plugstack.conf
  copy_dir "$(dirname "$STACK")/plugstack.conf.d" plugstack.conf.d '*'
fi
tool_conf apptainer.conf conf.d /etc/apptainer /usr/local/etc/apptainer
tool_conf singularity.conf "" /etc/singularity /usr/local/etc/singularity
tool_conf enroot.conf enroot.conf.d /etc/enroot /usr/local/etc/enroot

say
if [ "$MISSING" -eq 0 ]; then
  say "the files are in $OUT"
elif [ "$SCONTROL_FAILED" -ge 3 ]; then
  say "error: none of the three scontrol calls worked, so there is nothing useful to scan. First error: $FIRST_ERR"
  say "Check that this host is a Slurm login node or controller, that slurmctld is reachable, and that SLURM_CONF is right."
elif [ "$SCONTROL_FAILED" -gt 0 ]; then
  say "$MISSING file(s) missing, $SCONTROL_FAILED of them from scontrol (first error: $FIRST_ERR)."
  say "The scan skips the rules that need a missing scontrol file and exits 3."
elif [ "$TOOL_MISSING" -gt 0 ]; then
  say "$MISSING file(s) missing, $TOOL_MISSING of them of the plugin stack or a container tool."
  say "Do not read a scan without them as clean: copy them by hand, or run this as a user who can read them."
else
  say "$MISSING file(s) missing: the scontrol files are there, only $CONFDIR/cgroup.conf or gres.conf could not be read."
  say "The scanner copes with that: cgroup.conf falls back to the cgroup section of the config,"
  say "and gres.conf is only an extra hint."
fi
[ "$SCONTROL_FAILED" -ge 3 ] || say "Copy the directory to your machine and run: bin/gpuwarden scan --slurm-dir <dir>"
[ "$MISSING" -eq 0 ] || exit 3
