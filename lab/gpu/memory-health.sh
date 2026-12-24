#!/usr/bin/env bash
# Saves what nvidia-smi says about the memory protection of each GPU and runs
# gpuwarden node-check on it. Run it on a node with an NVIDIA driver:
#
#   sudo GPUWARDEN=/path/to/gpuwarden lab/gpu/memory-health.sh [result folder]
#
# It only queries. It changes nothing on the GPU. No serial number or UUID is
# asked for. As a positive control, node-check also gets a copy of the output
# with ECC edited to Disabled, which it must report.
set -euo pipefail
umask 022

gpuwarden=${GPUWARDEN:-gpuwarden}
smi=${NVIDIA_SMI:-nvidia-smi}
out=${1:-memory-health-results}

die() { echo "error: $*" >&2; exit 2; }
command -v "$gpuwarden" >/dev/null || die "no gpuwarden program; set GPUWARDEN"
command -v "$smi" >/dev/null || die "no nvidia-smi"
command -v python3 >/dev/null || die "no python3"
command -v timeout >/dev/null || die "no timeout"

# node-check only reads a file that others can't change, so it gets one in a
# folder of this user's own.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"

# The columns that node-check judges, the same as in docs/GUIDE.md.
columns=index,ecc.mode.current,ecc.mode.pending
columns+=,ecc.errors.uncorrected.volatile.total,ecc.errors.uncorrected.aggregate.total
columns+=,remapped_rows.pending,remapped_rows.failure,retired_pages.pending

query() { timeout -k 5 60 "$smi" --query-gpu="$1" --format=csv; }
query "$columns" >"$work/gpu-memory.csv" || {
  cat "$work/gpu-memory.csv" >&2
  die "the query failed"
}
cp "$work/gpu-memory.csv" "$out/gpu-memory.csv"

# For the record only. An older driver may not know a column, so a failure here
# is noted and the run goes on.
query index,name,driver_version,mig.mode.current,mig.mode.pending,compute_mode >"$out/gpu-model.csv" ||
  echo "note: the model query failed"
query index,ecc.errors.uncorrected.volatile.sram.parity,ecc.errors.uncorrected.volatile.sram.secded,ecc.errors.uncorrected.aggregate.sram.thresholdExceeded,remapped_rows.correctable,remapped_rows.uncorrectable,remapped_rows.histogram.none \
  >"$out/gpu-extra.csv" || echo "note: the query for more counters failed"
for d in /sys/bus/pci/devices/*; do
  [ "$(cat "$d/vendor" 2>/dev/null)" = 0x10de ] || continue
  case $(cat "$d/class" 2>/dev/null) in
    0x03*) echo "group type: $(cat "$d/iommu_group/type" 2>/dev/null || echo none)" ;;
  esac
done >"$out/iommu.txt"

check() { # FILE RESULT
  "$gpuwarden" node-check --always-exit-zero --format json --gpu-memory-file "$1" >"$2"
}
check "$work/gpu-memory.csv" "$out/node-check.json"
sed '2,$s/\(Enabled\|Disabled\|\[N\/A\]\|\[Not Supported\]\), \(Enabled\|Disabled\|\[N\/A\]\|\[Not Supported\]\)/Disabled, Disabled/' \
  "$work/gpu-memory.csv" >"$work/control.csv"
check "$work/control.csv" "$work/control.json"

python3 -I - "$out/node-check.json" "$work/control.json" <<'PY'
import json
import sys


def results(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return {c["id"]: c for c in json.load(f)["checks"]}


real, control = results(sys.argv[1]), results(sys.argv[2])
for name in ("gpu-memory", "gpu-iommu"):
    print(f"{name}: {real[name]['state']}: {real[name].get('message', '')}")
got = control["gpu-memory"]
reported = got["state"] == "warning" and "ECC is off" in got.get("message", "")
mine = real["gpu-memory"]
# Output that can't be read fails the control too, so it is named first.
if mine["state"] == "unknown" or (not reported and "not judged" in mine.get("message", "")):
    sys.exit(f"FAIL: the nvidia-smi output can't be read in full: {mine.get('message', '')}; "
             "keep the result folder, gpu-memory.csv has the output")
if not reported:
    sys.exit(f"FAIL: positive control: ECC off was not reported, got {got['state']}")
print("positive control: ECC off was reported")
PY
echo "results in $out"
