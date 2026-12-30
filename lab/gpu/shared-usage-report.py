"""One summary of a shared-usage.sh results folder, as Markdown on stdout.

For every setting: which pods the exporter named and how often that changed,
the utilization it wrote per pod next to the driver's per process numbers, what
the agent recorded, and what correlate said. It reads what is there and says
"no data" where a file is missing: it judges nothing.
"""

import glob
import json
import os
import re
import sys

SAMPLE = re.compile(r"^(DCGM_FI_DEV_GPU_UTIL(?:_RATIO)?|DCGM_FI_DEV_FB_USED(?:_BYTES)?)(?:\{(.*)\})? (\S+)")
# dcgm-exporter 4.9.0 renamed both metrics and changed their units. The old
# name is the key here, with the old unit: percent and MiB.
# https://github.com/NVIDIA/dcgm-exporter/blob/4.9.0/etc/default-counters.csv
RENAMED = {
    "DCGM_FI_DEV_GPU_UTIL_RATIO": ("DCGM_FI_DEV_GPU_UTIL", 100.0),
    "DCGM_FI_DEV_FB_USED_BYTES": ("DCGM_FI_DEV_FB_USED", 1 / (1024 * 1024)),
}
LABEL = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')
PHASES = ("one-busy", "both-busy")


def lines(path: str) -> list[str]:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()
    except OSError:
        return []


def number(text: str) -> float | None:
    try:
        return float(text)
    except ValueError:
        return None


def mean(values: list[float]) -> str:
    return f"{sum(values) / len(values):.0f}" if values else "-"


def exporter_samples(path: str) -> list[tuple[str, str, float]]:
    """(metric, pod or "" for a sample without one, value)"""
    out = []
    for line in lines(path):
        m = SAMPLE.match(line)
        if not m:
            continue
        labels = dict(LABEL.findall(m.group(2) or ""))
        pod = labels.get("pod") or labels.get("exported_pod") or ""
        ns = labels.get("namespace") or labels.get("exported_namespace") or ""
        value = number(m.group(3))
        if value is not None:
            name, scale = RENAMED.get(m.group(1), (m.group(1), 1.0))
            out.append((name, f"{ns}/{pod}" if pod else "", value * scale))
    return out


def pmon_sm(prefix: str) -> dict[str, float]:
    """sm% per pod from nvidia-smi pmon, "" for a process outside the load pods."""
    pods = dict(line.split("\t", 1) for line in lines(prefix + ".pids") if "\t" in line)
    columns: list[str] = []
    out: dict[str, float] = {}
    for line in lines(prefix + ".pmon"):
        fields = line.lstrip("# ").split()
        if line.startswith("#"):
            if "pid" in fields and "sm" in fields:
                columns = fields
            continue
        if not columns or len(fields) < len(columns) - 1:
            continue
        row = dict(zip(columns, fields))
        value = number(row.get("sm", "-"))
        pod = pods.get(row.get("pid", ""), "")
        out[pod] = out.get(pod, 0.0) + (value or 0.0)
    return out


def phase_table(step: str, phase: str) -> list[str]:
    prefixes = sorted(p[: -len(".prom")] for p in glob.glob(f"{step}/samples/{phase}-*.prom"))
    if not prefixes:
        return [f"{phase}: no data.", ""]
    util: dict[str, list[float]] = {}
    memory: dict[str, list[float]] = {}
    driver: dict[str, list[float]] = {}
    named: list[str] = []
    for prefix in prefixes:
        names = set()
        for metric, pod, value in exporter_samples(prefix + ".prom"):
            if metric == "DCGM_FI_DEV_GPU_UTIL":
                util.setdefault(pod, []).append(value)
                if pod:
                    names.add(pod)
            else:
                memory.setdefault(pod, []).append(value)
        named.append(", ".join(sorted(names)) or "none")
        for pod, value in pmon_sm(prefix).items():
            driver.setdefault(pod, []).append(value)
    changes = sum(1 for a, b in zip(named, named[1:]) if a != b)
    out = [
        f"{phase}: {len(prefixes)} scrapes. Pods named for utilization: "
        + "; ".join(f"{n} ({named.count(n)}x)" for n in sorted(set(named)))
        + f". Changes between two scrapes: {changes}.",
        "",
        "| Pod | exporter util, mean % | samples | exporter FB MiB, mean | pmon sm, mean % |",
        "| --- | --- | --- | --- | --- |",
    ]
    for pod in sorted(set(util) | set(memory) | set(driver)):
        out.append(
            f"| {pod or '(no pod)'} | {mean(util.get(pod, []))} | {len(util.get(pod, []))} "
            f"| {mean(memory.get(pod, []))} | {mean(driver.get(pod, []))} |"
        )
    return out + [""]


def agent_table(step: str) -> list[str]:
    usage: dict[str, list[float]] = {}
    procs: dict[str, int] = {}
    types: dict[str, int] = {}
    unmeasured: dict[str, int] = {}
    unreadable = 0
    for line in lines(f"{step}/agent.jsonl"):
        try:
            r = json.loads(line)
        except ValueError:
            unreadable += 1
            continue
        kind = str(r.get("type", ""))
        types[kind] = types.get(kind, 0) + 1
        pod = f"{r.get('namespace', '')}/{r.get('pod', '')}" if r.get("pod") else ""
        if kind == "gpu_usage":
            # A value the agent marks as not measured is no 0.
            if r.get("zeroUnknown") and "gpuUtilPercent" not in r:
                unmeasured[pod] = unmeasured.get(pod, 0) + 1
                continue
            # A utilization of 0 is left out of the record.
            usage.setdefault(pod, []).append(float(r.get("gpuUtilPercent") or 0))
        elif kind == "gpu_process":
            procs[pod] = procs.get(pod, 0) + 1
    if not types:
        return ["Agent records: no data.", ""]
    out = ["Agent records: " + ", ".join(f"{k} {v}" for k, v in sorted(types.items())) + "."]
    if unreadable:
        out.append(f"Lines that are not JSON: {unreadable}.")
    out += ["", "| Pod | usage records | util, mean % | process records |", "| --- | --- | --- | --- |"]
    for pod in sorted(set(usage) | set(procs) | set(unmeasured)):
        util = mean(usage.get(pod, []))
        if pod in unmeasured:
            util = ("" if util == "-" else util + ", ") + f"not measured ({unmeasured[pod]})"
        records = len(usage.get(pod, [])) + unmeasured.get(pod, 0)
        out.append(f"| {pod or '(no pod)'} | {records} | {util} | {procs.get(pod, 0)} |")
    return out + [""]


def correlate_part(step: str) -> list[str]:
    try:
        with open(f"{step}/correlate.json", encoding="utf-8") as f:
            report = json.load(f)
    except (OSError, ValueError):
        return ["correlate: no data.", ""]
    out = ["correlate:"]
    findings = report.get("findings") or []
    for f in findings:
        who = f.get("entities") or {}
        out.append(
            f"- {f.get('id')} {f.get('severity')} {who.get('namespace', '')}/{who.get('pod', '')}: {f.get('title', '')}"
        )
    if not findings:
        out.append("- no findings")
    for rule in report.get("rules") or []:
        if rule.get("id") in ("XLR-002", "XLR-005"):
            out.append(f"- {rule.get('id')} was {rule.get('status')}: {rule.get('reason', '')}".rstrip(": "))
    return out + [""]


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: shared-usage-report.py <results>", file=sys.stderr)
        return 2
    print("# Shared GPU: which pod is named, and what is written for it")
    print()
    print(
        "Two pods, tenant-a/gpw-share-a and tenant-b/gpw-share-b, on one GPU. First only a is busy, "
        "then both. The idle one holds a context and memory. Utilization of a sample without a pod "
        "is the whole GPU. pmon numbers are the driver's, per process, added up per pod."
    )
    print()
    for name in ("set-default", "set-vgpu", "set-hostpid", "set-mps", "set-uid"):
        found = glob.glob(f"{sys.argv[1]}/steps/[0-9][0-9]-{name}")
        step = found[0] if found else ""
        status = dict(line.split("=", 1) for line in lines(f"{step}/status") if "=" in line)
        print(f"## {name}: {', '.join(lines(f'{step}/setting.txt')) or 'not run'}")
        print()
        print(f"Step verdict: {status.get('verdict', 'not run')}.")
        for note in lines(f"{step}/notes"):
            print(f"- {note}")
        print()
        if status.get("verdict") != "PASS":
            print("Not measured: do not compare numbers from this setting.")
            print()
            continue
        for phase in PHASES:
            print("\n".join(phase_table(step, phase)))
        print("\n".join(agent_table(step)))
        print("\n".join(correlate_part(step)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
