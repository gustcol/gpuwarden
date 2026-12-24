#!/usr/bin/env python3
"""Compares the records of the agent with the jobs that ran.

usage: agent-compare.py JOBS.json TELEMETRY.jsonl [ANOMALY.json]

JOBS.json is a list of {node, namespace, pod, kind: idle|busy, gpuRequest,
start, end, busyStart?}, times as RFC 3339. Prints one MATCH or MISMATCH line
per check. Exit: 0 all match, 1 a mismatch, 4 nothing to compare.
"""

import argparse
import json
import sys
from datetime import datetime, timedelta

Record = dict


def when(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def load_records(path: str) -> list[Record]:
    out = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("{"):
                record = json.loads(line)
                if "time" in record and "type" in record:
                    out.append(record)
    return out


class Report:
    def __init__(self) -> None:
        self.bad = 0

    def check(self, ok: bool, what: str) -> None:
        print(("MATCH    " if ok else "MISMATCH ") + what)
        self.bad += 0 if ok else 1


def compare(jobs: list[Record], records: list[Record], args: argparse.Namespace, report: Report) -> None:
    slack = timedelta(seconds=args.slack)
    for job in jobs:
        name = f"{job['node']} {job['namespace']}/{job['pod']} ({job['kind']})"
        start, end = when(job["start"]), when(job["end"])
        mine = [r for r in records if r.get("pod") == job["pod"] and r.get("namespace") == job["namespace"]]
        other_node = sorted({r["node"] for r in mine if r["node"] != job["node"]})
        report.check(not other_node, f"{name}: records only from its node (also from: {other_node or 'none'})")
        here = [r for r in mine if r["node"] == job["node"]]

        pods = sorted(when(r["time"]) for r in here if r["type"] == "pod")
        wrong = sorted({r.get("gpuRequest") for r in here if r["type"] == "pod"} - {job["gpuRequest"]}, key=str)
        report.check(bool(pods) and not wrong, f"{name}: pod records with gpuRequest {job['gpuRequest']} (seen {len(pods)}, other values {wrong})")
        if pods:
            late, early = (pods[0] - start).total_seconds(), (end - pods[-1]).total_seconds()
            ok = -args.slack <= late <= args.slack and -args.slack <= early <= args.slack
            report.check(ok, f"{name}: first record {late:+.0f}s after the start, last {early:+.0f}s before the end")
            want = int((end - start).total_seconds() // args.interval)
            report.check(len(pods) >= want - 2, f"{name}: {len(pods)} rounds, about {want} expected")

        usage = [r for r in here if r["type"] == "gpu_usage"]
        report.check(bool(usage), f"{name}: GPU usage records ({len(usage)})")
        if not usage:
            continue
        outside = [r["time"] for r in usage if not start - slack <= when(r["time"]) <= end + slack]
        report.check(not outside, f"{name}: usage only while the job ran (outside: {len(outside)})")
        # The exporter lags, so the edges of the run are left out.
        first = when(job.get("busyStart") or job["start"]) + slack
        inner = [r.get("gpuUtilPercent") for r in usage if first <= when(r["time"]) <= end - slack]
        values = [v for v in inner if v is not None]
        if not values:
            report.check(False, f"{name}: no utilization value inside the run")
        elif job["kind"] == "busy":
            median = sorted(values)[len(values) // 2]
            report.check(median >= args.busy_util, f"{name}: median utilization {median:.0f}% (busy, want {args.busy_util}% or more)")
        else:
            report.check(max(values) <= args.idle_util, f"{name}: highest utilization {max(values):.0f}% (idle, want {args.idle_util}% or less)")

    # Usage that no job explains.
    for r in records:
        if r["type"] != "gpu_usage" or not (r.get("gpuUtilPercent") or r.get("fbUsedMiB")):
            continue
        t = when(r["time"])
        if not any(
            j["node"] == r["node"] and j["pod"] == r.get("pod") and j["namespace"] == r.get("namespace")
            and when(j["start"]) - slack <= t <= when(j["end"]) + slack
            for j in jobs
        ):
            report.check(False, f"{r['node']} {r.get('namespace')}/{r.get('pod')}: usage at {r['time']} that no job explains")


def check_anomaly(jobs: list[Record], path: str, report: Report) -> None:
    with open(path, encoding="utf-8") as handle:
        findings = json.load(handle).get("findings") or []
    idle = {f.get("pod") for f in findings if f.get("id") == "ANM-008"}
    for job in jobs:
        want = job["kind"] == "idle"
        report.check((job["pod"] in idle) == want, f"anomaly: ANM-008 {'names' if want else 'does not name'} {job['pod']}")
    for f in findings:
        if f.get("id") != "ANM-008":
            print(f"OTHER    anomaly: {f.get('id')} {f.get('severity')} {f.get('namespace')}/{f.get('pod')}: {f.get('reason')}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jobs")
    parser.add_argument("telemetry")
    parser.add_argument("anomaly", nargs="?")
    parser.add_argument("--interval", type=float, default=15)
    parser.add_argument("--slack", type=float, default=45, help="seconds; the exporter collects every 30s and the agent every 15s")
    parser.add_argument("--busy-util", type=float, default=50)
    parser.add_argument("--idle-util", type=float, default=5)
    args = parser.parse_args()
    with open(args.jobs, encoding="utf-8") as handle:
        jobs = json.load(handle)
    records = load_records(args.telemetry)
    if not jobs or not records:
        print(f"nothing to compare: {len(jobs)} jobs, {len(records)} records")
        return 4
    report = Report()
    nodes = sorted({j["node"] for j in jobs})
    for node in nodes:
        report.check(any(r["node"] == node for r in records), f"{node}: the agent wrote records")
    compare(jobs, records, args, report)
    if args.anomaly:
        check_anomaly(jobs, args.anomaly, report)
    print(f"{report.bad} mismatch(es) over {len(jobs)} jobs on {len(nodes)} node(s), {len(records)} records")
    return 1 if report.bad else 0


if __name__ == "__main__":
    sys.exit(main())
