#!/usr/bin/env python3
"""Which /dev/nvidia* entries the processes of Slurm jobs hold, straight from
/proc, so that the agent's records can be checked against it (slurm-node.sh).

For every process in a job cgroup: the cgroup path, the /dev/nvidia* links of
/proc/<pid>/task/*/fd, the /dev/nvidia* lines of /proc/<pid>/maps, the number of
lines in maps and how long reading it took. Nothing else is taken from maps or
fd, and no command line: they hold users' file paths.

With --all-holders it looks at every process of the machine instead, and writes
those that hold a /dev/nvidia* entry, with the path of their program: the
daemons that keep a GPU open.

One JSON object per line. Each round ends with a line that says whether it was
finished. A round that was cut starts where it stopped the next time.
"""

import argparse
import datetime
import json
import os
import re
import sys
import time

PREFIX = "/dev/nvidia"
JOB = re.compile(r"slurmstepd\.scope/job_\d+(/|$)")
MAX_TASKS = 4096
MAX_MAP_LINES = 500_000
MAX_KEPT = 512
# sanitize.py does not copy a file over 64 MiB.
MAX_FILE = 48 * 1024 * 1024


def now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def job_processes(root: str) -> list[tuple[int, str]]:
    found = []
    for directory, _, files in os.walk(root):
        relative = os.path.relpath(directory, root)
        if "cgroup.procs" not in files or not JOB.search(relative):
            continue
        try:
            with open(os.path.join(directory, "cgroup.procs")) as handle:
                found += [(int(line), relative) for line in handle if line.strip().isdigit()]
        except OSError:
            continue
    return sorted(found)


def every_process() -> list[tuple[int, str]]:
    found = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/cgroup") as handle:
                cgroup = handle.readline().strip().partition("::")[2]
        except OSError:
            continue
        found.append((int(name), cgroup.lstrip("/")))
    return sorted(found)


def fd_links(pid: int, end: float) -> tuple[list[str], int, bool]:
    """The /dev/nvidia* targets of all tasks, the number of tasks, and whether all were read."""
    links: set[str] = set()
    try:
        tasks = os.listdir(f"/proc/{pid}/task")
    except OSError:
        return [], 0, False
    complete = len(tasks) <= MAX_TASKS
    for task in tasks[:MAX_TASKS]:
        if time.monotonic() > end:
            return sorted(links), len(tasks), False
        directory = f"/proc/{pid}/task/{task}/fd"
        try:
            for number in os.listdir(directory):
                try:
                    target = os.readlink(f"{directory}/{number}")
                except OSError:
                    continue
                if target.startswith(PREFIX) and len(links) < MAX_KEPT:
                    links.add(target)
        except OSError:
            complete = False
    return sorted(links), len(tasks), complete


def maps_lines(pid: int, end: float) -> tuple[list[str], int, bool]:
    kept: list[str] = []
    count = 0
    try:
        with open(f"/proc/{pid}/maps", errors="replace") as handle:
            for line in handle:
                count += 1
                if count > MAX_MAP_LINES or (count % 4096 == 0 and time.monotonic() > end):
                    return kept, count, False
                fields = line.split(None, 5)
                if len(fields) == 6 and fields[5].startswith(PREFIX) and len(kept) < MAX_KEPT:
                    kept.append(line.rstrip("\n"))
    except OSError:
        return kept, count, False
    return kept, count, True


def one_round(args: argparse.Namespace, after: int, out) -> int:
    started = time.monotonic()
    end = started + args.budget
    stamp = now()
    processes = every_process() if args.all_holders else job_processes(args.cgroup_root)
    # Start after the last one of a round that was cut.
    ordered = [p for p in processes if p[0] > after] + [p for p in processes if p[0] <= after]
    done, last = 0, 0
    for pid, cgroup in ordered:
        if time.monotonic() > end:
            break
        fds, tasks, fds_complete = fd_links(pid, end)
        began = time.monotonic()
        lines, count, maps_complete = maps_lines(pid, end)
        took = time.monotonic() - began
        done, last = done + 1, pid
        record = {
            "time": stamp, "pid": pid, "cgroup": cgroup, "tasks": tasks, "fds": fds,
            "maps": lines, "mapsLines": count, "mapsMs": round(took * 1000, 2),
        }
        if not fds_complete:
            record["fdsUnread"] = True
        if not maps_complete:
            record["mapsUnread"] = True
        if args.all_holders:
            if not fds and not lines:
                continue
            try:
                record["exe"] = os.readlink(f"/proc/{pid}/exe")
            except OSError:
                record["exe"] = ""
        out.write(json.dumps(record) + "\n")
    finished = done == len(ordered)
    out.write(json.dumps({
        "time": stamp, "round": "finished" if finished else "NOT FINISHED",
        "processes": len(ordered), "read": done, "seconds": round(time.monotonic() - started, 3),
    }) + "\n")
    out.flush()
    return 0 if finished else last


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--interval", type=float, default=10)
    parser.add_argument("--budget", type=float, default=7, help="seconds for one round")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--all-holders", action="store_true")
    parser.add_argument("--cgroup-root", default="/sys/fs/cgroup")
    args = parser.parse_args()
    after = 0
    with open(args.out, "a") as out:
        while True:
            began = time.monotonic()
            after = one_round(args, after, out)
            if args.once:
                return 0
            if out.tell() > MAX_FILE:
                out.write(json.dumps({"time": now(), "round": "file full, stopped"}) + "\n")
                return 0
            time.sleep(max(1.0, args.interval - (time.monotonic() - began)))


if __name__ == "__main__":
    sys.exit(main())
