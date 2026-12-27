#!/usr/bin/env python3
"""Network side of the Slurm lab: the listener that stands in for a mining
pool, and the converter from conntrack events to flow records
(docs/flows-schema.md).

usage: labnet.py pool ADDRESS PORT LOG
       labnet.py flows --node NAME --self IP[,IP] --peer IP=NODE... [--in EVENTS]... [--dump TABLE]
       labnet.py fake-dcgm PORT

"flows" reads the output of `conntrack -E -o timestamp,extended` and, for
connections that are still open, of `conntrack -L -o extended`. Both need
net.netfilter.nf_conntrack_acct=1. Only connections the node itself opened
are written. A peer given with --peer is in the cluster. The pool's address
and every other one is external, and public addresses are written as ext-N.

"fake-dcgm" answers like a DCGM exporter with one idle GPU, for a trial
without a GPU.
"""

import argparse
import datetime
import http.server
import ipaddress
import json
import re
import socketserver
import sys
import threading
import time

MAX_LINE = 2048
LAB_NET = ipaddress.ip_network("10.231.0.0/16")
STAMP = re.compile(r"^\[(\d+)\.(\d+)\s*\]")
PAIR = re.compile(r"\b(src|dst|sport|dport|packets|bytes)=([0-9a-fA-F.:]+)")


def iso(seconds: float) -> str:
    return datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse(line: str) -> dict | None:
    """One conntrack line: the original tuple, and both byte counts if given."""
    if " tcp " not in line:
        return None
    seen: dict[str, list[str]] = {}
    for key, value in PAIR.findall(line):
        seen.setdefault(key, []).append(value)
    if not all(key in seen for key in ("src", "dst", "sport", "dport")):
        return None
    counts = seen.get("bytes", [])
    stamp = STAMP.match(line)
    return {
        "key": (seen["src"][0], seen["sport"][0], seen["dst"][0], seen["dport"][0]),
        "out": int(counts[0]) if counts else None,
        "in": int(counts[1]) if len(counts) > 1 else None,
        "at": float(f"{stamp[1]}.{stamp[2]}") if stamp else None,
        "new": "[NEW]" in line,
        "gone": "[DESTROY]" in line,
    }


class Flows:
    def __init__(self, node: str, own: set[str], peers: dict[str, str]) -> None:
        self.node, self.own, self.peers = node, own, peers
        self.open: dict[tuple, dict] = {}
        self.records: list[dict] = []
        self.external: dict[str, str] = {}
        self.unread = 0

    def event(self, line: str) -> None:
        item = parse(line[:MAX_LINE])
        if item is None or item["at"] is None:
            return
        key = item["key"]
        if item["new"]:
            self.open[key] = {"start": item["at"], "last": item["at"]}
            return
        state = self.open.get(key)
        if state is None:
            return
        # DESTROY comes long after the last packet (TIME_WAIT), so the last
        # state change is the end of the conversation.
        if not item["gone"]:
            state["last"] = item["at"]
            return
        del self.open[key]
        if item["out"] is None or item["in"] is None:
            self.unread += 1
            return
        self.add(key, state["start"], state["last"], item["out"], item["in"])

    def still_open(self, line: str, now: float) -> None:
        item = parse(line[:MAX_LINE])
        if item is None or item["out"] is None or item["in"] is None:
            return
        state = self.open.pop(item["key"], None)
        if state is not None:
            self.add(item["key"], state["start"], now, item["out"], item["in"])

    def add(self, key: tuple, start: float, end: float, sent: int, received: int) -> None:
        src, _, dst, dport = key
        if src not in self.own or dst in self.own or dst.startswith("127."):
            return
        record = {
            "schemaVersion": "1", "type": "flow", "time": iso(start),
            "durationSeconds": round(max(0.0, end - start), 1), "node": self.node,
            "peer": self.name(dst) if dst not in self.peers else self.peers[dst], "peerPort": int(dport), "protocol": "tcp",
            "peerScope": "cluster" if dst in self.peers else "external",
            "bytesOut": sent, "bytesIn": received,
        }
        if dst in self.peers:
            record["peerNode"] = self.peers[dst]
        self.records.append(record)

    def name(self, address: str) -> str:
        if ipaddress.ip_address(address) in LAB_NET:
            return address
        return self.external.setdefault(address, f"ext-{len(self.external) + 1}")


class PoolHandler(socketserver.StreamRequestHandler):
    log_path = ""
    lock = threading.Lock()

    def handle(self) -> None:
        self.connection.settimeout(300)
        try:
            while line := self.rfile.readline(MAX_LINE):
                with self.lock, open(self.log_path, "a", encoding="utf-8") as log:
                    log.write(f"{iso(time.time())} {self.client_address[0]} {len(line)}\n")
                self.wfile.write(b'{"ok":true}\n')
        except OSError:
            pass


class DcgmHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        labels = 'gpu="0",UUID="GPU-11111111-2222-3333-4444-555555555555"'
        body = f"DCGM_FI_DEV_GPU_UTIL{{{labels}}} 0\nDCGM_FI_DEV_FB_USED{{{labels}}} 1\n".encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    pool = sub.add_parser("pool")
    pool.add_argument("address")
    pool.add_argument("port", type=int)
    pool.add_argument("log")
    dcgm = sub.add_parser("fake-dcgm")
    dcgm.add_argument("port", type=int)
    flows = sub.add_parser("flows")
    flows.add_argument("--node", required=True)
    flows.add_argument("--self", required=True, dest="own")
    flows.add_argument("--peer", action="append", default=[])
    flows.add_argument("--in", action="append", default=[], dest="events")
    flows.add_argument("--dump")
    args = parser.parse_args()

    if args.command == "pool":
        PoolHandler.log_path = args.log
        socketserver.ThreadingTCPServer.allow_reuse_address = True
        socketserver.ThreadingTCPServer.daemon_threads = True
        with socketserver.ThreadingTCPServer((args.address, args.port), PoolHandler) as server:
            server.serve_forever()
    elif args.command == "fake-dcgm":
        http.server.ThreadingHTTPServer(("127.0.0.1", args.port), DcgmHandler).serve_forever()
    else:
        peers = dict(p.split("=", 1) for p in args.peer)
        table = Flows(args.node, set(args.own.split(",")), peers)
        for path in args.events:
            with open(path, encoding="utf-8", errors="replace") as events:
                for line in events:
                    table.event(line)
        if args.dump:
            now = time.time()
            with open(args.dump, encoding="utf-8", errors="replace") as dump:
                for line in dump:
                    table.still_open(line, now)
        for record in sorted(table.records, key=lambda r: r["time"]):
            print(json.dumps(record))
        print(f"{len(table.records)} flows, {table.unread} without byte counts", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
