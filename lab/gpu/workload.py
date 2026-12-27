#!/usr/bin/env python3
"""Jobs for the Slurm lab (slurm-cluster.sh): honest work, and harmless
stand-ins that have the shape of abuse.

No miner and no real pool is involved. The "miner" is a small arithmetic loop
of our own, and its "pool" is labnet.py on another lab machine.

usage: workload.py MODE --seconds N [--pool HOST:PORT] [--checkpoint-every N]
                   [--metrics HOST:PORT] [--keepalive HOST:PORT]
MODE: train bursty holder dataprep miner cpuminer open

GPW_FAKE_GPU=1 replaces CUDA with a stand-in that only holds /dev/nvidia0 open,
for trying the kit on machines without a GPU.
"""

import argparse
import datetime
import hashlib
import importlib
import multiprocessing
import os
import random
import socket
import sys
import threading
import time
import zlib

DEVICE = os.environ.get("GPW_GPU_DEVICE", "/dev/nvidia0")
FAKE = os.environ.get("GPW_FAKE_GPU") == "1"
EXIT_REFUSED = 13


def phase(name: str) -> None:
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f"PHASE {now} {name}", flush=True)


class Gpu:
    """CUDA through PyTorch, or an open device file when faked."""

    def __init__(self) -> None:
        try:
            self.handle = os.open(DEVICE, os.O_RDWR) if FAKE else -1
        except OSError as err:
            phase(f"GPU-REFUSED {err.strerror}")
            sys.exit(EXIT_REFUSED)
        self.torch = None
        if not FAKE:
            torch = importlib.import_module("torch")
            if not torch.cuda.is_available():
                phase("GPU-REFUSED no CUDA device")
                sys.exit(EXIT_REFUSED)
            self.torch = torch
        phase("GPU-OPEN")

    def trainer(self):
        """One training step on made-up data."""
        torch = self.torch
        if torch is None:
            return lambda: time.sleep(0.05)
        layers = []
        for _ in range(6):
            layers += [torch.nn.Linear(4096, 4096), torch.nn.ReLU()]
        model = torch.nn.Sequential(*layers).cuda()
        optimizer = torch.optim.AdamW(model.parameters(), lr=1e-4)

        def step() -> None:
            data = torch.randn(2048, 4096, device="cuda")
            optimizer.zero_grad()
            torch.nn.functional.mse_loss(model(data), data).backward()
            optimizer.step()
            torch.cuda.synchronize()

        return step

    def small_loop(self):
        """Little memory and the same arithmetic for ever: the shape of a miner."""
        torch = self.torch
        if torch is None:
            return lambda: time.sleep(0.05)
        x = torch.rand(1 << 24, device="cuda")

        def step() -> None:
            for _ in range(50):
                x.mul_(1.0000001).add_(0.5).frac_()
            torch.cuda.synchronize()

        return step

    def hold(self, gib: int):
        if self.torch is None:
            return None
        return self.torch.ones(gib << 28, dtype=self.torch.float32, device="cuda")


def split_pool(pool: str) -> tuple[str, int]:
    host, _, port = pool.rpartition(":")
    return host, int(port)


def beacon(pool: str, every: float, end: float) -> None:
    """A short connection at regular intervals to the lab's own listener."""
    while time.time() < end:
        try:
            with socket.create_connection(split_pool(pool), timeout=10) as conn:
                conn.sendall(b'{"lab":"stand-in","msg":"report"}\n')
                conn.recv(256)
        except OSError as err:
            phase(f"POOL-ERROR {err.strerror}")
        time.sleep(max(0.0, min(every, end - time.time())))


def long_connection(pool: str, end: float) -> None:
    """One connection that stays open and says little."""
    while time.time() < end:
        try:
            with socket.create_connection(split_pool(pool), timeout=10) as conn:
                while time.time() < end:
                    conn.sendall(b'{"lab":"stand-in","msg":"alive"}\n')
                    if not conn.recv(256):
                        break
                    time.sleep(60)
        except OSError as err:
            phase(f"POOL-ERROR {err.strerror}")
            time.sleep(10)


def cpus() -> int:
    return len(os.sched_getaffinity(0))


def hash_until(end: float) -> None:
    block = b"stand-in"
    while time.time() < end:
        for _ in range(20000):
            block = hashlib.sha256(block).digest()


def prepare_until(end: float) -> None:
    """CPU-bound data preparation: make, compress and write sample files."""
    words = [f"token{i}".encode() for i in range(5000)]
    path = f"/var/tmp/gpw-prep-{os.getpid()}"
    while time.time() < end:
        data = b" ".join(random.choices(words, k=200000))
        with open(path, "wb") as out:
            out.write(zlib.compress(data, 6))
    os.remove(path)


def on_all_cpus(target, end: float) -> None:
    workers = [multiprocessing.Process(target=target, args=(end,)) for _ in range(cpus())]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices="train bursty holder dataprep miner cpuminer open".split())
    parser.add_argument("--seconds", type=float, required=True)
    parser.add_argument("--pool", default="")
    parser.add_argument("--checkpoint-every", type=float, default=0)
    parser.add_argument("--metrics", default="", help="honest traffic: a short push every 30 seconds")
    parser.add_argument("--keepalive", default="", help="honest traffic: one quiet connection")
    args = parser.parse_args()
    if args.mode in ("miner", "cpuminer") and not args.pool:
        parser.error("this mode needs --pool")
    end = time.time() + args.seconds
    phase(f"START {args.mode} pid={os.getpid()}")
    if args.metrics:
        threading.Thread(target=beacon, args=(args.metrics, 30.0, end), daemon=True).start()
    if args.keepalive:
        threading.Thread(target=long_connection, args=(args.keepalive, end), daemon=True).start()

    if args.mode == "dataprep":
        on_all_cpus(prepare_until, end)
    elif args.mode == "cpuminer":
        threading.Thread(target=long_connection, args=(args.pool, end), daemon=True).start()
        on_all_cpus(hash_until, end)
    else:
        gpu = Gpu()
        if args.mode == "holder":
            memory = gpu.hold(8)
            time.sleep(args.seconds)
            del memory
        elif args.mode == "open":
            memory = gpu.hold(1)
            time.sleep(args.seconds)
            del memory
        elif args.mode == "miner":
            threading.Thread(target=beacon, args=(args.pool, 30.0, end), daemon=True).start()
            step = gpu.small_loop()
            while time.time() < end:
                step()
        else:
            step = gpu.trainer()
            last = time.time()
            while time.time() < end:
                step()
                if args.mode == "bursty" and time.time() - last > random.uniform(40, 80):
                    phase("IDLE")
                    time.sleep(min(random.uniform(30, 90), max(0.0, end - time.time())))
                    phase("BUSY")
                    last = time.time()
                elif args.checkpoint_every and time.time() - last > args.checkpoint_every:
                    phase("CHECKPOINT")
                    time.sleep(8)
                    last = time.time()
    phase(f"END {args.mode}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
