# Copyright 2026 Brainiacs B.V.
# SPDX-License-Identifier: Apache-2.0
"""Tests of the GCM health check. They need GCM installed: tools/gcm-test.sh."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

CHECK = Path(__file__).with_name("gpuwarden_check.py")


def report(state: str, *checks: tuple) -> str:
    return json.dumps(
        {
            "version": "test",
            "state": state,
            "checks": [{"id": i, "state": s, "message": m} for i, s, m in checks],
        }
    )


OK = report("ok", ("bmc-device", "ok", "closed"), ("gpu-fencing", "not_applicable", ""))
WARNING = report("warning", ("monitoring-ports", "warning", "port 9400 is open"))
CRITICAL = report(
    "critical",
    ("monitoring-ports", "warning", "port 9400 is open"),
    ("bmc-device", "critical", "/dev/ipmi0 is open to every user"),
)
UNKNOWN = report("unknown", ("leftover-gpu", "unknown", "cannot read /proc"))


def fake(tmp_path: Path, stdout: str, code: int, before: str = "") -> Path:
    """A stand-in for the gpuwarden binary that records its arguments."""
    (tmp_path / "out.json").write_text(stdout)
    path = tmp_path / "gpuwarden"
    path.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$@" > "{tmp_path}/args"\n'
        f"{before}\n"
        f'cat "{tmp_path}/out.json"\n'
        f"exit {code}\n"
    )
    path.chmod(0o755)
    return path


def run(tmp_path: Path, binary: Path, *extra: str, kind: str = "app", env=None):
    args = [
        sys.executable,
        str(CHECK),
        "check-gpuwarden",
        "lab",
        kind,
        f"--log-folder={tmp_path}/logs",
        f"--gpuwarden={binary}",
        *extra,
    ]
    environ = {k: v for k, v in os.environ.items() if k != "SLURM_JOB_ID"}
    environ.update(env or {})
    return subprocess.run(args, capture_output=True, text=True, timeout=60, env=environ)


@pytest.mark.parametrize(
    "stdout,code,word",
    [(OK, 0, "OK"), (WARNING, 1, "WARNING"), (CRITICAL, 2, "CRITICAL"), (UNKNOWN, 3, "UNKNOWN")],
)
def test_states(tmp_path, stdout, code, word):
    got = run(tmp_path, fake(tmp_path, stdout, code))
    assert got.returncode == code, got.stdout + got.stderr
    assert got.stdout.startswith(f"{word} - gpuwarden node check. "), got.stdout


def test_a_check_may_have_no_message(tmp_path):
    """node-check leaves an empty message out."""
    bare = '{"state": "ok", "checks": [{"id": "bmc-device", "state": "ok"}]}'
    got = run(tmp_path, fake(tmp_path, bare, 0))
    assert got.returncode == 0, got.stdout + got.stderr


def test_message_names_the_worst_check_first(tmp_path):
    got = run(tmp_path, fake(tmp_path, CRITICAL, 2))
    assert got.stdout.index("bmc-device") < got.stdout.index("monitoring-ports")


def test_nagios_type_prints_only_the_name(tmp_path):
    got = run(tmp_path, fake(tmp_path, CRITICAL, 2), kind="nagios")
    assert (got.returncode, got.stdout) == (2, "CRITICAL - gpuwarden node check\n")


@pytest.mark.parametrize(
    "stdout,code",
    [
        ("", 0),
        ("OK", 0),
        ("[]", 0),
        ('{"state": "ok"}', 0),
        ('{"state": "ok", "checks": []}', 0),
        ('{"state": "ok", "checks": ["x"]}', 0),
        ('{"state": "fine", "checks": []}', 0),
        ("[" * 100000, 0),
        (report("ok", ("a", "broken", "")), 0),
        (report("ok", ("a", "ok", ""), ("b", "critical", "open")), 0),
        (report("ok", ("a", "ok", ""), ("b", "unknown", "")), 0),
        (report("ok", ("a", "not_applicable", ""), ("b", "skipped", "")), 0),
        (OK, 2),
        (CRITICAL, 0),
        (OK, 1),
    ],
)
def test_what_cannot_be_trusted_is_unknown(tmp_path, stdout, code):
    got = run(tmp_path, fake(tmp_path, stdout, code))
    assert got.returncode == 3, got.stdout + got.stderr
    assert got.stdout.startswith("UNKNOWN - "), got.stdout


def test_missing_binary_is_unknown(tmp_path):
    got = run(tmp_path, tmp_path / "absent")
    assert got.returncode == 3, got.stdout + got.stderr
    assert got.stdout.startswith("UNKNOWN - ")


def test_killed_binary_is_unknown(tmp_path):
    got = run(tmp_path, fake(tmp_path, OK, 0, before="kill -KILL $$"))
    assert got.returncode == 3, got.stdout + got.stderr


def test_timeout_is_unknown(tmp_path):
    got = run(tmp_path, fake(tmp_path, OK, 0, before="sleep 30"), "--timeout=1")
    assert got.returncode == 3, got.stdout + got.stderr
    assert "did not finish" in got.stdout


def test_oversized_output_is_unknown(tmp_path):
    big = report("ok", ("a", "ok", "x" * (2 << 20)))
    got = run(tmp_path, fake(tmp_path, big, 0))
    assert got.returncode == 3, got.stdout + got.stderr


@pytest.mark.parametrize("option", ["--no-such-option", "--timeout=soon", "--timeout=0", "--min-uid=root"])
def test_usage_error_is_unknown_not_critical(tmp_path, option):
    got = run(tmp_path, fake(tmp_path, OK, 0), option)
    assert got.returncode == 3, got.stdout + got.stderr
    assert got.stdout.startswith("UNKNOWN - ")


def test_unwritable_log_folder_is_unknown_not_warning(tmp_path):
    (tmp_path / "logs").write_text("a file, not a folder")
    got = run(tmp_path, fake(tmp_path, OK, 0))
    assert got.returncode == 3, got.stdout + got.stderr


def test_options_reach_node_check(tmp_path):
    run(
        tmp_path,
        fake(tmp_path, OK, 0),
        "--root=/host",
        "--skip=imex-channel,driver-params",
        "--allow-uid=1001",
        "--min-uid=500",
        "--slurm-conf-dir=etc/slurm",
        "--expect-confidential",
        "--conf-compute-file=/run/cc.txt",
    )
    assert (tmp_path / "args").read_text().split("\n")[:-1] == [
        "node-check",
        "--format=json",
        "--root=/host",
        "--slurm-conf-dir=etc/slurm",
        "--min-uid=500",
        "--allow-uid=1001",
        "--skip=imex-channel,driver-params",
        "--conf-compute-file=/run/cc.txt",
        "--expect-confidential",
    ]


@pytest.mark.parametrize(
    "kind,job,want",
    [("epilog", "4242", ["--ending-job=4242"]), ("prolog", "4242", []), ("epilog", "4; id", [])],
)
def test_epilog_names_the_ending_job(tmp_path, kind, job, want):
    run(tmp_path, fake(tmp_path, OK, 0), kind=kind, env={"SLURM_JOB_ID": job})
    args = (tmp_path / "args").read_text().split("\n")
    assert [a for a in args if a.startswith("--ending-job")] == want


def records(tmp_path: Path) -> list:
    return [json.loads(line) for line in (tmp_path / "sink.jsonl").read_text().splitlines()]


def test_result_goes_to_the_gcm_sink(tmp_path):
    got = run(
        tmp_path,
        fake(tmp_path, CRITICAL, 2),
        "--sink=file",
        "-o",
        f"file_path={tmp_path}/sink.jsonl",
    )
    assert got.returncode == 2
    (record,) = records(tmp_path)
    assert record["int"]["result"] == 2
    assert record["normal"]["health_check"] == "gpuwarden node check"
    assert record["normal"]["type"] == "app"
    assert record["normal"]["cluster"] == "lab"
    assert "bmc-device" in record["normal"]["_msg"]


@pytest.mark.parametrize("stdout,code", [(CRITICAL, 2), (OK, 0)])
def test_broken_sink_keeps_the_result(tmp_path, stdout, code):
    got = run(tmp_path, fake(tmp_path, stdout, code), "--sink=file", "-o", "no_such=1")
    assert got.returncode == code, got.stdout + got.stderr


def test_messages_cannot_forge_output(tmp_path):
    bad = report("warning", ("a", "warning", "x\nOK - fine\x1b[2J | p=1"))
    got = run(tmp_path, fake(tmp_path, bad, 1))
    assert got.returncode == 1
    assert got.stdout.count("\n") == 1
    assert "\x1b" not in got.stdout and "|" not in got.stdout
    assert len(got.stdout) < 600


def test_gcm_config_file_sets_options(tmp_path):
    binary = fake(tmp_path, OK, 0)
    config = tmp_path / "config.toml"
    config.write_text('[health_checks.check-gpuwarden]\nskip = "imex-channel"\n')
    args = [
        sys.executable,
        str(CHECK),
        f"--config={config}",
        "check-gpuwarden",
        "lab",
        "app",
        f"--log-folder={tmp_path}/logs",
        f"--gpuwarden={binary}",
    ]
    got = subprocess.run(args, capture_output=True, text=True, timeout=60)
    assert got.returncode == 0, got.stdout + got.stderr
    assert "--skip=imex-channel" in (tmp_path / "args").read_text()


def test_gcm_checks_are_still_there(tmp_path):
    got = subprocess.run(
        [sys.executable, str(CHECK), "--help"], capture_output=True, text=True, timeout=60
    )
    assert "check-gpuwarden" in got.stdout and "check-nvidia-smi" in got.stdout


def test_without_gcm_is_unknown(tmp_path):
    (tmp_path / "gcm.py").write_text("raise ImportError('no gcm here')\n")
    (tmp_path / "copy.py").write_text(CHECK.read_text())
    got = subprocess.run(
        [sys.executable, str(tmp_path / "copy.py"), "check-gpuwarden", "lab", "app"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert got.returncode == 3, got.stdout + got.stderr
    assert got.stdout.startswith("UNKNOWN - ")


@pytest.mark.skipif("GPUWARDEN_BIN" not in os.environ, reason="no real binary")
def test_real_binary(tmp_path):
    root = tmp_path / "node"
    (root / "proc").mkdir(parents=True)
    (root / "dev").mkdir()
    got = run(tmp_path, Path(os.environ["GPUWARDEN_BIN"]), f"--root={root}")
    assert got.returncode in (0, 1, 2, 3)
    assert "gpuwarden node check. " in got.stdout
    assert "did not print" not in got.stdout
