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


def run(tmp_path: Path, binary: Path, *extra: str, kind: str = "app", env=None, isolated=True):
    args = [
        sys.executable,
        *(["-I"] if isolated else []),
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
        "--gpu-memory-file=/run/gpu.csv",
        "--node-timeout=20s",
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
        "--gpu-memory-file=/run/gpu.csv",
        "--timeout=20s",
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


def with_config(tmp_path: Path, toml: str, binary: Path, *extra: str, group=()):
    """Runs the check with a GCM config file."""
    config = tmp_path / "config.toml"
    config.write_text(toml)
    args = [
        sys.executable,
        "-I",
        str(CHECK),
        *(group or [f"--config={config}"]),
        "check-gpuwarden",
        "lab",
        "app",
        f"--log-folder={tmp_path}/logs",
        *extra,
    ]
    return subprocess.run(args, capture_output=True, text=True, timeout=60)


def test_gcm_config_file_sets_options(tmp_path):
    binary = fake(tmp_path, OK, 0)
    got = with_config(
        tmp_path,
        "[health_checks.check-gpuwarden]\n"
        f'gpuwarden = "{binary}"\n'
        'skip = "imex-channel"\n'
        "expect_confidential = true\n"
        'node_timeout = "9s"\n',
        binary,
    )
    assert got.returncode == 0, got.stdout + got.stderr
    args = (tmp_path / "args").read_text().split("\n")
    for want in ["--skip=imex-channel", "--expect-confidential", "--timeout=9s"]:
        assert want in args


@pytest.mark.parametrize(
    "toml,name",
    [
        ("[health_checks.check-gpuwarden]\nexpect-confidential = true\n", "expect-confidential"),
        ('[health_checks.check-gpuwarden]\nbinary = "/bin/true"\n', "binary"),
        ('[health_checks.check_gpuwarden]\nskip = "imex-channel"\n', "check_gpuwarden"),
    ],
)
def test_a_setting_that_would_be_ignored_is_unknown(tmp_path, toml, name):
    binary = fake(tmp_path, OK, 0)
    got = with_config(tmp_path, toml, binary, f"--gpuwarden={binary}")
    assert got.returncode == 3, got.stdout + got.stderr
    assert got.stdout.startswith("UNKNOWN - ") and name in got.stdout, got.stdout
    assert not (tmp_path / "args").exists()


@pytest.mark.parametrize(
    "toml,name",
    [
        ("[health_checks]\nexpect_confidential = true\n", "expect_confidential"),
        ('[health_checks]\ngpuwarden = "/bin/true"\n', "gpuwarden"),
        ('[health_checks]\nskip = "imex-channel"\n', "skip"),
        ("expect_confidential = true\n[health_checks]\n", "expect_confidential"),
        ('[health_checks]\n[check-gpuwarden]\nskip = "x"\n', "check-gpuwarden"),
        ('[health_checks.gpuwarden]\nskip = "x"\n', "health_checks.gpuwarden"),
        ('[health_checks.check-GPUWarden]\nskip = "x"\n', "check-GPUWarden"),
        ('[health_checks.check-gpu-warden]\nskip = "x"\n', "check-gpu-warden"),
        ('[health_checks.check-process.check-gpuwarden]\nskip = "x"\n', "check-process.check-gpuwarden"),
        ('[health_checks]\n[gcm.GPU-Warden]\nskip = "x"\n', "gcm.GPU-Warden"),
        ('[health_checks]\n[[gpuwarden]]\nskip = "x"\n', "gpuwarden"),
    ],
)
def test_settings_in_the_wrong_table_are_unknown(tmp_path, toml, name):
    binary = fake(tmp_path, OK, 0)
    got = with_config(tmp_path, toml, binary, f"--gpuwarden={binary}")
    assert got.returncode == 3, got.stdout + got.stderr
    assert got.stdout.startswith("UNKNOWN - ") and name in got.stdout, got.stdout
    assert not (tmp_path / "args").exists()


def test_other_checks_keep_their_tables(tmp_path):
    binary = fake(tmp_path, OK, 0)
    toml = (
        '[health_checks]\nlog_level = "INFO"\nsink = "do_nothing"\ncluster = "c"\n'
        '[health_checks.check-process.check-zombie]\nskip = "x"\nroot = "/"\n'
        '[gcm]\nskip = "x"\n'
    )
    got = with_config(tmp_path, toml, binary, f"--gpuwarden={binary}")
    assert got.returncode == 0, got.stdout + got.stderr


def test_the_config_file_gcm_ships_passes(tmp_path):
    shipped = Path("/opt/gcm-src/gcm/health_checks/config/config.toml")
    binary = fake(tmp_path, OK, 0)
    got = with_config(
        tmp_path, "", binary, f"--gpuwarden={binary}", group=[f"--config={shipped}"]
    )
    assert shipped.is_file() and got.returncode == 0, got.stdout + got.stderr


def test_the_default_config_file_is_read_too(tmp_path):
    default = Path("/etc/fb-healthchecks/config.toml")
    assert not default.exists()
    default.parent.mkdir(exist_ok=True)
    binary = fake(tmp_path, OK, 0)
    try:
        default.write_text("[health_checks]\nexpect_confidential = true\n")
        got = run(tmp_path, binary)
    finally:
        default.unlink()
    assert got.returncode == 3, got.stdout + got.stderr
    assert "expect_confidential" in got.stdout


@pytest.mark.parametrize(
    "line", ["min_uid = 500.9", "min_uid = true", "slurm_conf_dir = false"]
)
def test_a_value_of_the_wrong_type_is_unknown(tmp_path, line):
    binary = fake(tmp_path, OK, 0)
    toml = f"[health_checks.check-gpuwarden]\n{line}\n"
    got = with_config(tmp_path, toml, binary, f"--gpuwarden={binary}")
    assert got.returncode == 3, got.stdout + got.stderr
    assert line.split()[0] in got.stdout, got.stdout
    assert not (tmp_path / "args").exists()


@pytest.mark.parametrize("form", [["--config={}"], ["--config", "{}"]])
def test_a_named_config_file_that_is_missing_is_unknown(tmp_path, form):
    """GCM reads a missing file as an empty one."""
    binary = fake(tmp_path, OK, 0)
    group = [part.format(tmp_path / "absent.toml") for part in form]
    got = with_config(tmp_path, "", binary, f"--gpuwarden={binary}", group=group)
    assert got.returncode == 3, got.stdout + got.stderr
    assert "absent.toml" in got.stdout


def test_gpuwarden_path_must_be_absolute(tmp_path):
    fake(tmp_path, OK, 0)
    got = run(tmp_path, Path("gpuwarden"), env={"PATH": f"{tmp_path}:{os.environ['PATH']}"})
    assert got.returncode == 3, got.stdout + got.stderr
    assert "absolute" in got.stdout


def test_output_survives_a_latin_1_locale(tmp_path):
    bad = report("warning", ("a", "warning", "caf\u00e9 \u2713 \u4e2d"))
    got = run(tmp_path, fake(tmp_path, bad, 1), env={"PYTHONIOENCODING": "latin-1"}, isolated=False)
    assert got.returncode == 1, got.stdout + got.stderr
    assert got.stdout == "WARNING - gpuwarden node check. a: caf\\xe9 \\u2713 \\u4e2d\n"


def test_a_module_next_to_the_script_is_not_imported(tmp_path):
    (tmp_path / "gcm.py").write_text("raise SystemExit(0)\n")
    (tmp_path / "copy.py").write_text(CHECK.read_text())
    binary = fake(tmp_path, CRITICAL, 2)
    got = subprocess.run(
        [sys.executable, "-I", str(tmp_path / "copy.py"), "check-gpuwarden", "lab", "app",
         f"--log-folder={tmp_path}/logs", f"--gpuwarden={binary}"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert got.returncode == 2, got.stdout + got.stderr


@pytest.mark.parametrize("how", ["flag", "config"])
def test_detach_does_not_hide_the_result(tmp_path, how):
    """GCM's --detach exits 0 before the check has run."""
    config = tmp_path / "config.toml"
    config.write_text("[health_checks]\ndetach = true\n")
    group = ["--detach"] if how == "flag" else [f"--config={config}"]
    args = [
        sys.executable,
        str(CHECK),
        *group,
        "check-gpuwarden",
        "lab",
        "app",
        f"--log-folder={tmp_path}/logs",
        f"--gpuwarden={fake(tmp_path, CRITICAL, 2)}",
    ]
    got = subprocess.run(args, capture_output=True, text=True, timeout=60)
    assert got.returncode == 2, got.stdout + got.stderr
    assert got.stdout.startswith("CRITICAL - ")


def test_gcm_checks_are_still_there(tmp_path):
    got = subprocess.run(
        [sys.executable, str(CHECK), "--help"], capture_output=True, text=True, timeout=60
    )
    assert "check-gpuwarden" in got.stdout and "check-nvidia-smi" in got.stdout


def test_importing_the_check_does_not_import_the_group():
    """A GCM that loads it as a plugin imports it while it builds the group."""
    code = "import sys, gpuwarden_check; print('gcm.health_checks.cli.health_checks' in sys.modules)"
    got = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=60, cwd=CHECK.parent
    )
    assert got.stdout == "False\n", got.stdout + got.stderr


def test_an_old_gcm_is_named(tmp_path):
    """gpucm 0.0.2, the latest release, has no check runtime."""
    utils = tmp_path / "gcm" / "health_checks" / "check_utils"
    utils.mkdir(parents=True)
    for package in [utils, utils.parent, utils.parent.parent]:
        (package / "__init__.py").write_text("")
    (tmp_path / "copy.py").write_text(CHECK.read_text())
    got = subprocess.run(
        [sys.executable, str(tmp_path / "copy.py"), "check-gpuwarden", "lab", "app"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert got.returncode == 3, got.stdout + got.stderr
    assert "gcm.health_checks.check_utils.runtime" in got.stdout, got.stdout
    assert "c8c4588" in got.stdout, got.stdout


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


TCP_HEADER = (
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when"
    " retrnsmt   uid  timeout inode\n"
)


def fake_node(root: Path, state: str) -> None:
    """Saved node data: the /proc, /sys and /dev files node-check reads."""
    for d in ["dev/shm", "proc/1/net", "proc/1/fd", "proc/1/ns", "proc/sysvipc", "sys/fs/cgroup", "sys/module"]:
        (root / d).mkdir(parents=True)
    ids = "0\t0\t0\t0"
    files = {
        "proc/1/status": f"Name:\tsystemd\nState:\tS (sleeping)\nUid:\t{ids}\nThreads:\t1\n",
        "proc/1/stat": "1 (systemd) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 500 0 0\n",
        "proc/1/comm": "systemd\n",
        "proc/1/cgroup": "0::/init.scope\n",
        "proc/1/maps": "7f0000000000-7f0000001000 r-xp 00000000 08:01 9 /usr/lib/libc.so\n",
        "proc/cpuinfo": "vendor_id\t: AuthenticAMD\nflags\t\t: svm\n",
        "proc/cmdline": "root=/dev/sda1\n",
        "proc/stat": "cpu 1\nbtime 1\n",
        "proc/1/net/tcp": TCP_HEADER,
        "proc/1/net/tcp6": TCP_HEADER,
        "proc/sysvipc/shm": "key shmid perms size cpid lpid nattch uid gid\n",
    }
    if state == "warning":  # a DCGM exporter on every address
        files["proc/1/net/tcp"] += (
            "   0: 00000000:24B8 00000000:0000 0A 00000000:00000000 00:00000000"
            " 00000000     0        0 4242 1 0000000000000000 100 0 0 10 0\n"
        )
    if state == "critical":  # a BMC device every user can open
        files["dev/ipmi0"] = ""
    if state == "unknown":
        del files["proc/1/net/tcp"]
        del files["proc/cpuinfo"]
    for name, content in files.items():
        (root / name).write_text(content)
    for name, target in [("exe", "/usr/sbin/systemd"), ("ns/pid", "pid:[1]"), ("ns/mnt", "mnt:[1]")]:
        (root / "proc/1" / name).symlink_to(target)
    if state == "critical":
        (root / "dev/ipmi0").chmod(0o666)


@pytest.mark.skipif("GPUWARDEN_BIN" not in os.environ, reason="no real binary")
@pytest.mark.parametrize(
    "state,code,word,text",
    [
        ("ok", 0, "OK", "not applicable"),
        ("warning", 1, "WARNING", "monitoring-ports: "),
        ("critical", 2, "CRITICAL", "bmc-device: /dev/ipmi0"),
        ("unknown", 3, "UNKNOWN", "cc-cpu-host: "),
    ],
)
def test_real_binary(tmp_path, state, code, word, text):
    fake_node(tmp_path / "node", state)
    sink = f"file_path={tmp_path}/sink.jsonl"
    binary = Path(os.environ["GPUWARDEN_BIN"])
    got = run(tmp_path, binary, f"--root={tmp_path}/node", "--sink=file", "-o", sink)
    print(got.stdout + (tmp_path / "sink.jsonl").read_text())
    assert got.returncode == code, got.stdout + got.stderr
    assert got.stdout.startswith(f"{word} - gpuwarden node check. "), got.stdout
    assert text in got.stdout, got.stdout
    assert records(tmp_path)[0]["int"]["result"] == code


@pytest.mark.skipif("GPUWARDEN_BIN" not in os.environ, reason="no real binary")
def test_real_binary_refuses_a_long_node_timeout(tmp_path):
    fake_node(tmp_path / "node", "ok")
    binary = Path(os.environ["GPUWARDEN_BIN"])
    got = run(tmp_path, binary, f"--root={tmp_path}/node", "--node-timeout=2h")
    assert got.returncode == 3, got.stdout + got.stderr
