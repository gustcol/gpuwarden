#!/usr/bin/env python3
# Copyright 2026 Brainiacs B.V.
# SPDX-License-Identifier: Apache-2.0
"""gpuwarden node-check as a GCM health check.

GCM keeps its checks in a fixed list and loads none from outside. This file
imports an installed GCM, adds one command to its health_checks group and runs
the group, so the check has GCM's arguments, config file, logs and sinks:

    python3 -I gpuwarden_check.py check-gpuwarden CLUSTER {prolog,epilog,nagios,app}

Run it with the Python that GCM is installed in. It needs GCM from source at
commit c8c4588: the released gpucm 0.0.2 has no check runtime. Only a report that node-check
printed in full, and whose exit code agrees with it, can be OK, WARNING or
CRITICAL. Everything else is UNKNOWN.
"""

import json
import os
import re
import signal
import subprocess
import sys
import tempfile
from enum import Enum
from functools import partial
from typing import cast, Collection, Iterator, List, NoReturn, Optional, Tuple

TITLE = "gpuwarden node check"
MAX_MESSAGE = 480


def clean(text: str) -> str:
    """One line of printable ASCII without "|", which starts Nagios metrics.

    Anything else is escaped, so no locale can fail to print it.
    """
    text = "".join(c if c.isprintable() else " " for c in text.replace("|", "/"))
    text = text.encode("ascii", "backslashreplace").decode("ascii")
    return text if len(text) <= MAX_MESSAGE else text[: MAX_MESSAGE - 3] + "..."


def unknown(why: str) -> NoReturn:
    """For failures that happen before GCM can report them."""
    print(clean(f"UNKNOWN - {TITLE}. {why}"))
    sys.exit(3)


def no_gcm(e: Exception) -> NoReturn:
    what = f"{type(e).__name__} {getattr(e, 'name', None) or ''}".strip()
    unknown(f"GCM cannot be imported ({what}). It needs GCM from source, commit c8c4588")


try:
    import click
    import tomli
    from gcm.health_checks.check_utils.runtime import HealthCheckRuntime
    from gcm.health_checks.click import (
        common_arguments,
        DEFAULT_CONFIG_PATH,
        telemetry_argument,
        timeout_argument,
    )
    from gcm.health_checks.types import CHECK_TYPE, ExitCode, LOG_LEVEL
    from gcm.monitoring.click import heterogeneous_cluster_v1_option
    from gcm.schemas.health_check.health_check_name import HealthCheckName
except Exception as e:  # an uncaught exception exits 1, which reads as WARNING
    no_gcm(e)


class Name(Enum):
    """GCM's HealthCheckName is closed. The runtime only reads .value."""

    NODE_CHECK = TITLE


STATES = {
    "ok": ExitCode.OK,
    "warning": ExitCode.WARN,
    "critical": ExitCode.CRITICAL,
    "unknown": ExitCode.UNKNOWN,
}
# Worst last, as node-check orders them.
RANKS = {"not_applicable": 0, "skipped": 0, "ok": 0, "unknown": 1, "warning": 2, "critical": 3}
MAX_REPORT = 1 << 20
# The settings that only this check has. The rest are shared by GCM's checks.
OWN_SETTINGS = {
    "gpuwarden",
    "root",
    "slurm_conf_dir",
    "min_uid",
    "allow_uid",
    "skip",
    "conf_compute_file",
    "gpu_memory_file",
    "expect_confidential",
    "node_timeout",
}
OUR_TABLE = ("health_checks", "check-gpuwarden")


def parse_report(data: bytes, returncode: int) -> Tuple[ExitCode, str]:
    bad = (ExitCode.UNKNOWN, f"node-check did not print a report that can be trusted (exit {returncode})")
    if len(data) > MAX_REPORT:
        return bad
    try:
        report = json.loads(data)
        state = report["state"]
        checks = [(c["id"], c["state"], c.get("message", "")) for c in report["checks"]]
        ranks = [RANKS[s] for _, s, _ in checks]
        result = STATES[state]
        if not all(isinstance(i, str) and isinstance(m, str) for i, _, m in checks):
            return bad
    except (ValueError, KeyError, TypeError, RecursionError):
        return bad
    # The state must be the worst of the checks and match the exit code.
    if not checks or RANKS[state] != max(ranks) or returncode != result.value:
        return bad
    states = [s for _, s, _ in checks]
    if all(s in ("not_applicable", "skipped") for s in states):
        return ExitCode.UNKNOWN, "no check of node-check ran on this node"
    findings = sorted(
        ((RANKS[s], f"{i}: {m}") for i, s, m in checks if RANKS[s] > 0),
        key=lambda f: -f[0],
    )
    if findings:
        return result, clean("; ".join(text for _, text in findings))
    counts = [f"{states.count('ok')} ok", f"{states.count('not_applicable')} not applicable"]
    if "skipped" in states:
        counts.append(f"{states.count('skipped')} skipped")
    return result, ", ".join(counts)


def node_check(argv: List[str], timeout: int) -> Tuple[ExitCode, str]:
    """Runs node-check. A process stuck in the kernel is left behind."""
    with tempfile.TemporaryFile() as out:
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError as e:
            return ExitCode.UNKNOWN, clean(f"cannot run {argv[0]}: {e.strerror}")
        try:
            returncode = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
            return ExitCode.UNKNOWN, f"node-check did not finish in {timeout}s"
        out.seek(0)
        return parse_report(out.read(MAX_REPORT + 1), returncode)


def config_path(args: List[str]) -> Optional[str]:
    """The last --config on the command line, as click reads it."""
    path = None
    for i, arg in enumerate(args):
        flag, equals, value = arg.partition("=")
        if flag == "--config":
            path = value if equals else "".join(args[i + 1 : i + 2])
    return path


def table_names(value: object, path: Tuple[str, ...] = ()) -> Iterator[Tuple[str, ...]]:
    """The full name of every table in a TOML document."""
    if isinstance(value, list):
        for item in value:
            yield from table_names(item, path)
    elif isinstance(value, dict):
        if path:
            yield path
        for key, item in value.items():
            yield from table_names(item, (*path, key))


def misplaced_settings(path: str) -> List[str]:
    """What the config file sets for this check outside its table."""
    if not os.path.isfile(path):
        return []
    with open(path, "rb") as f:
        conf = tomli.load(f)
    shared = conf.get("health_checks")
    wrong = [k for k in OWN_SETTINGS & set(conf)]
    if isinstance(shared, dict):
        wrong += [f"health_checks.{k}" for k in OWN_SETTINGS & set(shared)]
    wrong += [
        "table " + ".".join(name)
        for name in set(table_names(conf))
        if name != OUR_TABLE and re.search("gpu-?warden", name[-1], re.IGNORECASE)
    ]
    return wrong


def reject_ignored_settings() -> None:
    """GCM's config file drops what it does not know without a word."""
    ctx = click.get_current_context()
    table = ctx.default_map or {}
    params = {p.name: p for p in ctx.command.params}
    wrong = sorted(set(table) - set(params))
    wrong += sorted(misplaced_settings(config_path(sys.argv[1:]) or DEFAULT_CONFIG_PATH))
    if wrong:
        raise click.UsageError(f"the config file sets what would be ignored: {', '.join(wrong)}")
    # click would read 500.9 as 500, true as 1 and false as a folder name.
    wrong = sorted(
        key
        for key in OWN_SETTINGS & set(table)
        if not getattr(params[key], "is_flag", False) and isinstance(table[key], (bool, float))
    )
    if wrong:
        raise click.UsageError(f"the config file has a value of the wrong type: {', '.join(wrong)}")


def reject_missing_config(args: List[str]) -> None:
    """GCM reads a --config file that is not there as an empty one."""
    path = config_path(args)
    if path is not None and path != os.devnull and not os.path.isfile(path):
        unknown(f"no config file at {path}")


@click.command()
@common_arguments
@timeout_argument
@telemetry_argument
@heterogeneous_cluster_v1_option
@click.option(
    "--gpuwarden",
    default="/usr/local/bin/gpuwarden",
    show_default=True,
    help="The gpuwarden program, as an absolute path.",
)
@click.option("--root", help="node-check --root: where the node's / is mounted.")
@click.option("--slurm-conf-dir", help="node-check --slurm-conf-dir.")
@click.option("--min-uid", type=click.IntRange(min=1), help="node-check --min-uid.")
@click.option("--allow-uid", help="node-check --allow-uid.")
@click.option("--skip", help="node-check --skip.")
@click.option("--conf-compute-file", help="node-check --conf-compute-file.")
@click.option("--gpu-memory-file", help="node-check --gpu-memory-file.")
@click.option("--expect-confidential", is_flag=True, help="node-check --expect-confidential.")
@click.option("--node-timeout", help="node-check --timeout: 2s unless set, at most 30s.")
def check_gpuwarden(
    cluster: str,
    type: CHECK_TYPE,
    log_level: LOG_LEVEL,
    log_folder: str,
    timeout: int,
    sink: str,
    sink_opts: Collection[str],
    verbose_out: bool,
    heterogeneous_cluster_v1: bool,
    gpuwarden: str,
    root: Optional[str],
    slurm_conf_dir: Optional[str],
    min_uid: Optional[int],
    allow_uid: Optional[str],
    skip: Optional[str],
    conf_compute_file: Optional[str],
    gpu_memory_file: Optional[str],
    expect_confidential: bool,
    node_timeout: Optional[str],
) -> None:
    """Check the tenant isolation settings of this node with gpuwarden node-check."""
    reject_ignored_settings()
    if not os.path.isabs(gpuwarden):
        raise click.UsageError("--gpuwarden must be an absolute path")
    if timeout <= 0:
        raise click.UsageError("--timeout must be above 0")
    argv = [gpuwarden, "node-check", "--format=json"]
    for flag, value in (
        ("--root", root),
        ("--slurm-conf-dir", slurm_conf_dir),
        ("--min-uid", min_uid),
        ("--allow-uid", allow_uid),
        ("--skip", skip),
        ("--conf-compute-file", conf_compute_file),
        ("--gpu-memory-file", gpu_memory_file),
        ("--timeout", node_timeout),
    ):
        if value is not None:
            argv.append(f"{flag}={value}")
    if expect_confidential:
        argv.append("--expect-confidential")
    # Slurm sets this for the Epilog of the job that is ending.
    job = os.environ.get("SLURM_JOB_ID", "")
    if type == "epilog" and job.isascii() and job.isdigit():
        argv.append(f"--ending-job={job}")

    runtime = HealthCheckRuntime(
        cluster=cluster,
        check_type=type,
        log_level=log_level,
        log_folder=log_folder,
        sink=sink,
        sink_opts=sink_opts,
        verbose_out=verbose_out,
        heterogeneous_cluster_v1=heterogeneous_cluster_v1,
        health_check_name=cast(HealthCheckName, Name.NODE_CHECK),
        # GCM's kill switches are generated inside GCM. There is none here.
        killswitch_getter=lambda: False,
    )
    finished = False
    try:
        with runtime as rt:
            try:
                result, message = node_check(argv, timeout)
            except Exception as e:
                result, message = ExitCode.UNKNOWN, f"the check failed: {e.__class__.__name__}"
            finished = True
            rt.finish(result, message)
    except Exception as e:
        # GCM builds the sink after the check. A sink that cannot be built
        # raises here and would turn any result into exit 1.
        if not finished:
            raise
        click.echo(f"telemetry failed: {e.__class__.__name__}", err=True)
        sys.exit(runtime.exit_code.value)


def main() -> None:
    # Imported here, so that a GCM that loads this file as a plugin can import
    # it while it builds its group.
    try:
        from gcm.health_checks.cli.health_checks import health_checks
    except Exception as e:
        no_gcm(e)
    health_checks.add_command(check_gpuwarden)
    # GCM's --detach returns 0 before the check has run. Stay in the foreground.
    setattr(health_checks, "invoke", partial(click.Group.invoke, health_checks))
    if len(sys.argv) < 2:
        unknown("no command given, use check-gpuwarden")
    reject_missing_config(sys.argv[1:])
    try:
        # Not standalone: click would exit 2 for a usage error, which is CRITICAL.
        code = health_checks.main(standalone_mode=False)
    except click.ClickException as e:
        unknown(clean(e.format_message()))
    except Exception as e:
        unknown(f"the check failed: {e.__class__.__name__}")
    sys.exit(code if isinstance(code, int) else 0)


if __name__ == "__main__":
    main()
