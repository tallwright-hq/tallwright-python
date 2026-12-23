# SPDX-License-Identifier: Apache-2.0
"""``tallwright-run``: run a program with recording on, and no line of the program's own.

    tallwright-run python agent.py --port 8080

The established shape of Datadog's ``ddtrace-run`` and OpenTelemetry's ``opentelemetry-instrument``. The command
runs as it is, with a directory of this package first on ``PYTHONPATH``; that directory holds a
``sitecustomize.py`` alone, which every Python started this way imports before the program. It runs the
``sitecustomize`` it stands in front of, if there is one, then :func:`~tallwright_cloud.init`, which reads
``TALLWRIGHT_KEY`` as it always does (``./.env`` included) and turns the integrations on. A Python the program
starts in turn inherits the variable, and records too.

The program's exit code is this command's: on a system with ``exec`` the program takes this process's place,
signals included; elsewhere it is waited for. A Python started with ``-S``, ``-I`` or ``-E`` skips
``sitecustomize`` or ``PYTHONPATH`` and records nothing, and so does a program that is not Python.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

#: The directory put first on ``PYTHONPATH``: it holds ``sitecustomize.py`` and nothing else.
BOOT = Path(__file__).resolve().parent / "_boot"
#: Whether the program takes this process's place (``exec``), as on every system that has it; else it is waited for.
REPLACE = os.name == "posix"

USAGE = """usage: tallwright-run COMMAND [ARGUMENT ...]

Runs COMMAND with tallwright_cloud.init() called at the start of every Python it starts:
the integrations are on, with no line in the program. TALLWRIGHT_KEY is read as init() reads it.

    tallwright-run python agent.py
"""


def environment(given: Mapping[str, str]) -> dict[str, str]:
    """``given`` with :data:`BOOT` first on ``PYTHONPATH``, before what it held."""
    held = given.get("PYTHONPATH")
    return {**given, "PYTHONPATH": str(BOOT) + (os.pathsep + held if held else "")}


def _waited(command: list[str], env: dict[str, str]) -> int:
    # Found on PATH first, as the shell would: Windows looks in the folder of the running program before PATH, and that
    # is the base Python's own when this command runs from a virtual environment.
    found = shutil.which(command[0], path=env.get("PATH")) or command[0]
    with subprocess.Popen([found, *command[1:]], env=env) as running:  # noqa: S603 - the command line the person typed
        while True:
            try:
                return running.wait()
            except KeyboardInterrupt:
                continue  # the program had the Ctrl+C too, and ends as it decides; its exit code is still this one


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command ``argv`` names; its exit code.

    Without a command, or with an option this command does not have before it, the usage, and ``SystemExit(2)``
    as argparse raises it: a command never begins with ``-``, and nothing is run.
    """
    command = list(sys.argv[1:] if argv is None else argv)
    if command and command[0] in ("-h", "--help"):
        print(USAGE, end="")  # noqa: T201
        return 0
    if not command or command[0].startswith("-"):
        print(USAGE, end="", file=sys.stderr)  # noqa: T201
        if command:
            print(f"tallwright-run: {command[0]} is no option of this command; the command to run comes first", file=sys.stderr)  # noqa: T201
        raise SystemExit(2)
    env = environment(os.environ)
    try:
        if REPLACE:
            os.execvpe(command[0], command, env)  # noqa: S606 - returns only when it could not start the program
        return _waited(command, env)
    except FileNotFoundError:
        print(f"tallwright-run: {command[0]}: command not found", file=sys.stderr)  # noqa: T201
        return 127
    except PermissionError:
        print(f"tallwright-run: {command[0]}: permission denied", file=sys.stderr)  # noqa: T201
        return 126


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
