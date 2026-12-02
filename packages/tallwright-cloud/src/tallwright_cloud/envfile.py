# SPDX-License-Identifier: Apache-2.0
"""A ``.env`` file read the way dotenv readers and shells read one: ``NAME=value`` lines, and nothing else.

``tallwright-cloud setup`` writes the recording key into ``./.env``, and :func:`~tallwright_cloud.init` reads it
from there when the environment does not have it, as the established SDKs' setup commands and ``.env`` loaders
do. Nothing here writes a file or sets a variable: what a caller asked for is handed back.

A line is ``NAME=value``, optionally after ``export``; the value may be quoted with ``'`` or ``"``, and an
unquoted value ends at `` #``. Blank lines and ``#`` lines are skipped. When a name is set twice, the last one
wins, as in a dotenv reader and a shell. No variable is expanded and no escape is read: the values read here are
keys and paths.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

#: One assignment: what precedes the name (``export``), the name, and the value as written.
LINE = re.compile(r"^(?P<lead>[ \t]*(?:export[ \t]+)?)(?P<name>[A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*(?P<value>.*?)[ \t]*$")


def unquoted(value: str) -> str:
    """A value as written, read: the text inside its quotes, or up to a comment when it has none."""
    if value[:1] in ("'", '"'):
        closing = value.find(value[0], 1)
        if closing > 0:
            return value[1:closing]
    return re.split(r"[ \t]#", value, maxsplit=1)[0].rstrip()


def read(path: Path, names: Iterable[str]) -> dict[str, str]:
    """The values ``names`` are given in the ``.env`` at ``path``; none when it is not a file.

    A file that is there and cannot be read raises the ``OSError`` reading it raised.
    """
    wanted = set(names)
    if not path.is_file():
        return {}
    found: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        matched = LINE.match(line)
        if matched and matched["name"] in wanted:
            found[matched["name"]] = unquoted(matched["value"])
    return found
