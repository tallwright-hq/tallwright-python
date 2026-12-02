# SPDX-License-Identifier: Apache-2.0
"""``tallwright-cloud setup``: from nothing to a recording key in ``.env``, in one command.

The established shape of ``gh auth login``, ``vercel login``, ``stripe login``, the Sentry CLI and the PostHog
wizard, which is the OAuth 2.0 device authorization grant (RFC 8628). The command asks the backoffice for a
device code, shows the code a person compares, and opens the page where they press Connect, signed in as an
Owner or an Admin. It polls at the interval it was given until the account's new recording key is handed over,
once, and writes it into ``.env`` in this directory. Then it says what to put in the code.

**The key is never printed**, only its face (``tw_`` and four characters), and never an argument. The device
code it polls with is held where no repr shows it.

**``.env`` is the person's file.** It is made the owner's alone (0600, where the system has modes) when it is
not there. A different ``TALLWRIGHT_KEY`` in it is never replaced without ``--force``, and that is said before
anybody is asked to connect anything, so no key is made that nothing holds. A ``.gitignore`` is never edited:
when git would commit ``.env``, that is said.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import auto, envfile, transport
from .onekey import RECORD_KEY

#: The two lines a program starts with.
INIT_LINES = ("import tallwright_cloud as tallwright", "tallwright.init()")
#: The record ``--check`` sends, for the default customer.
CHECK_CONTENT = "tallwright setup check"
CHECK_ACTION = "setup.check"


class SetupError(Exception):
    """Why setup stopped, in the sentence the person at the terminal reads."""


class DeviceCode:
    """The secret this command polls with. Shown nowhere, not even in part."""

    __slots__ = ("_value",)

    def __init__(self, value: object) -> None:
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
            raise SetupError("the backoffice answered without a device code this command can use")
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "DeviceCode(…)"


@dataclass(frozen=True)
class Started:
    """A device code, and what the person is shown to approve it."""

    device: DeviceCode
    user_code: str
    verification_uri: str
    verification_uri_complete: str
    expires_in: int
    interval: int


def face(key: str) -> str:
    """What may be shown of a recording key: ``tw_`` and the first four characters of its secret, as Settings shows it.
    Plain ASCII, because it is printed to whatever terminal runs the command."""
    found = RECORD_KEY.fullmatch(key)
    return f"tw_{found.group(2)[:4]}..." if found else "a key that is not a recording key"


def _said(body: dict[str, Any]) -> str:
    said = body.get("error_description") or body.get("error")
    return said if isinstance(said, str) else "without a sentence"


def _post(app: str, path: str, body: dict[str, str], timeout: float) -> tuple[int, dict[str, Any]]:
    status, raw, _ = transport.exchange(
        "POST", app + path, None, json.dumps(body).encode("utf-8"), "application/json", timeout, transport.MAX_ANSWER
    )
    return status, transport.object_in(raw) or {}


def _same_origin(url: object, app: str) -> str:
    """``url`` when it is a page of the backoffice at ``app``; this command opens no other address."""
    if isinstance(url, str):
        page, home = urlsplit(url), urlsplit(app)
        if (page.scheme, page.netloc) == (home.scheme, home.netloc):
            return url
    raise SetupError("the backoffice answered with a page somewhere else; nothing was opened")


def start(app: str, timeout: float) -> Started:
    """Ask the backoffice at ``app`` for a device code (``POST /v1/cli/start``)."""
    transport.checked_address(app, "the backoffice")
    try:
        status, body = _post(app, "/v1/cli/start", {}, timeout)
    except (OSError, http.client.HTTPException) as failed:
        raise SetupError(f"the backoffice at {app} could not be reached ({type(failed).__name__})") from None
    if status != 200:
        raise SetupError(f"the backoffice answered {status} when asked for a code ({_said(body)})")
    try:
        return Started(
            device=DeviceCode(body.get("device_code")),
            user_code=str(body["user_code"]),
            verification_uri=_same_origin(body.get("verification_uri"), app),
            verification_uri_complete=_same_origin(body.get("verification_uri_complete"), app),
            expires_in=int(body["expires_in"]),
            interval=max(1, int(body.get("interval", 5))),
        )
    except (KeyError, TypeError, ValueError):
        raise SetupError("the backoffice's answer was not a device code this command can use") from None


#: How this module waits and tells the time, looked up at each call so a test can replace them.
_sleep: Callable[[float], None] = time.sleep
_clock: Callable[[], float] = time.monotonic


def wait_for_key(app: str, started: Started, timeout: float) -> transport.Key:
    """Poll ``POST /v1/cli/poll`` at the interval given, five seconds slower each time it is told to slow down,
    until the key is handed over; a refusal, a cancel or the code running out is a :class:`SetupError`."""
    sleep, clock = _sleep, _clock
    deadline = clock() + started.expires_in
    interval = started.interval
    while True:
        sleep(interval)
        if clock() >= deadline:
            raise SetupError("the code ran out before anybody connected it: run tallwright-cloud setup again")
        try:
            status, body = _post(app, "/v1/cli/poll", {"device_code": started.device.reveal()}, timeout)
        except (OSError, http.client.HTTPException):
            continue  # an unanswered poll decides nothing; the next one asks again
        error = body.get("error")
        if status == 200:
            key = body.get("key")
            if isinstance(key, str) and RECORD_KEY.fullmatch(key):
                return transport.Key(key)
            raise SetupError("the backoffice handed over something that is not a recording key; nothing was written")
        if error == "authorization_pending" or status >= 500:
            continue
        if error == "slow_down":
            given = body.get("interval")
            interval = given if isinstance(given, int) and given > interval else interval + 5
            continue
        if error == "access_denied":
            raise SetupError("cancelled in the browser: nothing was connected")
        if error == "expired_token":
            raise SetupError("the code ran out, or was used already: run tallwright-cloud setup again")
        raise SetupError(f"the backoffice answered {status} ({_said(body)}): run tallwright-cloud setup again")


def _key_line(line: str) -> re.Match[str] | None:
    """``line`` when it sets ``TALLWRIGHT_KEY``, as a reader of ``.env`` takes it (``envfile.py``); None otherwise."""
    matched = envfile.LINE.match(line)
    return matched if matched is not None and matched["name"] == "TALLWRIGHT_KEY" else None


def existing_key(path: Path) -> str | None:
    """The ``TALLWRIGHT_KEY`` in the ``.env`` at ``path``, as a reader of it would take it; None when there is none."""
    return envfile.read(path, ("TALLWRIGHT_KEY",)).get("TALLWRIGHT_KEY")


def _rewrite(path: Path, text: str) -> None:
    """``text`` into ``path`` in place, so the file keeps its mode and its owner."""
    with path.open("r+", encoding="utf-8", newline="") as out:
        out.write(text)
        out.truncate()


def write_env(path: Path, key: str, *, force: bool) -> str:
    """``TALLWRIGHT_KEY=key`` into the ``.env`` at ``path``; what was done: created, added, unchanged or replaced.

    A different ``TALLWRIGHT_KEY`` is replaced only with ``force``, on its own line; every other line is left as
    it was. A file that is not there is made the owner's alone (0600).
    """
    if not path.exists():
        made = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(made, "w", encoding="utf-8", newline="\n") as out:
            out.write(f"TALLWRIGHT_KEY={key}\n")
        return "created"
    text = path.read_bytes().decode("utf-8")
    newline = "\r\n" if "\r\n" in text else "\n"
    lines = text.splitlines(keepends=True)
    held = [(at, matched) for at, line in enumerate(lines) if (matched := _key_line(line.rstrip("\r\n")))]
    if held and all(envfile.unquoted(matched["value"]) == key for _, matched in held):
        return "unchanged"
    if held and not force:
        raise SetupError(
            f"{path} already has a different TALLWRIGHT_KEY ({face(envfile.unquoted(held[-1][1]['value']))}): "
            "nothing was written. --force replaces it"
        )
    for at, matched in held:
        ending = lines[at][len(lines[at].rstrip("\r\n")) :]
        lines[at] = f"{matched['lead']}TALLWRIGHT_KEY={key}{ending}"
    if held:
        _rewrite(path, "".join(lines))
        return "replaced"
    _rewrite(path, text + ("" if not text or text.endswith("\n") else newline) + f"TALLWRIGHT_KEY={key}{newline}")
    return "added"


#: ``.gitignore`` lines that ignore ``.env``, for when git itself cannot be asked.
IGNORES_ENV = frozenset({".env", "/.env", ".env*", "*.env", "**/.env", ".env/"})


def git_would_commit(directory: Path, name: str = ".env") -> bool | None:
    """Whether git would commit ``name`` in ``directory``; None when it is in no git repository.

    Git is asked (``git check-ignore``), which knows every rule it applies. When git cannot be run, the
    ``.gitignore`` files from here up to the repository's top are read for a line that names ``.env``.
    """
    folders = [directory, *directory.parents]
    top = next((folder for folder in folders if (folder / ".git").exists()), None)
    if top is None:
        return None
    try:
        asked = subprocess.run(  # noqa: S603 - a fixed command, and the name is passed after --
            ["git", "check-ignore", "-q", "--", name],  # noqa: S607 - whichever git the person uses
            cwd=directory,
            capture_output=True,
            timeout=10,
            check=False,
        )
        if asked.returncode in (0, 1):
            return asked.returncode == 1
    except (OSError, subprocess.SubprocessError):
        pass
    for folder in folders[: folders.index(top) + 1]:
        ignore = folder / ".gitignore"
        if ignore.is_file() and IGNORES_ENV & {line.strip() for line in ignore.read_text(encoding="utf-8", errors="replace").splitlines()}:
            return False
    return True


def frameworks() -> list[tuple[str, str, bool]]:
    """Each agent framework installed in this Python that ``init()`` records: its module, the pip name of its
    integration, and whether that integration is installed too (``auto.KNOWN``)."""
    return [(framework, package, auto._installed(module)) for package, module, framework in auto.KNOWN if auto._installed(framework)]
