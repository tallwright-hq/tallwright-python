# SPDX-License-Identifier: Apache-2.0
"""Local Mode: ``TALLWRIGHT_KEY=local`` records on this computer, free, without an account, for as long as you like.

The same code path as a live key, to the byte: the content is committed here, the line goes over HTTP to a
recording door, the door answers with receipts. Only the door differs. It is Local Mode's server on the
loopback address (``localmode/``), which keeps the log and every key in :func:`home`. So it shows you when an
entry was changed, and proves nothing to anyone else: whoever holds the keys could write the log anew.

**It starts by itself.** ``tallwright.init()`` starts it in the background when it is not running
(:func:`start`), as ``adb`` starts its server, so recording goes on after a restart of the computer with
nothing to start by hand and nothing registered to start with it. ``tallwright-cloud local`` opens its page,
``tallwright-cloud local stop`` ends it.

Each customer records under its own key, ``local.<customer>``, as a live account's derived keys do, so
``tallwright.customer(...)`` keeps one log per customer here too. The evidence defaults to :func:`home`'s
``evidence`` folder rather than ``./tallwright-evidence``, so its page can show what an agent recorded from
any folder it ran in.
"""

from __future__ import annotations

import http.client
import importlib.util
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .transport import opener_for

#: The key that turns Local Mode on.
KEY = "local"
#: Where it listens unless told otherwise; ``TALLWRIGHT_INGEST`` overrides it.
PORT = 8462
INGEST = f"http://127.0.0.1:{PORT}"


def home() -> Path:
    """Where Local Mode keeps its log, keys and evidence: ``TALLWRIGHT_LOCAL_HOME``, else
    ``~/.tallwright/local``."""
    given = os.environ.get("TALLWRIGHT_LOCAL_HOME")
    return Path(given) if given else Path.home() / ".tallwright" / "local"


def evidence() -> Path:
    """The evidence a recorder in Local Mode keeps when nothing else was named."""
    return home() / "evidence"


def running(url: str, wait: float = 1.0) -> bool:
    """Whether anything listens at ``url``."""
    at = urlsplit(url)
    try:
        socket.create_connection((at.hostname or "127.0.0.1", at.port or (443 if at.scheme == "https" else 80)), wait).close()
    except OSError:
        return False
    return True


def start(url: str, wait: float = 15.0) -> str | None:
    """Local Mode at ``url``, started in the background unless it is running; None, or what stands in its way.

    It is a process of its own, so it outlives the agent or the terminal that started it. Two agents starting at
    once each start one: the second finds the port taken and ends, and both record into the first.
    """
    if running(url):
        return None
    at = urlsplit(url)
    if at.hostname not in ("127.0.0.1", "localhost"):
        return f"Local Mode runs on this computer, and nothing answers at {url}"
    if any(importlib.util.find_spec(name) is None for name in ("tallwright_verifier", "cryptography")):
        return 'Local Mode needs one more package: pip install "tallwright-cloud[local]"'
    if getattr(sys, "frozen", False) or not sys.executable:
        # This program is its own interpreter (packed into one file, or embedded): started again, it would be the agent.
        return "Local Mode cannot be started from this program. Start it in a terminal: tallwright-cloud local"
    kept = home()
    try:
        kept.mkdir(parents=True, exist_ok=True)
        with open(kept / "local-mode.log", "w", encoding="utf-8") as said:
            # In the folder it keeps, so it holds no folder of the agent's open and imports nothing from one.
            begun = subprocess.Popen(  # noqa: S603 - this interpreter, a module of this package
                [sys.executable, "-m", "tallwright_cloud.localmode", "--port", str(at.port or PORT)],
                stdin=subprocess.DEVNULL,
                stdout=said,
                stderr=said,
                cwd=kept,
                env=_without_secrets() | {"TALLWRIGHT_LOCAL_HOME": str(kept.resolve())},
                **_apart(),
            )
    except OSError as failed:
        return f"Local Mode could not be started: {failed}"
    until = time.monotonic() + wait
    while time.monotonic() < until:
        ended = begun.poll() is not None
        # It has its port before it has read its log and keys, and ends there when it cannot: an open port is not enough.
        if ask(url, "/api/state") is not None:
            return None
        if ended:
            break
        time.sleep(0.05)
    return f"Local Mode could not be started at {url}; {kept / 'local-mode.log'} says why"


#: What an agent's environment calls its secrets.
_SECRET = re.compile(r"KEY|TOKEN|SECRET|PASSW|CREDENTIAL", re.I)


def _without_secrets() -> dict[str, str]:
    """The environment for a process that stays when the agent has ended: without the agent's keys, which it has no
    use for (its model provider's, its database's, the recording key)."""
    return {name: value for name, value in os.environ.items() if not _SECRET.search(name)}


def _apart() -> dict[str, Any]:
    """How a process is started that neither shows a window nor ends with the terminal it was started from."""
    if sys.platform == "win32":
        return {"creationflags": subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def ask(url: str, path: str, body: dict[str, str] | None = None) -> dict[str, object] | None:
    """What Local Mode at ``url`` answers, or None when it is not Local Mode that answers there. A company's proxy
    is not asked for an address on this computer."""
    asked = urllib.request.Request(  # noqa: S310 - the loopback address
        url + path, data=None if body is None else json.dumps(body).encode("utf-8"), headers={"Content-Type": "application/json"}
    )
    try:
        with opener_for(url).open(asked, timeout=10) as answered:
            held = json.loads(answered.read())
    except (OSError, ValueError, http.client.HTTPException):
        return None
    return held if isinstance(held, dict) else None


def stop(url: str, wait: float = 10.0) -> bool:
    """End Local Mode at ``url``; whether it was running and is no longer."""
    if ask(url, "/api/stop", {}) is None:
        return False
    until = time.monotonic() + wait
    while running(url, 0.2):
        if time.monotonic() > until:
            return False
        time.sleep(0.05)
    return True


def key_for(customer: str) -> str:
    """The key ``customer`` records under in Local Mode: the door reads the customer from it."""
    return f"{KEY}.{customer}"


def customer_of(key: str) -> str | None:
    """The customer a Local Mode key names, or None for a key that is not one."""
    if key == KEY:
        return "default"
    prefix = KEY + "."
    if not key.startswith(prefix):
        return None
    return key[len(prefix):] or None
