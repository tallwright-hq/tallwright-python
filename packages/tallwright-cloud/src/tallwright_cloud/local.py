# SPDX-License-Identifier: Apache-2.0
"""Test mode: ``TALLWRIGHT_KEY=local`` records into ``tallwright-cloud dev`` on this computer.

The same code path as a live key, to the byte: the content is committed here, the line goes over HTTP to a
recording door, the door answers with receipts. Only the door differs. It is the test mode's server on the
loopback address, which keeps the log, its key and a test witness in :func:`home`, so a proof made there
shows how Tallwright works and proves nothing to anyone else (``testmode/``).

Each customer records under its own key, ``local.<customer>``, as a live account's derived keys do, so
``tallwright.customer(...)`` keeps one log per customer here too. The evidence defaults to :func:`home`'s
``evidence`` folder rather than ``./tallwright-evidence``, so the test mode's page can show what an agent
recorded from any folder it ran in.
"""

from __future__ import annotations

import os
import socket
from pathlib import Path
from urllib.parse import urlsplit

#: The key that turns test mode on.
KEY = "local"
#: Where ``tallwright-cloud dev`` listens unless told otherwise; ``TALLWRIGHT_INGEST`` overrides it.
PORT = 8462
INGEST = f"http://127.0.0.1:{PORT}"


def home() -> Path:
    """Where the test mode keeps its log, keys and evidence: ``TALLWRIGHT_TEST_HOME``, else
    ``~/.tallwright/test-mode``."""
    given = os.environ.get("TALLWRIGHT_TEST_HOME")
    return Path(given) if given else Path.home() / ".tallwright" / "test-mode"


def evidence() -> Path:
    """The evidence a recorder in test mode keeps when nothing else was named."""
    return home() / "evidence"


def running(url: str, wait: float = 1.0) -> bool:
    """Whether anything listens at ``url``: asked once, as recording starts. Without it, each record of an agent
    whose test mode was never started would wait through every attempt."""
    at = urlsplit(url)
    try:
        socket.create_connection((at.hostname or "127.0.0.1", at.port or (443 if at.scheme == "https" else 80)), wait).close()
    except OSError:
        return False
    return True


def key_for(customer: str) -> str:
    """The key ``customer`` records under in test mode: the door reads the customer from it."""
    return f"{KEY}.{customer}"


def customer_of(key: str) -> str | None:
    """The customer a test-mode key names, or None for a key that is not one."""
    if key == KEY:
        return "default"
    prefix = KEY + "."
    if not key.startswith(prefix):
        return None
    return key[len(prefix):] or None
