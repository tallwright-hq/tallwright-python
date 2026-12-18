# SPDX-License-Identifier: Apache-2.0
"""Local Mode on this machine, once, with the packages installed here: what CI runs on Linux, Windows and macOS.

    python tools/local_mode.py

An agent starts it in the background, records a conversation and ends; the entries are there and sealed, and the
check finds no change. Then one entry's content is changed on the disk, and the check names it. Stopped and started
again by the next agent, it still holds what was recorded. Exit 0 when all of that is so.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

#: The agent, a process of its own, so that Local Mode has to outlive it.
AGENT = """
import sys
import tallwright_cloud as tallwright

if tallwright.init(key="local", ingest=sys.argv[1], integrations=False) is None:
    raise SystemExit("Local Mode did not start")
with tallwright.customer("acme", agent="support"), tallwright.session():
    tallwright.capture({"model": "m", "messages": [{"role": "user", "content": "My order arrived broken."}], "reply": [{"content": "I will refund 120 EUR."}]})
    tallwright.capture("120 EUR for ticket 8812", action_type="refund.approve")
tallwright.close()
"""


def until(url: str, holds: Any, what: str, wait: float = 30.0) -> dict[str, Any]:
    """The state Local Mode answers with, once ``holds`` is true of it."""
    from tallwright_cloud import local

    end = time.monotonic() + wait
    state: dict[str, Any] = {}
    while time.monotonic() < end:
        state = dict(local.ask(url, "/api/state") or {})
        if state and holds(state):
            print("ok     ", what)
            return state
        time.sleep(0.25)
    raise SystemExit(f"NOT SO  {what}: {json.dumps(state)[:2000]}")


def main() -> int:
    from tallwright_cloud import local

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        home = Path(folder) / "local"
        os.environ["TALLWRIGHT_LOCAL_HOME"] = str(home)
        with socket.create_server(("127.0.0.1", 0)) as free:
            url = f"http://127.0.0.1:{free.getsockname()[1]}"

        def agent() -> None:
            subprocess.run([sys.executable, "-c", AGENT, url], check=True, timeout=120)

        def check() -> None:
            local.ask(url, "/api/check", {})

        try:
            agent()
            until(url, lambda s: s["count"] == 2 and s["sealed"] == 2, "started by the agent, recorded, sealed, and it outlives the agent")
            check()
            until(url, lambda s: s["check"]["of"] == 2 and not s["check"]["running"] and s["check"]["changed"] == 0, "nothing was changed, and nothing is said to be")

            [held] = [file for file in home.glob("evidence/acme/*/disclosure.json") if b"ticket 8812" in base64.b64decode(json.loads(file.read_text())["payload_b64"])]
            entry = json.loads(held.read_text())
            entry["payload_b64"] = base64.b64encode(b"1200 EUR for ticket 8812").decode()
            held.write_text(json.dumps(entry))
            check()
            until(url, lambda s: s["check"]["changed"] == 1 and s["check"]["first"]["content"] == "1200 EUR for ticket 8812", "the changed entry is named")

            if not local.stop(url):
                raise SystemExit("NOT SO  it stops when asked")
            agent()
            until(url, lambda s: s["count"] == 4 and s["sealed"] == 4, "stopped, started by the next agent, and what was recorded is still there")
        finally:
            local.stop(url)
            log = home / "local-mode.log"
            if log.is_file() and (said := log.read_text(encoding="utf-8")):
                print("local-mode.log:", said)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
