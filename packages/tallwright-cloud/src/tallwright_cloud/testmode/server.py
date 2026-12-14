# SPDX-License-Identifier: Apache-2.0
"""The test mode's server: a recording door, a witness that seals every second, and the page.

**The door** answers ``POST /v1/records`` as a live one does (``transport.py`` and ``client.py`` read it
unchanged): ``Authorization: Bearer local.<customer>`` names the customer's log, each line becomes a record,
and the answer is one ``tallwright-receipt/1`` per line, a 409 for an id held for another event, a 400 for
a line no record can be made of.

**The page** (``static/page.html``) reads ``/api/*``: what is recorded, a sample action recorded through the
SDK itself, a verification by the published verifier (of the entry as recorded, or of a copy with one
character changed), a proof to download, the record's folder opened.

**This computer only.** It listens on the loopback address, answers only a request that names it in
``Host`` (no DNS rebinding), and takes a page's request only from its own origin and as JSON, which a page
elsewhere cannot send without asking first.
"""

from __future__ import annotations

import base64
import io
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import zipfile
from collections import deque
from collections.abc import Callable
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from tallwright_core.hashing import content_address
from tallwright_verifier.bundle import Disclosure

from .. import local
from ..ids import checked_ref
from .ledger import Anchor, Book, Conflict, Ledger, Refused, now

SAMPLE_ACTION = "refund.approve"
SAMPLE_CONTENT = "120 EUR for ticket 8812"
SAMPLE_CUSTOMER = "default"
#: How the record ids of the simulated agent's entries begin, so they are never counted as an agent's.
SIMULATED = "simulated-"
_ASKED = {"role": "user", "content": "Hi, can you move my appointment to Friday at 10:00?"}
#: What the simulated agent records, in the shapes the OpenAI client's integration records a real one's.
SIMULATION: tuple[tuple[dict[str, Any], str | None], ...] = (
    ({"model": "simulated", "messages": [_ASKED], "reply": []}, None),
    ({"model": "simulated", "tool": "calendar_reschedule", "arguments": {"customer": 4471, "to": "Friday 10:00"}}, "calendar_reschedule"),
    ({"model": "simulated", "messages": [_ASKED], "reply": [{"content": "Done. See you on Friday at 10:00."}]}, None),
)
MAX_BODY = 4 * 1024 * 1024


def _clock(at: str) -> str:
    """The time on this computer's clock: what the terminal says is read beside it."""
    try:
        return datetime.fromisoformat(at).astimezone().strftime("%H:%M:%S")
    except ValueError:
        return at


#: Parts of a message that carry a tool's call or its answer: entries of their own, never what somebody said.
_TOOL_PARTS = frozenset({"tool_use", "tool_result", "tool_call", "tool_call_response", "function_call", "function_call_output"})


def _content(plaintext: bytes | None) -> dict[str, Any]:
    """The content as the integrations record it, a JSON object; empty for anything else."""
    try:
        held = json.loads(plaintext or b"")
    except ValueError:
        return {}
    return held if isinstance(held, dict) else {}


def _said(held: Any) -> str:
    """The words in a message, a part of one, or a list of them, in each shape the integrations record."""
    if isinstance(held, str):
        return held
    if isinstance(held, list):
        return " ".join(words for words in map(_said, held) if words)
    if not isinstance(held, dict) or held.get("type") in _TOOL_PARTS:
        return ""
    return held["text"] if isinstance(held.get("text"), str) else _said(held.get("content")) or _said(held.get("parts"))


def _given(arguments: Any) -> str:
    """What a tool was called with, in words where each argument is one value: ``customer 4471, to Friday 10:00``."""
    if not arguments:
        return "called with nothing"
    if isinstance(arguments, dict) and not any(isinstance(value, (dict, list)) for value in arguments.values()):
        return ", ".join(f"{name} {value if isinstance(value, str) else json.dumps(value)}" for name, value in arguments.items())
    return json.dumps(arguments, ensure_ascii=False)


def preview(plaintext: bytes | None, limit: int = 240) -> str | None:
    """What a record says, in one line: the text; for a model call the last question and its reply; for a tool
    call what it was called with, or what it returned. None when the content is not on this computer."""
    if plaintext is None:
        return None
    try:
        text = plaintext.decode("utf-8")
    except UnicodeDecodeError:
        return f"{len(plaintext)} bytes"
    held = _content(plaintext)
    if isinstance(held.get("tool"), str):
        if "result" in held or "error" in held:
            text = json.dumps(held.get("result", held.get("error")), ensure_ascii=False)
        else:
            text = _given(held.get("arguments", held.get("args")))
    elif held:
        sent = held.get("messages") or held.get("input_messages") or held.get("input")
        turns = [m for m in sent if isinstance(m, dict) and (m.get("role") or m.get("type")) in ("user", "human")] if isinstance(sent, list) else [sent]
        asked = next((words for turn in reversed(turns) if (words := _said(turn))), "")
        answered = _said(held.get("reply") or held.get("output_messages"))
        text = " → ".join(f"“{words}”" for words in (asked, answered) if words) or text
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def what_happened(record_action: str | None, plaintext: bytes | None) -> str:
    """The kind of entry, as the backoffice names it: a tool call, what a tool returned, an AI step, or context
    the agent received."""
    if record_action:
        return f"Tool call · {record_action}"
    held = _content(plaintext)
    if isinstance(held.get("tool"), str):
        return f"Tool result · {held['tool']}"
    if "model" in held:
        return f"AI step · {held['model']}" if isinstance(held["model"], str) else "AI step"
    return "Context received"


def modified(plaintext: bytes) -> tuple[str, str, str, str]:
    """One character changed, as someone might change an entry afterwards: a number grown by a digit, else
    one letter swapped. ``(before, was, now, after)``, so the page can show the change."""
    text = plaintext.decode("utf-8", errors="replace")
    for i, c in enumerate(text):
        if c.isdigit():
            j = i
            while j < len(text) and text[j].isdigit():
                j += 1
            return text[:i], text[i:j], text[i:j] + "0", text[j:]
    for i, c in enumerate(text):
        if c.isalpha():
            return text[:i], c, "e" if c.lower() == "a" else "a", text[i + 1 :]
    return text, "", "!", ""


class TestMode:
    """The ledger, the evidence agents keep in test mode, and what the terminal and the page are told."""

    def __init__(self, home: Path, port: int, say: Callable[[str], None] = print) -> None:
        self.home = home
        self.port = port
        self.url = f"http://127.0.0.1:{port}"
        self.ledger = Ledger(home)
        self.evidence = home / "evidence"
        self._say = say
        self.log: deque[str] = deque(maxlen=200)
        self._samples_file = home / "samples.txt"
        self.samples = set(self._samples_file.read_text(encoding="utf-8").split()) if self._samples_file.exists() else set()
        self._recorder: Any = None
        self._lock = threading.Lock()

    def said(self, line: str) -> None:
        self.log.append(line)
        self._say(line)

    def _kind(self, record_id: str) -> str | None:
        """``"sample"`` or ``"simulated"`` for an entry this page made, None for one an agent recorded."""
        return "simulated" if record_id.startswith(SIMULATED) else "sample" if record_id in self.samples else None

    def _client(self) -> Any:
        """The server's own recorder, the SDK as an agent uses it; made on first use, once the server listens."""
        from ..onekey import Customers

        with self._lock:
            if self._recorder is None:
                self._recorder = Customers(local.KEY, self.evidence, ingest=self.url)
            return self._recorder.client(SAMPLE_CUSTOMER)

    def simulate(self, pause: float = 1.5) -> dict[str, Any]:
        """Let a simulated agent record a short conversation, one entry after the other, in the background: what
        a real one's looks like here, for somebody who has none at hand. The ids it will record under."""
        client, run = self._client(), f"{SIMULATED}{secrets.token_hex(4)}"
        ids = [f"{run}-{number}" for number in range(1, len(SIMULATION) + 1)]

        def recording() -> None:
            for record_id, (content, action) in zip(ids, SIMULATION, strict=True):
                client.capture(content, action_type=action, record_id=record_id)
                time.sleep(pause)

        threading.Thread(target=recording, name="tallwright-simulated-agent", daemon=True).start()
        return {"record_ids": ids}

    def _who(self, customer: str) -> str:
        """The customer a line is about, once there is more than one to tell apart."""
        return f"{customer}  " if len(self.ledger.books()) > 1 else ""

    def close(self) -> None:
        if self._recorder is not None:
            self._recorder.close(timeout=2.0)

    # --- the door ------------------------------------------------------------------------------

    def record(self, key: str, body: bytes) -> tuple[int, dict[str, Any]]:
        customer = local.customer_of(key)
        if customer is None:
            return 401, {"error": "test mode records under TALLWRIGHT_KEY=local; this key is not one"}
        try:
            book = self.ledger.book(customer)
        except ValueError as refused:
            return 400, {"error": f"line 1 is not a usable record: {refused}"}
        lines: list[dict[str, Any]] = []
        for number, raw in enumerate(body.splitlines(), 1):
            if not raw.strip():
                continue
            try:
                line = json.loads(raw)
            except ValueError:
                return 400, {"error": f"line {number} is not a usable record: not JSON"}
            if not isinstance(line, dict):
                return 400, {"error": f"line {number} is not a usable record: not a JSON object"}
            lines.append(line)
        if not lines:
            return 400, {"error": "line 1 is not a usable record: the body holds no line"}
        try:
            receipts = book.record(lines)
        except Conflict as conflict:
            return 409, {"error": str(conflict)}
        except Refused as refused:
            return 400, {"error": str(refused)}
        for receipt in receipts:
            if receipt["status"] == "recorded":
                line = next(ln for ln in lines if ln.get("record_id") == receipt["record_id"])
                plaintext = self.plaintext(customer, receipt["record_id"])
                what = line.get("action_type") or what_happened(None, plaintext)
                self.said(f"{_clock(receipt['timestamp'])}  recorded  {self._who(customer)}{what:<22}  {preview(plaintext, 80) or ''}".rstrip())
        return 200, {"receipts": receipts}

    def seal(self) -> list[tuple[Book, Anchor]]:
        sealed = self.ledger.seal()
        for book, anchor in sealed:
            new = anchor.size - (anchor.cosignature.last_seen_size or 0)
            self.said(f"{_clock(anchor.token.gen_time)}  sealed    {self._who(book.customer)}{new} {'entry' if new == 1 else 'entries'}")
        return sealed

    # --- what the page reads -------------------------------------------------------------------

    def disclosure(self, customer: str, record_id: str) -> dict[str, Any] | None:
        try:
            held = json.loads((self.evidence / customer / record_id / "disclosure.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return held if isinstance(held, dict) else None

    def plaintext(self, customer: str, record_id: str) -> bytes | None:
        held = self.disclosure(customer, record_id)
        try:
            return None if held is None else base64.standard_b64decode(str(held["payload_b64"]))
        except (KeyError, ValueError):
            return None

    def state(self) -> dict[str, Any]:
        entries: list[dict[str, Any]] = []
        for book in self.ledger.books():
            for record, anchor in book.records():
                plaintext = self.plaintext(book.customer, record.record_id)
                entries.append(
                    {
                        "customer": book.customer,
                        "record_id": record.record_id,
                        "timestamp": record.timestamp,
                        "what": what_happened(record.action_type, plaintext),
                        "content": preview(plaintext),
                        "fingerprint": record.payload_hash,
                        "sealed": anchor is not None,
                        "sealed_at": None if anchor is None else anchor.token.gen_time,
                        "sample": self._kind(record.record_id),
                        "folder": str(self.evidence / book.customer / record.record_id),
                    }
                )
        entries.sort(key=lambda entry: entry["timestamp"], reverse=True)
        return {
            "entries": entries[:200],
            "count": len(entries),
            "sealed": sum(1 for entry in entries if entry["sealed"]),
            "from_agents": sum(1 for entry in entries if not entry["sample"]),
            "evidence": str(self.evidence),
            "log": list(self.log)[-12:],
        }

    def sample(self, content: str) -> dict[str, Any]:
        """Record ``content`` as a sample action, through the SDK, as an agent would."""
        captured = self._client().capture(content or SAMPLE_CONTENT, action_type=SAMPLE_ACTION)
        with self._lock:
            self.samples.add(captured.record_id)
            with open(self._samples_file, "a", encoding="utf-8") as kept:
                kept.write(captured.record_id + "\n")
        return {"customer": SAMPLE_CUSTOMER, "record_id": captured.record_id}

    def verify(self, customer: str, record_id: str, change: object) -> tuple[int, dict[str, Any]]:
        """The published verifier's answer for one entry: as recorded, or a copy with one character changed
        (``change`` is ``"auto"``) or with the text given (``{"text": ...}``). The terminal says it too."""
        book = self.ledger.book(customer)
        held = self.disclosure(customer, record_id)
        salt = plaintext = None
        if held is not None:
            try:
                salt, plaintext = base64.standard_b64decode(str(held["salt"])), base64.standard_b64decode(str(held["payload_b64"]))
            except (KeyError, ValueError):
                salt = plaintext = None
        used = plaintext
        if plaintext is not None and change == "auto":
            before, _, changed, after = modified(plaintext)
            used = "".join((before, changed, after)).encode("utf-8")
        elif plaintext is not None and isinstance(change, dict) and isinstance(change.get("text"), str):
            used = change["text"].encode("utf-8")
        report = book.verify(record_id, None if salt is None or used is None else Disclosure(salt, used))
        if report is None:
            return 409, {"error": "this entry is not sealed yet; the test witness seals within a second or two"}
        record, anchor = next((r, a) for r, a in book.records() if r.record_id == record_id)
        what = "a changed copy" if used != plaintext else record.action_type or what_happened(None, plaintext)
        opened = next((c.passed for c in report.checks if c.name == "disclosed_payload"), True)
        found = "passed, unchanged since it was sealed" if report.ok else "failed" if opened else "failed, changed after it was sealed"
        self.said(f"{_clock(now())}  checked   {self._who(customer)}{what:<22}  {found}")
        return 200, {
            "ok": report.ok,
            "checks": [{"name": c.name, "passed": c.passed, "detail": c.detail} for c in report.checks],
            "sealed_at": None if anchor is None else anchor.token.gen_time,
            "fingerprint_sealed": record.payload_hash,
            "fingerprint_now": None if salt is None or used is None else content_address(salt + used),
        }

    def change(self, customer: str, record_id: str) -> dict[str, Any]:
        """The entry's content and the change the page offers to make in a copy of it; nothing is checked yet."""
        plaintext = self.plaintext(checked_ref(customer), record_id)
        if plaintext is None:
            return {"original": None, "diff": None}
        return {"original": plaintext.decode("utf-8", errors="replace"), "diff": list(modified(plaintext))}

    def proof(self, customer: str, record_id: str) -> bytes | None:
        """The proof of one entry as a ZIP: the evidence, the policy that reads it, and the disclosure."""
        made = self.ledger.book(customer).proof(record_id)
        if made is None:
            return None
        bundle, policy = made
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as packed:
            packed.writestr("evidence.json", bundle.to_json())
            packed.writestr("policy.json", policy.to_json())
            held = self.disclosure(customer, record_id)
            if held is not None:
                packed.writestr("disclosure.json", json.dumps(held, indent=2, sort_keys=True))
            packed.writestr("README.txt", README.format(record_id=record_id))
        return out.getvalue()

    def folder(self, customer: str, record_id: str) -> Path | None:
        where = (self.evidence / checked_ref(customer) / record_id).resolve()
        if self.evidence.resolve() not in where.parents or not where.is_dir():
            return None
        return where


README = """\
A Tallwright proof, made in test mode for the entry {record_id}.

  evidence.json    the record, its place in the log, the signed checkpoint and the witness's attestation
  policy.json      what to trust when reading it: here, the test mode's own keys on this computer
  disclosure.json  the content and its salt, which open the record's fingerprint

Verify it with the published verifier:

  evidence-verify evidence.json --policy policy.json --disclosure disclosure.json

Change one character of the content in disclosure.json (it is base64 in payload_b64) and run it again.

Test mode: the log, the witness and their keys are on the computer that made this, so this proof shows how
Tallwright works and proves nothing to anyone else. A live proof is sealed by Tallwright's witness.
"""


def open_folder(path: Path) -> None:
    if sys.platform == "win32":
        os.startfile(path)  # noqa: S606 - a folder of our own, on this computer
    else:
        subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", str(path)])  # noqa: S603


class Handler(BaseHTTPRequestHandler):
    server_version = "tallwright-test-mode"
    mode: TestMode

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - the base class names it
        pass  # the terminal says what was recorded and sealed, not every request the page makes

    def _ours(self) -> bool:
        hosts = {f"127.0.0.1:{self.mode.port}", f"localhost:{self.mode.port}"}
        if self.headers.get("Host") not in hosts:
            self._send(403, {"error": "test mode answers only requests to this computer"})
            return False
        return True

    def _send(self, status: int, body: dict[str, Any] | bytes, kind: str = "application/json", extra: dict[str, str] | None = None) -> None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> bytes | None:
        """The whole body, read before anything is answered: a door that answers early leaves the caller's bytes
        in the socket, and a socket closed with bytes unread is reset under the answer. One too large is read
        and dropped, then refused (None)."""
        try:
            length = max(0, int(self.headers.get("Content-Length") or 0))
        except ValueError:
            length = 0
        if length <= MAX_BODY:
            return self.rfile.read(length)
        while length > 0:
            chunk = self.rfile.read(min(length, 1 << 16))
            if not chunk:
                break
            length -= len(chunk)
        return None

    def do_GET(self) -> None:
        if not self._ours():
            return
        parts = urlsplit(self.path)
        query = {name: values[0] for name, values in parse_qs(parts.query).items()}
        if parts.path in ("/", "/index.html"):
            page = resources.files(__package__).joinpath("static/page.html").read_bytes()
            self._send(200, page, "text/html; charset=utf-8", {"Content-Security-Policy": CSP})
        elif parts.path == "/api/state":
            self._send(200, self.mode.state())
        elif parts.path == "/api/proof":
            try:
                made = self.mode.proof(query.get("customer", ""), query.get("record_id", ""))
            except ValueError:
                made = None
            if made is None:
                self._send(404, {"error": "no sealed entry by that name"})
            else:
                self.mode.said(f"{_clock(now())}  proof     downloaded")
                name = "".join(c if c.isalnum() or c in "-._" else "_" for c in query["record_id"])
                self._send(200, made, "application/zip", {"Content-Disposition": f'attachment; filename="tallwright-proof-{name}.zip"'})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:
        body = self._body()
        if not self._ours():
            return
        if body is None:
            self._send(413, {"error": "too large"})
            return
        path = urlsplit(self.path).path
        if path == "/v1/records":
            bearer = self.headers.get("Authorization") or ""
            status, answer = self.mode.record(bearer.removeprefix("Bearer ").strip(), body)
            self._send(status, answer)
            return
        origin = self.headers.get("Origin")
        if origin is not None and origin not in (f"http://127.0.0.1:{self.mode.port}", f"http://localhost:{self.mode.port}"):
            self._send(403, {"error": "only this page may ask"})
            return
        if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json":
            self._send(415, {"error": "send JSON"})
            return
        try:
            asked = json.loads(body or b"{}")
            if not isinstance(asked, dict):
                raise ValueError("not an object")
        except ValueError:
            self._send(400, {"error": "not JSON"})
            return
        try:
            if path == "/api/simulate":
                self._send(200, self.mode.simulate())
            elif path == "/api/sample":
                content = asked.get("content")
                self._send(200, self.mode.sample(content if isinstance(content, str) else SAMPLE_CONTENT))
            elif path == "/api/change":
                self._send(200, self.mode.change(str(asked.get("customer", "")), str(asked.get("record_id", ""))))
            elif path == "/api/verify":
                status, answer = self.mode.verify(str(asked.get("customer", "")), str(asked.get("record_id", "")), asked.get("change"))
                self._send(status, answer)
            elif path == "/api/open":
                where = self.mode.folder(str(asked.get("customer", "")), str(asked.get("record_id", "")))
                if where is None:
                    self._send(404, {"error": "no folder for that entry on this computer"})
                else:
                    open_folder(where)
                    self._send(200, {"opened": str(where)})
            else:
                self._send(404, {"error": "not found"})
        except ValueError as refused:
            self._send(400, {"error": str(refused)})


CSP = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; font-src data:; "
    "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


class _Listening(ThreadingHTTPServer):
    """One test mode per port. On Windows the standard library's address reuse lets a second server bind a port the
    first still listens on, and requests reach either; without it the second start is refused, as elsewhere."""

    allow_reuse_address = sys.platform != "win32"


def set_aside(home: Path) -> Path | None:
    """Move what test mode kept in ``home`` beside it, under a name that says when, and say where; nothing is
    deleted. None when there is nothing of test mode's there, so no other folder is ever moved."""
    if not (home / "keys.json").is_file():
        return None
    to = home.with_name(f"{home.name}-until-{datetime.now():%Y%m%d-%H%M%S}")
    home.rename(to)
    return to


def bind(
    home: Path, port: int, say: Callable[[str], None] = print, *, fresh: bool = False
) -> tuple[ThreadingHTTPServer, TestMode]:
    """The server on the loopback address, ``port`` (0: any free one), and the test mode it answers for. ``fresh``
    starts it empty, once the port is this one's: never under a test mode that is still running."""
    handler: type[Handler] = type("TestModeHandler", (Handler,), {})
    httpd = _Listening(("127.0.0.1", port), handler)
    try:
        if fresh and (kept := set_aside(home)) is not None:
            say(f"\n  Starting empty. What was recorded before is kept in {kept}")
    except OSError:
        httpd.server_close()
        raise
    mode = TestMode(home, int(httpd.server_address[1]), say)
    handler.mode = mode
    return httpd, mode


def serve(
    home: Path, port: int, *, say: Callable[[str], None] = print, ready: Callable[[str], None] | None = None, fresh: bool = False
) -> None:
    """Run the test mode on ``port`` until interrupted: the door, the page, and a witness sealing every second."""
    httpd, mode = bind(home, port, say, fresh=fresh)
    stop = threading.Event()

    def sealing() -> None:
        while not stop.wait(1.0):
            try:
                mode.seal()
            except Exception as failed:  # noqa: BLE001 - said, and the next second tries again
                say(f"sealing failed: {type(failed).__name__}: {failed}")

    threading.Thread(target=sealing, name="tallwright-test-witness", daemon=True).start()
    if ready is not None:
        ready(mode.url)
    try:
        httpd.serve_forever(poll_interval=0.25)
    finally:
        stop.set()
        httpd.server_close()
        mode.close()


__all__ = ["TestMode", "bind", "serve"]
