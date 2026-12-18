# SPDX-License-Identifier: Apache-2.0
"""What the page shows of a log: its conversations, what is searched, and the check of every entry.

The log holds fingerprints; what an entry says is in the evidence, one folder per record on this computer. Read
once into :class:`Entries` as Local Mode starts (in the background, the door is open meanwhile) and entry by entry
as an agent records, so a page over many thousand entries reads no file to draw itself.

**A conversation is a session**, as in the backoffice: the records one client named ``<session>.<number>``
(``ids.py``). A record the caller named is a conversation of its own. Its title is the first thing a user said
in it.

**The check reads everything again.** :meth:`Entries.check` hashes each entry's content and salt against the
fingerprint in the log, and has each log compare its own files with what it sealed (``Book.audit``). It shows a
change to whoever runs it. Every key is on this computer, so it is no proof to anybody else.
"""

from __future__ import annotations

import base64
import json
import re
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tallwright_core.hashing import opens_address
from tallwright_core.schema import Record

from .ledger import DEPLOYED, Book, Ledger, now

#: How the record ids of the simulated agent's entries begin, so they are never counted as an agent's.
SIMULATED = "simulated-"
_SESSION = re.compile(r"([0-9a-f]{16})\.[0-9]{6,}|(simulated-[0-9a-f]+)-[0-9]+")
#: How much of one entry the search reads: a whole tool result can be a file.
SEARCHED = 4000
#: Parts of a message that carry a tool's call or its answer: entries of their own, never what somebody said.
_TOOL_PARTS = frozenset({"tool_use", "tool_result", "tool_call", "tool_call_response", "function_call", "function_call_output"})


def content_of(plaintext: bytes | None) -> dict[str, Any]:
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


def asked(held: dict[str, Any]) -> list[str]:
    """What a user said in a model call, each turn in order; empty for any other content."""
    sent = held.get("messages") or held.get("input_messages") or held.get("input")
    turns = [m for m in sent if isinstance(m, dict) and (m.get("role") or m.get("type")) in ("user", "human")] if isinstance(sent, list) else [sent]
    return [" ".join(words.split()) for turn in turns if (words := _said(turn))]


def answered(held: dict[str, Any]) -> str:
    """What the model said in reply; empty when it called a tool instead."""
    return " ".join(_said(held.get("reply") or held.get("output_messages")).split())


def _cut(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def words(plaintext: bytes) -> str:
    """What an entry says, whole: a text as it is; what a tool was called with, or returned; a model call as JSON."""
    held = content_of(plaintext)
    if not isinstance(held.get("tool"), str):
        return plaintext.decode("utf-8", errors="replace")
    if "result" in held or "error" in held:
        result = held.get("result", held.get("error"))
        return result if isinstance(result, str) else json.dumps(result, ensure_ascii=False)
    return _given(held.get("arguments", held.get("args")))


def preview(plaintext: bytes | None, limit: int = 240) -> str | None:
    """What a record says, in one line: the text; for a model call the last question and its reply; for a tool
    call what it was called with, or what it returned. None when the content is not on this computer."""
    if plaintext is None:
        return None
    try:
        text = plaintext.decode("utf-8")
    except UnicodeDecodeError:
        return f"{len(plaintext)} bytes"
    held = content_of(plaintext)
    if isinstance(held.get("tool"), str):
        text = words(plaintext)
    elif held:
        turns = asked(held)
        text = " → ".join(f"“{said}”" for said in (turns[-1] if turns else "", answered(held)) if said) or text
    return _cut(text, limit)


def what_happened(record_action: str | None, plaintext: bytes | None) -> str:
    """The kind of entry, as the backoffice names it: a tool call, what a tool returned, an AI step, or context
    the agent received."""
    if record_action:
        return f"Tool call · {record_action}"
    held = content_of(plaintext)
    if isinstance(held.get("tool"), str):
        return f"Tool result · {held['tool']}"
    if "model" in held:
        return f"AI step · {held['model']}" if isinstance(held["model"], str) else "AI step"
    return "Context received"


def conversation_of(record_id: str) -> str:
    """The conversation a record belongs to: its session, or the record itself when the caller named it."""
    found = _SESSION.fullmatch(record_id)
    return (found.group(1) or found.group(2)) if found else record_id


@dataclass(slots=True)
class Entry:
    """One record and what the page says of it, read from its evidence."""

    customer: str
    record: Record
    what: str = ""
    says: str | None = None
    #: What the user said last, and what the model replied, when this is a model call.
    question: str = ""
    reply: str = ""
    first: str = ""
    search: str = ""
    changed: bool = False

    @property
    def agent(self) -> str:
        """The agent by the caller's own id, or nothing when the records name none."""
        named = self.record.agent_system_id
        return "" if named == DEPLOYED["agent_system_id"] else named

    def read(self, plaintext: bytes | None) -> None:
        held = content_of(plaintext)
        self.what, self.says = what_happened(self.record.action_type, plaintext), preview(plaintext)
        call = bool(held) and not isinstance(held.get("tool"), str)
        turns = asked(held) if call else []
        self.question, self.first = (turns[-1], turns[0]) if turns else ("", "")
        self.reply = answered(held) if call else ""
        said = f"{self.question} {self.reply}" if turns or self.reply else "" if plaintext is None else words(plaintext)
        self.search = f"{self.what} {self.agent} {self.customer} {said[:SEARCHED]}".lower()


@dataclass(slots=True)
class Conversation:
    """The entries of one session of one customer, in the order they were recorded."""

    customer: str
    id: str
    entries: list[Entry] = field(default_factory=list)

    def title(self) -> str:
        """The first thing a user said; without one, what the first entry is and says."""
        for entry in self.entries:
            if entry.first:
                return f"“{_cut(entry.first, 160)}”"
        first = self.entries[0]
        return _cut(f"{first.what}: {first.says}" if first.says else first.what, 160)

    def last(self) -> str:
        return self.entries[-1].record.timestamp


@dataclass
class Check:
    """The last check of every entry, or the one under way."""

    running: bool = False
    done: int = 0
    of: int = 0
    at: str | None = None
    #: Entries that are not what was recorded: ``(customer, record_id)``.
    changed: list[tuple[str, str]] = field(default_factory=list)
    #: Entries whose content is not in this folder, so only their place in the log was checked.
    elsewhere: int = 0
    #: Entries gone from a log's file, and the customers whose log cannot be read to its end.
    missing: int = 0
    unreadable: list[str] = field(default_factory=list)
    size: int = 0


class Entries:
    """Every entry of every log, by conversation, with its words; see the module's docstring."""

    def __init__(self, ledger: Ledger, evidence: Path) -> None:
        self._ledger = ledger
        self._evidence = evidence
        self._lock = threading.RLock()
        self._held: dict[tuple[str, str], Entry] = {}
        self._talks: dict[tuple[str, str], Conversation] = {}
        self._newest: list[Entry] = []
        #: Counts what changed on the page, so it asks again only for what is new.
        self.revision = 0
        self.loading = False
        self.checked = Check()

    # --- reading -------------------------------------------------------------------------------

    def disclosure(self, customer: str, record_id: str) -> dict[str, Any] | None:
        try:
            held = json.loads((self._evidence / customer / record_id / "disclosure.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return held if isinstance(held, dict) else None

    def opened(self, customer: str, record_id: str) -> tuple[bytes, bytes] | None:
        """``(salt, content)`` of an entry, or None when they are not on this computer."""
        held = self.disclosure(customer, record_id)
        try:
            return None if held is None else (base64.standard_b64decode(str(held["salt"])), base64.standard_b64decode(str(held["payload_b64"])))
        except (KeyError, ValueError):
            return None

    def plaintext(self, customer: str, record_id: str) -> bytes | None:
        held = self.opened(customer, record_id)
        return None if held is None else held[1]

    def load(self) -> None:
        """Read what is in the log already, oldest first."""
        self.loading = True
        try:
            for book in self._ledger.books():
                for record, _ in book.records():
                    self.add(book, record)
            with self._lock:
                self._newest.sort(key=lambda entry: entry.record.timestamp)
                self.revision += 1
        finally:
            self.loading = False

    def add(self, book: Book, record: Record) -> Entry:
        """An entry as it was recorded; one already held is answered as it is."""
        at = (book.customer, record.record_id)
        with self._lock:
            if (known := self._held.get(at)) is not None:
                return known
        entry = Entry(book.customer, record)
        entry.read(self.plaintext(*at))
        with self._lock:
            if (known := self._held.get(at)) is not None:
                return known
            self._held[at] = entry
            self._newest.append(entry)
            talk = (book.customer, conversation_of(record.record_id))
            self._talks.setdefault(talk, Conversation(*talk)).entries.append(entry)
            self.revision += 1
        return entry

    # --- what the page asks --------------------------------------------------------------------

    def newest(self, count: int) -> list[Entry]:
        with self._lock:
            return self._newest[: -count - 1 : -1]

    def all(self) -> list[Entry]:
        with self._lock:
            return list(self._newest)

    def facets(self) -> tuple[list[str], list[str], str | None]:
        """The agents and customers there are to filter by, and since when there are entries."""
        with self._lock:
            agents = sorted({entry.agent for entry in self._newest if entry.agent})
            customers = sorted({talk.customer for talk in self._talks.values()})
            return agents, customers, self._newest[0].record.timestamp if self._newest else None

    def find(
        self, *, text: str = "", agent: str = "", customer: str = "", since: str = "", skip: int = 0, limit: int = 30
    ) -> tuple[list[Conversation], int]:
        """Conversations in which one entry holds every word of ``text``, the latest first, and how many there are."""
        sought = text.lower().split()
        with self._lock:
            found = [
                talk
                for talk in self._talks.values()
                if (not customer or talk.customer == customer)
                and (not since or talk.last() >= since)
                and (not agent or any(entry.agent == agent for entry in talk.entries))
                and (not sought or any(all(word in entry.search for word in sought) for entry in talk.entries))
            ]
            found.sort(key=Conversation.last, reverse=True)
            return found[skip : skip + limit], len(found)

    def conversation(self, customer: str, name: str) -> Conversation | None:
        with self._lock:
            held = self._talks.get((customer, name))
            return None if held is None else Conversation(held.customer, held.id, list(held.entries))

    def entry(self, customer: str, record_id: str) -> Entry | None:
        with self._lock:
            return self._held.get((customer, record_id))

    # --- the check of every entry --------------------------------------------------------------

    def recheck(self, entry: Entry) -> str:
        """``"unchanged"``, ``"changed"`` or ``"elsewhere"``, from the entry's evidence as it is now."""
        held = self.opened(entry.customer, entry.record.record_id)
        if held is None:
            return "elsewhere"
        salt, plaintext = held
        changed = not opens_address(entry.record.payload_hash, salt, plaintext)
        if changed or entry.changed:
            with self._lock:
                entry.read(plaintext)  # what it says now, beside the word that this is not what was recorded
                entry.changed = changed
                self.revision += 1
        return "changed" if changed else "unchanged"

    def check(self, *, wait: bool = False) -> None:
        """Check every entry in the background, unless a check is under way; ``wait`` for a test."""
        with self._lock:
            if self.checked.running:
                return
            self.checked = Check(running=True, of=len(self._newest), at=None)
        self._apart(self._check, wait)

    def _apart(self, work: Callable[[], None], wait: bool) -> None:
        if wait:
            work()
        else:
            threading.Thread(target=work, name="tallwright-local-check", daemon=True).start()

    def _check(self) -> None:
        going, entries = self.checked, self.all()
        found = Check(of=len(entries))
        try:
            broken: set[tuple[str, str]] = set()
            for book in self._ledger.books():
                audit = book.audit()
                broken |= {(book.customer, record_id) for record_id in audit.changed}
                found.missing += audit.missing
                if not audit.readable:
                    found.unreadable.append(book.customer)
            for number, entry in enumerate(entries, 1):
                at = (entry.customer, entry.record.record_id)
                state = self.recheck(entry)
                found.elsewhere += state == "elsewhere"
                if state == "changed" or at in broken:
                    found.changed.append(at)
                    entry.changed = True
                going.done = number
            found.size = sum(file.stat().st_size for file in self._ledger.home.rglob("*") if file.is_file())
            found.done, found.at = len(entries), now()
        finally:
            with self._lock:
                self.checked = found
                self.revision += 1


__all__ = ["SIMULATED", "Check", "Conversation", "Entries", "Entry", "conversation_of", "preview", "what_happened"]
