# SPDX-License-Identifier: Apache-2.0
"""Records made in the middle of an agent's turn, written and sent by a thread of the SDK's own.

What the integrations record best effort (a model call, a tool call, what a tool returned) happens while the
agent is in a turn, a voice agent's among them, where any wait is a defect. ``client.submit`` returns once the
evidence is safe, and keeping it safe takes the disk's time (a file and its ``fsync``) or the network's (an S3
``PUT``). So the integrations hand each record here: the caller's thread copies what the record is made of,
names the client it goes to, queues it and returns. One thread of the SDK's own takes the queue in order, makes
each record (``client.submit``: the evidence, then the sending in the background) and sends nothing itself.

- **Nothing on the caller's thread waits.** Putting a record is a copy and a queue: no file, no network, no lock
  held across either. An event loop is never blocked and a turn gains no round trip.
- **The order is kept**, one record after another, as they were handed over.
- **Bounded.** A record handed over while ``QUEUE_SIZE`` wait already is not recorded, and the
  ``tallwright_cloud`` logger says so, by what it was and never with content.
- **Not lost at the end.** ``tallwright_cloud.flush()`` and ``close()`` wait for the queue first, then for the
  clients; a process that ends waits up to ``EXIT_TIMEOUT`` seconds for it. What is still arriving then (a model's
  answer the program stopped reading, :func:`arriving`) is recorded as far as it came.

A failure to make a record (a client that cannot be named, a store that refuses) is logged by its type and the
next record is made all the same: these are best-effort records, as the integrations' own are. A record that
must not be lost before an action is taken is ``capture``'s, on the caller's thread, by design.
"""

from __future__ import annotations

import atexit
import logging
import os
import threading
import time
import weakref
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from .ids import Session, current_agent, current_session

LOG = logging.getLogger("tallwright_cloud")

#: How many records may wait for the thread; one handed over while this many wait is not recorded, and said.
QUEUE_SIZE = 4096
#: How long a process that ends waits for the queue, in seconds.
EXIT_TIMEOUT = 10.0

#: What a record goes to: called on the SDK's thread, it gives the client (``hub.bound``).
Bound = Callable[[], Any]


@dataclass(frozen=True)
class _Record:
    what: str
    client: Bound
    #: Builds the record's contents on the SDK's thread: each content and its ``action_type``, or None for context.
    build: Callable[[], list[tuple[Any, str | None]]]
    actor_authority: str | None = None
    #: The session the work was in where it was handed over (``tallwright_cloud.session``), named on the SDK's thread.
    session: Session | None = None
    #: The agent that was at work there (``tallwright_cloud.customer``), named on the SDK's thread.
    agent: str | None = None


@dataclass(eq=False)
class Handoff:
    """A queue of records and the one thread that makes them. ``inline`` makes each one as it is handed over, on
    the caller's thread: for a short script, and for tests that are about something else."""

    inline: bool = False
    size: int = QUEUE_SIZE
    _lock: threading.Condition = field(default_factory=threading.Condition, init=False)
    _queue: deque[_Record] = field(default_factory=deque, init=False)
    _taken: int = field(default=0, init=False)
    _done: int = field(default=0, init=False)
    _thread: threading.Thread | None = field(default=None, init=False)
    _pid: int = field(default_factory=os.getpid, init=False)

    def put(self, what: str, client: Bound, build: Callable[[], list[tuple[Any, str | None]]], actor_authority: str | None = None) -> None:
        """Queue one handing-over: ``build`` and ``client`` are called on the SDK's thread, in order. Never waits."""
        record = _Record(what, client, build, actor_authority, current_session.get(), current_agent.get())
        if self.inline:
            _make(record)
            return
        self._forked()
        with self._lock:
            if len(self._queue) >= self.size:
                full = True
            else:
                full = False
                self._queue.append(record)
                self._taken += 1
                self._ensure()
                self._lock.notify_all()
        if full:
            LOG.warning("%s was not recorded: %d records wait to be made already (best effort)", what, self.size)

    def ready(self) -> None:
        """Start the thread, so that the end of the process waits for what is handed over until then."""
        if not self.inline:
            self._forked()
            with self._lock:
                self._ensure()

    def drain(self, timeout: float | None = 30.0) -> int:
        """Wait up to ``timeout`` seconds until every record handed over so far is made; how many are still not."""
        self._forked()
        if threading.current_thread() is self._thread:
            # Asked while a record is being made (a client's on_problem): nothing it waited for could finish.
            with self._lock:
                return self._taken - self._done
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._lock:
            wanted = self._taken
            while self._done < wanted:
                left = None if deadline is None else deadline - time.monotonic()
                if left is not None and left <= 0:
                    break
                self._lock.wait(left)
            return wanted - self._done

    def _forked(self) -> None:
        """In the child of a fork, an empty queue and no thread: the parent's are the parent's to finish."""
        if self._pid != os.getpid():
            self._pid = os.getpid()
            self._lock = threading.Condition()
            self._queue = deque()
            self._taken = self._done = 0
            self._thread = None

    def _ensure(self) -> None:
        if self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(target=self._run, name="tallwright-handoff", daemon=True)
            self._thread.start()
            _at_exit(self)

    def _run(self) -> None:
        # The lock and queue this thread was started for. After a fork the child gets new ones (`_forked`) and a
        # thread of its own; read through `self`, a thread still waiting in the parent's generation would wait on
        # a lock it never acquired.
        lock, queue = self._lock, self._queue
        while True:
            with lock:
                while not queue:
                    lock.wait()
                record = queue.popleft()
            _make(record)
            with lock:
                self._done += 1
                lock.notify_all()


def _make(record: _Record) -> None:
    started, acting = current_session.set(record.session), current_agent.set(record.agent)
    try:
        client = record.client()
        for content, action_type in record.build():
            if action_type is None:
                client.submit(content)
            elif record.actor_authority is None:
                client.submit(content, action_type=action_type)
            else:
                client.submit(content, action_type=action_type, actor_authority=record.actor_authority)
    except Exception as failed:  # noqa: BLE001 - best effort must not end the thread, and says so
        LOG.warning("%s was not recorded: %s (best effort)", record.what, type(failed).__name__)
    finally:
        current_session.reset(started)
        current_agent.reset(acting)


class Arriving(Protocol):
    """Something that hands over its record once it has ended: a streamed answer."""

    def end(self) -> None: ...


#: What was begun and has not ended; held weakly, so what the program drops is let go.
_arriving: weakref.WeakSet[Any] = weakref.WeakSet()


def arriving(one: Arriving) -> None:
    """``one`` hands over its record when it ends, and at the end of the process if nothing ended it before."""
    _arriving.add(one)
    HANDOFF.ready()


def end_arriving() -> None:
    """Have everything still arriving hand over what it has: for ``close()`` and the end of the process."""
    for one in list(_arriving):
        one.end()


_waited_for: list[Handoff] = []


def _at_exit(handoff: Handoff) -> None:
    """Once per queue: a process that ends waits for what it handed over, before the sending's own wait.

    Registered when the thread first starts, so after the sender's own (``sender.py``): ``atexit`` runs the last
    registered first, and the records are made before the sender delivers what is queued.
    """
    if not any(one is handoff for one in _waited_for):
        _waited_for.append(handoff)
        atexit.register(_end, handoff)


def _end(handoff: Handoff) -> None:
    end_arriving()
    handoff.drain(EXIT_TIMEOUT)


#: The queue the integrations hand their records to.
HANDOFF = Handoff()


def hand(what: str, client: Bound, build: Callable[[], list[tuple[Any, str | None]]], actor_authority: str | None = None) -> None:
    """Hand one record (or several, from one event) to :data:`HANDOFF`; see the module's docstring."""
    HANDOFF.put(what, client, build, actor_authority)


def drain(timeout: float | None = 30.0) -> int:
    """Wait for :data:`HANDOFF`'s queue; how many records are still not made."""
    return HANDOFF.drain(timeout)
