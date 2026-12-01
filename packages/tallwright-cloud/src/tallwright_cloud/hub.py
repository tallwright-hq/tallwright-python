# SPDX-License-Identifier: Apache-2.0
"""``init()`` once, then record: the one line the established SDKs ask for (Sentry's ``sentry_sdk.init``).

    import tallwright_cloud as tallwright

    tallwright.init()                          # reads TALLWRIGHT_KEY
    tallwright.submit({"slot": "09:00"}, action_type="appointment.booked")

    with tallwright.customer("4711"):          # an agent that serves many end customers
        tallwright.submit(...)                 # recorded in customer 4711's own Environment

``TALLWRIGHT_KEY`` is the account's recording key (``tw_…``): every end customer records under its own
key, derived from it, into its own Environment, made the first time that customer records
(``onekey.py``). Without :func:`customer`, records go to the customer ``default``. An Environment's own
key (``fk_…``) still works here too, with ``TALLWRIGHT_INGEST``: everything goes to that one Environment.

**Where the evidence is kept** is ``./tallwright-evidence`` unless ``evidence=`` or ``TALLWRIGHT_EVIDENCE``
says otherwise. The salts are kept there and a record whose salt is lost can never be opened again, so a
container gives it a volume, or an :class:`~tallwright_cloud.store.S3Evidence` is passed.

**Which customer** is a context variable: set by ``with customer(...)`` (or :func:`set_customer` where a
block is awkward) in the code that knows whose call or request this is, and read where a record is made.
A thread started inside the block does not see it; the adapters read it where the agent runs.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

from . import auto
from .client import Capture, Problem, Tallwright
from .ids import checked_ref
from .onekey import Customers, is_record_key
from .sender import Flushed
from .store import EvidenceStore

#: The customer a record made outside any :func:`customer` block is recorded for.
DEFAULT_CUSTOMER = "default"
#: Where evidence is kept unless told otherwise.
DEFAULT_EVIDENCE = "./tallwright-evidence"

_customer: ContextVar[str | None] = ContextVar("tallwright_customer", default=None)
_recorder: Customers | Tallwright | None = None
_integrations: tuple[str, ...] = ()


def init(
    key: str | None = None,
    *,
    evidence: str | os.PathLike[str] | EvidenceStore | None = None,
    ingest: str | None = None,
    app: str | None = None,
    timeout: float = 30.0,
    on_problem: Problem | None = None,
    integrations: bool = True,
) -> Customers | Tallwright:
    """Set up recording for this process; what records. Called again, it replaces the one before.

    ``integrations`` turns on every installed framework integration (``auto.py``): LangGraph, the OpenAI Agents
    SDK, MCP and OpenTelemetry (LiveKit included) are then recorded without a line of their own. Call it as early
    as you can, before your agent framework is imported or used.
    """
    global _recorder, _integrations
    key = key or os.environ.get("TALLWRIGHT_KEY")
    if not key:
        raise ValueError("no key: pass key=, or set TALLWRIGHT_KEY to your recording key (tw_…) from Settings · Account keys")
    kept = evidence if evidence is not None else (os.environ.get("TALLWRIGHT_EVIDENCE") or DEFAULT_EVIDENCE)
    if is_record_key(key):
        made: Customers | Tallwright = Customers(key, kept, ingest=ingest, app=app, timeout=timeout, on_problem=on_problem)
    else:
        made = Tallwright(ingest, key, kept, timeout=timeout, on_problem=on_problem)
    del key
    if _recorder is not None:
        _recorder.close()
    _recorder = made
    if integrations and not _integrations:
        # Turned on once per process: what an integration turns on records through `recorder`, which is always
        # the recorder of the latest init().
        _integrations = auto.enable(recorder)
    return made


def integrations() -> tuple[str, ...]:
    """The integrations :func:`init` turned on in this process, by the name pip installs them under."""
    return _integrations


@contextmanager
def customer(ref: str) -> Iterator[str]:
    """Everything recorded inside this block is recorded for ``ref``, your own id for the end customer."""
    token = _customer.set(checked_ref(ref))
    try:
        yield ref
    finally:
        _customer.reset(token)


def set_customer(ref: str | None) -> None:
    """For the rest of this context (this request, this task), records are for ``ref``; ``None`` for the default."""
    _customer.set(None if ref is None else checked_ref(ref))


def current() -> Tallwright:
    """The client that records here and now: the current customer's, or the one Environment's."""
    if _recorder is None:
        raise RuntimeError("tallwright_cloud.init() has not been called in this process")
    ref = _customer.get()
    if isinstance(_recorder, Customers):
        return _recorder.client(ref or DEFAULT_CUSTOMER)
    if ref is not None:
        raise ValueError(
            f"records for customer {ref!r} need the account's recording key (tw_…): an Environment's own key "
            "records for that one Environment only"
        )
    return _recorder


def submit(content: object, **options: Any) -> str:
    """Record ``content`` for the current customer, without waiting for the door; the record's name."""
    return current().submit(content, **options)


def capture(content: object, **options: Any) -> Capture:
    """Record ``content`` for the current customer and wait for the door's receipt."""
    return current().capture(content, **options)


def flush(timeout: float | None = 30.0) -> Flushed:
    """Wait up to ``timeout`` seconds for what was submitted; what is still to be sent."""
    if _recorder is None:
        raise RuntimeError("tallwright_cloud.init() has not been called in this process")
    return _recorder.flush(timeout)


def close(timeout: float | None = 10.0) -> None:
    """Flush and stop sending; what is left stays pending in the evidence for the next process."""
    global _recorder
    if _recorder is not None:
        _recorder.close(timeout)
        _recorder = None


def resolved(client: Any) -> Any:
    """Where a record made here and now goes: :data:`recorder` as the current customer's client, any other as it is.

    For an adapter that hands its records to a thread of its own (``tallwright-otel``): it resolves on the thread
    that knows whose call this is, and records there with what it resolved.
    """
    return current() if client is recorder else client


class _Current:
    """Whatever records here and now, for an adapter that takes a client: ``TallwrightHooks(tallwright.recorder)``.

    Not called ``client``: that is this package's module of that name, and an attribute of the same name
    would shadow it for every ``import tallwright_cloud.client``."""

    def __getattr__(self, name: str) -> Any:
        return getattr(current(), name)

    def flush(self, timeout: float | None = 30.0) -> Flushed:
        """What every customer's client submitted, not only the current one's: :func:`flush`.

        Before :func:`init` there is nothing to wait for, and an adapter's shutdown is told so rather than raised at.
        """
        return Flushed(0) if _recorder is None else flush(timeout)

    def __repr__(self) -> str:
        return "tallwright_cloud.recorder (the current customer's client)"


recorder = _Current()
