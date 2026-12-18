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
The key is read from the environment, and from ``./.env`` when the environment does not have it: the file
``tallwright-cloud setup`` writes (``envfile.py``).

**Where the evidence is kept** is ``./tallwright-evidence`` unless ``evidence=`` or ``TALLWRIGHT_EVIDENCE``
says otherwise. The salts are kept there and a record whose salt is lost can never be opened again, so a
container gives it a volume, or an :class:`~tallwright_cloud.store.S3Evidence` is passed.

**Which customer** is a context variable: set by ``with customer(...)`` (or :func:`set_customer` where a
block is awkward) in the code that knows whose call or request this is, and read where a record is made.
A thread started inside the block does not see it; the adapters read it where the agent runs.

**Never in the program's way.** Without a key, Tallwright is off, as Sentry's SDK is without a DSN: one
WARNING names where the key comes from, and the program runs unrecorded. A start-up problem (evidence that
cannot be kept, a key or an address that cannot be used) is an ERROR in the log, in the words of the
refusal, and leaves Tallwright off the same way: inside a voice agent's entrypoint, a raise would end the
call. While off, :func:`submit`, :func:`flush`, :func:`close`, :func:`customer` and :func:`set_customer` do
nothing, and :func:`capture` and :func:`current`, which promise a receipt and a client, raise
:class:`~tallwright_cloud.errors.TallwrightOff`, saying why.
"""

from __future__ import annotations

import logging
import os
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any

from . import auto, envfile, handoff, local, store
from .client import Capture, Problem, Tallwright
from .errors import EvidenceError, TallwrightOff
from .ids import Session, agent_named, checked_ref, current_agent, current_session
from .onekey import NAME_LIMIT, Customers, display_name, is_record_key
from .sender import Flushed
from .store import EvidenceStore

#: The customer a record made outside any :func:`customer` block is recorded for.
DEFAULT_CUSTOMER = "default"
#: Where evidence is kept unless told otherwise.
DEFAULT_EVIDENCE = "./tallwright-evidence"
#: The file ``tallwright-cloud setup`` writes, read for what the environment does not have; and what is read from it.
DOTENV = ".env"
FROM_DOTENV = ("TALLWRIGHT_KEY", "TALLWRIGHT_EVIDENCE")

LOG = logging.getLogger("tallwright_cloud")

_customer: ContextVar[str | None] = ContextVar("tallwright_customer", default=None)
_framework: ContextVar[str | None] = ContextVar("tallwright_framework", default=None)
#: How many model calls another integration said, here, it records (:func:`note_recorded`).
_noted: ContextVar[int] = ContextVar("tallwright_noted", default=0)
#: What other integrations say about the model call made here and now (:func:`recorded_elsewhere`).
_elsewhere: list[Callable[[], str | None]] = []
#: The name each end customer was given (:func:`customer`), for the backoffice when it makes its Environment.
_names: dict[str, str] = {}
_recorder: Customers | Tallwright | None = None
_integrations: tuple[str, ...] = ()
#: Why Tallwright is off in this process, as :func:`init` logged it; None while it records, and before ``init()``.
_off: str | None = None

#: What :func:`init` says when it finds no key: where one comes from.
NO_KEY = (
    "no key: pass key=, set TALLWRIGHT_KEY to your recording key (tw_…) from Settings · Account keys, "
    "or run tallwright-cloud setup here, which writes it into .env"
)


def init(
    key: str | None = None,
    *,
    evidence: str | os.PathLike[str] | EvidenceStore | None = None,
    ingest: str | None = None,
    app: str | None = None,
    timeout: float = 30.0,
    on_problem: Problem | None = None,
    integrations: bool = True,
) -> Customers | Tallwright | None:
    """Set up recording for this process; what records, or None when Tallwright is off. Called again, it replaces
    the one before.

    The key is ``key``, else ``TALLWRIGHT_KEY``; the evidence ``evidence``, else ``TALLWRIGHT_EVIDENCE``, else
    ``./tallwright-evidence``. A variable the environment does not have is read from ``./.env`` (what
    ``tallwright-cloud setup`` writes), those two and no other; the environment always wins, and the file is
    never written.

    ``integrations`` turns on every installed framework integration (``auto.py``): LangGraph, the OpenAI Agents
    SDK, MCP and OpenTelemetry (LiveKit included), and the OpenAI and Anthropic clients called directly, are then
    recorded without a line of their own. Call it as early as you can, before your agent framework is imported or
    used. It imports none of them: each is turned on where the program imports it, at once if it has already
    (``imports.py``), so on a voice agent's event loop ``init()`` waits for no import of a module the agent never uses.

    It never raises for what it finds. Without a key, Tallwright is off: a WARNING on the ``tallwright_cloud``
    logger says where the key comes from, no integration is turned on and nothing is recorded. A start-up
    problem (evidence that cannot be kept, such as a folder on a file system that ends with its container or a
    bucket that fails its check; a key or an address that cannot be used) is logged as an ERROR, in the words of
    the refusal, and leaves Tallwright off the same way; ``tallwright-cloud doctor`` reports it too. A recorder
    set up before is closed either way.
    """
    global _recorder, _integrations, _off
    missing = [name for name, given in (("TALLWRIGHT_KEY", bool(key)), ("TALLWRIGHT_EVIDENCE", evidence is not None)) if not given]
    settings = _settings(missing)
    key = key or settings.get("TALLWRIGHT_KEY")
    if not key:
        _turned_off(NO_KEY, logging.WARNING)
        return None
    # In Local Mode the evidence is kept where its page reads it, whatever folder the agent runs in.
    default = str(local.evidence()) if key == local.KEY else DEFAULT_EVIDENCE
    kept = evidence if evidence is not None else (settings.get("TALLWRIGHT_EVIDENCE") or default)
    try:
        made = _recorder_for(key, kept, ingest=ingest, app=app, timeout=timeout, on_problem=on_problem)
    except Exception as failed:  # noqa: BLE001 - a start-up problem is said loudly and never ends the program
        del key
        _turned_off(str(failed) or type(failed).__name__, logging.ERROR)
        return None
    del key
    if _recorder is not None:
        _recorder.close()
    _recorder, _off = made, None
    if integrations and not _integrations:
        # Turned on once per process: what an integration turns on records through `recorder`, which is always
        # the recorder of the latest init().
        _integrations = auto.enable(recorder)
    return made


def _recorder_for(
    key: str,
    kept: str | os.PathLike[str] | EvidenceStore,
    *,
    ingest: str | None,
    app: str | None,
    timeout: float,
    on_problem: Problem | None,
) -> Customers | Tallwright:
    """What records with ``key``, keeping the evidence in ``kept``; raises what stands in its way, which
    :func:`init` logs."""
    if isinstance(kept, str) and kept.startswith("s3://"):
        kept = store.s3_evidence(kept)
    elif isinstance(kept, (str, os.PathLike)) and store.ends_with_container(kept):
        LOG.warning(
            "the evidence is kept in %s, in this container's own file system: this folder ends with the container, "
            "and every record's evidence with it. Mount a volume there, or keep it in a bucket of your own with "
            "TALLWRIGHT_EVIDENCE=s3://bucket/prefix",
            kept,
        )
    if is_record_key(key) or key == local.KEY:
        made: Customers | Tallwright = Customers(
            key, kept, ingest=ingest, app=app, timeout=timeout, on_problem=on_problem, names=_names.get
        )
    else:
        made = Tallwright(ingest, key, kept, timeout=timeout, on_problem=on_problem)
    if key == local.KEY and isinstance(made, Customers):
        if why := local.start(made.url):
            made.close()
            raise OSError(why)
        if sys.stderr is not None:  # a program without a window has none
            sys.stderr.write(f"Tallwright Local Mode: recording on this computer. See it at {made.url}\n")
    del key
    if isinstance(kept, store.S3Evidence) and (problems := kept.check()):
        # Once, before anything records: a bucket that replaces what it was told to create only if absent would
        # replace a salt without a word, and one that cannot be written or listed keeps nothing it can send.
        made.close()
        raise EvidenceError(f"the evidence cannot be kept in {kept.locate('')}: " + "; ".join(problems))
    return made


def _turned_off(why: str, level: int) -> None:
    """Tallwright off in this process, and the log told why, once: what :func:`init` does instead of raising."""
    global _recorder, _off
    if _recorder is not None:
        _recorder.close()
        _recorder = None
    _off = why
    LOG.log(level, "Tallwright is off, nothing is recorded: %s", why)


def _settings(names: list[str]) -> dict[str, str]:
    """``names`` (of :data:`FROM_DOTENV`), from the environment, and from ``./.env`` for one it lacks.

    ``.env`` is not read when nothing is missing. One that cannot be read is said in the log and read as empty:
    a file the process cannot open is not the place its settings were meant to come from.
    """
    found = {name: os.environ[name] for name in names if os.environ.get(name)}
    lacking = [name for name in names if name not in found]
    if not lacking:
        return found
    try:
        held = envfile.read(Path(DOTENV), lacking)
    except OSError as failed:
        LOG.warning("./%s could not be read (%s): %s not read from it", DOTENV, type(failed).__name__, " and ".join(lacking))
        held = {}
    return {**{name: value for name, value in held.items() if value}, **found}


def integrations() -> tuple[str, ...]:
    """The integrations :func:`init` turned on in this process: the name pip installs each under, and for the
    model clients this package records itself, the client's (``openai``, ``anthropic``)."""
    return _integrations


@contextmanager
def recorded_by(framework: str) -> Iterator[None]:
    """Model calls made inside this block are the framework's, and its integration records them.

    For the framework integrations: they wrap their framework's model call in this, so the OpenAI and Anthropic
    clients, which the framework calls underneath, are not recorded a second time (``providers``).
    """
    token = _framework.set(framework)
    try:
        yield
    finally:
        _framework.reset(token)


def framework() -> str | None:
    """The integration that records the model call made here and now, if one does: the framework whose model call
    this is (:func:`recorded_by`), or another integration that says so (:func:`recorded_elsewhere`)."""
    marked = _framework.get()
    if marked is not None:
        return marked
    for check in _elsewhere:
        try:
            said = check()
        except Exception:  # noqa: BLE001 - asking must never break the call it is asked about
            said = None
        if said:
            return said
    return None


def recorded_elsewhere(check: Callable[[], str | None]) -> None:
    """For an integration that records model calls by other means (``tallwright-otel``, by their spans):
    ``check()``, asked where a model call is made, names it when it records that call. Given once."""
    if check not in _elsewhere:
        _elsewhere.append(check)


def note_recorded() -> None:
    """Said by such an integration where it sees, inside a model call, what it will record that call by (a span
    it records starts or ends there); the OpenAI and Anthropic clients then leave the call to it."""
    _noted.set(_noted.get() + 1)


def noted() -> int:
    """How many times :func:`note_recorded` was said here: a model call compares it before and after."""
    return _noted.get()


def _named(ref: str, name: str | None) -> str:
    checked = checked_ref(ref)
    if name is not None:
        # A NAME NEVER ENDS THE PROGRAM (Sentry cuts a long tag value; it does not raise). `customer()` runs in the
        # middle of the customer's own work — a call, a request, a job — so a name the backoffice would not take is
        # cut to its 60 characters, or left out when there is nothing to show, and the log says so. The ref stays
        # strict: it names the folder the evidence is kept in, and a wrong one is a programming error.
        try:
            _names[checked] = display_name(name)
        except (TypeError, ValueError):
            shown = name.strip()[:NAME_LIMIT].rstrip() if isinstance(name, str) else ""
            if shown:
                _names[checked] = shown
            how = "it is cut to that" if shown else "it is left out, and the Environment is named by the ref"
            LOG.warning("customer %s: its name is 1 to %d characters of text; %s", checked, NAME_LIMIT, how)
    return checked


@contextmanager
def customer(ref: str, name: str | None = None, *, agent: str | int | None = None) -> Iterator[str]:
    """Everything recorded inside this block is recorded for ``ref``, your own id for the end customer.

    ``agent`` is your own id for the agent that is at work, when the customer has more than one: every entry says it,
    and the backoffice shows and filters by it. Without it, no agent is named.

    ``name`` is what your screens call the customer: the backoffice names the customer's Environment by it when
    its first record makes it. A name given later changes nothing that was made; ``ref`` stays the key, and the
    folder the customer's evidence is kept in. While Tallwright is off, it does nothing.
    """
    if _off is not None:
        yield ref
        return
    token, acting = _customer.set(_named(ref, name)), current_agent.set(agent_named(agent))
    try:
        yield ref
    finally:
        _customer.reset(token)
        current_agent.reset(acting)


@contextmanager
def agent(agent_id: str | int | None) -> Iterator[None]:
    """Everything recorded inside this block was done by ``agent_id``, your own id for the agent.

    For agents that hand over to each other within one conversation, and for an account with one customer; otherwise
    ``customer(ref, agent=...)`` says both in one line. Inside a ``customer`` block, not around it: a customer starts
    with the agent it names. While Tallwright is off, it does nothing.
    """
    token = current_agent.set(None if _off is not None else agent_named(agent_id))
    try:
        yield
    finally:
        current_agent.reset(token)


@contextmanager
def session() -> Iterator[str]:
    """Everything recorded inside this block is one run: one conversation, one request, one job.

    A server that answers many conversations in one process records them all in one session otherwise, and the
    backoffice shows a run per session (Langfuse groups traces into sessions the same way). Inside, records are
    named and numbered in a session of their own, from 000001, and an async task started inside carries it.
    Yields the session's name, which is in the name of every record made inside. While Tallwright is off it
    changes nothing anybody sees.

        with tallwright.session():
            answer(conversation)
    """
    started = Session()
    token = current_session.set(started)
    try:
        yield started.name
    finally:
        current_session.reset(token)


def set_customer(ref: str | None, name: str | None = None, *, agent: str | int | None = None) -> None:
    """For the rest of this context (this request, this task), records are for ``ref``; ``None`` for the default.
    ``name`` and ``agent`` as in :func:`customer`. While Tallwright is off, it does nothing."""
    if _off is None:
        _customer.set(None if ref is None else _named(ref, name))
        current_agent.set(agent_named(agent))


def set_agent(agent_id: str | int | None) -> None:
    """For the rest of this context, what is recorded was done by ``agent_id``; ``None`` names no agent. As in
    :func:`agent`, for where a block is awkward."""
    if _off is None:
        current_agent.set(agent_named(agent_id))


def _client_of(ref: str | None) -> Tallwright:
    if _recorder is None:
        if _off is not None:
            raise TallwrightOff(_off)
        raise RuntimeError("tallwright_cloud.init() has not been called in this process")
    if isinstance(_recorder, Customers):
        return _recorder.client(ref or DEFAULT_CUSTOMER)
    if ref is not None:
        raise ValueError(
            f"records for customer {ref!r} need the account's recording key (tw_…): an Environment's own key "
            "records for that one Environment only"
        )
    return _recorder


def current() -> Tallwright:
    """The client that records here and now: the current customer's, or the one Environment's. While Tallwright
    is off there is none, and :class:`~tallwright_cloud.errors.TallwrightOff` says why."""
    return _client_of(_customer.get())


class _Nowhere:
    """Where a best-effort record made while Tallwright is off goes: nowhere, and nothing is said about it."""

    def submit(self, content: object, **options: Any) -> None:
        return None

    async def asubmit(self, content: object, **options: Any) -> None:
        return None


_NOWHERE = _Nowhere()


def bound(client: Any) -> Callable[[], Any]:
    """``client`` as a thread of the SDK's own reaches it (``handoff.py``): :data:`recorder` as the client of the
    customer named here and now, which that thread could not tell, any other as it is. While Tallwright is off,
    :data:`recorder` reaches nowhere: an integration turned on before keeps recording into nothing."""
    if client is not recorder:
        return lambda: client
    if _off is not None:
        return lambda: _NOWHERE
    ref = _customer.get()
    return lambda: _client_of(ref)


def submit(content: object, **options: Any) -> str | None:
    """Record ``content`` for the current customer, without waiting for the door; the record's name. While
    Tallwright is off, nothing is recorded and it returns None."""
    if _off is not None:
        return None
    return current().submit(content, **options)


def capture(content: object, **options: Any) -> Capture:
    """Record ``content`` for the current customer and wait for the door's receipt. While Tallwright is off it
    raises :class:`~tallwright_cloud.errors.TallwrightOff`: no receipt can come, and none is pretended."""
    return current().capture(content, **options)


def flush(timeout: float | None = 30.0) -> Flushed:
    """Wait up to ``timeout`` seconds for what was submitted; what is still to be sent.

    First for the records the integrations handed to the SDK's own thread (``handoff.py``), then for the sending.
    While Tallwright is off there is nothing to wait for.
    """
    if _recorder is None:
        if _off is not None:
            return Flushed(0)
        raise RuntimeError("tallwright_cloud.init() has not been called in this process")
    started = time.monotonic()
    unmade = handoff.drain(timeout)
    flushed = _recorder.flush(None if timeout is None else max(0.0, timeout - (time.monotonic() - started)))
    return Flushed(flushed.pending + unmade, flushed.stopped)


def close(timeout: float | None = 10.0) -> None:
    """Flush and stop sending; what is left stays pending in the evidence for the next process. While Tallwright
    is off, it does nothing, and Tallwright stays off until :func:`init` is called again."""
    global _recorder
    if _recorder is not None:
        handoff.end_arriving()
        handoff.drain(timeout)
        _recorder.close(timeout)
        _recorder = None


def resolved(client: Any) -> Any:
    """Where a record made here and now goes: :data:`recorder` as the current customer's client, any other as it is.

    For an adapter that hands its records to a thread of its own (``tallwright-otel``): it resolves on the thread
    that knows whose call this is, and records there with what it resolved. While Tallwright is off,
    :data:`recorder` resolves to nowhere, as in :func:`bound`.
    """
    if client is not recorder:
        return client
    return _NOWHERE if _off is not None else current()


class _Current:
    """Whatever records here and now, for an adapter that takes a client: ``TallwrightHooks(tallwright.recorder)``.

    While Tallwright is off, ``submit`` and ``asubmit`` record nothing, as :func:`submit` does, and anything that
    promises more (``capture``, a status) raises :class:`~tallwright_cloud.errors.TallwrightOff`.

    Not called ``client``: that is this package's module of that name, and an attribute of the same name
    would shadow it for every ``import tallwright_cloud.client``."""

    def __getattr__(self, name: str) -> Any:
        if _off is not None and name in ("submit", "asubmit"):
            return getattr(_NOWHERE, name)
        return getattr(current(), name)

    def flush(self, timeout: float | None = 30.0) -> Flushed:
        """What every customer's client submitted, not only the current one's: :func:`flush`.

        Before :func:`init` there is nothing to wait for, and an adapter's shutdown is told so rather than raised at.
        """
        return Flushed(0) if _recorder is None else flush(timeout)

    def __repr__(self) -> str:
        return "tallwright_cloud.recorder (the current customer's client)"


recorder = _Current()

