# SPDX-License-Identifier: Apache-2.0
"""Cloud Proof from OpenTelemetry: a span processor that hands a client the GenAI spans your tracing has.

    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.sampling import ALWAYS_ON
    from tallwright_cloud import Tallwright
    from tallwright_otel import install

    provider = TracerProvider(sampler=ALWAYS_ON)
    install(provider, Tallwright(ingest_url, archive_key, "./tallwright-evidence"))

Any instrumentation that follows the OpenTelemetry semantic conventions for generative AI feeds it. It
decides when to hand the client an event and what content to hand it, and nothing else
(https://docs.tallwright.com/adapters):

- an ``execute_tool`` span: the tool and its arguments as an action (``action_type`` = the tool's name),
  then what it returned, or the type of its error, as context;
- a ``chat``, ``text_completion`` or ``generate_content`` span: what the model received, and in the same
  record what it answered (``gen_ai.output.messages``), as context. The answer is where a promise to a
  customer stands, and the last one of a conversation has no next request to carry it.

Each record carries the moment the span gives (``timestamp``), and its content names the trace and the
span, so a record and the trace it came from can be found from each other.

**What it cannot do, by construction.** A span reaches a processor when it ENDS, after the tool ran, so
this adapter records an action afterwards and can never stop one: it offers no fail-closed mode, and a
deployment that must not act unrecorded uses a framework adapter instead. A span that was not sampled
never reaches any processor, so :func:`install` refuses a provider whose sampler can drop one; sample in
your collector instead. Arguments, results and messages are opt-in in the conventions: what a span did
not carry is named in ``absent``, never guessed. The same part types are kept of the answer as of the
input, a reasoning part left out and named in ``omitted_parts``, and named credential keys are withheld
from both (``withheld_argument_keys``, ``withheld_reply_keys``).

**Off the agent's thread.** A span ends on the thread that ran it, a voice agent's event loop among them,
and writing a record's evidence takes the disk's time (``fsync``). So ``on_end`` copies what the records are
made of and queues it, and one thread of the processor's own makes them, in the order the spans ended, as
the SDK's batch span processor exports. :meth:`TallwrightSpanProcessor.force_flush` and ``shutdown`` wait for
that queue, then for the client: call one at the end of a run. A span that ends while ``QUEUE_SIZE`` spans
wait already is not recorded, and the logger says so, by its operation and never with content.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from opentelemetry import trace
from opentelemetry.context import Context
from opentelemetry.sdk.trace import ReadableSpan, Span, SpanProcessor, TracerProvider
from opentelemetry.sdk.trace.sampling import ALWAYS_ON
from tallwright_cloud import Tallwright, hub
from tallwright_cloud.hub import resolved
from tallwright_cloud.ids import Session, agent_unless_named, current_agent, current_session
from tallwright_core.redact import CREDENTIAL_KEYS, scrub

LOG = logging.getLogger("tallwright_otel")

#: How far up from the current span a model call's span is looked for (:meth:`TallwrightSpanProcessor.covers`).
MAX_DEPTH = 8

#: The operations whose spans carry what a model received, and what it answered.
INFERENCE = frozenset({"chat", "text_completion", "generate_content"})
#: Where an inference span carries the model's answer: the conventions' name, which LiveKit Agents (1.8) sets on
#: its ``llm_request`` span too, once the stream has ended and before the span does.
OUTPUT = "gen_ai.output.messages"

#: The message parts committed to (the conventions' part types). A ``reasoning`` part, or a type that does
#: not exist yet, is replaced by a marker and named in ``omitted_parts``.
PART_TYPES = frozenset({"text", "tool_call", "tool_call_response", "blob", "file", "uri"})
OMITTED = "[omitted: not a recorded message-part type]"

#: How many ended spans may wait for the processor's thread, the SDK's batch span processor's default. A span
#: that ends while this many wait is not recorded, and a warning says so.
QUEUE_SIZE = 2048
#: How long ``shutdown`` waits, in seconds: for the queue, then for the client.
SHUTDOWN_TIMEOUT = 30.0


class SamplerDropsSpans(ValueError):
    """The provider's sampler can drop a span, and a dropped span would be an action nobody recorded."""


def _when(nanoseconds: int | None) -> str | None:
    if nanoseconds is None:
        return None
    return datetime.fromtimestamp(nanoseconds / 1e9, tz=timezone.utc).isoformat()


def _where(span: ReadableSpan) -> dict[str, str | None]:
    context = span.get_span_context()
    if context is None:
        return {"trace_id": None, "span_id": None}
    return {"trace_id": format(context.trace_id, "032x"), "span_id": format(context.span_id, "016x")}


@dataclass(frozen=True)
class _Ended:
    """What a span's records are made of, copied as it ends: the span object may be changed or reused later.

    Attribute values are strings, numbers, booleans or tuples of them, so a copy of the mapping is a copy.
    """

    name: str
    attributes: dict[str, Any]
    start_time: int | None
    end_time: int | None
    where: dict[str, str | None]
    #: The client its records go to, decided on the span's own thread: with ``tallwright_cloud.recorder`` that
    #: is the client of the customer whose call this is (``tallwright_cloud.customer``), which the processor's
    #: thread could not tell.
    client: Tallwright
    #: The session the span ended in (``tallwright_cloud.session``), so its records are that run's.
    session: Session | None = None
    #: The agent at work there, when your code named it (``tallwright_cloud.customer``).
    agent: str | None = None


def _value(raw: Any) -> Any:
    """An attribute value: the JSON it spells when it is JSON text (Python spans carry strings), else itself."""
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except ValueError:
            return raw
    if isinstance(raw, tuple):
        return list(raw)
    return raw


def _parts(messages: Any, path: str) -> tuple[Any, list[str]]:
    """Messages with every part of an unrecorded type replaced by a marker; the paths replaced."""
    omitted: list[str] = []
    if not isinstance(messages, list):
        return messages, omitted
    out = []
    for i, message in enumerate(messages):
        if isinstance(message, dict) and isinstance(message.get("parts"), list):
            parts = []
            for j, part in enumerate(message["parts"]):
                kind = part.get("type") if isinstance(part, dict) else None
                if kind in PART_TYPES:
                    parts.append(part)
                else:
                    parts.append({"type": kind, "omitted": OMITTED})
                    omitted.append(f"{path}[{i}].parts[{j}].{kind}")
            message = {**message, "parts": parts}
        out.append(message)
    return out, omitted


class TallwrightSpanProcessor(SpanProcessor):
    """Hands a :class:`~tallwright_cloud.Tallwright` client the GenAI spans that end. Best effort only.

    Use :func:`install`, which refuses a sampler that can drop a span. ``on_end`` queues what a span's
    records are made of and returns; one thread of the processor's own hands each event to
    ``client.submit``, in the order the spans ended. A failure is logged by its type, never with content,
    and the next span is recorded all the same. ``actor_authority`` names the role or rule the actions run
    under, never a person. Call :meth:`force_flush` at the end of a run, or shut the provider down: both
    wait for the queue, then for the client.
    """

    def __init__(
        self, client: Tallwright, *, actor_authority: str | None = None, redact_keys: frozenset[str] = CREDENTIAL_KEYS
    ) -> None:
        self._client = client
        self._authority = actor_authority
        self._keys = redact_keys
        self._size = QUEUE_SIZE
        #: The spans of this provider that have started and not ended, by span id: where a model call is made,
        #: its span's ancestors are looked up here (:meth:`covers`).
        self._open: dict[int, Span] = {}
        self._empty()

    def _empty(self) -> None:
        """An empty queue and no thread yet: at the start, and in the child of a fork, whose parent's queue
        and thread are the parent's to finish (and a lock a parent's thread held at the fork is never let go)."""
        self._pid = os.getpid()
        self._lock = threading.Condition()
        self._queue: deque[_Ended] = deque()
        #: Spans ever queued, and of those, the ones the thread is done with: a flush waits for the second to
        #: reach what the first was when it began. One thread takes them in order, so the count is exact.
        self._taken = 0
        self._done = 0
        self._thread: threading.Thread | None = None
        self._shut = False

    def _forked(self) -> None:
        if self._pid != os.getpid():
            self._empty()

    def on_start(self, span: Span, parent_context: Context | None = None) -> None:
        """Says, where a model call's span starts, that this processor records the call: the OpenAI or Anthropic
        client an instrumentation wraps then leaves it to the span (``tallwright_cloud.hub.note_recorded``).
        Nothing else: the attributes an event is made of are set while the span runs."""
        self._open[span.context.span_id] = span
        if (span.attributes or {}).get("gen_ai.operation.name") in INFERENCE:
            hub.note_recorded()

    def on_end(self, span: ReadableSpan) -> None:
        """Copies what the span's records are made of and queues it, on the caller's thread; nothing more."""
        if span.context is not None:
            self._open.pop(span.context.span_id, None)
        attributes = dict(span.attributes or {})
        operation = attributes.get("gen_ai.operation.name")
        if operation in INFERENCE:
            hub.note_recorded()  # its name may have been set after it started
        elif operation != "execute_tool":
            return
        try:
            client = resolved(self._client)
        except Exception as unresolved:  # noqa: BLE001 - best effort must not end the tracing
            LOG.warning("a %s span was not recorded: %s (best effort)", operation, unresolved)
            return
        ended = _Ended(span.name, attributes, span.start_time, span.end_time, _where(span), client, current_session.get(), current_agent.get())
        self._forked()
        with self._lock:
            full = len(self._queue) >= self._size
            if not full:
                self._queue.append(ended)
                self._taken += 1
                self._ensure()
                self._lock.notify_all()
        if full:
            LOG.warning(
                "a %s span was not recorded: %d spans wait to be recorded already (best effort)", operation, self._size
            )

    def covers(self, span: Any) -> bool:
        """Whether ``span``, or a span it runs inside, is a model call's span this processor records.

        Inside, because a model span need not be the one current when the client is called: LiveKit Agents (1.8)
        runs each attempt of its ``llm_request`` in an ``llm_request_run`` span that names no operation, and the
        client is called there. Its attributes are read now, not at its start: LiveKit names the operation
        just after the span has started.
        """
        for _ in range(MAX_DEPTH):
            if span is None or not span.is_recording():
                return False
            if (getattr(span, "attributes", None) or {}).get("gen_ai.operation.name") in INFERENCE:
                return True
            parent = getattr(span, "parent", None)
            span = self._open.get(parent.span_id) if parent is not None else None
        return False

    def shutdown(self) -> None:
        """:meth:`force_flush` for up to ``SHUTDOWN_TIMEOUT`` seconds; the client is flushed, never closed.

        The thread ends once the queue is empty. A span that ends afterwards is still recorded: the thread
        starts again for it. What was still queued when the time ran out is recorded while the process
        lives, and the logger is told how much that was.
        """
        deadline = time.monotonic() + SHUTDOWN_TIMEOUT
        drained = self._drain(deadline)
        with self._lock:
            self._shut = True
            waiting = len(self._queue)
            self._lock.notify_all()
        if not drained:
            LOG.warning("%d span(s) were still waiting to be recorded when shutdown ended (best effort)", waiting)
        self._client.flush(max(0.0, deadline - time.monotonic()))

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        """Waits for the spans that ended before it to be handed to the client, then for the client to send
        them (``client.flush``); whether both were done within ``timeout_millis``."""
        deadline = time.monotonic() + timeout_millis / 1000
        drained = self._drain(deadline)
        return self._client.flush(max(0.0, deadline - time.monotonic())).complete and drained

    # -- the queue and its thread ---------------------------------------------------------------

    def _ensure(self) -> None:
        """A thread to take the queue, started when there is none; called with the lock held."""
        if self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(target=self._run, name="tallwright-otel", daemon=True)
            self._thread.start()

    def _drain(self, deadline: float) -> bool:
        """Wait until the thread is done with every span queued before now; whether it was by ``deadline``."""
        self._forked()
        with self._lock:
            target = self._taken
            if self._queue:
                self._ensure()
            while self._done < target:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._lock.wait(remaining)
            return True

    def _run(self) -> None:
        while True:
            with self._lock:
                while not self._queue:
                    if self._shut:
                        if self._thread is threading.current_thread():
                            self._thread = None
                        return
                    self._lock.wait()
                ended = self._queue.popleft()
            operation = ended.attributes.get("gen_ai.operation.name")
            started, acting = current_session.set(ended.session), current_agent.set(ended.agent)
            try:
                # Named by your code, or by the span itself where its framework fills in the standard's fields.
                with agent_unless_named(ended.attributes.get("gen_ai.agent.id") or ended.attributes.get("gen_ai.agent.name")):
                    if operation == "execute_tool":
                        self._tool(ended)
                    else:
                        self._inference(ended)
            except Exception as failed:  # noqa: BLE001 - best effort must not end the thread or the tracing
                LOG.warning("a %s span was not recorded: %s (best effort)", operation, type(failed).__name__)
            finally:
                current_session.reset(started)
                current_agent.reset(acting)
                with self._lock:
                    self._done += 1
                    self._lock.notify_all()

    # -- the two kinds of span ------------------------------------------------------------------

    def _tool(self, ended: _Ended) -> None:
        attributes = ended.attributes
        name = str(attributes.get("gen_ai.tool.name") or ended.name)
        call = attributes.get("gen_ai.tool.call.id")
        absent = [a for a in ("gen_ai.tool.call.arguments", "gen_ai.tool.call.result") if a not in attributes]
        args, withheld = scrub(_value(attributes.get("gen_ai.tool.call.arguments")), self._keys)
        ended.client.submit(
            {
                "tool": name,
                "tool_call_id": call,
                "tool_type": attributes.get("gen_ai.tool.type"),
                "arguments": args,
                "withheld_argument_keys": sorted(set(withheld)),
                "absent": [a for a in absent if a.endswith("arguments")],
                "span": ended.where,
            },
            action_type=name,
            actor_authority=self._authority,
            timestamp=_when(ended.start_time),
        )
        error = attributes.get("error.type")
        if error is not None:
            outcome: dict[str, Any] = {"tool": name, "tool_call_id": call, "error": str(error)}
        else:
            result, taken = scrub(_value(attributes.get("gen_ai.tool.call.result")), self._keys)
            outcome = {
                "tool": name,
                "tool_call_id": call,
                "result": result,
                "withheld_result_keys": sorted(set(taken)),
                "absent": [a for a in absent if a.endswith("result")],
            }
        ended.client.submit({**outcome, "span": ended.where}, timestamp=_when(ended.end_time))

    def _inference(self, ended: _Ended) -> None:
        attributes = ended.attributes
        wanted = ("gen_ai.system_instructions", "gen_ai.input.messages", OUTPUT)
        messages, omitted = _parts(_value(attributes.get("gen_ai.input.messages")), "input_messages")
        instructions, dropped = _parts(_value(attributes.get("gen_ai.system_instructions")), "system_instructions")
        output, unsaid = _parts(_value(attributes.get(OUTPUT)), "output_messages")
        messages, withheld = scrub(messages, self._keys)
        output, kept_back = scrub(output, self._keys, path="output_messages")
        ended.client.submit(
            {
                "operation": attributes.get("gen_ai.operation.name"),
                "model": attributes.get("gen_ai.request.model"),
                "system_instructions": instructions,
                "input_messages": messages,
                "output_messages": output,
                "withheld_argument_keys": sorted(set(withheld)),
                "withheld_reply_keys": sorted(set(kept_back)),
                "omitted_parts": omitted + dropped + unsaid,
                "absent": [a for a in wanted if a not in attributes],
                "span": ended.where,
            },
            timestamp=_when(ended.start_time),
        )


def recording_span() -> str | None:
    """``"opentelemetry"`` when the span current here is a model call's that a :class:`TallwrightSpanProcessor`
    records: recording, an inference operation, on a provider that has one (LiveKit's ``llm_request``, an
    instrumentation's ``chat``). Asked by ``tallwright_cloud`` where the OpenAI or Anthropic client is called
    directly, so the call is recorded once, by its span."""
    span = trace.get_current_span()
    if not span.is_recording():
        return None
    held = getattr(getattr(span, "_span_processor", None), "_span_processors", ())
    ours = [one for one in held if isinstance(one, TallwrightSpanProcessor)]
    return "opentelemetry" if any(one.covers(span) for one in ours) else None


def installed(provider: TracerProvider) -> TallwrightSpanProcessor | None:
    """The :class:`TallwrightSpanProcessor` ``provider`` hands its spans to, if it has one.

    Read from the SDK's list of the provider's processors, which it keeps as ``_active_span_processor``: the
    provider offers no public way to ask, and one added by hand with ``add_span_processor`` counts too.
    """
    active = getattr(provider, "_active_span_processor", None)
    held = getattr(active, "_span_processors", ())
    return next((one for one in held if isinstance(one, TallwrightSpanProcessor)), None)


def install(
    provider: TracerProvider,
    client: Tallwright,
    *,
    actor_authority: str | None = None,
    redact_keys: frozenset[str] = CREDENTIAL_KEYS,
) -> TallwrightSpanProcessor:
    """Add a :class:`TallwrightSpanProcessor` to ``provider``; the processor. Refuses a sampler that can drop.

    Only ``ALWAYS_ON`` is taken. The SDK's default, a parent-based sampler, follows an unsampled parent
    from another service and drops the span; a ratio sampler drops spans by design. A dropped span never
    reaches a processor, so it would be an action recorded nowhere, with nothing to show it is missing.

    A provider that has a :class:`TallwrightSpanProcessor` already, added here or by ``tallwright_cloud.init()``,
    keeps that one, and it is what is returned: a second would record every span twice.

    At the end of a run call the processor's ``force_flush()``, or ``provider.shutdown()``: the records are
    made on the processor's own thread, so ``client.flush()`` alone can return before the last of them
    reached the client.
    """
    held = installed(provider)
    if held is not None:
        return held
    hub.recorded_elsewhere(recording_span)
    if provider.sampler is not ALWAYS_ON:
        raise SamplerDropsSpans(
            f"the provider samples with {provider.sampler.get_description()}, which can drop a span, and a dropped "
            "span is an action recorded nowhere. Build it with sampler=ALWAYS_ON and sample in your collector."
        )
    processor = TallwrightSpanProcessor(client, actor_authority=actor_authority, redact_keys=redact_keys)
    provider.add_span_processor(processor)
    return processor
