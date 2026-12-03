# SPDX-License-Identifier: Apache-2.0
"""The OpenAI and Anthropic clients called directly, recorded: for an agent built on a model's API, with no framework.

The established shape: Sentry's OpenAI and Anthropic integrations, which its ``init`` turns on when the client is
installed. Here :func:`~tallwright_cloud.init` turns them on (``auto.KNOWN``), and each client's ``create`` is
replaced, on its class, where the program imports the class's module (``imports.py``: never imported here), by
one that hands the recorder:

- what the model received (the model, the messages or the input, the instructions, the tools offered, by name),
  and in the same context record what it answered (``reply``: the text of the answer, a refusal, why it ended),
  a call that raised included, with ``reply`` None;
- each tool call the model's answer asks for, as an action: ``action_type`` is the tool's name, and the content
  its arguments, as the JSON object they spell, with named credential keys withheld and their paths named.

The reply is where a promise to a customer stands ("you will get a credit note"), and the last answer of a
conversation has no next request to carry it, so it is sealed with the request it answers, in the one record:
no record more, and no anchor more. ``reply`` is None where no answer was read: the call raised, the answer was
streamed (see below), or it is not one this reads (a raw response). Named credential keys in it are withheld and
their paths named in ``withheld_reply_keys``, and what its allowlist leaves out in ``omitted_reply_fields``.

**Nothing waits on the caller's thread.** After the call returns, the caller's thread copies the request's lists
and queues the call (``handoff.py``); the records are projected, written and sent by a thread of the SDK's own.
An event loop is never blocked by a write, and a turn gains no round trip, an S3 ``PUT`` included.

**Reasoning is never recorded.** What is committed to is an allowlist, as in the framework integrations: a
message's named fields, the content-part and input-item types named in each client's module. A provider's
reasoning items and thinking blocks, and any type that does not exist yet, are replaced by a marker, and where
they were is named, so a reader can tell "left out" from "never there".

**A streamed answer is not read.** With ``stream=True`` the request is recorded as context and the stream is
handed back as it came: the answer arrives in pieces, after ``create`` has returned, and neither its text nor what
the model asked for in it is recorded here (``reply`` is None). A framework integration records the tool calls of a
streamed run, and ``tallwright-otel`` the reply LiveKit Agents' streamed requests carry on their spans.

**Recorded once.** A model call another integration records is left to it: one made inside a framework whose
integration records it (:func:`~tallwright_cloud.hub.recorded_by`), and one under a span ``tallwright-otel``
records, whether the span was current when the call was made (LiveKit's) or started inside it by an
instrumentation of the client (:func:`~tallwright_cloud.hub.note_recorded`). Turned on twice, each ``create`` is
wrapped once.

**Best effort.** A recording that fails is logged by its type, never with content, and the call goes on; what
the client itself raises is raised unchanged.
"""

from __future__ import annotations

import functools
import inspect
import json
import logging
from collections.abc import Callable, Mapping
from typing import Any

from tallwright_core.redact import CREDENTIAL_KEYS, scrub

from .. import handoff, hub

LOG = logging.getLogger("tallwright_cloud")

#: Set on a ``create`` this module made, so turning it on twice wraps once.
MARK = "__tallwright_auto__"

#: What the request becomes: the content of the context record.
Context = Callable[[Mapping[str, Any]], dict[str, Any]]
#: What the answer asks for: the content and the ``action_type`` of each tool call in it.
Actions = Callable[[Any], list[tuple[dict[str, Any], str]]]
#: What the answer says, as the fields it adds to the context record (:func:`replied`); given None where no answer
#: was read, it gives those fields saying so (:func:`unread`).
Reply = Callable[[Any], dict[str, Any]]


def unread() -> dict[str, Any]:
    """The reply fields of a call whose answer was not read: it raised, it was streamed, or it is not one this reads."""
    return {"reply": None, "withheld_reply_keys": [], "omitted_reply_fields": []}


def replied(reply: Any, omitted: list[str]) -> dict[str, Any]:
    """The reply fields of a context record: the reply, with named credential keys withheld and their paths named,
    as for the request, and where what its allowlist left out was. Both lists are there even when empty."""
    projected, withheld = scrub(reply, CREDENTIAL_KEYS, path="reply")
    return {"reply": projected, "withheld_reply_keys": sorted(set(withheld)), "omitted_reply_fields": omitted}


def plain(value: Any) -> Any:
    """A value reduced to JSON: its own dump where it has one, its structure where it is one, else its text."""
    dump = getattr(value, "model_dump", None)
    if callable(dump):
        return plain(dump(mode="json"))
    if isinstance(value, Mapping):
        return {str(k): plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def listed(value: Any) -> list[Any]:
    """``value`` when it is a list or a tuple, else nothing: a client's "not given" marker, or an iterator, which
    reading here would use up before the client sends it."""
    return list(value) if isinstance(value, (list, tuple)) else []


def text(value: Any) -> str | None:
    """``value`` when it is text, else None: a client's "not given" marker is no value."""
    return value if isinstance(value, str) else None


def parsed(raw: Any) -> Any:
    """A tool call's arguments as the JSON object or array they spell, or as they came.

    A string that is not a JSON object or array is kept as it came: a key inside text is not a key.
    """
    if not isinstance(raw, str):
        return raw
    try:
        value = json.loads(raw)
    except ValueError:
        return raw
    return value if isinstance(value, (dict, list)) else raw


def arguments(raw: Any) -> tuple[Any, list[str]]:
    """A tool call's arguments (:func:`parsed`), with named credential keys withheld; the paths withheld."""
    return scrub(plain(parsed(raw)), CREDENTIAL_KEYS)


def named(value: Any) -> str | None:
    """The name a tool offered goes by: ``name``, a function's ``name``, or its ``type`` for a built-in one."""
    tool = plain(value)
    if not isinstance(tool, Mapping):
        return text(tool)
    function = tool.get("function")
    inner = function.get("name") if isinstance(function, Mapping) else None
    return text(tool.get("name")) or text(inner) or text(tool.get("type"))


def dropped(full: Mapping[str, Any], kept: tuple[str, ...], path: str) -> list[str]:
    """Where a field the allowlist left out of ``full`` was, by name and never by value; empty ones are not named."""
    return [f"{path}.{key}" for key in sorted(set(full) - set(kept)) if full[key] not in (None, False, "", [], {})]


def parts(content: Any, allowed: frozenset[str], omitted: str, path: str) -> tuple[Any, list[str]]:
    """A message's content: text as it is, or each part of an allowed type, the others replaced; where those were."""
    if not isinstance(content, list):
        return content, []
    out: list[Any] = []
    left: list[str] = []
    for i, part in enumerate(content):
        kind = part.get("type") if isinstance(part, Mapping) else None
        if isinstance(part, Mapping) and kind not in allowed:
            out.append({"type": kind, "omitted": omitted})
            left.append(f"{path}[{i}].{kind}")
        else:
            out.append(part)
    return out, left


def _streamed(kwargs: Mapping[str, Any]) -> bool:
    return kwargs.get("stream") is True


def _snapshot(kwargs: Mapping[str, Any]) -> dict[str, Any]:
    """The request as it is now, its lists copied: a conversation the caller appends the answer to after the call
    is recorded as the model received it, though the record is made later, on the SDK's thread."""
    return {key: list(value) if isinstance(value, list) else value for key, value in kwargs.items()}


def _hand(
    client: Any, context: Context, actions: Actions, reply: Reply | None, kwargs: Mapping[str, Any], answer: Any, raised: bool
) -> None:
    """Hand the call to the SDK's thread (``handoff.py``): what the model received, and, for an answer that came
    whole, what it says and what it asks for. All that happens here is a copy and a queue: the answer is read on
    the SDK's thread, as the request is projected there."""
    request = _snapshot(kwargs)

    def build() -> list[tuple[Any, str | None]]:
        read = not raised and not _streamed(request)  # a stream is handed back unread (see the module's docstring)
        content = context(request)
        if reply is not None:
            content |= reply(answer if read else None)
        made: list[tuple[Any, str | None]] = [(content, None)]
        if read:
            made += actions(answer)
        return made

    try:
        handoff.hand("a model call", hub.bound(client), build)
    except Exception as failed:  # noqa: BLE001 - best effort must not stop the call, and says so
        LOG.warning("a model call was not recorded: %s; the call goes on (best effort)", type(failed).__name__)


def patch(owner: Any, client: Any, context: Context, actions: Actions, reply: Reply | None = None) -> None:
    """``owner.create`` hands ``client`` what each call received, what its answer says (``reply``, in the same
    context record) and what its answer asks for; once.

    Decided after the call, so a span another integration records it by, started inside the call by an
    instrumentation of the client, is seen too (:func:`~tallwright_cloud.hub.note_recorded`).
    """
    original = owner.create
    if getattr(original, MARK, False):
        return

    # Unwrapped: a client may decorate its async `create` with a plain function that returns the coroutine.
    if inspect.iscoroutinefunction(inspect.unwrap(original)):

        @functools.wraps(original)
        async def acreate(self: Any, *args: Any, **kwargs: Any) -> Any:
            if hub.framework() is not None:
                return await original(self, *args, **kwargs)
            before = hub.noted()
            try:
                answer = await original(self, *args, **kwargs)
            except BaseException:
                if hub.noted() == before:
                    _hand(client, context, actions, reply, kwargs, None, raised=True)
                raise
            if hub.noted() == before:
                _hand(client, context, actions, reply, kwargs, answer, raised=False)
            return answer

        made: Any = acreate
    else:

        @functools.wraps(original)
        def create(self: Any, *args: Any, **kwargs: Any) -> Any:
            if hub.framework() is not None:
                return original(self, *args, **kwargs)
            before = hub.noted()
            try:
                answer = original(self, *args, **kwargs)
            except BaseException:
                if hub.noted() == before:
                    _hand(client, context, actions, reply, kwargs, None, raised=True)
                raise
            if hub.noted() == before:
                _hand(client, context, actions, reply, kwargs, answer, raised=False)
            return answer

        made = create
    setattr(made, MARK, True)
    owner.create = made
