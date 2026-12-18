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
no record more, and no anchor more. ``reply`` is None where no answer was read: the call raised, nothing of a
streamed answer came, or it is not one this reads (a raw response). Named credential keys in it are withheld and
their paths named in ``withheld_reply_keys``, and what its allowlist leaves out in ``omitted_reply_fields``.

**Nothing waits on the caller's thread.** After the call returns, the caller's thread copies the request's lists
and queues the call (``handoff.py``); the records are projected, written and sent by a thread of the SDK's own.
An event loop is never blocked by a write, and a turn gains no round trip, an S3 ``PUT`` included.

**Reasoning is never recorded.** What is committed to is an allowlist, as in the framework integrations: a
message's named fields, the content-part and input-item types named in each client's module. A provider's
reasoning items and thinking blocks, and any type that does not exist yet, are replaced by a marker, and where
they were is named, so a reader can tell "left out" from "never there".

**A streamed answer is recorded once it has ended** (:class:`Pieces`), the way Sentry's and Langfuse's integrations
read one. Each piece goes to the caller at once, as it came, and is noted on its way; nothing waits. With the last
piece, the SDK's thread puts the answer together (``whole``) and records it as any other: the reply in the request's
context record, and an action for each tool call. An answer that breaks off (the caller stops reading, the connection
fails, the process ends) is recorded as far as it came: its text, which the customer may have been shown, with
nothing said for why it stopped, and only those tool calls that had arrived in full.

**Recorded once.** A model call another integration records is left to it: one made inside a framework whose
integration records it (:func:`~tallwright_cloud.hub.recorded_by`), and one under a span ``tallwright-otel``
records, whether the span was current when the call was made (LiveKit's) or started inside it by an
instrumentation of the client (:func:`~tallwright_cloud.hub.note_recorded`). Turned on twice, each ``create`` is
wrapped once.

**Best effort.** A recording that fails is logged by its type, never with content, and the call goes on; what
the client itself raises is raised unchanged.
"""

from __future__ import annotations

import contextvars
import functools
import inspect
import json
import logging
import os
import weakref
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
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
#: The answer a stream's pieces spell, in the shape it has when it comes whole, or None when they spell none. Told
#: whether the stream came to its end: of one that did not, a tool call still being written is left out.
Whole = Callable[[list[Any], bool], "dict[str, Any] | None"]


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


class Pieces:
    """A streamed answer on its way to the caller: what came so far, and what is done once, when it has ended.

    The provider's stream object stays the one it made; only the iterator inside it is followed (``_iterator``, in
    both clients). It ends with its last piece, where the stream is closed (a ``with`` that is left included), and
    with the object it is kept on, for a stream the caller drops half-read.
    """

    def __init__(self, ended: Callable[[list[Any], bool], None]) -> None:
        self.held: list[Any] = []
        self._ended: Callable[[list[Any], bool], None] | None = ended
        self._pid = os.getpid()

    def end(self, complete: bool = False) -> None:
        if os.getpid() != self._pid:
            return  # the child of a fork: the answer is the parent's to record
        ended, self._ended = self._ended, None
        if ended is not None:
            ended(self.held, complete)

    def __del__(self) -> None:
        try:
            self.end()
        except Exception:  # noqa: BLE001, S110 - the interpreter may be going down, and nobody could be told
            pass

    def follow(self, source: Iterator[Any]) -> Iterator[Any]:
        try:
            for piece in source:
                self.held.append(piece)
                yield piece
            self.end(complete=True)
        finally:
            self.end()

    async def afollow(self, source: AsyncIterator[Any]) -> AsyncIterator[Any]:
        try:
            async for piece in source:
                self.held.append(piece)
                yield piece
            self.end(complete=True)
        finally:
            self.end()
            close = getattr(source, "aclose", None)
            if close is not None:
                await close()


def _followed(stream: Any, ended: Callable[[list[Any], bool], None]) -> bool:
    """Follow ``stream``, one of the clients' own; False for anything else, which is then not read."""
    source: Any = getattr(stream, "_iterator", None)
    if not hasattr(source, "__next__") and not hasattr(source, "__anext__"):
        return False
    pieces = Pieces(ended)
    stream._iterator = pieces.follow(source) if hasattr(source, "__next__") else pieces.afollow(source)
    stream._tallwright_pieces = pieces
    if hasattr(stream, "close"):
        stream.close = _closing(weakref.ref(stream), pieces)
    handoff.arriving(pieces)
    return True


def _closing(stream: Callable[[], Any], pieces: Pieces) -> Callable[[], Any]:
    """The stream's own ``close``, and the end of what came through it. The stream is held weakly: a client that
    takes care to be let go as soon as it is dropped (Anthropic's) still is."""

    def close() -> Any:
        one = stream()
        closed = None if one is None else type(one).close(one)
        if not inspect.isawaitable(closed):
            pieces.end()
            return closed

        async def finish() -> Any:
            try:
                return await closed
            finally:
                pieces.end()

        return finish()

    return close


class Call:
    """One model call, as it was made: the request copied, and the customer, conversation and agent it was made for,
    so that an answer that ends later, perhaps elsewhere, is recorded where the call belongs."""

    def __init__(self, client: Any, context: Context, actions: Actions, reply: Reply | None, whole: Whole | None, kwargs: Mapping[str, Any]) -> None:
        self._client, self._context, self._actions, self._reply, self._whole = client, context, actions, reply, whole
        self._request = _snapshot(kwargs)
        self._where = contextvars.copy_context()

    def answered(self, answer: Any) -> None:
        """The call returned ``answer``: whole, or as a stream, which is followed to its end."""
        if not _streamed(self._request):
            self._hand(lambda: answer)
        else:
            self.streams(answer)

    def streams(self, stream: Any) -> None:
        whole = self._whole
        try:
            if whole is not None and _followed(stream, lambda held, complete: self._hand(lambda: whole(held, complete))):
                return
        except Exception as failed:  # noqa: BLE001 - best effort must not stop the call, and says so
            LOG.warning("a streamed answer is not read: %s; its request is recorded (best effort)", type(failed).__name__)
        self._hand(None)

    def raised(self) -> None:
        self._hand(None)

    def _hand(self, read: Callable[[], Any] | None) -> None:
        """Hand the call to the SDK's thread (``handoff.py``): what the model received, and, for an answer that was
        read, what it says and what it asks for. All that happens here is a queue: the answer is put together and
        projected on the SDK's thread, as the request is."""
        context, actions, reply, request = self._context, self._actions, self._reply, self._request

        def build() -> list[tuple[Any, str | None]]:
            answer = None if read is None else read()
            content = context(request)
            if reply is not None:
                content |= reply(answer)
            made: list[tuple[Any, str | None]] = [(content, None)]
            if answer is not None:
                made += actions(answer)
            return made

        try:
            self._where.run(lambda: handoff.hand("a model call", hub.bound(self._client), build))
        except Exception as failed:  # noqa: BLE001 - best effort must not stop the call, and says so
            LOG.warning("a model call was not recorded: %s; the call goes on (best effort)", type(failed).__name__)


def patch(
    owner: Any, client: Any, context: Context, actions: Actions, reply: Reply | None = None, whole: Whole | None = None, name: str = "create"
) -> None:
    """``owner.<name>`` hands ``client`` what each call received, what its answer says (``reply``, in the same
    context record) and what its answer asks for; once. ``whole`` puts a streamed answer together; without it, a
    stream is handed back unread.

    Decided after the call, so a span another integration records it by, started inside the call by an
    instrumentation of the client, is seen too (:func:`~tallwright_cloud.hub.note_recorded`).
    """
    original = getattr(owner, name, None)
    if original is None or getattr(original, MARK, False):
        return  # a client from before this method, or turned on already
    made_for = functools.partial(Call, client, context, actions, reply, whole)

    # Unwrapped: a client may decorate its async `create` with a plain function that returns the coroutine.
    if inspect.iscoroutinefunction(inspect.unwrap(original)):

        @functools.wraps(original)
        async def acreate(self: Any, *args: Any, **kwargs: Any) -> Any:
            if hub.framework() is not None:
                return await original(self, *args, **kwargs)
            call, before = made_for(kwargs), hub.noted()
            try:
                answer = await original(self, *args, **kwargs)
            except BaseException:
                if hub.noted() == before:
                    call.raised()
                raise
            if hub.noted() == before:
                call.answered(answer)
            return answer

        made: Any = acreate
    else:

        @functools.wraps(original)
        def create(self: Any, *args: Any, **kwargs: Any) -> Any:
            if hub.framework() is not None:
                return original(self, *args, **kwargs)
            call, before = made_for(kwargs), hub.noted()
            try:
                answer = original(self, *args, **kwargs)
            except BaseException:
                if hub.noted() == before:
                    call.raised()
                raise
            if hub.noted() == before:
                call.answered(answer)
            return answer

        made = create
    setattr(made, MARK, True)
    setattr(owner, name, made)


def patch_manager(owner: Any, client: Any, context: Context, actions: Actions, reply: Reply, whole: Whole) -> None:
    """``owner.stream``, the helper that sends its request only when the ``with`` it returns is entered
    (Anthropic's, which does not go through ``create``): the request, and the answer once it has ended."""
    original = getattr(owner, "stream", None)
    if original is None or getattr(original, MARK, False):
        return

    @functools.wraps(original)
    def stream(self: Any, *args: Any, **kwargs: Any) -> Any:
        manager = original(self, *args, **kwargs)
        if hub.framework() is None:
            try:
                manager._tallwright_call = Call(client, context, actions, reply, whole, kwargs)
                _entered(type(manager))
            except Exception as failed:  # noqa: BLE001 - best effort must not stop the call, and says so
                LOG.warning("a model call is not recorded: %s; the call goes on (best effort)", type(failed).__name__)
        return manager

    setattr(stream, MARK, True)
    owner.stream = stream


def _entered(manager: Any) -> None:
    """Have a manager of this class hand its call on when it is entered; once."""
    name = "__aenter__" if hasattr(manager, "__aenter__") else "__enter__"
    original = getattr(manager, name)
    if getattr(original, MARK, False):
        return

    def opened(call: Call | None, before: int, stream: Any) -> None:
        if call is not None and hub.noted() == before:
            call.streams(getattr(stream, "_raw_stream", None))

    def failed(call: Call | None, before: int) -> None:
        if call is not None and hub.noted() == before:
            call.raised()

    if name == "__aenter__":

        @functools.wraps(original)
        async def aenter(self: Any) -> Any:
            call, before = self.__dict__.pop("_tallwright_call", None), hub.noted()
            try:
                stream = await original(self)
            except BaseException:
                failed(call, before)
                raise
            opened(call, before, stream)
            return stream

        made: Any = aenter
    else:

        @functools.wraps(original)
        def enter(self: Any) -> Any:
            call, before = self.__dict__.pop("_tallwright_call", None), hub.noted()
            try:
                stream = original(self)
            except BaseException:
                failed(call, before)
                raise
            opened(call, before, stream)
            return stream

        made = enter
    setattr(made, MARK, True)
    setattr(manager, name, made)
