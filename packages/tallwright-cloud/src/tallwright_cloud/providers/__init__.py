# SPDX-License-Identifier: Apache-2.0
"""The OpenAI and Anthropic clients called directly, recorded: for an agent built on a model's API, with no framework.

The established shape: Sentry's OpenAI and Anthropic integrations, which its ``init`` turns on when the client is
installed. Here :func:`~tallwright_cloud.init` turns them on (``auto.KNOWN``), and each client's ``create`` is
replaced, on its class, by one that hands the recorder:

- what the model received (the model, the messages or the input, the instructions, the tools offered, by name),
  as context, before the call is made, so a call that fails is still on record;
- each tool call the model's answer asks for, as an action: ``action_type`` is the tool's name, and the content
  its arguments, as the JSON object they spell, with named credential keys withheld and their paths named.

**Reasoning is never recorded.** What is committed to is an allowlist, as in the framework integrations: a
message's named fields, the content-part and input-item types named in each client's module. A provider's
reasoning items and thinking blocks, and any type that does not exist yet, are replaced by a marker, and where
they were is named, so a reader can tell "left out" from "never there".

**A streamed answer is not read.** With ``stream=True`` the request is recorded as context and the stream is
handed back as it came: the answer arrives in pieces, after ``create`` has returned, and what the model asked for
in it is not recorded here. A framework integration records the tool calls of a streamed run.

**Best effort.** A recording that fails is logged by its type, never with content, and the call goes on; what
the client itself raises is raised unchanged. A model call made inside a framework whose integration records it
(:func:`~tallwright_cloud.hub.recorded_by`) is left to that integration, so one call is not recorded twice.
Turned on twice, each ``create`` is wrapped once.
"""

from __future__ import annotations

import functools
import inspect
import json
import logging
from collections.abc import Callable, Mapping
from typing import Any

from tallwright_core.redact import CREDENTIAL_KEYS, scrub

from .. import hub

LOG = logging.getLogger("tallwright_cloud")

#: Set on a ``create`` this module made, so turning it on twice wraps once.
MARK = "__tallwright_auto__"

#: What the request becomes: the content of the context record.
Context = Callable[[Mapping[str, Any]], dict[str, Any]]
#: What the answer asks for: the content and the ``action_type`` of each tool call in it.
Actions = Callable[[Any], list[tuple[dict[str, Any], str]]]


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


def _hand(client: Any, what: str, build: Callable[[], list[tuple[dict[str, Any], str | None]]]) -> None:
    try:
        for content, action_type in build():
            if action_type is None:
                client.submit(content)
            else:
                client.submit(content, action_type=action_type)
    except Exception as failed:  # noqa: BLE001 - best effort must not stop the call, and says so
        LOG.warning("%s was not recorded: %s; the call goes on (best effort)", what, type(failed).__name__)


async def _ahand(client: Any, what: str, build: Callable[[], list[tuple[dict[str, Any], str | None]]]) -> None:
    try:
        for content, action_type in build():
            if action_type is None:
                await client.asubmit(content)
            else:
                await client.asubmit(content, action_type=action_type)
    except Exception as failed:  # noqa: BLE001 - best effort must not stop the call, and says so
        LOG.warning("%s was not recorded: %s; the call goes on (best effort)", what, type(failed).__name__)


def _streamed(kwargs: Mapping[str, Any]) -> bool:
    return kwargs.get("stream") is True


def patch(owner: Any, client: Any, context: Context, actions: Actions) -> None:
    """``owner.create`` hands ``client`` what each call received and what its answer asks for; once."""
    original = owner.create
    if getattr(original, MARK, False):
        return

    def requested(kwargs: Mapping[str, Any]) -> Callable[[], list[tuple[dict[str, Any], str | None]]]:
        return lambda: [(context(kwargs), None)]

    def asked(answer: Any) -> Callable[[], list[tuple[dict[str, Any], str | None]]]:
        return lambda: list(actions(answer))

    # Unwrapped: a client may decorate its async `create` with a plain function that returns the coroutine.
    if inspect.iscoroutinefunction(inspect.unwrap(original)):

        @functools.wraps(original)
        async def acreate(self: Any, *args: Any, **kwargs: Any) -> Any:
            if hub.framework() is not None:
                return await original(self, *args, **kwargs)
            await _ahand(client, "a model call's context", requested(kwargs))
            answer = await original(self, *args, **kwargs)
            if not _streamed(kwargs):  # a stream is handed back unread (see the module's docstring)
                await _ahand(client, "a tool call the model asked for", asked(answer))
            return answer

        made: Any = acreate
    else:

        @functools.wraps(original)
        def create(self: Any, *args: Any, **kwargs: Any) -> Any:
            if hub.framework() is not None:
                return original(self, *args, **kwargs)
            _hand(client, "a model call's context", requested(kwargs))
            answer = original(self, *args, **kwargs)
            if not _streamed(kwargs):  # a stream is handed back unread (see the module's docstring)
                _hand(client, "a tool call the model asked for", asked(answer))
            return answer

        made = create
    setattr(made, MARK, True)
    owner.create = made
