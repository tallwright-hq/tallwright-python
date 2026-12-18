# SPDX-License-Identifier: Apache-2.0
"""The Anthropic client called directly: the Messages API, sync and async (``providers``).

``messages.create``: the model, the system prompt, the messages and the tools offered, and the reply (the
answer's ``text`` blocks, and its ``stop_reason``), as context; each ``tool_use`` block of the answer, as an
action. A message keeps its ``role`` and ``content``, and its content the blocks in :data:`BLOCK_TYPES`, the ones
LangGraph's integration commits to; the reply keeps the blocks in :data:`REPLY_BLOCKS`. A ``thinking`` or
``redacted_thinking`` block, or a type that does not exist yet, is left out, and where it was is named.

``messages.parse`` is recorded as ``create`` is. A streamed answer, ``create(stream=True)``'s or the ``messages.stream``
helper's, is recorded once it has ended (:func:`whole`). So are the beta API's (``client.beta.messages``), which the
client's tool runner calls.

The modules are patched where the program imports them (``imports.py``), never imported here.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import ModuleType
from typing import Any

from tallwright_core.redact import CREDENTIAL_KEYS, scrub

from .. import imports
from . import arguments, dropped, listed, named, parts, patch, patch_manager, plain, replied, text, unread

#: The modules the Messages API's two classes are in, patched when the program imports them.
MESSAGES = "anthropic.resources.messages"
BETA = "anthropic.resources.beta.messages"

#: The fields of a message that are committed to.
MESSAGE_FIELDS = ("role", "content")
#: The content blocks committed to.
BLOCK_TYPES = frozenset(
    {"text", "tool_use", "tool_result", "image", "document", "search_result", "server_tool_use", "web_search_tool_result", "citation"}
)
#: The content blocks of an answer that are its reply. Its ``tool_use`` blocks are actions of their own.
REPLY_BLOCKS = frozenset({"text"})
#: What stands where a block of another type was.
OMITTED = "[omitted: not a recorded content-block type]"


def _message(message: Any, path: str) -> tuple[Any, list[str], list[str]]:
    """One message, projected; the paths withheld; where what was left out was."""
    full = plain(message)
    if not isinstance(full, Mapping):
        return full, [], []
    out = {key: full[key] for key in MESSAGE_FIELDS if key in full}
    out["content"], left = parts(out.get("content"), BLOCK_TYPES, OMITTED, f"{path}.content")
    projected, withheld = scrub(out, CREDENTIAL_KEYS, path=path)
    return projected, withheld, dropped(full, MESSAGE_FIELDS, path) + left


def _system(value: Any) -> tuple[Any, list[str], list[str]]:
    """The system prompt: its text, or its blocks projected; None when it was not given."""
    if not isinstance(value, (str, list, tuple)):
        return None, [], []  # not given: the client's marker for that, or nothing
    kept, left = parts(plain(value), BLOCK_TYPES, OMITTED, "system")
    projected, withheld = scrub(kept, CREDENTIAL_KEYS, path="system")
    return projected, withheld, left


def context(kwargs: Mapping[str, Any]) -> dict[str, Any]:
    """What a Messages API call sent the model, and what was withheld from it or left out.

    ``withheld_argument_keys`` and ``omitted_message_fields`` are there even when empty: "nothing was found" and
    "nothing was looked for" are opposite statements, and only these fields carry the difference.
    """
    system, withheld, left = _system(kwargs.get("system"))
    projected = [_message(m, f"messages[{i}]") for i, m in enumerate(listed(kwargs.get("messages")))]
    return {
        "client": "anthropic",
        "api": "messages",
        "model": text(kwargs.get("model")),
        "system": system,
        "messages": [m for m, _, _ in projected],
        "tools": [named(tool) for tool in listed(kwargs.get("tools"))],
        "withheld_argument_keys": sorted(set(withheld) | {p for _, paths, _ in projected for p in paths}),
        "omitted_message_fields": left + [p for _, _, paths in projected for p in paths],
    }


def actions(answer: Any) -> list[tuple[dict[str, Any], str]]:
    """Each ``tool_use`` block of the answer: its content, and the tool's name as its kind of action."""
    found = plain(answer)
    if not isinstance(found, Mapping):
        return []  # not an answer this reads (a raw response, asked for with `with_raw_response`)
    out: list[tuple[dict[str, Any], str]] = []
    for block in listed(found.get("content")):
        if not isinstance(block, Mapping) or block.get("type") != "tool_use":
            continue  # text, a thinking block, a tool the provider ran itself: not a call of one of the caller's tools
        args, withheld = arguments(block.get("input"))
        name = str(block.get("name"))
        out.append(
            (
                {
                    "client": "anthropic",
                    "api": "messages",
                    "model": text(found.get("model")),
                    "tool": name,
                    "tool_call_id": block.get("id"),
                    "arguments": args,
                    "withheld_argument_keys": sorted(set(withheld)),
                },
                name,
            )
        )
    return out


def reply(answer: Any) -> dict[str, Any]:
    """What the answer says: its ``text`` blocks, and why it stopped. A ``tool_use`` block is an action of its own
    (:func:`actions`); any other block (thinking, a tool the provider ran itself) is left out, and where it was named."""
    found = plain(answer)
    if not isinstance(found, Mapping):
        return {**unread(), "stop_reason": None}  # not read: raised, nothing of a stream came, or not an answer this reads
    blocks = [block for block in listed(found.get("content")) if not (isinstance(block, Mapping) and block.get("type") == "tool_use")]
    kept, omitted = parts(blocks, REPLY_BLOCKS, OMITTED, "reply")
    return {**replied(kept, omitted), "stop_reason": text(found.get("stop_reason"))}


def whole(pieces: list[Any], complete: bool) -> dict[str, Any] | None:
    """The answer a stream's events spell. A ``tool_use`` block counts once it has arrived in full
    (``content_block_stop``): of a stream that broke off, one still being written is left out."""
    message: dict[str, Any] = {}
    blocks: dict[int, dict[str, Any]] = {}
    written: dict[int, str] = {}
    full: set[int] = set()
    for event in map(plain, pieces):
        if not isinstance(event, Mapping):
            continue
        kind, at, delta = event.get("type"), event.get("index") or 0, event.get("delta") or {}
        if kind == "message_start":
            message = {key: value for key, value in (event.get("message") or {}).items() if key != "content"}
        elif kind == "content_block_start":
            blocks[at] = dict(event.get("content_block") or {})
        elif kind == "content_block_delta" and at in blocks:
            if delta.get("type") == "text_delta":
                blocks[at]["text"] = (blocks[at].get("text") or "") + (delta.get("text") or "")
            elif delta.get("type") == "input_json_delta":
                written[at] = written.get(at, "") + (delta.get("partial_json") or "")
            elif delta.get("type") == "citations_delta":
                blocks[at]["citations"] = [*(blocks[at].get("citations") or []), delta.get("citation")]
        elif kind == "content_block_stop":
            full.add(at)
        elif kind == "message_delta":
            message["stop_reason"] = delta.get("stop_reason") or message.get("stop_reason")
    for at, spelled in written.items():
        if spelled:
            blocks[at]["input"] = spelled  # parsed where the arguments are read (``arguments``)
    kept = [blocks[at] for at in sorted(blocks) if at in full or blocks[at].get("type") != "tool_use"]
    return {**message, "content": kept} if message or kept else None


def auto(client: Any) -> None:
    """Every Anthropic Messages API call (``create``, ``parse``, ``stream``), the beta API's included, from now on
    records into ``client``: patched now if the program imported the module, else when it does."""

    def messages(module: ModuleType) -> None:
        for owner in (module.Messages, module.AsyncMessages):
            patch(owner, client, context, actions, reply, whole)
            patch(owner, client, context, actions, reply, name="parse")
            patch_manager(owner, client, context, actions, reply, whole)

    imports.when_imported(MESSAGES, messages)
    imports.when_imported(BETA, messages)
