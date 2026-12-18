# SPDX-License-Identifier: Apache-2.0
"""The OpenAI client called directly: Chat Completions and the Responses API, sync and async (``providers``).

- ``chat.completions.create``: the model, the messages and the tools offered, and the reply (each choice's
  message ``content`` and ``refusal``, and its ``finish_reason``), as context; each ``tool_calls`` entry of each
  choice's message, as an action.
- ``responses.create``: the model, the instructions, the input, the earlier response it continues and the tools
  offered, and the reply (each ``message`` item of the output, its ``output_text`` and ``refusal`` parts), as
  context; each ``function_call`` and ``custom_tool_call`` item of the output, as an action.

``parse`` is recorded as ``create`` is, and a streamed answer once it has ended (``chat_whole``,
``responses_whole``); the client's own ``stream`` helpers go through ``create``.

A message keeps the fields in :data:`MESSAGE_FIELDS`, and its content the parts in :data:`PART_TYPES`; an input
item is kept when its type is one of :data:`ITEM_TYPES`, its content the parts in :data:`ITEM_PARTS`. A reply keeps
the fields in :data:`REPLY_FIELDS` and the parts in :data:`REPLY_PARTS`, or for the Responses API the parts in
:data:`OUTPUT_PARTS`. Anything else (a ``reasoning`` item, a provider's ``reasoning_content``, a type that does not
exist yet) is left out, and where it was is named.

Each API's module is patched where the program imports it (``imports.py``), never imported here: an agent that
never calls the Responses API never loads it.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import ModuleType
from typing import Any

from tallwright_core.redact import CREDENTIAL_KEYS, scrub

from .. import imports
from . import arguments, dropped, listed, named, parsed, parts, patch, plain, replied, text, unread

#: The modules each API's two classes are in, patched when the program imports them.
CHAT = "openai.resources.chat.completions"
RESPONSES = "openai.resources.responses"

#: The fields of a Chat Completions message that are committed to.
MESSAGE_FIELDS = ("role", "name", "content", "tool_calls", "tool_call_id", "refusal")
#: The content parts of a Chat Completions message committed to.
PART_TYPES = frozenset({"text", "image_url", "input_audio", "file", "refusal"})
#: The fields of a Chat Completions answer's message that are its reply. Its ``tool_calls`` are actions of their
#: own, and its ``role`` is always the assistant's: neither is named as left out.
REPLY_FIELDS = ("content", "refusal")
#: The content parts of an answer's message committed to, where a provider answers in parts.
REPLY_PARTS = frozenset({"text", "refusal"})
#: The content parts of a Responses API output message committed to as its reply.
OUTPUT_PARTS = frozenset({"output_text", "refusal"})
#: The Responses API input items committed to. A message may come without a ``type``: a ``{"role", "content"}``.
ITEM_TYPES = frozenset({"message", "function_call", "function_call_output", "custom_tool_call", "custom_tool_call_output"})
#: The content parts of a Responses API message committed to.
ITEM_PARTS = frozenset({"input_text", "input_image", "input_file", "input_audio", "output_text", "refusal"})
#: The output items that are a call of one of the caller's tools, and the field their arguments are in.
CALLS = {"function_call": "arguments", "custom_tool_call": "input"}
#: What stands where a part or an item of another type was.
OMITTED = "[omitted: not a recorded type]"


def _call(call: Any) -> Any:
    """A ``tool_calls`` entry of a message, its arguments parsed so a credential key in them can be withheld."""
    function = call.get("function") if isinstance(call, Mapping) else None
    if not isinstance(function, Mapping) or "arguments" not in function:
        return call
    return {**call, "function": {**function, "arguments": parsed(function["arguments"])}}


def _message(message: Any, path: str) -> tuple[Any, list[str], list[str]]:
    """One message, projected; the paths withheld; where what was left out was."""
    full = plain(message)
    if not isinstance(full, Mapping):
        return full, [], []
    out = {key: full[key] for key in MESSAGE_FIELDS if key in full}
    left = dropped(full, MESSAGE_FIELDS, path)
    out["content"], more = parts(out.get("content"), PART_TYPES, OMITTED, f"{path}.content")
    if isinstance(out.get("tool_calls"), list):
        out["tool_calls"] = [_call(call) for call in out["tool_calls"]]
    projected, withheld = scrub(out, CREDENTIAL_KEYS, path=path)
    return projected, withheld, left + more


def chat_context(kwargs: Mapping[str, Any]) -> dict[str, Any]:
    """What a Chat Completions call sent the model, and what was withheld from it or left out.

    ``withheld_argument_keys`` and ``omitted_message_fields`` are there even when empty: "nothing was found" and
    "nothing was looked for" are opposite statements, and only these fields carry the difference.
    """
    projected = [_message(m, f"messages[{i}]") for i, m in enumerate(listed(kwargs.get("messages")))]
    return {
        "client": "openai",
        "api": "chat.completions",
        "model": text(kwargs.get("model")),
        "messages": [m for m, _, _ in projected],
        "tools": [named(tool) for tool in listed(kwargs.get("tools"))],
        "withheld_argument_keys": sorted({p for _, paths, _ in projected for p in paths}),
        "omitted_message_fields": [p for _, _, paths in projected for p in paths],
    }


def _action(api: str, model: Any, name: Any, call_id: Any, raw: Any) -> tuple[dict[str, Any], str]:
    args, withheld = arguments(raw)
    return (
        {
            "client": "openai",
            "api": api,
            "model": text(model),
            "tool": str(name),
            "tool_call_id": call_id,
            "arguments": args,
            "withheld_argument_keys": sorted(set(withheld)),
        },
        str(name),
    )


def chat_actions(answer: Any) -> list[tuple[dict[str, Any], str]]:
    """Each tool call a Chat Completions answer asks for: its content, and the tool's name as its kind of action."""
    found = plain(answer)
    if not isinstance(found, Mapping):
        return []  # not an answer this reads (a raw response, asked for with `with_raw_response`)
    out: list[tuple[dict[str, Any], str]] = []
    for choice in listed(found.get("choices")):
        for call in listed((choice.get("message") or {}).get("tool_calls")):
            function = call.get("function") or {}
            out.append(_action("chat.completions", found.get("model"), function.get("name"), call.get("id"), function.get("arguments")))
    return out


def chat_reply(answer: Any) -> dict[str, Any]:
    """What each choice of a Chat Completions answer says: its message's ``content`` and ``refusal``, and why it
    ended. Its tool calls are actions of their own (:func:`chat_actions`)."""
    found = plain(answer)
    if not isinstance(found, Mapping):
        return unread()  # not read: raised, nothing of a stream came, or not an answer this reads (`with_raw_response`)
    reply: list[dict[str, Any]] = []
    omitted: list[str] = []
    for choice in listed(found.get("choices")):
        if not isinstance(choice, Mapping):
            continue
        message = choice.get("message")
        message = message if isinstance(message, Mapping) else {}
        path = f"reply[{len(reply)}]"
        content, left = parts(message.get("content"), REPLY_PARTS, OMITTED, f"{path}.content")
        reply.append({"content": content, "refusal": message.get("refusal"), "finish_reason": choice.get("finish_reason")})
        omitted += dropped(message, ("role", *REPLY_FIELDS, "tool_calls"), path) + left
    return replied(reply, omitted)


def chat_whole(pieces: list[Any], complete: bool) -> dict[str, Any] | None:
    """The Chat Completions answer its chunks spell. Of a stream that broke off, a choice without a
    ``finish_reason`` keeps its text and not its tool calls, whose arguments may have been cut short."""
    model: str | None = None
    choices: dict[int, dict[str, Any]] = {}
    calls: dict[int, dict[int, dict[str, Any]]] = {}
    for piece in map(plain, pieces):
        if not isinstance(piece, Mapping):
            continue
        model = model or text(piece.get("model"))
        for part in listed(piece.get("choices")):
            at = part.get("index") or 0
            choice = choices.setdefault(at, {"index": at, "finish_reason": None, "message": {"role": "assistant", "content": None}})
            choice["finish_reason"] = part.get("finish_reason") or choice["finish_reason"]
            for name, value in (part.get("delta") or {}).items():
                message = choice["message"]
                if name == "tool_calls":
                    for call in listed(value):
                        held = calls.setdefault(at, {}).setdefault(call.get("index") or 0, {"id": None, "type": "function", "function": {"name": "", "arguments": ""}})
                        held["id"] = call.get("id") or held["id"]
                        function = call.get("function") or {}
                        held["function"]["name"] += function.get("name") or ""
                        held["function"]["arguments"] += function.get("arguments") or ""
                elif name in REPLY_FIELDS and isinstance(value, str):
                    message[name] = (message.get(name) or "") + value
                elif name != "role" and value:
                    message[name] = True  # what the allowlist leaves out: that it was there, never what it was
    for at, held_calls in calls.items():
        if complete or choices[at]["finish_reason"]:
            choices[at]["message"]["tool_calls"] = [held_calls[i] for i in sorted(held_calls)]
    return {"model": model, "choices": [choices[at] for at in sorted(choices)]} if choices else None


def _item(item: Any, path: str) -> tuple[Any, list[str], list[str]]:
    """One input item, projected; the paths withheld; where what was left out was."""
    full = plain(item)
    if not isinstance(full, Mapping):
        return full, [], []
    kind = full.get("type", "message" if "role" in full else None)
    if kind not in ITEM_TYPES:
        return {"type": kind, "omitted": OMITTED}, [], [f"{path}.{kind}"]
    out = dict(full)
    field = CALLS.get(str(kind))
    if field is not None and field in out:
        out[field] = parsed(out[field])
    left: list[str] = []
    if "content" in out:
        out["content"], left = parts(out["content"], ITEM_PARTS, OMITTED, f"{path}.content")
    projected, withheld = scrub(out, CREDENTIAL_KEYS, path=path)
    return projected, withheld, left


def responses_context(kwargs: Mapping[str, Any]) -> dict[str, Any]:
    """What a Responses API call sent the model, and what was withheld from it or left out.

    ``input`` is the text it was given, or each item projected; ``withheld_argument_keys`` and
    ``omitted_input_items`` are there even when empty.
    """
    given = kwargs.get("input")
    projected = [_item(item, f"input[{i}]") for i, item in enumerate(listed(given))]
    return {
        "client": "openai",
        "api": "responses",
        "model": text(kwargs.get("model")),
        "instructions": text(kwargs.get("instructions")),
        "previous_response_id": text(kwargs.get("previous_response_id")),
        "input": given if isinstance(given, str) else [item for item, _, _ in projected],
        "tools": [named(tool) for tool in listed(kwargs.get("tools"))],
        "withheld_argument_keys": sorted({p for _, paths, _ in projected for p in paths}),
        "omitted_input_items": [p for _, _, paths in projected for p in paths],
    }


def responses_actions(answer: Any) -> list[tuple[dict[str, Any], str]]:
    """Each call of one of the caller's tools a Responses API answer asks for, and the tool's name as its kind."""
    found = plain(answer)
    if not isinstance(found, Mapping):
        return []  # not an answer this reads (a raw response, asked for with `with_raw_response`)
    return [
        _action("responses", found.get("model"), item.get("name"), item.get("call_id"), item.get(CALLS[item["type"]]))
        for item in listed(found.get("output"))
        # A reasoning item, a message, a call the provider ran itself: none is a call of one of the caller's tools.
        if isinstance(item, Mapping) and item.get("type") in CALLS
    ]


def responses_reply(answer: Any) -> dict[str, Any]:
    """What a Responses API answer says: each ``message`` item of its output, with its ``output_text`` and
    ``refusal`` parts. A call of one of the caller's tools is an action of its own (:func:`responses_actions`); any
    other item (a reasoning item, a call the provider ran itself) is left out of the reply, and where it was named.
    """
    found = plain(answer)
    if not isinstance(found, Mapping):
        return unread()  # not read: raised, nothing of a stream came, or not an answer this reads (`with_raw_response`)
    reply: list[Any] = []
    omitted: list[str] = []
    for item in listed(found.get("output")):
        kind = item.get("type") if isinstance(item, Mapping) else None
        if kind in CALLS:
            continue
        path = f"reply[{len(reply)}]"
        if not isinstance(item, Mapping) or kind != "message":
            reply.append({"type": kind, "omitted": OMITTED})
            omitted.append(f"{path}.{kind}")
            continue
        message = dict(item)
        message["content"], left = parts(item.get("content"), OUTPUT_PARTS, OMITTED, f"{path}.content")
        reply.append(message)
        omitted += left
    return replied(reply, omitted)


def responses_whole(pieces: list[Any], complete: bool) -> dict[str, Any] | None:
    """The Responses API answer its events spell: the one the last event carries, and of a stream that broke off,
    the items that had arrived, and the text so far of a message still being written."""
    model: str | None = None
    items: dict[int, dict[str, Any]] = {}
    for event in map(plain, pieces):
        if not isinstance(event, Mapping):
            continue
        kind, response, at = event.get("type"), event.get("response"), event.get("output_index") or 0
        if isinstance(response, Mapping):
            if kind in ("response.completed", "response.incomplete", "response.failed"):
                return dict(response)
            model = model or text(response.get("model"))
        item = event.get("item")
        if kind == "response.output_item.done" and isinstance(item, Mapping):
            items[at] = dict(item)
        elif kind == "response.output_item.added" and isinstance(item, Mapping) and item.get("type") == "message":
            items[at] = {**item, "content": []}
        elif kind == "response.output_text.delta" and at in items:
            said = items[at]["content"]
            if not said:
                said.append({"type": "output_text", "text": ""})
            said[-1]["text"] += event.get("delta") or ""
    return {"model": model, "output": [items[at] for at in sorted(items)]} if items else None


def auto(client: Any) -> None:
    """Every OpenAI ``chat.completions`` and ``responses`` call (``create``, ``parse``, ``stream``) from now on records
    into ``client``.

    Each module is patched now if the program imported it, else when it does: nothing is imported here. An openai
    from before the Responses API has no such module, and nothing waits for it but a name.
    """

    def chat(module: ModuleType) -> None:
        for owner in (module.Completions, module.AsyncCompletions):
            patch(owner, client, chat_context, chat_actions, chat_reply, chat_whole)
            patch(owner, client, chat_context, chat_actions, chat_reply, name="parse")

    def responses(module: ModuleType) -> None:
        for owner in (module.Responses, module.AsyncResponses):
            patch(owner, client, responses_context, responses_actions, responses_reply, responses_whole)
            patch(owner, client, responses_context, responses_actions, responses_reply, name="parse")

    imports.when_imported(CHAT, chat)
    imports.when_imported(RESPONSES, responses)
