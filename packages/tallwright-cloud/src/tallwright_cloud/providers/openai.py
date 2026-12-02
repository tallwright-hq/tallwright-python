# SPDX-License-Identifier: Apache-2.0
"""The OpenAI client called directly: Chat Completions and the Responses API, sync and async (``providers``).

- ``chat.completions.create``: the model, the messages and the tools offered, as context; each ``tool_calls``
  entry of each choice's message, as an action.
- ``responses.create``: the model, the instructions, the input, the earlier response it continues and the tools
  offered, as context; each ``function_call`` and ``custom_tool_call`` item of the output, as an action.

A message keeps the fields in :data:`MESSAGE_FIELDS`, and its content the parts in :data:`PART_TYPES`; an input
item is kept when its type is one of :data:`ITEM_TYPES`, its content the parts in :data:`ITEM_PARTS`. Anything
else (a ``reasoning`` item, a provider's ``reasoning_content``, a type that does not exist yet) is left out, and
where it was is named.
"""

from __future__ import annotations

from collections.abc import Mapping
from importlib import import_module
from typing import Any

from tallwright_core.redact import CREDENTIAL_KEYS, scrub

from . import arguments, dropped, listed, named, parsed, parts, patch, plain, text

#: The fields of a Chat Completions message that are committed to.
MESSAGE_FIELDS = ("role", "name", "content", "tool_calls", "tool_call_id", "refusal")
#: The content parts of a Chat Completions message committed to.
PART_TYPES = frozenset({"text", "image_url", "input_audio", "file", "refusal"})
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


def auto(client: Any) -> None:
    """Every OpenAI ``chat.completions.create`` and ``responses.create`` from now on records into ``client``."""
    chat = import_module("openai.resources.chat.completions")
    patch(chat.Completions, client, chat_context, chat_actions)
    patch(chat.AsyncCompletions, client, chat_context, chat_actions)
    try:
        responses = import_module("openai.resources.responses")
    except ImportError:  # an openai from before the Responses API
        return
    patch(responses.Responses, client, responses_context, responses_actions)
    patch(responses.AsyncResponses, client, responses_context, responses_actions)
