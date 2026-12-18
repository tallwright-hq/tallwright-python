# SPDX-License-Identifier: Apache-2.0
"""``tallwright-cloud example``: a short agent with real model calls, recorded in Local Mode.

A practice's booking assistant: a customer asks to move an appointment, the model calls a tool to move it
and answers. Nothing in it records by hand: ``tallwright.init()`` turns the OpenAI and Anthropic clients on,
so each model call is an AI step and each tool call an action, exactly as in an agent of your own. It runs
with your own key, ``OPENAI_API_KEY`` or ``ANTHROPIC_API_KEY``, and records with ``TALLWRIGHT_KEY=local``
into ``tallwright-cloud dev``. ``TALLWRIGHT_EXAMPLE_MODEL`` names another model.
"""

from __future__ import annotations

import importlib
import json
import os
from collections.abc import Callable
from typing import Any

from . import local

SYSTEM = "You are the booking assistant of a dental practice. Move appointments with the tool, then confirm in one sentence."
QUESTION = "Hi, this is customer 4471. Can you move my appointment to Friday at 10:00?"
TOOL_NAME = "calendar_reschedule"
TOOL_DESCRIPTION = "Move a customer's appointment to a new time."
PARAMETERS = {
    "type": "object",
    "properties": {"customer": {"type": "string"}, "to": {"type": "string", "description": "the new time"}},
    "required": ["customer", "to"],
}
MODELS = {"openai": "gpt-4o-mini", "anthropic": "claude-haiku-5-5"}


def _moved(arguments: dict[str, Any]) -> str:
    """The tool: what the practice's calendar answers. A stand-in; the call to it is what is recorded."""
    return json.dumps({"moved": True, "customer": arguments.get("customer"), "to": arguments.get("to")})


def _openai(module: Any, model: str) -> str:
    client = module.OpenAI()
    tools = [{"type": "function", "function": {"name": TOOL_NAME, "description": TOOL_DESCRIPTION, "parameters": PARAMETERS}}]
    messages: list[dict[str, Any]] = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": QUESTION}]
    first = client.chat.completions.create(model=model, messages=messages, tools=tools).choices[0].message
    if not first.tool_calls:
        return str(first.content or "")
    messages.append(
        {
            "role": "assistant",
            "content": first.content,
            "tool_calls": [
                {"id": call.id, "type": "function", "function": {"name": call.function.name, "arguments": call.function.arguments}}
                for call in first.tool_calls
            ],
        }
    )
    for call in first.tool_calls:
        messages.append({"role": "tool", "tool_call_id": call.id, "content": _moved(json.loads(call.function.arguments or "{}"))})
    return str(client.chat.completions.create(model=model, messages=messages, tools=tools).choices[0].message.content or "")


def _anthropic(module: Any, model: str) -> str:
    client = module.Anthropic()
    tools = [{"name": TOOL_NAME, "description": TOOL_DESCRIPTION, "input_schema": PARAMETERS}]
    messages: list[dict[str, Any]] = [{"role": "user", "content": QUESTION}]
    first = client.messages.create(model=model, max_tokens=400, system=SYSTEM, messages=messages, tools=tools)
    uses = [block for block in first.content if block.type == "tool_use"]
    if not uses:
        return "".join(block.text for block in first.content if block.type == "text")
    messages.append({"role": "assistant", "content": [block.model_dump() for block in first.content]})
    messages.append(
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": use.id, "content": _moved(dict(use.input))} for use in uses]}
    )
    final = client.messages.create(model=model, max_tokens=400, system=SYSTEM, messages=messages, tools=tools)
    return "".join(block.text for block in final.content if block.type == "text")


def run(say: Callable[[str], None] = print) -> int:
    provider = "openai" if os.environ.get("OPENAI_API_KEY") else "anthropic" if os.environ.get("ANTHROPIC_API_KEY") else None
    if provider is None:
        say("tallwright-cloud example runs a real model: set OPENAI_API_KEY or ANTHROPIC_API_KEY, then run it again.")
        return 2
    import tallwright_cloud as tallwright

    # First, before the provider's package is imported: init() turns its client on where it is imported.
    if tallwright.init(key=local.KEY) is None:
        say("tallwright-cloud example: Local Mode could not be turned on; the log says why.")
        return 1
    try:
        module = importlib.import_module(provider)
    except ImportError:
        say(f"tallwright-cloud example needs the {provider} package: pip install {provider}")
        return 2
    model = os.environ.get("TALLWRIGHT_EXAMPLE_MODEL") or MODELS[provider]
    say(f"Customer: {QUESTION}")
    try:
        with tallwright.customer("example-customer", name="Example customer"), tallwright.session():
            answer = (_openai if provider == "openai" else _anthropic)(module, model)
    except Exception as failed:  # noqa: BLE001 - the provider's own error, said as it came
        say(f"tallwright-cloud example: {provider} answered {type(failed).__name__}: {failed}")
        say(f"(another model: TALLWRIGHT_EXAMPLE_MODEL=<model>; this ran {model})")
        return 1
    say(f"Agent:    {answer}")
    left = tallwright.flush()
    if not left.complete:
        say(f"{left.pending} entries are not recorded yet. Is tallwright-cloud dev running? They are sent when it is.")
        return 1
    say("Recorded in Local Mode. Run tallwright-cloud local to see and check the entries.")
    return 0
