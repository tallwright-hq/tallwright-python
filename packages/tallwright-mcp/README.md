# tallwright-mcp

Cloud Proof for MCP tool calls, by wrapping the client session you already hold. Each call and what it
returned become records that somebody else can check offline, while the content stays on your machine.

It is a thin adapter on the Python SDK, [`tallwright-cloud`](https://docs.tallwright.com/python): it
decides when to hand the client a call and what content to hand it, and nothing else
([the adapter contract](https://docs.tallwright.com/adapters)). It does not import the MCP SDK: it
rebinds the `call_tool` coroutine your session already has, so it works across SDK versions and adds
nothing to your dependencies.

## Use it

```bash
pip install "tallwright-cloud[mcp]"
```

```python
import tallwright_cloud as tallwright
tallwright.init()  # first, before your agent framework is imported

from mcp import ClientSession

async with ClientSession(read, write) as session:
    await session.initialize()
    await session.call_tool("refund", {"ticket": "8812"})

tallwright.flush()  # before the program ends: wait for what is still being sent
```

That installs this package beside the SDK, and there is nothing else to add. `TALLWRIGHT_KEY` is your
account's recording key, as in the [quickstart](https://docs.tallwright.com/quickstart), read from the
environment or from `.env`. `init()` finds the MCP SDK and this package, and
every `ClientSession` from then on is instrumented when `initialize()` returns, under the name the server
gives itself (`mcp` when it gives none), with `tallwright.recorder`, the current customer's client: each
call is recorded with the client of the customer it is made for. Instrumenting rebinds `call_tool` on the
session itself, so every holder of the session records, not only the reference you passed.

The explicit form still works: `instrument(session, client=tallwright.recorder, server="payments")`,
right after `initialize()`. Called on a session `init()` instrumented, it replaces what `init()` chose
with what it is asked; `init()` leaves a session instrumented by hand as it is. Instrumenting twice by hand
changes nothing, and an object with no `call_tool` is refused rather than handed back unrecorded.

## What becomes a record

- **Each tool call, before it is made**: the server's name, the tool's name and the arguments, as an
  action with `action_type` `mcp:<tool>`.
- **What the tool returned**, reduced by the result object's own dump, or the type of the exception the
  call raised, as context.

Named credential keys (`api_key`, `token`, `authorization`, …) are replaced in arguments and results,
with each path in `withheld_argument_keys` or `withheld_result_keys`. Pass `redact_keys=` to name more.

## Best effort or fail-closed

By default each event is handed to a thread of `tallwright-cloud`'s own, which keeps its evidence and
sends it in the background (`client.submit`), so the call waits on neither the disk nor the network. A
capture that fails is logged by its type, never with content, the call goes on, and the record stays in
`client.pending()` until it is sent again.

```python
instrument(session, client=tallwright.recorder, server="payments", fail_closed=True, actor_authority="role:payments-agent")
```

With `fail_closed=True`, each call is handed to `client.capture` before it is made, and a capture
Tallwright did not confirm raises before the tool is called. It is the explicit form, called right after
`initialize()`: on a session `init()` instrumented best effort, it is what holds from then on.
`actor_authority` names the role or rule the calls run under, never a person.

## Many end customers

```python
with tallwright.customer("4711", name="Acme Dental"):  # your own id for the end customer, and its name
    await session.call_tool("refund", {"ticket": "8812"})
```

A call made inside the block is recorded for that customer, under the one recording key, into an
Environment of its own, made on its first record ([many end customers](https://docs.tallwright.com/rollout)).
When your own system holds a key per customer, instrument each customer's session with that customer's
client (`Environments.client`): `instrument` by hand replaces what `init()` chose.

## What is outside the record

- **The model's decision.** The wrapper sees the protocol boundary: the call as it is made. What the
  agent was told, and why it chose the tool, are not on this session.
- **What the server does behind the tool**, and any call that does not go through this session.
- **A credential inside free text**: keys are replaced where they are keys, not inside strings.

## License

Copyright 2026 David Jöbstl. Licensed under the Apache License, Version 2.0: the package carries the
license text and the NOTICE.
