# tallwright-langgraph

Cloud Proof for a LangChain/LangGraph v1 agent, as one middleware. The agent's context and the actions
it triggers become records that somebody else can check offline, while the content stays on your
machine.

It is a thin adapter on the Python SDK, [`tallwright-cloud`](https://docs.tallwright.com/python): it
decides when to hand the client an event and what content to hand it, and nothing else. The commitment,
the evidence, sending, sending again and the receipt are the SDK's
([the adapter contract](https://docs.tallwright.com/adapters)).

## Use it

```bash
pip install "tallwright-cloud[langgraph]"
```

```python
import tallwright_cloud as tallwright
tallwright.init()  # first, before your agent framework is imported

from langchain.agents import create_agent

agent = create_agent(model, tools)
agent.invoke({"messages": [{"role": "user", "content": "Refund ticket 8812"}]})
tallwright.flush()  # before the program ends: wait for what is still being sent
```

That installs this package beside the SDK, and there is nothing else to add. `TALLWRIGHT_KEY` is your
account's recording key, as in the [quickstart](https://docs.tallwright.com/quickstart), read from the
environment or from `.env`. `init()` finds LangGraph and this package, and every
agent `create_agent` makes from then on gets `TallwrightMiddleware`, last in its middleware list, unless
the list has one already. `create_agent` imported before `init()` is the function as it was, which is why
`init()` comes first. The middleware records with `tallwright.recorder`, the current customer's client:
it never reads a key and never chooses where evidence lives. The OpenAI or Anthropic client a chat model
calls underneath is not recorded a second time: the model call is this middleware's to record.

The explicit form still works, for an agent made before `init()` or with `init(integrations=False)`:
`create_agent(model, tools, middleware=[TallwrightMiddleware(tallwright.recorder)])`, last in the list.

## What becomes a record

- **Each model call**: what the model received (system message, messages, the tools offered, the model's
  name), as context the agent received.
- **Each tool call, before the tool runs**: the tool's name and its arguments, as an action, with the
  tool's name as its `action_type`.
- **What the tool returned**, or the type of the exception it raised, as context.

Never recorded: the agent's reasoning or intent. LangChain has no hook for intent, and a provider's
reasoning blocks are left out of what is committed. Messages are projected onto named fields; what was
left out is named in `omitted_message_fields`, and named credential keys (`api_key`, `token`,
`authorization`, …) are replaced in arguments, messages and results, with each path in
`withheld_argument_keys` or `withheld_result_keys`. Pass `redact_keys=` to name more.

## Best effort or fail-closed

By default each event is handed to a thread of `tallwright-cloud`'s own, which keeps its evidence and
sends it in the background (`client.submit`), so the agent waits on neither the disk nor the network. A
capture that fails is logged by its type, never with content, the agent keeps serving, and the record
stays in `pending()` until it is sent again.

```python
TallwrightMiddleware(tallwright.recorder, fail_closed=True, actor_authority="role:payments-agent")
```

With `fail_closed=True`, each tool call is handed to `client.capture` before the tool runs, and a capture
Tallwright did not confirm raises before the tool runs. A regulated deployment sets it, passing this
middleware in `create_agent(..., middleware=[...])`, last: `init()` then adds no second one.
`actor_authority` names the role or rule the agent's actions run under, never a person.

## Many end customers

One agent process that serves many end customers records each run into that customer's Environment:

```python
with tallwright.customer("4711", name="Acme Dental"):  # your own id for the end customer, and its name
    agent.invoke(inputs)
```

Every model and tool call of a run inside the block is recorded for that customer, under the one
recording key, into an Environment of its own, made on its first record
([many end customers](https://docs.tallwright.com/rollout)).

When your own system holds a key per customer, `client_for` gives the middleware a client per run instead:
it is called with the run's LangGraph `runtime`, whose `context` is what your code passed to `invoke`, as in
`TallwrightMiddleware(client_for=lambda runtime: environments.client(runtime.context["customer"]))`.
`middleware.pending()` and `middleware.flush()` reach every client the middleware used.

## What is outside the record

- **A middleware listed after this one.** LangChain composes middleware outermost first, and this one
  records the tool call before calling the handler. A middleware listed after it runs inside it and may
  rewrite the call afterwards (context editing, PII, summarization, tool selection, human-in-the-loop),
  and the record then describes the call as it was before. Install it last.
- **Anything that does not pass through the agent's model and tool hooks**: an API your code calls
  directly, and what a tool does inside itself. An OpenAI or Anthropic client called directly, outside
  the agent, is recorded by `tallwright-cloud` itself.
- **A credential inside free text.** Keys are replaced where they are keys; a secret written into a
  string, such as a tool result the framework turned into text for the model, is not recognised.
- **Whether what the agent was told was true.** A record commits to what was received, not to whether it
  was right.

## License

Copyright 2026 David Jöbstl. Licensed under the Apache License, Version 2.0: the package carries the
license text and the NOTICE.
