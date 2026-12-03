# tallwright-otel

Cloud Proof from OpenTelemetry: a span processor that hands the Python SDK the generative-AI spans your
tracing already has. Any instrumentation that follows the
[OpenTelemetry semantic conventions for generative AI](https://github.com/open-telemetry/semantic-conventions-genai)
feeds it, whatever framework it instruments.

It is a thin adapter on [`tallwright-cloud`](https://docs.tallwright.com/python): it decides when to hand
the client an event and what content to hand it, and nothing else
([the adapter contract](https://docs.tallwright.com/adapters)).

## Use it

```bash
pip install "tallwright-cloud[otel]"
```

```python
import tallwright_cloud as tallwright
tallwright.init()  # first, before your agent framework is imported

from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.sampling import ALWAYS_ON

provider = TracerProvider(sampler=ALWAYS_ON)
trace.set_tracer_provider(provider)
```

That installs this package beside the SDK, and there is nothing else to add. `TALLWRIGHT_KEY` is your
account's recording key, as in the [quickstart](https://docs.tallwright.com/quickstart), read from the
environment or from `.env`. `init()` finds OpenTelemetry's SDK and this
package, and the tracer provider set with `trace.set_tracer_provider`, before `init()` or after, gets the
span processor, which records with `tallwright.recorder`, the current customer's client. The provider
must sample every span (`sampler=ALWAYS_ON`): one that can drop a span, the SDK's default among them, is
left alone, and the `tallwright_otel` logger says so. Then turn on your instrumentation's content capture
(the conventions make arguments, results and messages opt-in), and at the end of a run call
`provider.force_flush()`: it waits for the records still being made, then for the client.
`provider.shutdown()` does the same.

The explicit form still works: `processor = install(provider, tallwright.recorder)`. A provider has one
processor, whichever added it: `install` on a provider that has one returns it, and `init()` adds none to
it.

**Recorded once:** an OpenAI or Anthropic client called directly, under a model span this processor
records (LiveKit Agents' `llm_request`, or the `chat` span an OpenTelemetry instrumentation of the client
starts inside the call), is left to the span: `tallwright-cloud` does not record that call itself. A
span of a provider without this processor, or one that is no model call's, leaves the call to
`tallwright-cloud`.

## Many end customers

```python
with tallwright.customer("4711", name="Acme Dental"):  # your own id for the end customer, and its name
    ...  # the agent's turn: each span that ends in here is recorded for this customer
```

One provider serves every end customer. With `tallwright.recorder`, a span is recorded for the customer
named where the span ends, on the thread or task that ran it: inside the block, or after
`tallwright.set_customer("4711")` in that request or task. Each customer records under the one recording
key into an Environment of its own, made on its first record
([many end customers](https://docs.tallwright.com/rollout)). A span that ends where no customer is named,
such as on a thread started without one, is recorded for the customer `default`.

## Off the agent's thread

A span ends on the thread that ran it, often the agent's event loop, and writing a record's evidence
takes the disk's time. So the processor copies what a span's records are made of and queues it, and one
thread of its own makes the records, in the order the spans ended, the way OpenTelemetry's
`BatchSpanProcessor` exports. Best effort holds here too: a span that ends while 2048 spans wait already
is not recorded, and the `tallwright_otel` logger warns, by operation and never with content. It never
gets a record name, so `gaps` cannot show it; the warning does.

## LiveKit Agents

LiveKit Agents (1.8.7 and later) traces through a tracer of its own. `init()` gives the provider LiveKit
holds the processor, and every provider set later with LiveKit's `set_tracer_provider`; when LiveKit holds
none, `init()` gives it one that samples every span. Set your own with LiveKit's `set_tracer_provider`, in
the entrypoint, before the session starts: LiveKit keeps to that provider and adds LiveKit Cloud's
exporter to it. A provider set only with `trace.set_tracer_provider` can be replaced by one LiveKit Cloud
makes for itself, and then nothing reaches this processor.

```python
import asyncio

import tallwright_cloud as tallwright
from livekit.agents import JobContext, telemetry
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.sampling import ALWAYS_ON


async def entrypoint(ctx: JobContext) -> None:
    tallwright.init()  # first in the entrypoint; reads TALLWRIGHT_KEY, and never ends the call
    provider = TracerProvider(sampler=ALWAYS_ON)
    telemetry.set_tracer_provider(provider, allow_pii=True)  # LiveKit's own: init() adds the processor

    async def flush() -> None:  # when the call ends: what is still queued is kept and sent
        await asyncio.to_thread(provider.force_flush)

    ctx.add_shutdown_callback(flush)
    ...  # your AgentSession, then session.start()
```

Each `@function_tool` call becomes an action named after the tool, with its arguments, then its result;
each LLM request becomes context: the instructions, the conversation so far and, in the same record, the
reply the agent spoke, which LiveKit sets on its `llm_request` span as `gen_ai.output.messages` once the
reply has streamed. `allow_pii=True` keeps
arguments and messages on the spans whatever `LIVEKIT_TELEMETRY_ALLOW_PII` says, for every exporter on this
provider. LiveKit Cloud's project-wide PII redaction and
`OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=false` strip them anyway, before this processor sees
the span: the records are made without them, and name what is missing in `absent`. A record is made after
its span ends, after the tool ran, on the processor's own thread, so the turn does not wait for the evidence
disk; the shutdown callback waits for the records still being made, then for the client.

## What becomes a record

- **An `execute_tool` span**: the tool's name, its call id and its arguments, as an action with the tool's
  name as its `action_type`; then what it returned, or the type of its error, as context.
- **A `chat`, `text_completion` or `generate_content` span**: the model, its system instructions and the
  input messages, as context the agent received, and in the same record the reply
  (`gen_ai.output.messages`, as `output_messages`). The reply is where a promise to a customer stands, and
  the last one of a conversation has no next request to carry it: no record more, and no anchor more.

Each record carries the moment the span gives (`timestamp`: its start, or its end for an outcome), and
its content names the trace and the span, so a record and the trace it came from can be found from each
other. Reasoning parts are left out of the input and the reply alike and named in `omitted_parts`; named
credential keys are replaced, with each path in `withheld_argument_keys`, `withheld_reply_keys` or
`withheld_result_keys`. What a span did not carry, the reply of a request that failed among it, is named
in `absent`, never guessed.

## What it cannot do, by construction

- **It never stops an action.** A span reaches a processor when it ends, after the tool ran. This adapter
  records actions afterwards, is best effort only, and offers no fail-closed mode. A deployment that must
  not act unrecorded uses a framework adapter: [`tallwright-langgraph`](https://docs.tallwright.com/adapters),
  `tallwright-openai-agents` or `tallwright-mcp`.
- **It sees only sampled spans.** A span that was not sampled reaches no processor, so `install` refuses
  a provider whose sampler can drop one; the SDK's default, which follows an unsampled parent from
  another service, is refused too. Sample in your collector instead.
- **It records what the spans carry, as the instrumentation set it.** An instrumentation that leaves a
  call untraced, or content capture left off, leaves that out of the record. The conventions themselves
  are still in development.
- **A failure is logged by its type, never with content**, and tracing goes on.

## License

Copyright 2026 David Jöbstl. Licensed under the Apache License, Version 2.0: the package carries the
license text and the NOTICE.
