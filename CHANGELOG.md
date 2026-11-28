# Changelog

## tallwright-cloud 1.0.0rc4, the four integrations

`pip install tallwright-cloud==1.0.0rc4`; `tallwright-langgraph`, `tallwright-mcp` and
`tallwright-openai-agents` 0.1.1 and `tallwright-otel` 0.1.2, each installed by its name. `tallwright-core`
0.1.1 is unchanged.

- `tallwright-cloud`: `Tallwright` reads the ingest address from `TALLWRIGHT_INGEST` and the key from
  `TALLWRIGHT_KEY` when they are not passed, the two settings the backoffice's setup gives, so a client is
  `Tallwright(evidence="./tallwright-evidence")`. A setting that is not there is refused, naming it,
  before anything is written; what is passed still wins. The evidence is never read from the environment
  and never defaulted: where the salts are kept stays in the code, in sight.
- The four integrations: their READMEs make the client that way, and they require
  `tallwright-cloud>=1.0.0rc4`. Their code is unchanged.

## tallwright-cloud 1.0.0rc3, tallwright-otel 0.1.1

`pip install tallwright-cloud==1.0.0rc3`, and `pip install tallwright-otel` for 0.1.1. The core and the
other three integrations are unchanged: `tallwright-core` 0.1.1, `tallwright-langgraph`, `tallwright-mcp`
and `tallwright-openai-agents` 0.1.0.

- `tallwright-otel` 0.1.1: the span processor no longer makes records on the thread a span ends on, which
  is often the agent's event loop. `on_end` queues what a span's records are made of, and one thread of
  the processor's own makes them, in the order the spans ended. At the end of a run call
  `processor.force_flush()`, or `provider.shutdown()`: `client.flush()` alone can return before the last
  records reached the client. A span that ends while 2048 wait already is not recorded, and a warning
  says so.
- `tallwright-cloud`: `capture` sends its line after what the same client submitted before it, so the
  door places and stamps the context an action followed before the action. It waits no longer than the
  client's `timeout`, and not while the door decides nothing. Before, a framework adapter in fail-closed
  mode could see its action held before the context it followed.

## tallwright-cloud 1.0.0rc2, tallwright-core 0.1.1, and the four integrations 0.1.0

The first release of the framework integrations, listed under "Integrations" in the README: each is
installed by its name, for example `pip install tallwright-langgraph`, and the SDK alone stays
`pip install tallwright-cloud==1.0.0rc2`.

- `tallwright-langgraph`, `tallwright-mcp`, `tallwright-openai-agents` and `tallwright-otel` 0.1.0:
  LangChain and LangGraph v1, MCP tool calls, the OpenAI Agents SDK, and OpenTelemetry generative-AI
  spans, each handing the SDK the events it sees.
- `tallwright-core` 0.1.1: adds `tallwright_core.redact`, which the integrations use to withhold named
  credential keys. The version the public verifier 0.1.1 carries, byte for byte.
- `tallwright-cloud` 1.0.0rc2: the code of 1.0.0rc1 under the version this release is tagged with.

## tallwright-cloud 1.0.0rc1, tallwright-core 0.1.0

The first release, as a release candidate: `pip install tallwright-cloud==1.0.0rc1`. 1.0.0 follows once
it has been used for real.

- `tallwright-cloud`: the recorder for Cloud Proof. `capture` and `submit` (and `acapture`,
  `asubmit`), evidence kept in a directory or an S3-compatible bucket, a background sender that sends
  again after a crash, `Environments` for many end customers, `Account` for making and keeping
  Environments, `Exhibits` for taking the exhibit of a record, and the `tallwright-cloud` command
  line (`doctor`, `pending`, `resend`, `gaps`). What 1.0 promises is in
  `packages/tallwright-cloud/SPEC.md`.
- `tallwright-core` 0.1.0: the version the public verifier 0.1.0 carries, byte for byte.
- Python 3.11, 3.12 and 3.13 on Linux, Windows and macOS.
