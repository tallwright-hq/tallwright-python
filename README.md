# Tallwright

[![PyPI](https://img.shields.io/pypi/v/tallwright-cloud.svg)](https://pypi.org/project/tallwright-cloud/)
[![Python versions](https://img.shields.io/pypi/pyversions/tallwright-cloud.svg)](https://pypi.org/project/tallwright-cloud/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**See what your AI agent did, and whether anyone changed the record since.**

Two lines in your agent. Its tool calls, model calls and answers are recorded with a fingerprint, so a later
change shows.

## Start on your own computer, free

```bash
pip install "tallwright-cloud[local]"
tallwright-cloud local
```

Your browser opens with a one-minute guide. No account, and nothing leaves your computer.

![Local Mode: what your agents did, by conversation, and a check of every entry](local-mode.svg)

To record your own agent, put `TALLWRIGHT_KEY=local` in its `.env` and add:

```python
import tallwright_cloud as tallwright
tallwright.init()  # first, before your agent framework is imported
```

OpenAI, Anthropic, LangGraph, the OpenAI Agents SDK, MCP and OpenTelemetry are then recorded by themselves.
Local Mode is yours to keep using: it runs in the background, starts with your agent, and keeps what it recorded
until you delete it. [More on Local Mode](https://docs.tallwright.com/python#local-mode)

## When somebody else has to believe it

In Local Mode every key is on your computer, so it proves nothing to others. With a Tallwright account,
Tallwright's witness countersigns the log, and your customer can check a record without asking you. Your code
stays the same; only the key changes.

The content of what your agent did stays with you there too. Your code commits to each action where it happens: a
salted address of the content goes to Tallwright, and the content and the salt that opens the address stay on
your machine. For any record you can ask for an **exhibit**: one file that anyone can check offline with the
public verifier, against the content you choose to disclose to them.

This repository holds the SDK, [`tallwright-cloud`](packages/tallwright-cloud), the core it
builds on, [`tallwright-core`](packages/tallwright-core), and the framework integrations below.

## Integrations

Each is a thin adapter on the SDK: it decides when to hand the client an event and what content to
hand it, and nothing else ([the adapter contract](https://docs.tallwright.com/adapters)). Installed as
an extra of the SDK (`pip install "tallwright-cloud[langgraph]"`), it is turned on by
`tallwright.init()`, and the agent code keeps no line of its own. Each one's README says what it records
and what stays outside the record. The OpenAI and Anthropic clients, called directly, are recorded by the
SDK itself, with nothing more to install.

- [`tallwright-langgraph`](packages/tallwright-langgraph): LangChain and LangGraph v1, as one middleware.
- [`tallwright-mcp`](packages/tallwright-mcp): MCP tool calls, by wrapping the client session.
- [`tallwright-openai-agents`](packages/tallwright-openai-agents): the OpenAI Agents SDK, as its run hooks.
- [`tallwright-otel`](packages/tallwright-otel): OpenTelemetry generative-AI spans, as a span processor.
  It sees a span only once it has ended, so it records after the fact and cannot hold a tool back.

[`tallwright-verifier`](packages/tallwright-verifier) is the published verifier, `evidence-verify`: it checks a
proof offline, and Local Mode runs it.

## What the SDK does

- **Records where the action happens.** `capture()` waits for Tallwright's receipt and raises when
  it does not come. `submit()` returns once the evidence is safe and sends in the background, for
  an agent that must not wait on the network. Both have async forms.
- **Keeps the evidence before it sends.** The content and its salt are written to your evidence
  store first: a local directory, or a bucket of your own that speaks S3
  (`TALLWRIGHT_EVIDENCE=s3://bucket/prefix`). Nothing in it is ever overwritten, and nothing is written
  or sent on the thread of the call an integration records.
- **Loses no record quietly.** A lost answer is sent again byte for byte, and a record Tallwright
  already holds is never written twice. A record that is never confirmed stays pending, listed by
  its client's `pending()`, until it is sent again.
- **One key, one Environment per end customer.** Your account's recording key records for every
  end customer; `with tallwright.customer("4711", name="Acme Dental"):` names whose records follow,
  and each customer gets its own Environment, key and evidence, made on its first record, all
  through one sending thread.
- **Takes the exhibit** of a record, with an export key or the one-time link the backoffice gives.
- **Connects in the browser.** `tallwright-cloud setup` writes your recording key into `.env`, which
  `tallwright.init()` reads; `tallwright-run python agent.py` records a program with no change to its
  code.
- **Never takes your program down.** Without a key, `tallwright.init()` logs one warning and
  Tallwright is off: nothing is recorded and the program runs. A start-up problem, such as evidence it
  cannot keep, is logged as an error and leaves it off the same way; `capture()` then raises
  `TallwrightOff` rather than return without a receipt.
- **Says what is wrong.** `tallwright-cloud doctor` reports what stands between a machine and
  evidence somebody can check.

## What an exhibit shows, and what it does not

An exhibit shows that a record has not changed since it reached Tallwright, at its position in the
log, under a log head the witness countersigned. You, and anyone you give the exhibit and your
disclosure to, can check that offline with the public verifier; a disclosure with one changed byte
of the content fails the check.

It does not show that what the record says is true, or that your system recorded every action it
took: integrity of what was captured, not completeness of what happened. On Cloud, Tallwright hosts
the log and runs the witness, and nothing here claims they are independent of each other.

## Installation

```bash
pip install tallwright-cloud==1.0.0rc15
```

Python 3.11, 3.12 or 3.13. This is a release candidate: pin the version as shown. The SDK requires
`tallwright-core`, which brings `pydantic` 2 and `rfc8785`; its HTTP client is the standard
library's.

An integration is installed as an extra, for example `pip install "tallwright-cloud[langgraph]"`
(`[openai-agents]`, `[mcp]`, `[otel]`).

## Quickstart, with an account

You need a **recording key** from the Tallwright backoffice at <https://app.tallwright.com>.
`tallwright-cloud setup`, run in your project's folder, connects it in the browser and writes the key
into `.env`. Or make it under Settings · Account keys, where it is shown once, and keep it in your secret
store, out of your code and out of your logs:

```bash
export TALLWRIGHT_KEY='<your recording key>'
```

```python
import tallwright_cloud as tallwright
tallwright.init()  # first, before your agent framework is imported

captured = tallwright.capture("Refund of 120 EUR approved for ticket 8812", action_type="refund.approved")
print(captured.record_id, captured.receipt.status, captured.receipt.leaf_index)
```

`capture` commits to the content, keeps the evidence, sends the line and waits for the receipt. A
record made outside any `with tallwright.customer(...):` block is for the customer `default`, whose
Environment its first record made. `./tallwright-evidence/default/<record_id>/` now holds
`disclosure.json` (your content and its salt), `line.json` (what was sent) and `receipt.json` (what
came back). That folder is the only copy of your content and of the salt that opens the record: keep
it the way you keep the records it describes.

The receipt is a confirmation, not yet a proof. Once a witness has covered the record at the next
anchor run, take its exhibit and check it yourself, offline: step 5 of the
[quickstart](https://docs.tallwright.com/quickstart).

## What stays with you, and what is sent

| Sent to Tallwright | Kept by you, in your evidence store |
|---|---|
| `payload_hash`: the address of the salt followed by the content | the content |
| `record_id` | the 32-byte salt |
| `action_type`, `actor_authority` and `timestamp`, when you give them | `disclosure.json`, which opens the address for whoever you give it to |

- What is sent travels in the clear and is sealed into every exhibit. Name events, kinds and rules
  in it, never people.
- The SDK sends only to the addresses you give it, over HTTPS (plain HTTP only to an address on the
  same machine), and follows no redirect. Each request names the SDK and its version in its
  User-Agent.
- The content, the salt and the key are kept out of the SDK's messages, logs and reprs.
- Environments made from code with `Account` send the name, `customer_ref` and label you give them.

## Documentation

- [Overview](https://docs.tallwright.com): how a record becomes a proof
- [Quickstart](https://docs.tallwright.com/quickstart): from an Environment to an exhibit you have
  checked yourself
- [Python SDK guide](https://docs.tallwright.com/python): sending in the background, evidence
  stores, many end customers, pending records
- [API reference](https://docs.tallwright.com/python/api) and the
  [errors](https://docs.tallwright.com/errors) it raises
- [Guarantees](https://docs.tallwright.com/python/guarantees): what the SDK promises, and the test
  that holds each promise
- [Cloud Proof over HTTP](https://docs.tallwright.com/http): the same contract for a language
  without an SDK
- [Exhibit format](https://docs.tallwright.com/exhibits): what an exhibit proves, and how a verifier
  checks it
- [Public verifier](https://verify.tallwright.com/): `evidence-verify`, to check an exhibit offline
- [Getting help](https://docs.tallwright.com/support): hello@tallwright.com

## Security

Report a suspected vulnerability privately, as [SECURITY.md](SECURITY.md) says, and not in a public
issue. Never send content you recorded, a `disclosure.json` or a key.

## Contributing

Issues are welcome. Pull requests are not accepted yet: each release is made in Tallwright's own
repository and arrives here as one commit. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Releases

Releases are published to PyPI from this repository by Trusted Publishing. `release/` lists the
SHA-256 of each release's wheels, the bytes PyPI serves. What changed is in
[CHANGELOG.md](CHANGELOG.md).

## License

`tallwright-cloud`, `tallwright-core` and the integrations are licensed under the Apache License,
Version 2.0: see
[LICENSE](LICENSE) and [NOTICE](NOTICE). Copyright 2026 David Jöbstl.
