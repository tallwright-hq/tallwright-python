# Changelog

## tallwright-cloud 1.0.0rc18

`pip install tallwright-cloud==1.0.0rc18`. `tallwright-core` 0.1.2, `tallwright-verifier` 0.1.2,
`tallwright-langgraph` 0.1.4, `tallwright-mcp` 0.1.5, `tallwright-openai-agents` 0.1.5 and
`tallwright-otel` 0.1.9 are unchanged.

- On Windows, `tallwright-run python agent.py` in a virtual environment starts that environment's Python. It
  started the base Python before, where this package is missing or another version, so nothing was recorded.

## tallwright-cloud 1.0.0rc17

`pip install tallwright-cloud==1.0.0rc17`. `tallwright-core` 0.1.2, `tallwright-verifier` 0.1.2,
`tallwright-langgraph` 0.1.4, `tallwright-mcp` 0.1.5, `tallwright-openai-agents` 0.1.5 and
`tallwright-otel` 0.1.9 are unchanged.

- Local Mode counts as started once it answers, not once its port is open. One that ended on an unreadable key
  file was taken for running in that moment, and the agent was told it records.
- `tallwright-cloud local` and `local stop` no longer ask a company's proxy (`HTTP_PROXY`) for an address on
  this computer.

## tallwright-cloud 1.0.0rc16

`pip install tallwright-cloud==1.0.0rc16`. `tallwright-core` 0.1.2, `tallwright-verifier` 0.1.2,
`tallwright-langgraph` 0.1.4, `tallwright-mcp` 0.1.5, `tallwright-openai-agents` 0.1.5 and
`tallwright-otel` 0.1.9 are unchanged.

- Streamed answers of the OpenAI and Anthropic clients are recorded: each piece goes to your code as it comes, and
  once the answer has ended, its text and each tool call it asks for are recorded, as for one that came whole.
  Before, only the request was. An answer that breaks off is recorded as far as it came.
- Also recorded now: the clients' `parse` and `stream` helpers, and Anthropic's `client.beta.messages`.
- Local Mode starts on a Mac. It waited for the name of `127.0.0.1` before it listened, which a Mac can take half
  a minute to give.
- Local Mode's background process is no longer given your agent's keys.

## tallwright-cloud 1.0.0rc15

`pip install tallwright-cloud==1.0.0rc15`. `tallwright-core` 0.1.2, `tallwright-verifier` 0.1.2,
`tallwright-langgraph` 0.1.4, `tallwright-mcp` 0.1.5, `tallwright-openai-agents` 0.1.5 and
`tallwright-otel` 0.1.9 are unchanged.

- Test mode is now **Local Mode**, to keep using and not only to try: `pip install "tallwright-cloud[local]"`,
  then `tallwright-cloud local`. It runs in the background, and `tallwright.init()` with `TALLWRIGHT_KEY=local`
  starts it when it is not running, so recording goes on after a restart of the computer.
  `tallwright-cloud local stop` ends it.
- Its page shows what your agents did by conversation, with a search and filters by agent, customer and period.
- Whenever the page is opened it checks every entry, and names the ones that were changed after they were
  recorded: the content, or the log's own file. A log that was changed is sealed no further.
- It stays quick with many entries: the page no longer reads every entry each second.
- `tallwright-cloud dev` still runs it in the terminal and prints each entry, and the `dev` extra still installs
  what it needs.
- It keeps its log, keys and evidence in `~/.tallwright/local` (`TALLWRIGHT_LOCAL_HOME`). What test mode recorded
  stays where it was, in `~/.tallwright/test-mode`, and is not read.

## tallwright-cloud 1.0.0rc14, tallwright-openai-agents 0.1.5, tallwright-otel 0.1.9

`pip install tallwright-cloud==1.0.0rc14`. `tallwright-core` 0.1.2, `tallwright-verifier` 0.1.2,
`tallwright-langgraph` 0.1.4 and `tallwright-mcp` 0.1.5 are unchanged.

- Which agent: `tallwright.customer("4711", agent="agent-83")` and `tallwright.set_customer(...)` take your
  own id for the agent beside your id for the customer. Every entry names it, and the backoffice shows and
  filters by it. `tallwright.agent(...)` and `tallwright.set_agent(...)` name another agent within one
  conversation.
- `tallwright-openai-agents` names each record's agent by the Agents SDK's own name for it, and
  `tallwright-otel` by the `gen_ai.agent.id` or `gen_ai.agent.name` of the span, where your code gives no id.
  The id travels in the clear, as `action_type` does.
- On the wire it is `agent_id`, an optional field of a line; the record holds it as `agent_system_id`.

## tallwright-cloud 1.0.0rc13

`pip install tallwright-cloud==1.0.0rc13`. `tallwright-core` 0.1.2, `tallwright-verifier` 0.1.2,
`tallwright-langgraph` 0.1.4, `tallwright-mcp` 0.1.5, `tallwright-openai-agents` 0.1.4 and
`tallwright-otel` 0.1.8 are unchanged.

- Test mode: its terminal says what was recorded, sealed and checked, in plain words and your own time,
  and the check ends with its result on a page of its own.
- "Watch a simulated agent" records a short conversation for whoever has no agent at hand. Its entries are
  marked as simulated, and recorded and sealed as any other.
- `tallwright-cloud dev --fresh` starts empty and moves what was recorded before aside; nothing is deleted.
- With `TALLWRIGHT_KEY=local` and no test mode running, `tallwright.init()` says so in the log, with the
  command that starts it, and Tallwright stays off, as it does without a key. Each record waited through
  every attempt before.
- A second `tallwright-cloud dev` on the same port is refused on Windows too, and the `dev` extra needs
  `tallwright-verifier` 0.1.2 or later.

## tallwright-cloud 1.0.0rc12, tallwright-core 0.1.2, tallwright-verifier 0.1.2

`pip install tallwright-cloud==1.0.0rc12`. `tallwright-langgraph` 0.1.4, `tallwright-mcp` 0.1.5,
`tallwright-openai-agents` 0.1.4 and `tallwright-otel` 0.1.8 are unchanged.

- Test mode: `pip install "tallwright-cloud[dev]"`, then `tallwright-cloud dev`, runs Tallwright on your
  computer without an account. It keeps a log, its key and a test witness there, and opens a page that
  records a sample action, checks its proof and a copy with one character changed, and shows what your
  agent records. An agent records into it with `TALLWRIGHT_KEY=local` and the same `tallwright.init()`.
  Its proofs are read by the published verifier, and prove nothing to anyone else: you hold every key.
- `tallwright-cloud example` runs a short agent with real OpenAI or Anthropic calls, with your own key,
  recorded in test mode.
- `tallwright-verifier` 0.1.2, the published verifier (`evidence-verify`), is on the index beside the
  SDK, and the `dev` extra installs it. `tallwright-core` 0.1.2 is the core it and the verifier bundle
  carry.

## tallwright-cloud 1.0.0rc11, tallwright-otel 0.1.8

`pip install tallwright-cloud==1.0.0rc11`. `tallwright-core` 0.1.1, `tallwright-langgraph` 0.1.4,
`tallwright-mcp` 0.1.5 and `tallwright-openai-agents` 0.1.4 are unchanged.

- `tallwright-cloud`: `tallwright.session()`, one conversation one run. A server that answers many
  conversations in one process recorded them all in one session, which the backoffice shows as one
  run. `with tallwright.session():` records what happens inside under a session of its own, numbered
  from 000001, in async tasks started inside and in what the integrations record too.
- `tallwright-otel`: a span ended inside `tallwright.session()` is recorded in that session. It needs
  `tallwright-cloud` 1.0.0rc11 or later, and the `otel` extra installs `tallwright-otel` 0.1.8.

## tallwright-cloud 1.0.0rc10, tallwright-otel 0.1.7

`pip install tallwright-cloud==1.0.0rc10`. `tallwright-core` 0.1.1, `tallwright-langgraph` 0.1.4,
`tallwright-mcp` 0.1.5 and `tallwright-openai-agents` 0.1.4 are unchanged.

- `tallwright-otel`: a LiveKit Agents model call is recorded once. LiveKit 1.8 runs each attempt of its
  `llm_request` span in an `llm_request_run` span, and its OpenAI plugin calls the client there, so the
  OpenAI integration did not see the model span and recorded the call a second time, without the reply
  (the plugin streams). The integration now leaves a call to a model span that is current or an ancestor
  of the current span.
- `tallwright-cloud`: the `otel` extra installs `tallwright-otel` 0.1.7 or later.

## tallwright-cloud 1.0.0rc9, tallwright-mcp 0.1.5, tallwright-otel 0.1.6

`pip install tallwright-cloud==1.0.0rc9`. `tallwright-core` 0.1.1, `tallwright-langgraph` 0.1.4 and
`tallwright-openai-agents` 0.1.4 are unchanged.

- 1.0.0rc8 was tagged but never published. Everything below was meant for it and ships in 1.0.0rc9.
- `tallwright-cloud`: the model's reply is sealed with its request. The OpenAI and Anthropic clients
  called directly now record what the model answered in the same context record as what it received,
  as `reply`: per choice, Chat Completions' content, refusal and finish reason; the Responses API's
  output messages; Anthropic's text blocks, with the stop reason. No record is added. Reasoning is left
  out and where it was is named, and credential keys are withheld, as in the request. A streamed answer
  is still not read.
- `tallwright-cloud`: a customer's name never ends the program. `customer(ref, name=…)` and
  `set_customer(ref, name=…)` cut a name longer than 60 characters to 60, leave out an empty one, and log
  a warning, where they used to raise.
- `tallwright-cloud`: `init()` without a key no longer raises. It logs one warning that says how to set
  the key, and Tallwright is off: nothing is recorded and the program runs. While off, `submit`,
  `flush`, `close` and `customer` do nothing, and `capture` and `current()` raise the new
  `TallwrightOff`, saying why.
- `tallwright-cloud`: a start-up problem no longer raises out of `init()`: evidence that cannot be
  kept, a bucket that fails its check, a key or an address that cannot be used. It is logged as an
  error in the words of the refusal and leaves Tallwright off the same way. `tallwright-cloud doctor`
  still reports it.
- `tallwright-cloud`: `init()` imports nothing the program does not use. Each integration, and the
  OpenAI and Anthropic clients' modules, are turned on where the program imports them, at once if it
  already has. A voice agent's event loop no longer waits at call start for, say, the OpenAI Responses
  API it never uses.
- `tallwright-cloud`: with a recording key, a 404 from the host that is not the door's own answer is
  taken for a customer whose Environment is not there yet, as a 401 is. The SDK asks for the
  Environment and sends the record again.
- `tallwright-otel` 0.1.6: a model span's `gen_ai.output.messages` is recorded in the same record as
  its input, LiveKit Agents' `llm_request` included, and LiveKit's telemetry is watched where the
  program imports it. It requires `tallwright-cloud>=1.0.0rc8`, and `tallwright-cloud[otel]` requires
  `tallwright-otel>=0.1.6`.
- `tallwright-mcp` 0.1.5: `import tallwright_mcp` no longer needs the MCP SDK, as its README always said.
  `auto` imports the SDK when `init()` turns MCP on, which happens once the program has imported it.
  `tallwright-cloud[mcp]` requires `tallwright-mcp>=0.1.5`.

## tallwright-cloud 1.0.0rc7, tallwright-langgraph 0.1.4, tallwright-mcp 0.1.4, tallwright-openai-agents 0.1.4, tallwright-otel 0.1.5

`pip install tallwright-cloud==1.0.0rc7`; evidence in a bucket of your own with the extra, `pip install
"tallwright-cloud[s3]"`. `tallwright-core` 0.1.1 is unchanged.

- `tallwright-cloud`: a bucket of your own. `TALLWRIGHT_EVIDENCE=s3://bucket/prefix`, or
  `init(evidence="s3://…")`, keeps the evidence in it through boto3, with boto3's own credentials and,
  for a service that speaks S3, its own `AWS_ENDPOINT_URL_S3`. `init()` checks the bucket once and
  refuses one that fails; without boto3 the refusal names `pip install "tallwright-cloud[s3]"`.
- `tallwright-cloud`: in a container, an evidence directory on the container's own root that is not
  refused already is warned about once at `init()`: it ends with the container. Mount a volume there, or
  use a bucket.
- `tallwright-cloud`: nothing an integration records is written or sent on the thread that made the
  call. That thread copies what the call received and returned into a queue; a thread of the SDK's own
  keeps the evidence and sends it. `flush()`, `close()` and the end of the process wait for it. This holds
  for the OpenAI and Anthropic clients, sync and async, LangGraph, the OpenAI Agents SDK and MCP.
- `tallwright-cloud`: `tallwright.customer(id, name=…)` and `set_customer(id, name=…)`. The name is
  what the backoffice calls the Environment the customer's first record makes; the id stays the key
  and the folder.
- `tallwright-otel` 0.1.5: an OpenAI or Anthropic call under a model span this processor records,
  LiveKit Agents' `llm_request` or an instrumentation's `chat` span, is left to the span and recorded
  once.
- `tallwright-langgraph`, `tallwright-openai-agents` and `tallwright-mcp` 0.1.4: their best-effort
  records are handed to the SDK's own thread.
- All four require `tallwright-cloud>=1.0.0rc7`.

## tallwright-cloud 1.0.0rc6, tallwright-langgraph 0.1.3, tallwright-mcp 0.1.3, tallwright-openai-agents 0.1.3, tallwright-otel 0.1.4

`pip install tallwright-cloud==1.0.0rc6`; an integration as an extra, `pip install
"tallwright-cloud[langgraph]"`. `tallwright-core` 0.1.1 is unchanged.

- `tallwright-cloud`: the OpenAI and Anthropic clients called directly are recorded once `init()` ran,
  with nothing more to install: the OpenAI client's `chat.completions.create` and `responses.create` and
  the Anthropic client's `messages.create`, sync and async. What the model received is recorded as
  context before the call, and each tool call the answer asks for as an action named by the tool, its
  arguments with credential keys withheld. Reasoning is never recorded. A streamed answer is not read,
  only its request is recorded; `parse`, `messages.stream` and `with_streaming_response` are not
  recorded. A model call a framework's integration records is not recorded a second time.
  `tallwright.integrations()` names them `openai` and `anthropic`.
- `tallwright-cloud setup`: connects a project in the browser, the way `gh auth login` does, and writes
  the account's new recording key into `.env`; `--check` sends one record. `init()` reads
  `TALLWRIGHT_KEY` and `TALLWRIGHT_EVIDENCE` from `./.env` when the environment does not have them, and
  never writes the file; the environment wins.
- `tallwright-run python agent.py`: runs a program with `init()` called at the start of every Python it
  starts, and no change to its code. Its exit code is the program's.
- Extras: `tallwright-cloud[langgraph]`, `[openai-agents]`, `[mcp]` and `[otel]` install the SDK with that
  integration.
- `tallwright-cloud doctor` with a recording key asks the door the key names and says that it holds each
  customer's key, not the recording key; `resend` says what to do with one.
- `tallwright-langgraph` 0.1.3 and `tallwright-openai-agents` 0.1.3: a run's model calls are marked as
  theirs, so the OpenAI or Anthropic client underneath is not recorded twice.
- `tallwright-mcp` 0.1.3: `instrument` called by hand on a session `init()` instrumented records with
  what it is asked (`fail_closed` among them); `init()` still leaves a session instrumented by hand as it
  is.
- `tallwright-otel` 0.1.4: `install` on a provider that has the processor returns it, whether `install`
  or `init()` added it, so a span is never recorded twice by two processors. A call of the OpenAI or
  Anthropic client under an OpenTelemetry instrumentation whose spans it records is recorded by both:
  there, use `init(integrations=False)` and one of the two in its explicit form.
- All four require `tallwright-cloud>=1.0.0rc6`.

## tallwright-cloud 1.0.0rc5, tallwright-langgraph 0.1.2, tallwright-mcp 0.1.2, tallwright-openai-agents 0.1.2, tallwright-otel 0.1.3

`pip install tallwright-cloud==1.0.0rc5`; the integrations are installed by their names. `tallwright-core`
0.1.1 is unchanged.

- `tallwright-cloud`: one key and one line. `tallwright.init()` reads `TALLWRIGHT_KEY`, the account's
  recording key (`tw_…`, made under Settings · Account keys), and `tallwright.submit(...)` and
  `tallwright.capture(...)` record. `with tallwright.customer("4711"):` (or `set_customer`) names the end
  customer whose records follow; outside it they are the customer `default`'s. Each customer records under
  a key derived from the recording key into an Environment of its own, which its first record makes: the
  client asks the backoffice for it and sends the same bytes again. A refusal the backoffice states is
  read as a 401 with its sentence (`capture` raises `Unauthorized`); an answer that decides nothing
  leaves the record pending. `init()` keeps the evidence in `./tallwright-evidence` unless `evidence=` or
  `TALLWRIGHT_EVIDENCE` says otherwise, each customer's beneath its id. `tallwright.recorder` is the
  current customer's client. An Environment's own key (`fk_…`) still works with `init()` when
  `TALLWRIGHT_INGEST` is set, and `Tallwright(url, key, evidence)` still records into one Environment;
  handed a recording key, it refuses it.
- The integrations turn on by themselves: `init()` turns on, once per process, every framework installed
  with its integration beside it, by calling the integration's new `auto(recorder)`, and the agent code
  keeps no line of its own. A framework installed without its integration is named in the log with the
  line that installs it. `init(integrations=False)` turns none on; `tallwright.integrations()` names those
  turned on. Call `init()` before the framework is imported.
- `tallwright-langgraph` 0.1.2: every agent `create_agent` makes gets `TallwrightMiddleware`, last, unless
  it has one.
- `tallwright-openai-agents` 0.1.2: every `Runner.run`, `run_sync` and `run_streamed` gets
  `TallwrightHooks`; a run's own hooks are kept and called first.
- `tallwright-mcp` 0.1.2: every `ClientSession` is instrumented when `initialize()` returns, under the
  name the server gives itself.
- `tallwright-otel` 0.1.3: the tracer provider set with OpenTelemetry's or LiveKit's `set_tracer_provider`
  gets the span processor when it samples every span; LiveKit holding none is given one. Handed
  `tallwright.recorder`, the processor resolves the customer on the thread a span ends on, so each span is
  recorded for the customer whose call it ended in; a span it cannot resolve is not recorded, and a
  warning says so.
- All four require `tallwright-cloud>=1.0.0rc5`. Their explicit forms (`TallwrightMiddleware`,
  `TallwrightHooks`, `instrument`, `install`) still work.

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
