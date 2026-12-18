# tallwright-cloud 1.0 — what it promises, and what holds it to that

This is the requirement set of the Python Cloud SDK, version 1.0, and its test catalogue. Every
requirement has an ID; every ID is named by at least one test (`# covers: SDK-…`), and the
suite fails when one is not. A requirement nobody tests is a sentence, not a promise. The tests
run in Tallwright's own CI; they are not part of this release.

**What the SDK is.** The recorder. It commits to the content, keeps the evidence, sends, sends again
and reads the receipt. Adapters, connectors, examples, documentation and prompts decide when to call
it and with what; none of them does any of its work again ([the adapter contract](https://docs.tallwright.com/adapters)). An
integration that computes a salt or a hash of its own is a second implementation of the evidence.

**What it is not.** Proof that an event happened, that what was recorded was true, or that every
action was recorded. It proves that a record has not changed since the door took it, and what it
commits to, once a witness has covered it and the exhibit is checked with the disclosure kept here.

---

## 1. Requirements

### Commitment — `SDK-COM`

| ID | Requirement |
|---|---|
| SDK-COM-1 | Content is bytes, text (UTF-8) or a JSON object or array (RFC 8785). Anything else is refused before anything is written. |
| SDK-COM-2 | Every record has its own salt: 32 bytes from the operating system's random source, never reused and never derived. |
| SDK-COM-3 | The address is `"f1220"` and the lower-case hex SHA-256 of salt followed by content, as the exhibit format specifies. |
| SDK-COM-4 | Content and salt appear in no repr, no log line, no exception message and no local variable of a frame an exception leaves through. |
| SDK-COM-5 | A refusal of content names its type and why, never its value. |

### The line — `SDK-LINE`

| ID | Requirement |
|---|---|
| SDK-LINE-1 | The line is RFC 8785 JSON of `record_id`, `payload_hash` and, when given, `action_type`, `actor_authority`, `timestamp`. No other field is ever sent; never `payload`, `payload_b64` or `subject_id`. |
| SDK-LINE-2 | `action_type` and `actor_authority` are 1 to 128 of `A-Z a-z 0-9 . _ : / + -`, starting with a letter or a digit; anything else is refused without being repeated. |
| SDK-LINE-3 | `timestamp` is RFC 3339 with an offset, or absent. |
| SDK-LINE-4 | A minted name is `<session>.<number>`, numbered without a hole or a repeat, per process; a fork draws a new session. A caller's own `record_id` names a folder of its own on every system: lower case, so that no two are one folder where case is not told apart. Any other is refused by the rule it breaks, without being repeated. |

### Evidence — `SDK-EVD`

| ID | Requirement |
|---|---|
| SDK-EVD-1 | Write-ahead: the disclosure, the outbox marker and the line are durable, in that order, before anything is sent. |
| SDK-EVD-2 | Nothing is overwritten. A `record_id` already kept is refused before anything is sent. |
| SDK-EVD-3 | A pending line is sent again only while its disclosure opens its address. |
| SDK-EVD-4 | A process that ends at any point loses no disclosure of a record the door may hold, and no record is held twice. |
| SDK-EVD-5 | Evidence on a file system that ends with its container (`overlay`, `tmpfs` and their kind) is refused by default. |
| SDK-EVD-6 | Every store gives the same guarantees: a directory, and a bucket of anything that speaks S3 with conditional writes. A bucket that replaces what it was told to create only if absent is reported by `check()`. |
| SDK-EVD-7 | On POSIX, evidence folders are the owner's alone (0700) and its files too (0600). |
| SDK-EVD-8 | One record's evidence can be exported to a folder the public verifier reads. |
| SDK-EVD-9 | A record pending under one key is never sent with another, unless the caller adopts it. |
| SDK-EVD-10 | A receipt that puts another record after the record a kept receipt's record follows shows the door lost the kept one and those kept after it. They are reported by name (`LostByTheDoor`, to the logger and `on_problem`), noted beside their receipts with nothing removed, and pending again, so `resend` records them anew. Two Environments in one store never take each other's receipts back. |
| SDK-EVD-11 | Evidence in a bucket of the owner's own: `init(evidence="s3://bucket/prefix")`, `TALLWRIGHT_EVIDENCE=s3://bucket/prefix`, and the same address handed to a client, is an `S3Evidence` through `boto3.client("s3")`, its credentials and its endpoint boto3's own (`AWS_ENDPOINT_URL_S3`, `AWS_ENDPOINT_URL` for an S3-compatible service); without boto3 it is refused, naming the `[s3]` extra. `init()` checks the bucket once, before anything records, and refuses one that replaces an object it was told to create only if absent, or cannot be written, read back or listed, with what it found: an ERROR in the log, and Tallwright off (SDK-ONE-18); `S3Evidence.check()` and `doctor` report the same. |
| SDK-EVD-12 | In a container (a runtime's marker file, a pod's environment, or a runtime in the process's cgroup), `init()` warns once when the evidence is a local folder on no mount of its own but the container's root: the folder ends with the container. The warning names a volume and `TALLWRIGHT_EVIDENCE=s3://…`; nothing is refused that was not before. |

### Sending — `SDK-SND`

| ID | Requirement |
|---|---|
| SDK-SND-1 | HTTPS only, except to a door on this machine; the package's own TLS context; no redirect followed; no proxy for a loopback door; the key never in a URL. |
| SDK-SND-2 | An answer that decides nothing (no answer, 408, 425, 429, 500, 502, 503, 504) is followed by the same bytes again; a record is never committed again for a retry. |
| SDK-SND-3 | Every answer means one thing, read in one place for one line and for many: 200 with a receipt confirms; 400 `line N is not a usable record` and 409 with the door's sentence refuse; 401 and 403 stop; 3xx stops without following; anything else is not confirmed. |
| SDK-SND-4 | A receipt is read strictly: a missing field, a wrong type, another record's name or another time is no receipt. |
| SDK-SND-5 | `submit` returns once the evidence is durable; a background sender delivers in order, several lines to a request, and `flush` waits for it. |
| SDK-SND-6 | What an earlier process left pending under the same key is sent again by the next client that sends in the background, or by `resend_pending`. |
| SDK-SND-7 | 401, 403 and a redirect stop sending for that client; its records stay pending and are reported. Other failures are tried again, each client backed off on its own: the wait doubles from half a second to a minute, give or take a fifth so that clients do not send at once, so at most 72 seconds between attempts. |
| SDK-SND-8 | Every request has a timeout, and no answer is read past 1 MiB. |
| SDK-SND-9 | An answer about several lines that is not a receipt for each is never guessed at: the lines are sent one by one. |
| SDK-SND-10 | `capture` sends its line once the records the same client submitted before it are confirmed, refused or stopped, so the door places and stamps them first. It waits no longer than the client's `timeout`, and not at all while those records wait to be sent again or the sender is closed. |

### Many Environments — `SDK-TEN`

| ID | Requirement |
|---|---|
| SDK-TEN-1 | `Environments` gives each `customer_ref` its own client, its own key from `key_for`, and its evidence beneath its own `customer_ref`. |
| SDK-TEN-2 | All clients of one `Environments` share one sending thread and take turns on it: neither one client's failures nor its load hold up another's records. |
| SDK-TEN-3 | A `customer_ref` names a folder of its own on every system, by a `record_id`'s rule, so that no two customers share one. Any other is refused without being repeated, by `Account.create` too, before anything is made. |

### One recording key — `SDK-ONE`

| ID | Requirement |
|---|---|
| SDK-ONE-1 | `init()` takes the account's recording key (`tw_…`) from `key=`, else from `TALLWRIGHT_KEY`; without one Tallwright is off (SDK-ONE-17). The evidence is `evidence=`, else `TALLWRIGHT_EVIDENCE`, else `./tallwright-evidence`. Called again, it replaces the recorder before it. Before `init()` nothing is recorded, and the error names `init()`. |
| SDK-ONE-2 | Each end customer records under a key of its own, derived from the recording key: `fk_` and the HMAC-SHA256, keyed by the recording key, of a fixed context and the customer's reference, pinned by a test vector the backoffice carries too. Its records go to its own Environment, and its evidence lives beneath its reference. A client of one Environment (`Tallwright`) refuses the recording key, and a key that is not one makes no customers. |
| SDK-ONE-3 | `customer(ref)` names the end customer of the records made inside the block, and `set_customer(ref)` of those made in the rest of the current context; a record made where none is named is for the customer `default`. |
| SDK-ONE-4 | Made on first use: when the door does not hold a customer's key (401), or the host answers a 404 that is not the door's own (no body, or none of its JSON with an `error` sentence: an account whose book is not there yet), the client asks the backoffice once for that customer's Environment (`POST /v1/customers`, the recording key as the bearer) and sends the same bytes again; that customer's later records go straight to the door. A refusal the backoffice states is raised as `Unauthorized`, with its sentence, and nothing is recorded; an answer that decides nothing, or none, leaves the record pending, and it is sent once the backoffice answers. A 404 in the door's own words asks for nothing, and a client of one Environment's own key asks for nothing on any answer. |
| SDK-ONE-5 | `recorder` is the current customer's client wherever a client is taken (`TallwrightMiddleware`, `TallwrightHooks`, `instrument`, `install`): each call is resolved where it is made, so a run inside `customer(...)` is recorded by that customer's client. `tallwright-otel` resolves it on the thread a span ends on; a span it cannot resolve is not recorded, and a warning says so. |
| SDK-ONE-6 | An Environment's own key (`fk_…`) works with `init()` too, with `TALLWRIGHT_INGEST`: every record goes to that one Environment, with its evidence directly in the evidence folder, and a record for a named customer is refused. |
| SDK-ONE-7 | `init()` turns on, once per process, every installed framework whose integration is installed beside it, by calling the integration's `auto(recorder)`: at once for a framework the program has imported, else when it imports it (SDK-ONE-20). A framework without its integration is named in the log with the line that installs it, an integration without `auto` is said to be older, and one that cannot start does not stop the others. `init(integrations=False)` turns none on; `integrations()` names those turned on. |
| SDK-ONE-8 | What an integration turns on: LangGraph's `create_agent` gives every agent `TallwrightMiddleware`, last, unless it has one; the OpenAI Agents SDK's `Runner.run`, `run_sync` and `run_streamed` give a run `TallwrightHooks`, after its own hooks when it has some, and leave a run given `TallwrightHooks` as it is; an MCP `ClientSession` is instrumented when `initialize()` returns, under the name the server gives itself (`mcp` when it gives none); the tracer provider set with OpenTelemetry's and LiveKit's `set_tracer_provider`, before `init()` or after, gets the span processor when it samples every span, a provider that can drop a span is left alone and said, and LiveKit holding none is given one. Turned on twice, each wraps once. |
| SDK-ONE-9 | The OpenAI and Anthropic clients called directly are recorded once `init()` turned them on, which it does when the client is installed, naming them `openai` and `anthropic` in `integrations()`: the OpenAI client's `chat.completions` and `responses` and the Anthropic client's `messages` and `beta.messages`, called with `create`, `parse` or `stream`, sync and async. What the model received (the model, the messages or input, the instructions, the tools offered, by name), and what it answered (SDK-ONE-19), is recorded as context, a call that raised included; each call of one of the caller's tools the answer asks for, as an action whose `action_type` is the tool's name and whose arguments have named credential keys withheld, the paths named. Reasoning items, thinking blocks and any type not on the allowlist are left out, and where they were is named. A streamed answer goes to the caller piece by piece, as it comes, and is recorded once it has ended, where its call was made; one that breaks off (closed, dropped, a failed connection, the end of the process) is recorded as far as it came, once, without a tool call that had not arrived in full. A recording that fails is logged by its type and the call goes on. A call made inside a framework whose integration records it (LangGraph's middleware, an OpenAI Agents SDK run) is left to that integration. Records go through `recorder`, so `customer()` applies. Turned on twice, each wraps once. |
| SDK-ONE-10 | `tallwright-run` (`tallwright_cloud.run`) runs a command with a directory of this package first on `PYTHONPATH`, whose `sitecustomize` runs the one it stands in front of, then `init()`: a Python program records with no line of its own. A `sitecustomize` that raises, and an `init()` that cannot record, are said on standard error and the program runs. The program's exit code is the command's; one that cannot be started is 127, or 126 when it may not be run. |
| SDK-ONE-11 | `init()` reads `TALLWRIGHT_KEY` and `TALLWRIGHT_EVIDENCE`, and no other, from `./.env` when the environment does not have them, each on its own; the environment wins, and what is passed wins over both. The file is never written. `NAME=value` lines, after `export` or not, quoted or not, with `#` comments; the last assignment wins. A file that cannot be read is said in the log and read as empty. |
| SDK-ONE-12 | An integration `init()` turned on and one set up by hand agree: `tallwright_otel.install` on a provider that has a `TallwrightSpanProcessor` returns that one, whichever added it, and `init()` adds none to such a provider; `tallwright_mcp.instrument` called by hand on a session `init()` instrumented records with what it is asked (the client, the server's name, `fail_closed`), and `init()` leaves a session instrumented by hand as it is. |
| SDK-ONE-13 | Each framework integration installs as an extra of this package by the framework's name (`langgraph`, `openai-agents`, `mcp`, `otel`), requiring its integration's package, at a version released with this one, and nothing else. |
| SDK-ONE-14 | `customer(ref, name=…)` and `set_customer(ref, name=…)` give the end customer a name, 1 to 60 characters once trimmed; a longer one is cut to 60 and an empty or non-text one left out, with a warning in the log, and the call never raises for its name; the backoffice names the customer's Environment by it when its first record makes it (`POST /v1/customers {customer, name}`). The ref stays the customer's key and the folder its evidence is kept in. |
| SDK-ONE-15 | What the integrations record best effort (the OpenAI and Anthropic clients, the LangGraph middleware, the OpenAI Agents hooks and the MCP session) is handed to one thread of the SDK's own, which keeps its evidence and sends it, in order: the caller's thread copies and queues, never writes evidence and never blocks an event loop. The queue is bounded, and a record it cannot take is said; `flush()` and `close()` wait for it before the sending, and a process that ends waits for it. Fail-closed records stay on the caller's thread, as they must. |
| SDK-ONE-16 | A model call under a span `tallwright-otel` records is recorded once, by the span: the OpenAI and Anthropic integration leaves a call made while such a span (recording, a model call's, on a provider with the processor) is current or is an ancestor of the current span, up to eight levels (LiveKit Agents' `llm_request_run` attempt span inside its `llm_request`), and one inside which such a span starts or ends. A span the processor does not record leaves the call to the integration. |
| SDK-ONE-17 | Without a key, `init()` leaves Tallwright off and the program runs: one WARNING on the `tallwright_cloud` logger names how the key is set, no integration is turned on, nothing is recorded, and `init()` returns None. While off, `submit()` (None), `flush()`, `close()`, `customer()` and `set_customer()` do nothing, `recorder.submit` and `asubmit` record nothing, and what an integration turned on before hands over goes nowhere, without a warning each time; `capture()`, `current()` and whatever else `recorder` is asked raise `TallwrightOff`, a `TallwrightError` and a `RuntimeError`, saying why. Before any `init()` the error still names `init()`; an `init()` with a key turns Tallwright on again. |
| SDK-ONE-18 | A start-up problem never ends the program: evidence that cannot be kept (a folder on a file system that ends with its container, a bucket that fails its check, boto3 missing for `s3://`), or a key, an address or an argument `init()` cannot use, is logged once as an ERROR, in the words of the refusal and never with the key, and leaves Tallwright off as without a key (SDK-ONE-17); a recorder set up before is closed. The refusals refuse as before, and `tallwright-cloud doctor` reports them. |
| SDK-ONE-19 | The model's reply is sealed in the context record of the request it answers, with no record and no anchor more: of the OpenAI client, each choice's message `content` and `refusal` and its `finish_reason` (Chat Completions) and each `message` item of the output with its `output_text` and `refusal` parts (Responses API); of the Anthropic client, the answer's `text` blocks and its `stop_reason`; of `tallwright-otel`, an inference span's `gen_ai.output.messages`, LiveKit Agents' `llm_request` included. Its allowlist is the request's kind: reasoning and other types are left out and where they were named (`omitted_reply_fields`, or `omitted_parts`), named credential keys are withheld and their paths named (`withheld_reply_keys`); the answer's tool calls stay actions of their own. `reply` is None where no answer was read (a call that raised, a stream of which nothing came, a raw response), and a span without the attribute names it in `absent`. The reply is read on the SDK's or the processor's own thread. |
| SDK-ONE-20 | `init()` imports no module of a framework or a model client the program has not imported, and holds an event loop it runs on for no import of one: a framework is found without importing it, and an integration, the OpenAI client's Chat Completions and Responses modules, the Anthropic client's Messages module and LiveKit's telemetry are each turned on at once when the program has imported them, else right after it imports them, before that import returns (a post-import hook, as wrapt's and ddtrace's). A module the program never imports is never imported; one imported keeps its own loader; a hook that fails is logged and the import goes on. |

### The account — `SDK-ACC`

| ID | Requirement |
|---|---|
| SDK-ACC-1 | `Account.create` requires a `customer_ref`, so that a repeated create makes nothing twice; a 409 says whether an earlier attempt of the same call may have made it. |
| SDK-ACC-2 | A key the API returns is wrapped in a `Secret` whose repr shows its face only. |
| SDK-ACC-3 | `environments`, `find`, `new_key` and `close` do what the API does, page by page. |
| SDK-ACC-4 | The account key is never needed by the recording client, and the recording client never holds one. |

### Telling — `SDK-OBS`

| ID | Requirement |
|---|---|
| SDK-OBS-1 | Problems go to the `tallwright_cloud` logger and to `on_problem`, by type and record name, without content, salt or key; once per streak, not once per attempt. |
| SDK-OBS-2 | `status()` says how many records are queued and why sending stopped, if it did. |
| SDK-OBS-3 | `tallwright-cloud doctor` reports the Python version, the evidence store's guarantees, the door's reachability and, asked to, the key; it never takes the key as an argument. |
| SDK-OBS-4 | `gaps` shows numbers missing below the highest one of a session, and says it shows nothing about what was never captured. |
| SDK-OBS-5 | With the account's recording key (`tw_…`) in `TALLWRIGHT_KEY`, `doctor` asks the door the key names, and `--check-key` says the door holds each customer's derived key and not this one, without counting it a problem and without sending it; `resend` says it sends with one Environment's own key, and that `init()` sends a customer's pending records again the next time that customer records, and exits 2. |

### The interface — `SDK-API`

| ID | Requirement |
|---|---|
| SDK-API-1 | Typed throughout (`py.typed`, `mypy --strict` clean). |
| SDK-API-2 | Depends on `tallwright-core`, and through it on `pydantic` 2 and `rfc8785`, and otherwise on the standard library; a bucket is reached through the integrator's own S3 client. |
| SDK-API-3 | `acapture` and `asubmit` keep an event loop free. |
| SDK-API-4 | The exhibit of a record is filed only beside the record this evidence sent, only if it says what the line said and, where a receipt was kept, sits where the receipt said. |
| SDK-API-5 | `Tallwright` reads the ingest address from `TALLWRIGHT_INGEST` and the key from `TALLWRIGHT_KEY` when they are not passed; one that is not there is refused, naming the variable, before anything is written. What is passed wins. The evidence is never read from anywhere and never defaulted: the caller names it. |

---

## 2. Test catalogue

What is tested, and against what standard. "Fake door" is a socket that answers what each test
tells it to; "real door" is Tallwright's recording door writing a real archive.

### 2.1 Security (OWASP ASVS 5.0 level 2, OWASP API Security Top 10 2023)

| Area | Standard | What is shown | Requirements |
|---|---|---|---|
| Cryptography | ASVS V11 | fresh 32-byte salt per record; address recomputed by the verifier; the commitment vectors | COM-2, COM-3 |
| Secrets in errors and logs | ASVS V16, API8 | a canary content and salt never appear in any repr, log record, exception or traceback frame, in either sending path | COM-4, OBS-1 |
| Transport | ASVS V12, API8 | plain http refused off loopback; certificate failure sends nothing; redirect not followed and the key not carried; no proxy for loopback | SND-1 |
| Unsafe consumption | API10 | receipts read strictly; answers bounded; a 200 without a receipt per line is not a confirmation; property-based: any receipt is this record's or unreadable, any 200 confirms a line only by its own receipt (`test_sdk_properties.py`) | SND-4, SND-8, SND-9 |
| Resource consumption | API4 | batches bounded in lines and bytes; backoff capped; one thread for many Environments | SND-5, SND-7, TEN-2 |
| Authorization boundaries | API1, API5 | evidence of one key never resent with another; each customer's evidence apart; the account key not in the recorder | EVD-9, TEN-1, ACC-4 |
| Data at rest | ASVS V14 | owner-only permissions; create-only stores | EVD-2, EVD-7 |

### 2.2 Evidence (Tallwright's own)

| Test | Requirements |
|---|---|
| Write-ahead order, and a crash after each step: nothing sent without a durable disclosure | EVD-1, EVD-4 |
| A record_id kept already is refused, never overwritten, in a directory and in a bucket | EVD-2, EVD-6 |
| A tampered disclosure or line is not sent | EVD-3 |
| A lost answer, resent: one record in the log, not two | SND-2, EVD-4 |
| An exhibit of a submitted record checks with the public verifier and the kept disclosure, and fails for one changed byte | API-4, EVD-8 |
| Holes in a session's sequence are shown, and only below its highest number | OBS-4 |
| A log rolled back past receipted records on the real door: the next receipt names the lost records, and they are recorded anew from the evidence | EVD-10, OBS-1 |

### 2.3 Failure

| Test | Requirements |
|---|---|
| Door down, then up: everything submitted is confirmed, in order, nothing twice | SND-5, SND-6 |
| 401 and 403 stop the client, keep the records pending, tell once | SND-7, OBS-1, OBS-2 |
| 503 storms back off and recover; another Environment's records still go | SND-7, TEN-2 |
| A batch answered with a 409 or a line refusal is split, and only the one line is refused | SND-3, SND-9 |
| A store that cannot be written refuses before sending | EVD-1 |
| A bucket that ignores conditional writes is reported by `check()` | EVD-6 |
| The bucket store through the real boto3 client against moto's S3: `PreconditionFailed`, `NoSuchKey`, `NoSuchBucket` read as they are (`test_s3_with_boto3.py`) | EVD-6 |

### 2.4 Load (measured, not asserted against a number that depends on the machine)

| Test | Requirements |
|---|---|
| `submit` returns before the door answers: a slow door does not slow it | SND-5 |
| Many submits from many threads: distinct names, no hole, all confirmed | LINE-4, SND-5 |
| Many Environments in one process: one thread | TEN-2 |
| A soak: many Environments, many threads, the real door, a share of answers lost after the door wrote; every record checked in the logs: once, in its own customer's log, its disclosure opening it, nothing left pending. Measured 2026-10-26: 20 Environments, 8 threads, 5,000 records, 5% answers lost: all held once; Windows/NTFS 219/s, submit p50 12 ms; Linux ext4 193/s, p50 21 ms | SND-2, SND-5, TEN-1, TEN-2, EVD-4 |

### 2.5 Interface and compatibility

| Test | Requirements |
|---|---|
| `mypy --strict` over the package; the public names exported | API-1 |
| Installed from its wheel, offline, into a fresh environment with nothing but `tallwright-core` and what it requires, and recording against a real door | API-2 |
| `acapture` and `asubmit` from a running event loop | API-3 |
| A client made from the two settings alone records against a fake door; a missing setting is named and nothing is written; no evidence is refused | API-5 |
| One recording key against the real door and a backoffice that does what `/v1/customers` does: each customer's Environment made on its first record and only then, a refusal the backoffice states, an answer that decides nothing, the derivation's test vector (`test_one_key_records_for_every_customer.py`); the quickstart as printed, with a recording key and with an Environment's own key | ONE-1, ONE-2, ONE-3, ONE-4, ONE-6 |
| Each integration handed `recorder`, a run inside `customer(...)` at a time, against the real door; the OpenTelemetry processor with spans ending under two customers | ONE-5 |
| `init()` with frameworks and integrations of the test's own: what is installed is turned on, once and only when asked, and what is not is said; each integration's `auto` against its framework, turned on twice | ONE-7, ONE-8 |
| The OpenAI client as the CI lock installs it, answering through a transport of the test's own, and an Anthropic SDK of the test's own: context, actions, reasoning left out, a failure said, a framework's call left to it, each customer's records apart (`test_providers.py`); each way of asking for a stream, read to its end and broken off, by the caller, the connection, `close()` and the end of a process of its own (`test_streamed_answers.py`); LangGraph's middleware and an OpenAI Agents run mark their model calls | ONE-9 |
| The handoff with a store whose every write takes 200 ms: a recorded OpenAI call returns at once from a running event loop, writes on another thread (`test_handoff.py`); a bucket through boto3 and its endpoint setting, the check at `init()`, a container's signs and mount table, customers' names (`test_bucket_container_names.py`); spans current at the call and started inside it (`test_recorded_once.py`) | EVD-11, EVD-12, ONE-14, ONE-15, ONE-16 |
| A program run with `tallwright-run` in a Python of its own, recording with no line of its own, its `sitecustomize` run first and its exit code passed through (`test_run.py`); `.env` read and never written (`test_dotenv.py`); `install` and `instrument` by hand beside `init()`; the extras against each integration's pyproject; `doctor` and `resend` with a recording key | ONE-10, ONE-11, ONE-12, ONE-13, OBS-5 |
| `init()` without a key, with evidence on a container's file system, a bucket that fails its check, a key, an address or evidence it cannot use: one log line each, Tallwright off, what does nothing and what raises `TallwrightOff`, an integration turned on before recording into nothing, `doctor` still reporting the folder (`test_tallwright_off.py`); the host's bare, HTML and foreign-JSON 404 asking for the Environment, a 404 in the door's words asking for nothing (`test_client.py`) | ONE-4, ONE-17, ONE-18 |
| A program in a Python of its own that imported openai, calling `init()` on a running event loop beside a heartbeat: no module of openai or of the frameworks the CI lock installs added, the loop held under 50 ms; the Responses API and Chat Completions used afterwards recorded, and LangChain's agents, the OpenAI Agents SDK, MCP and OpenTelemetry imported afterwards turned on; the watcher on modules of the test's own: once, after their code ran, their own loader kept, a failing hook said (`test_imports.py`) | ONE-7, ONE-20 |
| The reply of each API through the real OpenAI client and an Anthropic SDK of the test's own: in the context record, no record more, its allowlist, withheld keys and omitted types, None for a raised or raw answer (`test_providers.py`), read on the SDK's thread beside the 200 ms store (`test_handoff.py`); a LiveKit-shaped `llm_request` span and spans without the answer (`test_cloud_processor.py`) | ONE-19 |
| Linux, Windows and macOS; Python 3.11 to 3.13 (the CI matrix) | API-1 |

### 2.6 Outside this package, and not yet run

- Load against Tallwright's staging door with many Environments at once, and a 24-hour soak.
- The door's line parser is property-tested (any batch is recorded whole or refused by name leaving the log as it was; any body over HTTP gets a status the door was written to give, never a 500). This package's receipt reader and its reading of a 200 are property-tested too; the first run found a 200 with an empty receipt list that raised inside the sender, fixed.
- An external review of the commitment and the evidence path, if the owner decides on one.
- OpenSSF Scorecard and SLSA build provenance.
