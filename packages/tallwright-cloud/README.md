# tallwright-cloud

Cloud Proof from Python. The content stays on your machine; a salted address of it is recorded.

This package is the recorder. It commits to the content, keeps the evidence, sends, sends again and
reads the receipt. Call it from your agent's code at the points where the agent acts; do not compute
a salt or a hash of your own beside it, because a second implementation of the evidence is the one a
court would then be asked to trust. What the package promises, and the test that holds each promise,
is in [its specification](https://docs.tallwright.com/python/guarantees).

Without an account, on your own computer ([Local Mode](#local-mode)):

```bash
pip install "tallwright-cloud[local]"
tallwright-cloud local
```

With an account, for proofs that somebody else can check:

```bash
pip install tallwright-cloud
tallwright-cloud setup
```

`tallwright-cloud setup`, run in your project's folder, connects it in the browser the way `gh auth login`
does and writes your recording key into `.env`. Or make the key yourself under Settings · Account keys
and set `TALLWRIGHT_KEY`. Then, at the start of your program:

```python
import tallwright_cloud as tallwright
tallwright.init()  # first, before your agent framework is imported

tallwright.submit({"slot": "2026-11-03T09:00", "service": "haircut"}, action_type="appointment.booked")
```

`init()` reads `TALLWRIGHT_KEY` from the environment, or from `.env` in the folder the program runs in;
the environment wins, and `init()` never writes the file. It is your account's
recording key (`tw_…`): one key for every end customer of your account, each recorded into an
Environment of its own ([many end customers](#many-end-customers)). The evidence is kept in
`./tallwright-evidence` unless `init(evidence=…)` or `TALLWRIGHT_EVIDENCE` says otherwise: put it on a
volume or in a bucket that outlives the process.

## When init() cannot record

`init()` never takes your program down. Without a key, Tallwright is off, as Sentry's SDK is without a
DSN: one warning in the `tallwright_cloud` log says how to set the key, no integration is turned on,
nothing is recorded, and your program runs. A start-up problem is logged as an error, in the words of the
refusal, and leaves Tallwright off the same way: evidence it cannot keep (a directory on a file system
that ends with its container, a bucket that fails its check) or a key or an address it cannot use.
`tallwright-cloud doctor` reports the same problem.

While Tallwright is off, `submit`, `flush`, `close` and `customer` do nothing. `capture` and
`tallwright.current()` raise `TallwrightOff` instead, saying why: an action that must not run unrecorded
does not run unrecorded.

## Recorded without a line of your own

`init()` turns on, once per process, what it finds installed: the OpenAI and Anthropic clients called
directly, LangGraph, the OpenAI Agents SDK, MCP and OpenTelemetry. The two clients need nothing more.
Each framework needs its integration, installed as an extra of this package:

```bash
pip install "tallwright-cloud[langgraph]"
```

The others are `[openai-agents]`, `[mcp]` and `[otel]`. A framework installed without its integration is
named in the `tallwright_cloud` log with the line that installs it. `tallwright.integrations()` names what
was turned on; `init(integrations=False)` turns none on. A model call a framework's integration records
is not recorded a second time by the OpenAI or Anthropic client underneath it. `init()` imports none of
them: each is turned on where your program imports it, at once if it already has, so on a voice agent's
event loop `init()` waits for no import of a module the agent never uses.

With no line in the program at all, `tallwright-run` calls `init()` at the start of every Python it starts:

```bash
tallwright-run python agent.py
```

Called directly, the OpenAI client's `chat.completions.create` and `responses.create` and the Anthropic
client's `messages.create`, sync and async, record one context record per call: what the model received,
and in the same record what it answered (`reply`), its text, a refusal and why it stopped. A call that
raised is recorded with `reply` set to None. The reply is where a promise to a customer stands, and the
last answer of a conversation has no next request to carry it. Each tool call the answer asks for is an
action named by the tool, its arguments with credential keys withheld. Reasoning is never recorded, in
the request or in the reply. The clients' `parse` and `stream` helpers and Anthropic's `client.beta.messages`
are recorded the same way. A streamed answer goes to your code piece by piece, as it comes, and is recorded
once it has ended; one that breaks off is recorded as far as it came, with only the tool calls that had
arrived in full. One limit: an answer asked for with `with_raw_response` or `with_streaming_response` is
not read. A call made under a model span that `tallwright-otel`
records, LiveKit Agents' `llm_request` or the span of an OpenTelemetry instrumentation of the client, is
left to that span, so it is recorded once.

Nothing an integration records is written or sent on the thread that made the call. That thread copies
what the call received and returned into a queue, and returns; a thread of this package's own writes the
evidence, to a directory or a bucket, and sends it. `tallwright.flush()` and `tallwright.close()` wait for
that queue too, and so does the end of the process, for up to 10 seconds. While 4096 records wait to be
written, the next one is not recorded, and the log says so.

`tallwright.submit` and `tallwright.capture` record with the current
customer's client, `tallwright.current()`, and everything below about `client` is about that client.
An Environment's own key (`fk_…`) works too, with `TALLWRIGHT_INGEST` set to its ingest address: then
every record goes to that one Environment. `Tallwright(url, key, evidence)` is a client of one
Environment, made by hand.

## Two ways to record

- `client.submit(content, …)` returns once the evidence is safe on your side, and sends in the
  background: several records to a request, in order, the same bytes again for as long as the door's
  answer decides nothing. For an agent that must not wait on the network: a voice agent in the middle
  of a sentence. `tallwright.flush()` waits for what was submitted; `tallwright.close()` flushes and ends
  the sending thread; `client.status()` says what is queued and whether sending stopped.
- `client.capture(content, …)` waits for the door's receipt and raises when it does not come. For an
  action that must not run unrecorded. What the same client submitted before it reaches the door first,
  so the context an action followed is placed and stamped before the action; `capture` waits for that
  no longer than the client's `timeout`, and not while the door decides nothing.

`await tallwright.recorder.asubmit(…)` and `await tallwright.recorder.acapture(…)` do the same from a
coroutine without holding up its event loop. Both ways commit, write and read the door's answer through the same code.

Problems the background sending meets go to the `tallwright_cloud` logger, and to
`init(on_problem=callback)`, by type and record name and never with content: once per
streak of failures, not once per attempt. A key the door does not hold (401), a closed account (403)
or a redirect stops sending for that client; every record stays pending until a person acts:
`client.resend_pending()` once the key or the account is right again.

## What leaves your machine, and what does not

| Sent to Tallwright | Kept by you, in the evidence |
|---|---|
| `payload_hash`: the address of `salt ‖ content` | the content |
| `record_id` | the 32-byte salt |
| `action_type`, `actor_authority`, `agent_id`, `timestamp` when you give them | `disclosure.json`: both, in the form the public verifier reads |

`record_id`, `action_type`, `actor_authority`, `agent_id` and `timestamp` travel in the clear and are sealed into
every exhibit. Name events, kinds and rules in them, never people: the client refuses a space or an
`@` in the two named fields, which catches the easy mistakes and not all of them.

## Evidence that outlives the process

The evidence is the only copy of the content and of the salt that opens its address. Lose it and the
record can never be opened again, by anybody. Keep it on a volume that outlives the process, or in
[a bucket of your own](#your-own-bucket).

- A directory (`LocalEvidence`, or a path): on Linux the client refuses, by default, a directory on a
  file system that ends with its container (`overlay`, `tmpfs` and their kind), because a pod or a
  serverless instance loses it on its next restart; `init()` logs that refusal as an error and records
  nothing. In a container, a directory on the container's own root of any other kind is kept, and
  `init()` warns once that it ends with the container.
- A bucket of anything that speaks S3 (`S3Evidence`): every object is created only if absent
  (`If-None-Match: *`), so nothing is ever replaced; a botocore older than S3's conditional writes
  (August 2024) cannot send that, and is refused when the store is made.

Nothing is ever overwritten, in either store. A record pending under one key is never sent with
another: two Environments whose evidence was pointed at one place by mistake each send only their
own. After a key was replaced for the same Environment, `client.resend(record_id, adopt=True)` sends
a record that was pending under the old one.

## Your own bucket

```bash
pip install "tallwright-cloud[s3]"
```

1. Create a bucket. Versioning and object lock are your choice: the client never replaces an object
   either way, and either one keeps a deletion from being the end of a record. Encryption at rest and
   who may read the bucket are yours to set too.
2. Give the agent credentials that may `s3:PutObject`, `s3:GetObject`, `s3:ListBucket` and
   `s3:DeleteObject` (for the client's own markers) on it. They reach the client the way they reach any
   program that uses boto3: the environment, the role of the instance, task or pod, or a profile.
3. Set `TALLWRIGHT_EVIDENCE` to the bucket, and a prefix if you like. A service that speaks S3 is
   reached through boto3's own `AWS_ENDPOINT_URL_S3`.

AWS:

```bash
export TALLWRIGHT_EVIDENCE=s3://acme-evidence/tallwright
export AWS_DEFAULT_REGION=eu-central-1
```

Hetzner Object Storage, with an S3 key pair of the project, at the bucket's location:

```bash
export TALLWRIGHT_EVIDENCE=s3://acme-evidence/tallwright
export AWS_ENDPOINT_URL_S3=https://fsn1.your-objectstorage.com AWS_DEFAULT_REGION=fsn1
export AWS_ACCESS_KEY_ID=… AWS_SECRET_ACCESS_KEY=…
```

Cloudflare, with the S3 credentials of an API token:

```bash
export TALLWRIGHT_EVIDENCE=s3://acme-evidence/tallwright
export AWS_ENDPOINT_URL_S3=https://<account-id>.r2.cloudflarestorage.com AWS_DEFAULT_REGION=auto
export AWS_ACCESS_KEY_ID=… AWS_SECRET_ACCESS_KEY=…
```

`init()` checks the bucket once, before anything is recorded, and refuses one that fails, as an error in
the log, and Tallwright stays off: a bucket that replaces what it was told to create only if absent would
replace a salt without a word, and credentials without `s3:ListBucket` could not find a record still to
be sent. `tallwright-cloud doctor` runs the same check. `init(evidence="s3://acme-evidence/tallwright")` does what the variable does, and
`S3Evidence` takes an S3 client you made yourself:

```python
import boto3
import tallwright_cloud as tallwright
from tallwright_cloud import S3Evidence

tallwright.init(evidence=S3Evidence(boto3.client("s3"), "acme-evidence", prefix="tallwright"))
```

## Deploy

Two settings travel with the program: `TALLWRIGHT_KEY`, kept as a secret, and where the evidence is
kept. In a container, `./tallwright-evidence` is in the container's own file system and ends with it:
put it on a volume, or in [your own bucket](#your-own-bucket).

**Docker.** The key from your shell, the evidence on a named volume:

```bash
docker run -e TALLWRIGHT_KEY -e TALLWRIGHT_EVIDENCE=/data/evidence -v tallwright-evidence:/data/evidence my-agent
```

An image that runs as a user other than root makes the folder and gives it to that user, before `USER`.
A new volume takes its owner from the folder in the image; without the folder it belongs to root, and
the program cannot keep anything in it:

```dockerfile
RUN mkdir -p /data/evidence && chown app:app /data/evidence
USER app
```

**Coolify.** Under the application's Environment Variables, add `TALLWRIGHT_KEY` and
`TALLWRIGHT_EVIDENCE=/data/evidence`, and under Persistent Storage a volume mounted at `/data/evidence`.
With `TALLWRIGHT_EVIDENCE=s3://…` instead, no volume is needed.

**Kubernetes.** The key from a Secret, the evidence in a bucket every replica reaches, with the pod's own
credentials for it (its service account's role, or the variables boto3 reads). A volume claim mounted
where `TALLWRIGHT_EVIDENCE` points works too.

```yaml
env:
  - name: TALLWRIGHT_KEY
    valueFrom:
      secretKeyRef: {name: tallwright, key: recording-key}
  - name: TALLWRIGHT_EVIDENCE
    value: s3://acme-evidence/tallwright
```

## Many end customers

One recording key for all of them, and one Environment per end customer, each with its own log and its
own evidence:

```python
import tallwright_cloud as tallwright
tallwright.init()  # first, before your agent framework is imported

with tallwright.customer("4711", name="Acme Dental"):  # your own id for the end customer, and its name
    tallwright.submit({"slot": "09:00"}, action_type="appointment.booked")
```

`name=` is optional: it is what the backoffice calls the Environment the customer's first record makes,
which is otherwise called by the id. The id stays the key and the folder. Everything recorded inside the
block is that customer's, under a key derived for it from the recording
key (`fk_` and an HMAC-SHA256 of its id under the recording key), so the recording key itself never
reaches the door. The first record of a customer whose Environment the door does not know yet (a 401,
or the host's bare 404 for an account whose book is not there yet) makes it: the client asks the backoffice (`POST /v1/customers`, with the recording key) for that customer's
Environment, which the backoffice makes with every check a new Environment meets, or opens to the key
when there is one already, and the record is sent again, the same bytes. A refusal the backoffice
states, such as a plan that has no room for another Environment, or an Environment of that customer
you closed, is read as a 401 with its sentence: `capture` raises `Unauthorized`, and in the background
it is reported and the records stay pending. An answer that decides nothing leaves the record pending. Outside any block, records are for the customer `default`; `tallwright.set_customer(id, name=…)`
names the customer for the rest of a request or task where a block is awkward, and a thread you start
yourself sees neither. The integrations `init()` turns on record with `tallwright.recorder`, the current
customer's client, so one serves every customer: run the agent inside the block.

When your own system makes each Environment and holds each one's key, `Environments` gives each
customer its own client, all through one sending thread:

```python
from tallwright_cloud import Environments

environments = Environments(ingest_url, key_for=lambda customer: vault.read(customer), evidence=evidence)
environments.client("4711").submit(content, action_type="callback.promised")
```

`key_for(customer_ref)` is yours: it returns the key of the Environment made for that customer, and
nothing on this side can tell two customers' keys apart before the door answers. Each customer's
evidence lives beneath its `customer_ref`, which is therefore a folder name every system takes: up to
100 of the characters `[a-z0-9._-]`, lower case so that no two customers share a folder on Windows or macOS.
`account.create` refuses any other before it makes anything.

Those Environments are made by your system with a provisioning key (`ta_…`, made by an Owner or Admin
under Settings · Account keys), never in the process that records:

```python
from tallwright_cloud import Account

account = Account("https://app.tallwright.com", os.environ["TALLWRIGHT_ACCOUNT_KEY"])
made = account.create("Bäckerei Müller", customer_ref="4711", deployer_label="acme-voice")
vault.write("4711", made.key.reveal())     # shown once, here and nowhere else
```

`customer_ref` is required, so a repeated create makes nothing twice. When an answer was lost on its
way back and the same call tried again, the 409 it meets says so (`EnvironmentExists.maybe_ours`); a
create you issue again later is a new call and says `maybe_ours` false. Either way,
`account.new_key(error.environment.id)` gives the Environment a key you hold. `account.find`,
`account.environments`, `account.close` do what their names say.

## Which agent

```python
with tallwright.customer("4711", agent="agent-83"):  # your own ids for the customer and for the agent
    tallwright.submit({"slot": "09:00"}, action_type="appointment.booked")
```

When a customer has more than one agent, every entry made inside names the one at work, and the backoffice
shows and filters by it. It is your own system's id for the agent: up to 120 printable ASCII characters, a
number or a UUID as it is. One that cannot travel is left out and the log says so; the entry is made all the
same. A customer starts with the agent it names, so a conversation never inherits another's.
`tallwright.agent(id)` inside the block, or `tallwright.set_agent(id)`, names another agent the first one
hands over to. Where you give no id, `tallwright-openai-agents` takes the name the Agents SDK has for the
agent, and `tallwright-otel` the span's `gen_ai.agent.id` or `gen_ai.agent.name`.

## One conversation, one run

```python
with tallwright.session():  # one conversation, one request, one job
    answer(conversation)
```

The backoffice shows one run per session, and a process is one session unless you start one: a voice
agent that runs each call in a process of its own needs nothing, and a server that answers many
conversations in one process starts a session for each. Records made inside are numbered from 000001
in a session of their own, in an async task started inside and in what the integrations record too.
It combines with `customer`: `with tallwright.customer("4711"), tallwright.session():`.

## What a capture is, and what it is not

A receipt is the door's confirmation that it holds the record: the leaf it sits at, its hash, the time
and who set it. It is **not a proof**, in the door's own words: no witness has seen the record until an
anchor covers its leaf, and the proof is the exhibit made after that, checked with the public verifier
and the disclosure kept here. Integrity of what was recorded, not completeness of what happened: a
record exists for what your code captured, and for nothing else.

## When the answer does not come

The pair, the outbox marker and the line are written, each durable, before anything is sent. If the
answer is lost, the same bytes are sent again; a record the door already holds is recognised by its
`record_id`, never written twice. When no receipt comes at all, `capture` raises `NotConfirmed` and the
record stays **pending**: `client.pending()` lists it, `client.resend(record_id)` sends the same line
again, and the next client to send in the background on the same evidence sends it on its own.

`Refused` means the door read the line and refused what it says, in its own sentence: the same line
will never be accepted. `RecordIdConflict` (409) means the door holds a different record under this
name; on a resend, whether that is an earlier send of this very line cannot be told from the answer,
and the message says so. An answer without the door's sentence, such as a proxy's error page, is never
taken for a refusal: the record stays pending.

Do not wrap `capture` in a retry loop of your own. After `NotConfirmed`, `resend`: a new capture is a
new record with a new salt, and an answer that was only lost becomes the same event recorded twice.

A receipt can also show that the door lost records it had confirmed: it puts a new record after the
record one of them followed, as a door's log does once it was put back to an earlier state and written
on. Those records are pending again, with the receipt that no longer stands kept beside them, and
`LostByTheDoor` names them to the logger and to `on_problem`; `resend` records each anew from the line
and the pair you kept.

## The exhibit

```python
filed = client.save_exhibit(link)  # the one-time link the backoffice gives; files <record_id>/exhibit/
```

The exhibit is filed only if it is of a record this evidence sent and says what its line said: the
same address, action, authority and stated time, and no capture tier claimed. Where the receipt was
kept, it must also name the receipt's leaf, record hash and time. `ExhibitNotReady` (409) means the door
could not build it yet, most often because no witness has covered the record; the link was not used.
`Exhibits(exhibits_url, export_key, evidence).save(record_id)` takes it with an export key instead,
kept where the exhibits are wanted and not where the agent runs; its `evidence` is the folder of the
record's customer, `./tallwright-evidence/<customer>`. Checking the exhibit is the public
verifier's job, `evidence-verify`, which this package does not install: the Verifier screen of the
backoffice says how to get it. Then, offline, in the record's folder:
`evidence-verify exhibit/evidence.json --policy exhibit/policy.json --disclosure disclosure.json`.
Its first answer is 3, `bundle: NOT VERIFIED` with `integrity: VERIFIED`: everything holds, and the
reference time and the timestamp authority are the reader's to choose, not ours. `exhibit/our-claims.json`
proposes both; a reader who accepts them writes its `as_of` and `tsa_anchor` values into a copy of the
policy, checks again, and the answer is 0, `bundle: VALID`. A disclosure with one byte of the content
changed answers 1, `bundle: INVALID`. The lines that do all three are in
[Cloud Proof over HTTP](https://docs.tallwright.com/http#6-your-first-proof-end-to-end).

## Local Mode

Record and look on your own computer: free, without an account, and for as long as you like.

```bash
pip install "tallwright-cloud[local]"
tallwright-cloud local
```

This opens a page with what your agents did, by conversation, with a search and filters. Whenever you open it,
it checks every entry and names the ones that were changed after they were recorded. `tallwright-cloud local stop`
ends it, and `tallwright-cloud local --fresh` starts empty and moves what was recorded before aside.

**Your agent** records there with `TALLWRIGHT_KEY=local` and the same `tallwright.init()` as live: the same code
path, from the commitment to the receipt. If Local Mode is not running, `init()` starts it in the background, so
after a restart of the computer there is nothing to start by hand. If it cannot be started, `init()` says why in
the log and Tallwright stays off, as it does without a key. `tallwright.customer(...)` keeps a log per customer
there too.

**Where it is kept.** The log, the keys and the evidence stay in `~/.tallwright/local` (`TALLWRIGHT_LOCAL_HOME`),
and nothing is sent anywhere. The door listens on `127.0.0.1:8462` (`--port`, with `TALLWRIGHT_INGEST` for the
agent) and answers this computer only. Content that `TALLWRIGHT_EVIDENCE` keeps in another folder is not shown.

**What it shows, and to whom.** It shows you when an entry was changed. To anyone else it proves nothing, because
every key is on your computer, and whoever holds the keys could write the log anew. A proof downloaded from the
page verifies with `evidence-verify` all the same, so you can see how a live one is checked. Going live changes
only the key: `tallwright-cloud setup` replaces `local` with your recording key.

## The command line

```
tallwright-cloud setup [--check]        connect this project in the browser: a recording key in .env
tallwright-cloud doctor [--check-key]   what stands between this machine and evidence somebody can check
tallwright-cloud pending [--all-keys]   records sent and never confirmed or refused
tallwright-cloud resend [ID …]          send pending records again, byte for byte
tallwright-cloud gaps                   numbers missing from a session's sequence
tallwright-cloud export ID DIR          copy one record's evidence into a folder, for the verifier
tallwright-run COMMAND [ARGUMENT …]     run a program with init() called at the start of every Python it starts
tallwright-cloud local [stop]           Local Mode on this computer, in the background, and its page
tallwright-cloud dev                    Local Mode in this terminal, each entry printed as it is recorded
tallwright-cloud example                a short agent with real model calls, recorded in Local Mode
```

`tallwright-cloud setup` shows a code and opens the backoffice, where an Owner or Admin checks the code
and presses Connect. The new recording key is written into `.env` (made readable by you alone, and never
replaced without `--force`), and the command names the integrations to install and the two lines to put
at the start of your program. It never prints the key, and it never edits `.gitignore`; it says when git
would commit `.env`. `--check` sends one record, so the backoffice shows your first.

The other commands read the ingest address, the evidence and the key from `TALLWRIGHT_INGEST`,
`TALLWRIGHT_EVIDENCE` and `TALLWRIGHT_KEY`. The key is never an argument: an argument is visible to
every user of the machine. Evidence in a bucket is `s3://bucket/prefix`, read with boto3 when it is
installed. The commands work on one Environment's evidence, `./tallwright-evidence/<customer>` for a
customer's, and where one sends, with that Environment's own key (`fk_…`): they do not send with the
recording key, and say so when given it.

## Numbered without a hole

Without a `record_id` of your own, records are named `<session>.<number>`, counting up from 000001
for each client in each process (a forked worker draws a session of its own). The name is sealed into
the record, so `gaps(record_ids)` can list the numbers missing below the highest one a session
reached. A hole is a capture that was numbered and is not in the log. No sequence can show a missing
tail, a session that sent nothing, or an action nothing captured.

## Keeping it safe

- The content, the salt and the key are kept out of this package's messages, logs and reprs, and out
  of the local variables of its frames, so an error tracker that records local variables records
  none of them from here. Your own code's frames are yours.
- The key travels over https only (plain http to a door on this machine), as a header no redirect
  carries, under this package's own certificate check. Proxies from the environment apply to other
  hosts and never to a door on this machine.
- An exhibit link and an export key are credentials: keep them out of logs and traces.
- On POSIX the evidence folders are 0700 and the files 0600. On Windows they take the permissions of
  the folder they are made in, so make the evidence directory where only the agent's account can read.

For a language without an SDK, the same contract over plain HTTP is
[Cloud Proof over HTTP](https://docs.tallwright.com/http); code that follows it does what this package does,
and its author answers for doing it exactly as written there.

## License

Copyright 2026 David Jöbstl. Licensed under the Apache License, Version 2.0: the package carries the
license text and the NOTICE. It requires `tallwright-core`, which is under the same license. Installing it
also brings what `tallwright-core` requires, `pydantic` 2 and `rfc8785` with what those require, each
under its own license.
