# SPDX-License-Identifier: Apache-2.0
"""``tallwright-cloud``: look at the evidence and the door from a shell, and act on what is pending.

    tallwright-cloud setup [--check]    connect this machine in the browser: a recording key in .env (connect.py)
    tallwright-cloud doctor             what stands between this machine and evidence somebody can check
    tallwright-cloud pending            records sent and never confirmed or refused
    tallwright-cloud resend [ID ...]    send pending records again, byte for byte (all of this key's when none is named)
    tallwright-cloud gaps               numbers missing from a session's sequence
    tallwright-cloud export ID DIR      copy one record's evidence into a folder, for the verifier
    tallwright-cloud local [stop]       Local Mode: record and look on this computer, without an account (local.py)
    tallwright-cloud dev                Local Mode in this terminal, each entry printed as it is recorded
    tallwright-cloud example            a short agent with real model calls, recorded in Local Mode

The ingest address, the evidence and the key come from ``TALLWRIGHT_INGEST``, ``TALLWRIGHT_EVIDENCE``
and ``TALLWRIGHT_KEY``, or ``--ingest`` and ``--evidence``. The key is never an argument: an argument is
visible to every user of the machine in its process list. Evidence in a bucket is
``s3://bucket/prefix``, read with boto3 and its usual configuration, when boto3 is installed.

The commands read the evidence a client kept and make none: a directory that is not there is said to
be missing, never created and reported empty. One Environment's evidence is what they read; the store
``Environments`` writes into holds each customer's beneath its ``customer_ref``, and is said to be one.

Exit codes: 0 nothing stands in the way; 1 something does, and the output says what; 2 the command
itself was wrong.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import webbrowser
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import __version__, auto, connect, hub, local, onekey, transport
from .client import Tallwright
from .errors import TallwrightError
from .evidence import DISCLOSURE, LINE, RECEIPT, REFUSED, Evidence
from .ids import checked_record_id, gaps
from .store import EvidenceStore, LocalEvidence, _exclusive, s3_evidence, walk

#: The interpreters this package is tested on, in order: its classifiers, and the CI's.
SUPPORTED = ((3, 11), (3, 12), (3, 13))


def _store(where: str | None, *, ephemeral_ok: bool = False) -> EvidenceStore:
    """The evidence at ``where``, opened as it is: a directory that is not there is not made."""
    if not where:
        raise SystemExit("tallwright-cloud: no evidence: --evidence or TALLWRIGHT_EVIDENCE")
    if where.startswith("s3://"):
        try:
            return s3_evidence(where)
        except ValueError as missing:
            raise SystemExit(f"tallwright-cloud: {missing}") from None
    if not Path(where).is_dir():
        raise FileNotFoundError(
            f"no evidence directory at {where}: a client makes it when it is made with this path, and these "
            "commands only read what one kept. Is it the path the client was given?"
        )
    return LocalEvidence(where, ephemeral_ok=ephemeral_ok)


def _is_record(store: EvidenceStore, name: str) -> bool:
    """Whether ``name`` is a record's folder: the SDK writes a disclosure and a line into nothing else."""
    try:
        return store.read(f"{name}/{DISCLOSURE}") is not None or store.read(f"{name}/{LINE}") is not None
    except ValueError:  # not a name a record could be kept under
        return False


def _a_customer(store: EvidenceStore) -> str | None:
    """A ``customer_ref`` whose evidence lies in ``store``, when the store holds customers and not records.

    The first folder at the top that is either decides: a record, and this is one Environment's
    evidence; a folder whose first entry is a record, and this is the store ``Environments`` writes
    into, one folder per customer. Anything else is looked past.
    """
    for top in Evidence(store).records():
        if _is_record(store, top):
            return None
        inside = [name for name in store.children(top) if not name.startswith(".")]
        if inside and _is_record(store, f"{top}/{inside[0]}"):
            return top
    return None


def _records(store: EvidenceStore) -> Evidence:
    """One Environment's evidence in ``store``; refused, with the folder to name instead, for every customer's."""
    customer = _a_customer(store)
    if customer is not None:
        raise ValueError(
            f"{store.locate('')} holds each customer's evidence beneath its customer_ref, not records: "
            f"one customer's is --evidence {store.locate(customer)}"
        )
    return Evidence(store)


def _key() -> str:
    key = os.environ.get("TALLWRIGHT_KEY", "")
    if not key:
        raise SystemExit("tallwright-cloud: no key: set TALLWRIGHT_KEY (never an argument)")
    return key


def _client(args: argparse.Namespace) -> Tallwright:
    if not args.ingest:
        raise SystemExit("tallwright-cloud: no ingest address: --ingest or TALLWRIGHT_INGEST")
    return Tallwright(args.ingest, _key(), _records(_store(args.evidence, ephemeral_ok=args.ephemeral_ok)).store)


def _say(line: str) -> None:
    print(line, flush=True)  # noqa: T201 - at once, into a pipe or a log too: `dev` runs until it is stopped


#: What is said of a recording key where one Environment's own key is asked for: what to do with it instead.
RECORDING_KEY = (
    "TALLWRIGHT_KEY is the account's recording key (tw_…), and the door does not hold it: it holds each "
    "customer's own key, derived from it when that customer first records"
)


def doctor(args: argparse.Namespace) -> int:
    trouble = 0
    keyed = onekey.ingest_of(os.environ.get("TALLWRIGHT_KEY", ""))
    # A recording key names the door it records through, so nothing else has to be set (onekey.py).
    ingest = args.ingest or keyed
    running = f"{sys.version_info.major}.{sys.version_info.minor}"
    if (sys.version_info.major, sys.version_info.minor) in SUPPORTED:
        _say(f"ok      Python {running}")
    else:  # a note, not a problem: the checks below run on this interpreter and say whether it is in the way
        lowest, highest = (".".join(map(str, version)) for version in (SUPPORTED[0], SUPPORTED[-1]))
        _say(f"note    Python {running}: this package is tested on {lowest} to {highest}, not on this one")
    try:
        store = _store(args.evidence, ephemeral_ok=args.ephemeral_ok)
        problems = store.check()
    except (OSError, ValueError) as failed:
        problems = [str(failed)]
        store = None
    for problem in problems:
        trouble += 1
        _say(f"PROBLEM evidence: {problem}")
    if store is not None and not problems:
        _say(f"ok      evidence at {store.locate('')} keeps what it is given and never replaces it")
        customer = _a_customer(store)
        if customer is not None:
            _say(
                f"note    {store.locate('')} holds each customer's evidence beneath its customer_ref: what "
                f"is pending is counted for one customer, with --evidence {store.locate(customer)}"
            )
        else:
            pending = Evidence(store).pending()
            _say(f"{'ok     ' if not pending else 'note   '} {len(pending)} record(s) pending in the evidence")
    if not ingest:
        trouble += 1
        _say("PROBLEM no ingest address: --ingest or TALLWRIGHT_INGEST")
        return 1
    try:
        endpoint = transport.endpoint(ingest)
    except ValueError as wrong:
        _say(f"PROBLEM ingest address: {wrong}")
        return 1
    try:
        status, _ = transport.fetch(ingest.rstrip("/") + "/healthz", args.timeout, 4096)
    except OSError as failed:
        trouble += 1
        _say(f"PROBLEM the door at {ingest} cannot be reached: {type(failed).__name__}: {getattr(failed, 'reason', failed)}")
        return 1
    if status == 200:
        _say(f"ok      the door at {ingest} answers, over a certificate this machine trusts")
    else:
        trouble += 1
        _say(f"PROBLEM the door at {ingest} answered its liveness probe with {status}")
    if args.check_key and keyed:
        _say(f"note    {RECORDING_KEY}, so it is not checked here: a customer's first record checks it")
    elif args.check_key:
        try:
            answer = transport.post(endpoint, transport.Key(_key()), b"", args.timeout)
        except (OSError, ValueError) as failed:
            trouble += 1
            _say(f"PROBLEM the key could not be checked: {type(failed).__name__}: {getattr(failed, 'reason', failed)}")
        else:
            if answer.status == 200:
                _say("ok      the door holds this key (an empty batch was sent: nothing was recorded)")
            else:
                trouble += 1
                _say(f"PROBLEM the door answered an empty batch with {answer.status}: {transport.said(answer) or 'no sentence'}")
    return 1 if trouble else 0


def pending(args: argparse.Namespace) -> int:
    evidence = _records(_store(args.evidence, ephemeral_ok=args.ephemeral_ok))
    names = evidence.pending() if args.all_keys or not os.environ.get("TALLWRIGHT_KEY") else evidence.pending(transport.Key(_key()).binding())
    for name in names:
        _say(name)
    return 0


def resend(args: argparse.Namespace) -> int:
    if args.adopt and not args.record_ids:
        _say(
            "tallwright-cloud resend --adopt: name each record to send with this key. Whether a record "
            "pending under another key is this Environment's is yours to know, record by record; "
            "tallwright-cloud pending --all-keys lists them"
        )
        return 2
    if onekey.is_record_key(os.environ.get("TALLWRIGHT_KEY", "")):
        _say(
            f"tallwright-cloud resend sends with one Environment's own key (fk_…). {RECORDING_KEY}, and with it "
            "nothing is resent by hand: init() sends a customer's pending records again the next time that customer records"
        )
        return 2
    client = _client(args)
    names = args.record_ids or client.pending()
    others = [] if args.record_ids else sorted(set(Evidence(client.evidence).pending()) - set(names))
    failed = 0
    for name in names:
        try:
            captured = client.resend(name, adopt=args.adopt)
        except TallwrightError as problem:
            failed += 1
            _say(f"{name}: {type(problem).__name__}: {problem}")
        else:
            _say(f"{name}: {captured.receipt.status} at leaf {captured.receipt.leaf_index}")
    if not names:
        _say("nothing pending under this key")
    if others:
        _say(
            f"{len(others)} record(s) pending under another key, not sent with this one: tallwright-cloud "
            "pending --all-keys lists them, and if this key replaced that one for the same Environment, "
            "tallwright-cloud resend --adopt ID sends each"
        )
    return 1 if failed or others else 0


def _short_of_the_log(store: EvidenceStore, name: str) -> str:
    """Why the log is not shown to hold a record kept here, or "" when its receipt is kept."""
    if store.read(f"{name}/{RECEIPT}") is not None:
        return ""
    if store.read(f"{name}/{REFUSED}") is not None:
        return "refused"
    return "pending" if store.read(f"{name}/{LINE}") is not None else "never sent"


def show_gaps(args: argparse.Namespace) -> int:
    # A hole is a capture that was numbered and is not in the log. What shows a record in the log here
    # is its receipt, so a number is a hole when no record of it is kept, and when the record kept was
    # refused, is pending or was never sent; each is said as what it is.
    evidence = _records(_store(args.evidence, ephemeral_ok=args.ephemeral_ok))
    kept = evidence.records()
    found = {session: dict.fromkeys(missing, "") for session, missing in gaps(kept).items()}
    for name in kept:
        for session in gaps([name]):  # once for a name this client minted, <session>.<number>
            if short := _short_of_the_log(evidence.store, name):
                found[session][int(name.rpartition(".")[2])] = short
    holes = 0
    for session, missing in sorted(found.items()):
        if missing:
            holes += len(missing)
            shown = ", ".join(f"{n} ({missing[n]})" if missing[n] else str(n) for n in sorted(missing)[:20])
            _say(f"{session}: {len(missing)} missing: {shown}{' …' if len(missing) > 20 else ''}")
    if holes:
        _say(
            "missing: not in the log as far as this evidence shows. A bare number has no record here; "
            "(refused) the door refused it; (pending) the door has not confirmed it, and resend sends it "
            "again; (never sent) only its pair was kept"
        )
    else:
        _say(
            "no hole: up to the highest number of every session, each record's receipt is kept here "
            "(which says nothing about what was never captured)"
        )
    return 1 if holes else 0


def _folders(folder: Path) -> None:
    """``folder`` and each folder above it that is missing, made the owner's alone (0700), as in the store."""
    missing = []
    while not folder.exists():
        missing.append(folder)
        folder = folder.parent
    for made in reversed(missing):
        made.mkdir(mode=0o700, exist_ok=True)


def export(args: argparse.Namespace) -> int:
    store = _records(_store(args.evidence, ephemeral_ok=args.ephemeral_ok)).store
    name = checked_record_id(args.record_id)
    if not _is_record(store, name):
        _say(f"{name}: no such record in {store.locate('')}")
        return 1
    target = Path(args.to)
    copied, disclosed = 0, False
    for inside in walk(store, name):
        out = target.joinpath(*inside.split("/")[1:])
        _folders(out.parent)
        # The content and the salt, kept as the store keeps them: the owner's alone (0600), and never
        # over a file already there. Sharing the copy is a person's act, done on purpose.
        with os.fdopen(_exclusive(out), "wb") as written:
            written.write(store.read(inside) or b"")
        copied += 1
        disclosed = disclosed or inside == f"{name}/{DISCLOSURE}"
    opened = (
        f"evidence-verify reads the disclosure at {target / DISCLOSURE}"
        if disclosed
        else f"it holds no {DISCLOSURE}, so nobody can open what it commits to"
    )
    _say(f"{name}: {copied} file(s) in {target}; {opened}")
    return 0


def _open(url: str) -> bool:
    try:
        return bool(webbrowser.open(url))
    except Exception:  # noqa: BLE001 - no browser here is an answer, not a failure
        return False


def _send_check(key: transport.Key, app: str) -> int:
    """One record for the default customer, so the backoffice's Get started shows a first record."""
    try:
        hub.init(key.reveal(), app=app, integrations=False)
        try:
            captured = hub.capture(connect.CHECK_CONTENT, action_type=connect.CHECK_ACTION)
        finally:
            hub.close()
    except (TallwrightError, OSError, ValueError) as failed:
        _say(f"PROBLEM the check record was not confirmed: {type(failed).__name__}: {failed}")
        return 1
    _say(
        f"ok      one record, {connect.CHECK_ACTION}, was {captured.receipt.status} for the customer "
        f"{hub.DEFAULT_CUSTOMER!r}: Get started shows it"
    )
    return 0


def setup(args: argparse.Namespace) -> int:
    app = args.app.rstrip("/")
    env = Path.cwd() / ".env"
    try:
        held = connect.existing_key(env)
        if held is not None and not args.force:
            # Said before anybody is asked to connect: a key made now could not be written, and nothing would hold it.
            if args.check:
                _say(f"ok      .env in this folder has TALLWRIGHT_KEY ({connect.face(held)}); sending one record with it")
                return _send_check(transport.Key(held), app)
            _say(
                f"PROBLEM .env in this folder already has a TALLWRIGHT_KEY ({connect.face(held)}), so nothing was connected. "
                "--force connects again and replaces it; --check sends one record with it"
            )
            return 1
        started = connect.start(app, args.timeout)
        _say(f"Your code: {started.user_code}")
        opened = not args.no_browser and _open(started.verification_uri_complete)
        _say(
            f"{'Opened' if opened else 'Open'} {started.verification_uri_complete} in your browser: sign in, check that "
            "the page shows the same code, and press Connect."
        )
        _say(f"Waiting for Connect. The code runs out in {max(1, started.expires_in // 60)} minutes; Ctrl+C stops.")
        try:
            key = connect.wait_for_key(app, started, args.timeout)
        except KeyboardInterrupt:
            _say("stopped: nothing was written")
            return 1
        try:
            done = connect.write_env(env, key.reveal(), force=args.force)
        except connect.SetupError as refused:
            _say(f"PROBLEM {refused}. The key handed over, {connect.face(key.reveal())}, is listed on Settings · Account keys: revoke it")
            return 1
    except connect.SetupError as failed:
        _say(f"PROBLEM {failed}")
        return 1

    # Readable by its owner alone only where the system has POSIX modes; elsewhere the folder's own access decides.
    made = "a new .env" + (", readable by you alone" if os.name == "posix" else "")
    where = {"created": made, "added": ".env", "replaced": ".env", "unchanged": ".env"}[done]
    _say(f"ok      connected: TALLWRIGHT_KEY ({connect.face(key.reveal())}) is in {where}, in this folder")
    if connect.git_would_commit(Path.cwd()):
        _say("note    git would commit .env, and the key with it: add .env to your .gitignore (this command does not edit it)")
    found = connect.frameworks()
    if found:
        _say("")
        _say("Agent frameworks in this Python:")
        for framework, package, installed in found:
            _say(f"  {framework:<18} {'recorded by ' + package if installed else 'not recorded yet: ' + auto.install_line(package)}")
    _say("")
    _say("At the start of your program, before your agent framework is imported:")
    _say("")
    for line in connect.INIT_LINES:
        _say(f"    {line}")
    _say("")
    _say("init() reads TALLWRIGHT_KEY from the environment, or from .env in the folder the program runs in.")
    _say("Or, with no line in your program: tallwright-run python agent.py")
    if args.check:
        return _send_check(key, app)
    _say("tallwright-cloud setup --check sends one record, so Get started shows your first.")
    return 0


#: The outcome in a line of Local Mode: the second word of a sealing, the verdict of a check.
OUTCOME = re.compile(r"(?<=^\d\d:\d\d:\d\d  )sealed(?=  )|(?<=  )(?:passed|failed)(?=, \w+ \w+ it was sealed$|$)")


def _say_painted(line: str) -> None:
    """A line of Local Mode, its outcome in colour where a person reads it (a terminal, unless NO_COLOR is set):
    ``sealed`` and ``passed`` green, ``failed`` red."""
    if sys.stdout.isatty() and not os.environ.get("NO_COLOR"):
        line = OUTCOME.sub(lambda found: f"\033[{31 if found[0] == 'failed' else 32}m{found[0]}\033[0m", line, count=1)
    _say(line)


def local_mode(args: argparse.Namespace) -> int:
    """Local Mode, in the background: started unless it runs, and its page opened; or stopped."""
    url = f"http://127.0.0.1:{args.port}"
    if args.do == "stop":
        if not local.running(url):
            _say("Local Mode is not running.")
            return 0
        if not local.stop(url):
            _say(f"tallwright-cloud local: what answers at {url} is not Local Mode, or it did not stop")
            return 1
        _say("Local Mode is stopped. What was recorded stays; it starts again with your agent, or with tallwright-cloud local.")
        return 0
    if local.running(url):
        held = local.ask(url, "/api/state")
        if held is None or "version" not in held:
            _say(f"tallwright-cloud local: something else answers at {url}. Start Local Mode on another port with --port")
            return 1
        if held["version"] != __version__ or args.fresh:
            local.stop(url)  # an older one keeps running its own code after an upgrade, and nothing is moved under a running one
    if args.fresh:
        from .localmode.server import set_aside

        if (kept := set_aside(local.home())) is not None:
            _say(f"Starting empty. What was recorded before is kept in {kept}")
    if why := local.start(url):
        _say(f"tallwright-cloud local: {why}")
        return 1
    _say(f"\n  Local Mode is on · {url}" + ("" if args.no_browser else "  (opening your browser)"))
    _say("  It keeps running in the background. To stop it: tallwright-cloud local stop")
    _say(f"  What is recorded stays in {local.home()}. Nothing is sent anywhere.\n")
    if args.port != local.PORT:
        _say(f"  Agents record here with TALLWRIGHT_KEY=local and TALLWRIGHT_INGEST={url}\n")
    if not args.no_browser:
        webbrowser.open(url)
    return 0


def dev(args: argparse.Namespace) -> int:
    """Local Mode in this terminal, until Ctrl+C: the door, the local witness and the page, each entry printed."""
    try:
        from .localmode import server
    except ImportError as missing:
        _say(f"tallwright-cloud dev needs {missing.name or 'the verifier'}: pip install \"tallwright-cloud[local]\"")
        return 2
    home = local.home()

    def ready(url: str) -> None:
        _say(f"\n  Tallwright Local Mode · {url}" + ("" if args.no_browser else "  (opening your browser)"))
        _say(f"  Log, keys and witness in {home}. Nothing is sent anywhere.")
        if args.port != local.PORT:
            _say(f"  Agents record here with TALLWRIGHT_KEY=local and TALLWRIGHT_INGEST={url}")
        _say("  Entries are printed here as they are recorded. Ctrl+C to stop.\n")
        if not args.no_browser:
            webbrowser.open(url)

    try:
        if sys.platform == "win32":
            os.system("")  # noqa: S605, S607 - turns on the colours of an older Windows console, and runs nothing
        server.serve(home, args.port, say=_say_painted, ready=ready, fresh=args.fresh)
    except KeyboardInterrupt:
        pass
    except OSError as failed:
        _say(f"tallwright-cloud dev: port {args.port} cannot be used ({failed.strerror or failed}). Is Local Mode "
             f"already running? Open http://127.0.0.1:{args.port}, end it with tallwright-cloud local stop, or start "
             "this one on another port with --port")
        return 1
    _say("\n  Local Mode stopped. What was recorded stays; run tallwright-cloud local to see it again.")
    return 0


def example(args: argparse.Namespace) -> int:
    """A short agent with real model calls, recorded in Local Mode (``example.py``)."""
    from . import example as agent

    return agent.run(_say)


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    common: dict[str, Any] = {}
    sub = top.add_subparsers(dest="command", required=True)
    connecting = sub.add_parser("setup", help="connect this machine in the browser: a recording key in .env")
    connecting.set_defaults(run=setup)
    connecting.add_argument("--app", default=os.environ.get("TALLWRIGHT_APP") or onekey.APP, help="the backoffice's address")
    connecting.add_argument("--force", action="store_true", help="replace a TALLWRIGHT_KEY already in .env")
    connecting.add_argument("--check", action="store_true", help="send one record, so Get started shows a first record")
    connecting.add_argument("--no-browser", action="store_true", help="print the address instead of opening it")
    connecting.add_argument("--timeout", type=float, default=30.0)
    for name, does, help_ in (
        ("local", local_mode, "Local Mode: record and look on this computer, without an account"),
        ("dev", dev, "Local Mode in this terminal, each entry printed as it is recorded"),
    ):
        here = sub.add_parser(name, help=help_)
        here.set_defaults(run=does)
        if name == "local":
            here.add_argument("do", nargs="?", choices=["stop"], help="stop it; what was recorded stays")
        here.add_argument("--port", type=int, default=local.PORT)
        here.add_argument("--fresh", action="store_true", help="start empty; what was recorded before is moved aside, not deleted")
        here.add_argument("--no-browser", action="store_true", help="print the address instead of opening it")
    sub.add_parser("example", help="a short agent with real model calls, recorded in Local Mode").set_defaults(run=example)
    for name, run, help_ in (
        ("doctor", doctor, "what stands between this machine and evidence somebody can check"),
        ("pending", pending, "records sent and never confirmed or refused"),
        ("resend", resend, "send pending records again, byte for byte"),
        ("gaps", show_gaps, "numbers missing from a session's sequence"),
        ("export", export, "copy one record's evidence into a folder"),
    ):
        command = sub.add_parser(name, help=help_, **common)
        command.set_defaults(run=run)
        command.add_argument("--evidence", default=os.environ.get("TALLWRIGHT_EVIDENCE"))
        command.add_argument("--ephemeral-ok", action="store_true", help="accept evidence on a file system that ends with its container")
        if name in ("doctor", "resend"):
            command.add_argument("--ingest", default=os.environ.get("TALLWRIGHT_INGEST"))
        if name == "doctor":
            command.add_argument("--timeout", type=float, default=10.0)
            command.add_argument("--check-key", action="store_true", help="send an empty batch to check the key; records nothing")
        if name == "pending":
            command.add_argument("--all-keys", action="store_true", help="also records pending under another key")
        if name == "resend":
            command.add_argument("record_ids", nargs="*")
            command.add_argument("--adopt", action="store_true", help="send the records named, pending under a replaced key, with this one")
        if name == "export":
            command.add_argument("record_id")
            command.add_argument("to")
    return top


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return int(args.run(args))
    except (TallwrightError, OSError, ValueError) as failed:
        _say(f"tallwright-cloud: {type(failed).__name__}: {failed}")
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
