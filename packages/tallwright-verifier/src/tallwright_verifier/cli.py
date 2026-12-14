# SPDX-License-Identifier: Apache-2.0
"""``evidence-verify`` — offline, independent verification of a sealed evidence bundle.

Anyone can check a court exhibit years later with no live service. Given an ``EvidenceBundle`` JSON
and an out-of-band ``VerifierPolicy`` JSON (the court's trusted operator identity + witness-key
directory + trusted time/anchor), this runs the full offline verifier and prints a structured
PASS/FAIL report.

**Exit codes: 0 the bundle is VALID · 1 it is INVALID · 2 the file could not be read, this
program was invoked wrongly, or the file uses a signature this installation cannot check · 3 no
verdict — nothing failed on the evidence, and the reader did not supply enough to decide.**

The report leads with two lines: the verdict those codes follow, and the integrity level — whether
the record, the log's signature and a witness's signature hold under the keys the policy names,
with no reference time applied. A failed integrity check is a failed check, so it is exit 1 whether
or not the policy names a reference time: no date turns a key the reader does not hold into one they
do.

Three of those sentences were narrower than the code they describe, and a script reading
``$?`` believed the sentence. `--html` without `--policy` returned 0 — *the bundle is
VALID* — for a file no verdict had been passed on at all; it returns 3 now, because no
policy is the extreme case of a policy that names nothing. 3 also fires when a DISCLOSURE
leaves a check unanswered, which is not a policy gap, so the sentence is now about what the
READER did not supply rather than about the policy alone. And 2 is argparse's own code for a
usage error, so it is said here rather than left to be discovered.

Neither 2 nor 3 is a verdict about the evidence and neither may be reported as one. Until 2 was
split out, an unreadable file raised an uncaught traceback that also exited 1, so a script reading
``$?`` could not tell "this evidence was tampered with" from "this is not a bundle". 3 exists for
the same reason one layer in: an exhibit checked against a policy that names no reference time and
no timestamp authority is not evidence that failed, it is a question nobody answered.

This is the SPINE's verifier: it makes no legal attestation and reads no live service — it only
confirms, cryptographically and offline, what the sealed data + the court's policy establish.
(This program is licensed under the Apache License, Version 2.0, as are the exhibit format's
specification and its test vectors, and the license text travels with it. It is free and needs no
account and no registration, so an exhibit can be checked with standard tools and without our
cooperation. How it is obtained is said where it is offered, not here: this text ships inside the
release, and a sentence about the release's own availability would be wrong in it on the day the
release is published.)
"""

from __future__ import annotations

import argparse
import json

import sys
from pathlib import Path

from tallwright_core.document import load_document

from .bundle import Disclosure, EvidenceBundle, MalformedBundleError, unwrap
from .policy import InvalidPolicyError, VerifierPolicy
from .report import render
from .signature import UnsupportedAlgorithm
from .verify import INTEGRITY_CHECKS, verify_bundle

#: The shape of `--json`. Named from its second version on: the first carried no name, and a reader
#: that finds none is reading that one.
REPORT_SCHEMA = "tallwright-verification/2"


def _read(path: str) -> str:
    return Path(path).read_text(encoding="utf-8")


def _load_bundle(path: str) -> EvidenceBundle:
    """Read a bare EvidenceBundle OR a court export from disk, as ONE typed failure mode.

    Everything between the filesystem and a constructed bundle — a missing file, bytes that are not
    UTF-8, JSON that does not parse, a top level that is not an object — becomes
    :class:`MalformedBundleError`, so ``main`` has one thing to catch and one exit code to report.
    """
    try:
        data = load_document(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise MalformedBundleError(f"cannot be read: {exc}") from exc
    except ValueError as exc:  # JSONDecodeError and UnicodeDecodeError are both ValueError
        raise MalformedBundleError(f"is not readable as JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise MalformedBundleError(f"top level is {type(data).__name__}, expected a JSON object")
    return EvidenceBundle.from_dict(unwrap(data))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="evidence-verify",
        description="Verify a sealed evidence bundle offline under an out-of-band verifier policy.",
    )
    parser.add_argument("bundle", help="path to an EvidenceBundle OR a court-export JSON")
    parser.add_argument(
        "--policy",
        help="path to the out-of-band VerifierPolicy JSON. Required to VERIFY; not required with "
        "--html alone, because the page checks only the arithmetic that needs no trust inputs.",
    )
    parser.add_argument(
        "--disclosure",
        help='path to the operator\'s disclosure JSON — {"salt": base64, "payload_b64": base64} '
        "— checked against the address this record commits to. Without it the verdict says the "
        "record was sealed and where, and nothing about what it says",
    )
    parser.add_argument(
        "--json", action="store_true", help="emit machine-readable JSON instead of text"
    )
    parser.add_argument(
        "--html",
        metavar="OUT",
        help="write a self-contained page that re-checks this exhibit in the reader's own browser: "
        "the record's hash and its position under the signed root, with nothing sent anywhere. It "
        "does NOT check signatures, keys or the timestamp -- those need trust inputs a reader "
        "obtains out of band, and the page says so. Works WITHOUT --policy, which is the point: "
        "the doubting side should not need anything from us to start.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.policy and not args.html:
        # Not silently defaulting to "verify nothing": a verdict without a policy would be a verdict
        # about the producer's own claims, and this tool refuses to produce one.
        parser.error("--policy is required to verify. Use --html alone to write the browser page.")
    if args.html:
        try:
            page = render(load_document(_read(args.bundle)))
        # ValueError, not JSONDecodeError: a document carrying a key twice is refused by
        # `load_document` and is exactly as unreadable as one that does not parse — naming
        # the subclass here would have let that one out as a traceback.
        except (ValueError, KeyError, TypeError, MalformedBundleError) as exc:
            print(f"UNREADABLE: {args.bundle} {exc}", file=sys.stderr)  # noqa: T201
            return 2
        Path(args.html).write_text(page, encoding="utf-8")
        print(f"wrote {args.html} -- open it in a browser; it needs nothing else")  # noqa: T201
        if not args.policy:
            # NOT 0. Writing a page is not a verdict, and 0 says the bundle is VALID — which
            # this returned for a file the same program calls INVALID the moment a policy
            # is supplied. Measured on the tampered vector.
            print(  # noqa: T201
                "no --policy, so no verdict was reached: the page shows what the file says, not "
                "whether it holds.",
                file=sys.stderr,
            )
            return 3
    try:
        bundle = _load_bundle(args.bundle)
    except MalformedBundleError as exc:
        print(f"UNREADABLE: {args.bundle} {exc}", file=sys.stderr)
        return 2  # NOT 1 — see the exit-code contract in the module docstring
    try:
        disclosure = Disclosure.from_json(_read(args.disclosure)) if args.disclosure else None
    except (MalformedBundleError, OSError) as exc:
        print(f"UNREADABLE: {args.disclosure} {exc}", file=sys.stderr)
        return 2  # a disclosure that cannot be READ is not a disclosure that FAILED
    try:
        policy = VerifierPolicy.from_json(_read(args.policy))
    except InvalidPolicyError as exc:
        # The messages this raises are written for the reader — "a demand that is silently
        # dropped verifies as though it had been met" — and they came out under twenty
        # lines of stack trace in a program a court runs. Code 2, the same as an unreadable
        # bundle, because a policy this cannot accept is not a verdict about the evidence:
        # exit 1 would say the exhibit failed.
        print(f"UNUSABLE POLICY: {args.policy} {exc}", file=sys.stderr)
        return 2
    try:
        report = verify_bundle(bundle, policy, disclosure)
    except UnsupportedAlgorithm as exc:
        # The file uses a signature this installation cannot check. Nothing about the evidence was
        # decided, so it is the 2 an unreadable file gets and never a verdict.
        print(f"CANNOT CHECK: {exc}", file=sys.stderr)
        return 2
    if args.json:
        # `unstated` and `incomplete` are here because they were NOT, and the omission undid on
        # the machine-readable path exactly what the text path was built to say. Measured against
        # the published vector: `--json` returned `checks` and `ok` alone, so three checks the
        # policy had simply not spoken about came out as `"passed": false`, indistinguishable from
        # an exhibit that failed on its evidence. Anything reading this output — a case-management
        # system, a script, a spreadsheet — would have called a valid exhibit invalid, which is
        # the one mistake this program exists to prevent.
        #
        # `disclosure` says the same thing the text path prints in a sentence: no bundle carries a
        # payload, so a verdict without one says nothing about WHICH payload the address stands
        # for. A machine reader cannot see a note it was never given.
        #
        # `policy_verdict` and `integrity` are the two header lines of the text path, by name. The
        # integrity level lists the checks it was read from rather than copying them: they are in
        # `checks` once.
        body: dict[str, object] = {
            "schema": REPORT_SCHEMA,
            "policy_verdict": report.verdict,
            "integrity": {
                "status": report.integrity,
                "checks": [c.name for c in report.checks if c.name in INTEGRITY_CHECKS],
            },
            "ok": report.ok,
            "incomplete": report.incomplete,
            "disclosure": disclosure is not None,
            "checks": [
                {
                    "name": c.name,
                    "passed": c.passed,
                    "unstated": c.unstated,
                    "detail": c.detail,
                }
                for c in report.checks
            ],
        }
        # Only when the record sets a field outside its hash, so the report of an exhibit that sets
        # none is byte for byte what it was. Beside the checks and never among them: `ok` is read
        # from `checks`, and a claim no signature covers must not move it, nor read as checked.
        if report.unsigned:
            body["unsigned_claims"] = [claim.to_dict() for claim in report.unsigned]
        # Only from a schema-2 policy, whose report names who stands behind each role. A schema-1
        # report is byte for byte what it was, so the key is absent rather than empty. The keys come
        # first, in the order the text prints them, each whole beside its fingerprint.
        if report.keys:
            body["keys"] = [key.to_dict() for key in report.keys]
        if report.roles:
            body["roles"] = list(report.roles)
        print(json.dumps(body, indent=2))
    else:
        print(report.summary())
        if disclosure is None:
            # Said out loud, because the quiet version of this is a court reading VALID as "and it
            # says what they told me it says". No bundle ever carries a payload.
            print(
                "note: no disclosure was supplied, so nothing here says WHICH payload this "
                "record's address stands for. Ask whoever holds it for the plaintext and the "
                "salt, and re-run with --disclosure."
            )
    if report.ok:
        return 0
    return 3 if report.incomplete else 1


if __name__ == "__main__":
    sys.exit(main())
