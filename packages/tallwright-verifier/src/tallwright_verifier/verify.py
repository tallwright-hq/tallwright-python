# SPDX-License-Identifier: Apache-2.0
"""Offline verification of an evidence bundle — including the external anchor (the moat).

Runs entirely offline. Verifies:
  1. the signed checkpoint's signature, AND that it is a log the court NAMED, signed by a key
     the court registered for that log,
  2. the record is the leaf at ``leaf_index`` under the signed Merkle root, and
  3. the external anchor: the timestamp binds the signed root, and an N-of-M quorum of
     DISTINCT witnesses — each cosignature bound to a REGISTERED key valid at a TRUSTED
     reference time — cosigned it, from >= ``min_separated`` distinct ORGANIZATIONS that the
     court has not disqualified.

Soundness rules (a self-asserted quorum must never satisfy the moat):
  - A ``TrustRootRegistry`` is REQUIRED; without it the anchor cannot be verified.
  - The long-term-validation reference time is NOT the (attacker-controllable) token
    gen_time. It is ``as_of`` if supplied, else the authenticated genTime ONLY when the
    token is genuinely qualified — which means a real RFC 3161 CMS token AND a
    verifier-supplied ``tsa_is_accredited_qtsp`` assertion about the anchor certificate.
    Qualification can never be inferred from the algorithm tag: the shipped local double
    emits the same tag as an accredited QTSP. Without that assertion (or an ``as_of``) the
    anchor cannot be time-verified, so revocation/rotation is unverifiable and it fails closed.
  - Trust decisions are driven by VERIFIER-supplied, out-of-band policy, never by
    self-asserted bundle fields:
      * the operator registered for THIS LOG in ``trusted_logs`` (who is being held to
        account) decides organizational separation. The bundle's own ``operator_org`` is
        only a producer claim and is never used to judge it — otherwise an operator could
        run only its own witnesses and fake separation by mislabelling its org in the
        (unsigned) bundle. Registering the operator per log, rather than once per policy,
        is what makes the pair checkable when a court names more than one log: a witness
        belonging to log B's operator must not read as separated from log B just because
        the policy's single operator field happened to name log A's.
      * ``min_quorum`` / ``min_separated`` are the court's required floors. The bundle's
        ``threshold`` can only RAISE the bar (``max``), never lower it, so a producer
        cannot ship ``threshold=1`` to weaken the quorum.
  - Cosignatures are de-duplicated by (witness_id, org) so a replayed cosignature — or a
    single witness presenting two rotated keys — cannot inflate the quorum or separation.
  - Separation is counted over the SET of accepted organizations, never the LIST of accepted
    cosignatures. Counting the list made ``min_separated=2`` satisfiable by one firm holding two
    witness identities and two keys — a court raising that floor believing it was demanding two
    independent parties got a PASS over one. The verdict now names the organizations, so a
    misconfigured registry is visible in the report rather than collapsed into an integer.
  - ``require_anchor`` (default True) fails closed when the anchor is absent;
    ``require_qualified`` rejects anything that is not a CMS token from a
    verifier-asserted accredited QTSP. ``report.ok`` holds iff EVERY
    listed check passed, so the top-line verdict can never contradict an inner FAIL.

There is exactly ONE way to verify: pass a :class:`VerifierPolicy`. The trust inputs used to be ten
loose keyword arguments with defaults, which meant the caller could verify while silently omitting
the registry or the operator identity — the precise mistake the moat exists to prevent, invited by
the signature. Two fail-closed branches existed only to catch it, and they are gone with it: the
policy REJECTS a vacuous operator identity or registry at construction (``VerifierPolicy``'s
``__post_init__``), including on the ``from_json`` path a court actually uses, so no such policy
reaches this module (a review follow-up; the deserialization hole was found by the audit
of that follow-up, where the first version of this note claimed the signature alone sufficed).

TWO LEVELS, READ OFF ONE LIST OF CHECKS. ``VerificationReport.integrity`` says whether the evidence
holds together under the keys the reader names, without a reference time: the record is under the
root, the log's registered key signed it, a witness's registered key signed exactly that checkpoint,
and a supplied disclosure opens the address. ``VerificationReport.verdict`` is the policy verdict
the exit code follows. A failed integrity check is a failed check, so it makes the verdict INVALID;
there is no second computation that could disagree with the first.

WHAT NO SIGNATURE COVERS IS NAMED, AND IS NOT A CHECK. ``anchor_receipt`` and
``certification_pointer`` are written into a record after it is sealed, so the leaf leaves them out
and so does every signature over the root: whoever holds an exhibit can fill them in on a VALID one
without moving a single check. They rode along without a word — a pointer reading "eIDAS-QUALIFIED"
and a receipt naming a ``qualified_timestamp_ref`` from 2024 sat beneath ``bundle: VALID``, as if the
verification had covered them. :attr:`VerificationReport.unsigned` names each one that is set, as
covered by no signature, and says where a receipt contradicts the checkpoint it rides with. Never as
a check: a check is a line the verdict is read from, and the sealed record verifies with or without
them, so neither the verdict nor the exit code may move.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass

from tallwright_core import merkle
from tallwright_core.hashing import MalformedSalt, opens_address
from tallwright_core.schema import AnchorReceipt, Record

from .attestation import (
    Cosignature,
    verify_cosignature,
    verify_cosignature_against_registry,
)
from .bundle import BundleAnchor, Disclosure, EvidenceBundle
from .checkpoint import Checkpoint, SignedCheckpoint, verify_signed_checkpoint
from .policy import LegalEntity, TrustDirectory, VerifierPolicy
from .rfc3161 import (
    ALGO_RFC3161_CMS,
    TimestampToken,
    timestamped_by_a_trusted_authority,
    verify_timestamp,
)

#: The checks the integrity level is read from, in the order a report emits them. Nothing in them
#: depends on a reference time, a timestamp authority, a quorum or a separation floor.
INTEGRITY_CHECKS = (
    "disclosed_payload",
    "checkpoint_signature",
    "checkpoint_identity",
    "inclusion",
    "witness_signature",
)


@dataclass(frozen=True)
class CheckResult:
    name: str
    passed: bool
    detail: str
    #: This check did not fail on the EVIDENCE. It failed because the policy is silent about
    #: something only the verifier can supply — a reference time, a timestamp authority.
    #:
    #: The distinction is the whole difference between "this exhibit is forged" and "you have not
    #: told me what to trust", and a report that renders both as INVALID says the first when it
    #: means the second. A lawyer reading INVALID stops reading. See :meth:`VerificationReport.summary`.
    unstated: bool = False

    def __post_init__(self) -> None:
        """A line of a court report says something, and says it in the type it declares.

        ``passed=None`` is falsy, so nothing downstream notices: the summary counts it as a
        failure, the exit code is the same, and the report reads INVALID for a check that was
        never decided. ``detail=None`` renders the word "None" where a sentence belongs, in a
        document somebody quotes. Neither is a state this verifier may produce, and neither was
        refused anywhere -- the nightly mutation lane put ``None`` into both and no test noticed.

        Not a type check for its own sake: this is the structure a court reads, and the difference
        between "false" and "not decided" is the difference the ``unstated`` field above exists to
        carry. A value that is neither cannot be allowed to stand in for either.
        """
        for field, value in (("passed", self.passed), ("unstated", self.unstated)):
            if value is not True and value is not False:
                raise TypeError(
                    f"a check's {field!r} is true or false, and this one is {value!r}. A verdict "
                    f"that is merely falsy reads as a failed check in a report somebody quotes"
                )
        for name, text in (("name", self.name), ("detail", self.detail)):
            if not isinstance(text, str) or not text.strip():
                raise ValueError(
                    f"a check's {name!r} is a non-empty string, and this one is {text!r}"
                )


@dataclass(frozen=True)
class SigningKey:
    """A key this exhibit carries a signature under, named so a reader can compare it.

    Read from the exhibit as it carries it, never from the policy: the policy is the reader's own input,
    and printing it back would compare the reader's file with itself. Whether the signature under the
    key held, and whether the policy lists the key, is said by the checks, once.
    """

    #: The log's origin for the key on the checkpoint; ``(witness_id, org)`` for the key on a
    #: cosignature. Two shapes for the two roles, so a key is never both and never neither.
    signer: str | tuple[str, str]
    algorithm: str
    public_key: bytes

    @property
    def role(self) -> str:
        return "log" if isinstance(self.signer, str) else "witness"

    @property
    def fingerprint(self) -> str:
        """``sha256:`` and all 64 hex digits of SHA-256 over the raw public key.

        Whole, because a prefix is something two keys can share. Over the raw key, because those are
        the bytes a reader holds after decoding the base64 a key is published in, so the digest is
        recomputed with standard tools. The algorithm is not in the digest: it is printed beside it.
        """
        return "sha256:" + hashlib.sha256(self.public_key).hexdigest()

    def describe(self) -> str:
        who = f"log '{self.signer}'" if isinstance(self.signer, str) else f"witness {'/'.join(self.signer)}"
        return f"{who}: {self.algorithm} {self.fingerprint}"

    def to_dict(self) -> dict[str, str]:
        who = (
            {"role": "log", "origin": self.signer}
            if isinstance(self.signer, str)
            else {"role": "witness", "witness_id": self.signer[0], "org": self.signer[1]}
        )
        return {
            **who,
            "algorithm": self.algorithm,
            "public_key": base64.standard_b64encode(self.public_key).decode("ascii"),
            "fingerprint": self.fingerprint,
        }


@dataclass(frozen=True)
class UnsignedClaim:
    """A field the record carries outside its own hash: covered by no signature, checked by nothing.

    Read from the exhibit as it carries it, like :class:`SigningKey`, and for the opposite reason: a
    key is printed so the reader can check it, a claim so the reader knows it was NOT checked. The
    value is printed as JSON, so a producer's string cannot break a line of the report in two and
    write a line of its own.

    The one thing the evidence can say about a claim is whether a receipt's root and size are those of
    the signed checkpoint it rides with. ``contradicts`` names each part that is not. ``agrees`` names
    each part that is, and is never said to confirm anything: copying a root and a size from the same
    file is something anyone holding it can do.
    """

    field: str
    #: As the record carries it, read through the record's own schema, members that are unset left out.
    value: object
    contradicts: tuple[str, ...] = ()
    agrees: tuple[str, ...] = ()

    @property
    def detail(self) -> str:
        said = "covered by no signature, not checked"
        if self.contradicts:
            return f"{said}; it contradicts the signed checkpoint: {'; '.join(self.contradicts)}"
        if self.agrees:
            return (
                f"{said}; its {' and '.join(self.agrees)} are the signed checkpoint's own, which anyone "
                "holding this file can copy into it"
            )
        return said

    def describe(self) -> str:
        return f"{self.field}: {json.dumps(self.value)} — {self.detail}"

    def to_dict(self) -> dict[str, object]:
        return {
            "field": self.field,
            "value": self.value,
            "contradicts_checkpoint": bool(self.contradicts),
            "detail": self.detail,
        }


@dataclass(frozen=True)
class VerificationReport:
    ok: bool
    checks: list[CheckResult]
    #: Who stands behind each role, as a schema-2 policy's directory binds them at the reference
    #: time. Empty under a schema-1 policy, whose reports are exactly what they were.
    roles: tuple[str, ...] = ()
    #: Which keys this exhibit was signed under, from a schema-2 policy only, for the same reason.
    keys: tuple[SigningKey, ...] = ()
    #: The fields the record carries outside its hash, each that is set. Under either policy schema,
    #: because what a file claims beyond its signatures does not depend on the reader's policy. Empty
    #: for an exhibit that carries none, whose report is exactly what it was.
    unsigned: tuple[UnsignedClaim, ...] = ()

    @property
    def incomplete(self) -> bool:
        """Nothing failed on the evidence; the policy is silent about what to trust.

        Fails closed exactly as before — ``ok`` is still False — but it is a different sentence and
        it belongs in the first line, because the first line is what gets quoted.
        """
        failed = [c for c in self.checks if not c.passed]
        return bool(failed) and all(c.unstated for c in failed)

    @property
    def verdict(self) -> str:
        """VALID, INVALID or NOT VERIFIED: the policy verdict, which the exit code follows."""
        if self.ok:
            return "VALID"
        return "NOT VERIFIED" if self.incomplete else "INVALID"

    @property
    def integrity(self) -> str:
        """VERIFIED, FAILED or NOT CHECKABLE: whether the evidence holds together, dates aside.

        A view of the checks in :data:`INTEGRITY_CHECKS`, never a verdict of its own. A report that
        carries none of them decided nothing about integrity, and says so rather than calling an
        empty list verified.
        """
        mine = [c for c in self.checks if c.name in INTEGRITY_CHECKS]
        failed = [c for c in mine if not c.passed]
        if mine and not failed:
            return "VERIFIED"
        if failed and not all(c.unstated for c in failed):
            return "FAILED"
        return "NOT CHECKABLE"

    def _integrity_line(self) -> str:
        """The integrity level in one sentence that names the checks it was read from."""
        mine = [c for c in self.checks if c.name in INTEGRITY_CHECKS]
        status = self.integrity
        if status == "VERIFIED":
            return (
                f"VERIFIED — {', '.join(c.name for c in mine)} held under the keys this policy "
                "names; when those keys were valid is not part of this line"
            )
        if status == "FAILED":
            broken = ", ".join(c.name for c in mine if not c.passed and not c.unstated)
            return f"FAILED — {broken} did not hold"
        undecided = ", ".join(c.name for c in mine if not c.passed)
        if not undecided:
            return "NOT CHECKABLE — this report carries no integrity check"
        return (
            f"NOT CHECKABLE — {undecided} could not be decided from what was supplied; no "
            "integrity check failed"
        )

    #: How a check renders. ``----`` is not a failure and must not look like one.
    _MARKS = {
        (True, False): "PASS",
        (True, True): "PASS",
        (False, False): "FAIL",
        (False, True): "----",
    }

    def summary(self) -> str:
        """One line per check, and three markers rather than two.

        The verdict line has distinguished NOT VERIFIED from INVALID since it was written, for a
        reason stated on :attr:`CheckResult.unstated`: "the whole difference between 'this exhibit
        is forged' and 'you have not told me what to trust'". The per-check lines did not make the
        same distinction — every unstated check printed FAIL, which says the first thing while
        meaning the second, in the document a court reads.

        So an unstated check prints `----`: it did not fail, it was not checkable, and a reader
        scanning the markers should be able to see which of the two happened without parsing the
        sentence after it.
        """
        lines = [
            f"{self._MARKS[(c.passed, c.unstated)]}  {c.name}: {c.detail}" for c in self.checks
        ]
        verdict = self.verdict
        if verdict == "NOT VERIFIED":
            verdict += " — nothing here failed on the evidence; the ---- lines are what was not decided"
        # The verdict stays the first line, because the first line is what gets quoted and what
        # scripts already read. The integrity level is the second.
        # The role block comes last, and only from a schema-2 policy: it says who stands behind the
        # checks above, and a schema-1 report has nobody to name. The keys come just before it.
        # What the record claims outside its hash comes straight after the checks, where a reader
        # who has just read them looks next, and only when the record claims something.
        roles = (
            ["roles (policy schema 2, as the court's directory binds them):", *(f"  {line}" for line in self.roles)]
            if self.roles
            else []
        )
        return "\n".join(
            [
                f"bundle: {verdict}",
                f"integrity: {self._integrity_line()}",
                *lines,
                *self._unsigned_block(),
                *self._keys_block(),
                *roles,
            ]
        )

    def _unsigned_block(self) -> list[str]:
        """What the record says beyond what is signed, named so it is not read as part of the verdict."""
        if not self.unsigned:
            return []
        return [
            "outside the record hash (written after sealing, covered by no signature, checked by nothing "
            "here, and not evidence; the verdict above is the same with or without them):",
            *(f"  {claim.describe()}" for claim in self.unsigned),
        ]

    def _keys_block(self) -> list[str]:
        """Which key each signature in the exhibit is under, for a reader to hold against their own."""
        if not self.keys:
            return []
        named = [f"  {key.describe()}" for key in self.keys]
        if not any(key.role == "witness" for key in self.keys):
            named.append("  witnesses: this exhibit carries no cosignature")
        return [
            "keys (as this exhibit carries them; compare each with the key you obtained for that role):",
            *named,
        ]


def verify_bundle(
    bundle: EvidenceBundle, policy: VerifierPolicy, disclosure: Disclosure | None = None
) -> VerificationReport:
    """Verify a bundle offline against the verifier's own out-of-band policy; return a report.

    Every trust input comes from ``policy`` — the trusted operator identity separation is judged
    against, the authoritative witness-key directory, the required floors, the trusted TSA
    certificate and the accredited-QTSP assertion. Nothing is read from the bundle's self-asserted
    trust fields. ``ok`` is True iff every appended check passed.

    A ``disclosure`` is the operator's account of WHAT the record's address stands for, and it is
    checked here when one is supplied. Its absence is not a failure — a bundle establishes that a
    record was sealed and where it sits, and that is a complete claim on its own — but it is also
    not silence to be read as reassurance, so the report says which of the two verdicts it is.
    """
    checks: list[CheckResult] = []
    roles: list[str] = []
    sc = bundle.signed_checkpoint
    leaf = bundle.record.record_hash()

    if disclosure is not None:
        try:
            opened = opens_address(
                bundle.record.payload_hash, disclosure.salt, disclosure.plaintext
            )
        except MalformedSalt as exc:
            # NOT a contradiction, and it must not read as one. "The record contradicts your
            # disclosure" accuses the operator of a false account of their own evidence; "this file
            # is not in the format" says nothing whatever about the record. Marked unstated so the
            # verdict reads as not-checkable rather than as forgery.
            checks.append(
                CheckResult(
                    "disclosed_payload",
                    False,
                    f"the disclosure is not in the format, so nothing here says what this record "
                    f"contains: {exc}",
                    unstated=True,
                )
            )
        else:
            checks.append(
                CheckResult(
                    "disclosed_payload",
                    opened,
                    "the disclosed payload and salt hash to the address this record commits to"
                    if opened
                    else "the disclosed payload and salt DO NOT produce this record's address; the "
                    "sealed record contradicts the disclosure",
                )
            )

    sig_ok = verify_signed_checkpoint(sc)
    checks.append(
        CheckResult(
            "checkpoint_signature",
            sig_ok,
            "checkpoint signature verifies" if sig_ok else "checkpoint signature INVALID",
        )
    )

    # WHICH LOG IS THIS? `verify_signed_checkpoint` above answers only "is this artifact internally
    # consistent", using the key carried inside the artifact — which any producer can mint. Without
    # the court naming the log and its key, a log stood up from scratch after the incident produces
    # a report identical to the real exhibit's.
    origin = sc.checkpoint.origin
    accepted = policy.accepted_checkpoint_keys(origin)
    identity_ok = sc.signature.public_key in accepted
    checks.append(
        CheckResult(
            "checkpoint_identity",
            identity_ok,
            f"log '{origin}' is one the court named, and the key on this checkpoint is one it registered"
            if identity_ok
            else (
                f"log '{origin}' is NOT a log this court named with this checkpoint key"
                if accepted
                else f"the court's policy names no log '{origin}'"
            ),
        )
    )

    inclusion_ok = merkle.verify_inclusion(
        leaf,
        bundle.leaf_index,
        sc.checkpoint.tree_size,
        sc.checkpoint.root_hash,
        bundle.inclusion_proof,
    )
    checks.append(
        CheckResult(
            "inclusion",
            inclusion_ok,
            f"record is leaf #{bundle.leaf_index} of {sc.checkpoint.tree_size} under the signed root"
            if inclusion_ok
            else "inclusion proof does NOT place this record under the signed root",
        )
    )

    # Before the anchor, and whether or not a reference time was named. See `_witness_signature`.
    checks.append(_witness_signature(sc, bundle.anchor, policy))

    if bundle.anchor is None:
        checks.append(
            CheckResult("external_anchor", False, "no external anchor evidence in the bundle")
            if policy.require_anchor
            else CheckResult("external_anchor", True, "no external anchor present (not required)")
        )
    else:
        _verify_anchor(sc, bundle.anchor, checks, policy, roles)

    if policy.directory is not None and not roles:
        roles.append(
            "nobody was resolved: bindings are read at the reference time an anchor is judged at, "
            "and this bundle carries no anchor"
        )
    return VerificationReport(
        ok=all(c.passed for c in checks),
        checks=checks,
        roles=tuple(roles),
        keys=_signing_keys(sc, bundle.anchor) if policy.directory is not None else (),
        unsigned=_unsigned_claims(bundle.record, sc.checkpoint),
    )


def outside_the_hash(record: Record) -> tuple[str, ...]:
    """The fields of a record that its hash leaves out, as the hash itself decides.

    Derived from :meth:`Record.hashable_dict`, the content the leaf is computed over, rather than
    listed here: the fields named are exactly the ones the inclusion check is blind to. A list of our
    own would be a second spelling of the core's, and the day the two parted company a field outside
    the hash would ride along unnamed again. The report and the page both read this one.
    """
    return tuple(sorted(set(record.model_dump()) - set(record.hashable_dict())))


def _unsigned_claims(record: Record, checkpoint: Checkpoint) -> tuple[UnsignedClaim, ...]:
    """Each field outside the hash that this record sets, with what the checkpoint says of it."""
    carried = record.model_dump(mode="json", exclude_none=True)
    receipt = record.anchor_receipt
    compared = {} if receipt is None else {"anchor_receipt": _receipt_against(receipt, checkpoint)}
    return tuple(
        UnsignedClaim(field, carried[field], *compared.get(field, ((), ())))
        for field in outside_the_hash(record)
        if field in carried
    )


def _receipt_against(
    receipt: AnchorReceipt, checkpoint: Checkpoint
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Which of a receipt's root and size the signed checkpoint contradicts, and which it shares.

    A receipt names the tree it says the record was anchored in: ``merkle_root`` is the base64 of that
    tree's root, as the anchor service writes it, and ``tree_size`` its size. The checkpoint beside it
    is signed; the receipt is not. Where they differ, the file contradicts itself, and the reader is
    told — while the verdict, which was read from the signed half, stays where it is. The root is
    compared as the bytes it decodes to, as the checkpoint's own root is read, not as text.
    """
    root = base64.standard_b64encode(checkpoint.root_hash).decode("ascii")
    contradicts: list[str] = []
    agrees: list[str] = []
    if _root_named(receipt.merkle_root) == checkpoint.root_hash:
        agrees.append("merkle_root")
    else:
        contradicts.append(f"its merkle_root is not the checkpoint's root {root}")
    if receipt.tree_size == checkpoint.tree_size:
        agrees.append("tree_size")
    else:
        contradicts.append(
            f"its tree_size {receipt.tree_size} is not the checkpoint's {checkpoint.tree_size}"
        )
    return tuple(contradicts), tuple(agrees)


def _root_named(text: str) -> bytes | None:
    """The root a receipt's ``merkle_root`` spells, or None when it spells none in base64."""
    try:
        return base64.b64decode(text, validate=True)
    except ValueError:  # binascii.Error is a ValueError
        return None


def _signing_keys(sc: SignedCheckpoint, anchor: BundleAnchor | None) -> tuple[SigningKey, ...]:
    """Every key this exhibit carries a signature under: the checkpoint's, then each cosignature's."""
    cosignatures = () if anchor is None else anchor.cosignatures
    return (
        SigningKey(sc.checkpoint.origin, sc.signature.algorithm, sc.signature.public_key),
        *(SigningKey((c.witness_id, c.org), c.signature.algorithm, c.signature.public_key) for c in cosignatures),
    )


def _witness_signature(
    sc: SignedCheckpoint, anchor: BundleAnchor | None, policy: VerifierPolicy
) -> CheckResult:
    """Did a witness this policy names sign exactly this checkpoint? Asked without a reference time.

    Every other judgement about the witness waits for a reference time, and a policy that named none
    stopped before a single cosignature was checked: an exhibit whose cosignature verified under no
    key the reader holds read NOT VERIFIED, "nothing here failed on the evidence". This is the part
    no date can change: a signature over this checkpoint, under a key the policy lists for that
    witness for SOME interval. Which interval, and whether the quorum is met, stays with
    `reference_time` and `cosignature_quorum`.

    Where neither the policy nor the bundle asks for a cosignature, none is demanded here either. A
    floor of 0 is the reader's choice, and this check must not raise it behind the reader's back.
    """
    if anchor is None:
        return (
            CheckResult("witness_signature", False, "no cosignature in the bundle")
            if policy.require_anchor
            else CheckResult("witness_signature", True, "no cosignature present (not required)")
        )
    signed: list[str] = []
    refused: list[str] = []
    for cosig in anchor.cosignatures:
        named = f"{cosig.witness_id}/{cosig.org}"
        held = policy.trusted_registry.keys_of(cosig.witness_id, cosig.org)
        if not held:
            refused.append(f"{named}: this policy lists no key for that witness")
        elif cosig.signature.public_key not in held:
            refused.append(f"{named}: signed with a key this policy does not list for that witness")
        elif not verify_cosignature(sc, cosig):
            refused.append(f"{named}: the signature does not verify over this checkpoint")
        else:
            signed.append(named)
    required = max(policy.min_quorum, anchor.threshold)
    if signed:
        said = f"{', '.join(signed)} signed exactly this checkpoint under a key this policy lists for it"
    elif required == 0:
        said = "no cosignature verified, and none is required (policy min 0, bundle threshold 0)"
    else:
        said = "no cosignature verifies over this checkpoint under a key this policy lists for its witness"
    return CheckResult("witness_signature", bool(signed) or required == 0, "; ".join([said, *refused]))


def _state_of_continuity(cosig: Cosignature) -> str:
    """What this cosignature says it had already attested — the cold-start disclosure, in the verdict.

    ``last_seen_size`` appeared nowhere in any CheckResult, so the threat model's promise that "the
    court can see that" was true only of the raw JSON. A verdict that reads identically for a
    witness with ten thousand checkpoints behind it and one restarted moments ago is not a verdict
    about continuity.
    """
    # The witness time rides on the same line for the same reason this function exists: a field
    # signed by the witness and rendered nowhere is a field a court reads only if it opens the raw
    # JSON. It is labelled by witness id, so it reads as what it is -- that organization saying
    # when it saw this head -- and never as an accredited timestamp, which is a separate check.
    when = "" if cosig.attested_at is None else f"@{cosig.attested_at}"
    if cosig.last_seen_size is None:
        return f"{cosig.witness_id}=unstated(legacy)"
    if cosig.last_seen_size == 0:
        return f"{cosig.witness_id}=cold-start{when}"
    return f"{cosig.witness_id}={cosig.last_seen_size}{when}"


def _attested_instant(token: TimestampToken, binds: bool, by_an_authority: bool) -> str | None:
    """The moment this anchor ATTESTS, or None when nothing here may speak for it.

    A ``gen_time`` is a producer-carried string until two separate things are true: the token
    binds this root (:func:`verify_timestamp` — for a CMS token that also binds the carried
    gen_time to the authenticated genTime), and it was issued by an authority the COURT named
    (:func:`timestamped_by_a_trusted_authority`). Both, because either alone leaves the examined
    party choosing what counts as late: a token that binds but is signed by nobody the court knows
    states a time on nobody's authority, and a registered key over a token that does not bind
    states a time about some other root.

    Deliberately NOT keyed to `qualified`. Whether an eIDAS presumption attaches is a question
    about the CERTIFICATE, and it is answered elsewhere; whether somebody the court trusts said
    when, is this one. Keying it to `qualified` would have left every simplified-token exhibit —
    which is every exhibit not anchored at an accredited QTSP — with no attested moment at all,
    and the check below silently unreachable.
    """
    return token.gen_time if binds and by_an_authority else None


def _anchor_fails(checks: list[CheckResult], reason: str, *, unstated: bool = False) -> None:
    # "not checkable" when nobody could tell, "NOT verified" when the evidence decided it. The two
    # read identically to a skim and mean opposite things about the party being examined.
    lead = "not checkable" if unstated else "NOT verified"
    # Emitted here too, so the vocabulary a consumer's script keys off is the same on every path.
    # On this one there is no reference time to judge anything against, which is a different
    # sentence from "the date cost you a cosignature" and has to be legible as one.
    checks.append(
        CheckResult(
            "reference_time",
            False,
            f"no reference time was judged: {reason}",
            unstated=unstated,
        )
    )
    checks.append(CheckResult("cosignature_quorum", False, reason, unstated=unstated))
    checks.append(
        CheckResult("organizational_separation", False, "not verifiable", unstated=unstated)
    )
    checks.append(
        CheckResult(
            "external_anchor", False, f"external anchor {lead} ({reason})", unstated=unstated
        )
    )


def _verify_anchor(
    sc: SignedCheckpoint,
    anchor: BundleAnchor,
    checks: list[CheckResult],
    policy: VerifierPolicy,
    roles: list[str],
) -> None:
    token = anchor.timestamp_token
    # eIDAS-QUALIFIED status CANNOT be read off the token: a genuine RFC 3161 CMS token from a
    # self-signed local double carries the same algorithm tag as one from an accredited QTSP. It is
    # an OUT-OF-BAND fact about the anchor certificate, so the verifier must be told
    # (tsa_is_accredited_qtsp) exactly as it is told the operator identity and the trust registry.
    # Inferring it from the tag let the shipped dev double satisfy require_qualified AND supply the
    # LTV reference time from its own constructor clock (found in review).
    qualified = token.algorithm == ALGO_RFC3161_CMS and policy.tsa_is_accredited_qtsp

    ts_ok = verify_timestamp(token, sc.checkpoint.root_hash, policy.tsa_anchor)
    # ONE reading of the token's kind, the one it declares and the one `verify_timestamp`
    # already used. The rest of this block read `token.signature is None` instead — see
    # :meth:`TimestampToken.__post_init__` for what one junk field did while those two could
    # disagree.
    cms = token.algorithm == ALGO_RFC3161_CMS

    # Two questions, and they used to share one silence.
    #
    # "Was it stamped by an authority the court named?" is unanswerable whenever the court
    # named nobody for this KIND of token. That is a property of the POLICY, and the old flag
    # said it correctly — for this check.
    #
    # "Does the token bind the root?" is unanswerable only for a CMS token with no certificate
    # to check it against. A simplified token carries its own signature, so `verify_timestamp`
    # ALWAYS reaches a verdict — and when that verdict was False, the shared flag still
    # printed `----` and the report still read NOT VERIFIED. A forged timestamp, refuted by
    # this very line, came out as "you have not told me what to trust": the confusion
    # `unstated` exists to prevent, with the two sides swapped.
    authority_unstated = policy.tsa_anchor is None if cms else not policy.trusted_tsa_keys
    ts_unstated = cms and policy.tsa_anchor is None
    if policy.require_qualified and not qualified:
        # Stated, even when nothing was checkable: the court's own demand was definitively
        # not met, and that is a fact about the exhibit rather than a gap in the policy.
        ts_ok, ts_unstated = False, False
        ts_detail = (
            "timestamp is not eIDAS-qualified (needs a genuine RFC 3161 CMS token AND a verifier-"
            "asserted accredited-QTSP anchor) — rejected under require_qualified"
        )
    elif ts_ok:
        caveat = "" if qualified else " (NOT eIDAS-qualified — no qualified presumption)"
        ts_detail = "timestamp binds the signed root" + caveat
    elif ts_unstated:
        # A CMS token cannot be checked at all without the certificate it was signed under. Saying
        # "does NOT bind the signed root" for that asserts something nobody established, in a
        # document a court reads. It binds, or it does not, or nobody looked: three states.
        ts_detail = (
            "not checkable: a CMS timestamp is verified against the certificate the COURT supplies, "
            "and this policy names none"
        )
    else:
        ts_detail = "timestamp does NOT bind the signed root"
    # No `and not ts_ok`: a check that PASSED is not among the failures `incomplete` looks at,
    # so the extra conjunct could never change an answer. The mutation lane found it by
    # surviving its removal.
    checks.append(CheckResult("timestamp_over_root", ts_ok, ts_detail, unstated=ts_unstated))

    # WHO timestamped, asked separately from WHETHER the token binds — because the answers
    # are different and only one of them was ever asked here. A token signed by a key nobody
    # registered binds its digest perfectly well; that is not the same as trusted time, and
    # the report said `timestamp binds the signed root` for one, against the frozen golden,
    # under the court's own policy. Two checks so a reader can tell the two failures apart:
    # evidence that does not hold together, and evidence timed by somebody the court has no
    # reason to believe.
    authority_ok = timestamped_by_a_trusted_authority(
        token, policy.trusted_tsa_keys, policy.tsa_anchor
    )
    if authority_ok:
        named = "a certificate the court supplied" if cms else "a key the court registered"
        authority_detail = "timestamped by " + named
    elif cms:
        authority_detail = "the court supplied no trusted TSA certificate, so this CMS timestamp is rooted in nothing"
    else:
        authority_detail = (
            "the key that signed this timestamp is not one the court registered "
            "(trusted_tsa_keys) — it states a time on nobody's authority"
        )
    checks.append(
        CheckResult(
            "timestamp_authority", authority_ok, authority_detail, unstated=authority_unstated
        )
    )

    # Trusted reference time for LTV. NEVER a gen_time the verifier has no out-of-band reason to
    # trust — only a genuinely qualified token's authenticated genTime may stand in for `as_of`.
    trusted_at = (
        policy.as_of if policy.as_of is not None else (token.gen_time if qualified else None)
    )

    # The registry and the operator identity cannot be vacuous — VerifierPolicy rejects that at
    # construction, on the from_json path too — so only the reference time is still checkable here.
    if trusted_at is None:
        # The court has not chosen the instant at which key validity is judged, and nothing here
        # may choose it for them: `export` used to write the producer's own token gen_time into the
        # policy it shipped, which is the examined party picking the reference time.
        if policy.directory is not None:
            roles.append(
                "nobody was resolved: bindings are read at the reference time, and this policy "
                "gives none (as_of) for a timestamp that is not qualified"
            )
        return _anchor_fails(
            checks,
            "no trusted as-of time (non-qualified timestamp) — revocation/rotation not verifiable",
            unstated=True,
        )

    # A cosignature counts toward the quorum only if it is novel in BOTH its
    # (witness_id, org) label AND its registered key. This makes distinctness robust to a
    # misconfigured registry from either side: one witness presenting two rotated keys is
    # collapsed by the label, and one physical key registered under two labels is collapsed
    # by the key — so neither a replay nor a mislabelling can inflate the quorum/separation.
    seen_labels: set[tuple[str, str]] = set()
    seen_keys: set[bytes] = set()
    valid = []
    attested = _attested_instant(token, ts_ok, authority_ok)
    lost_to_the_calendar: list[str] = []
    # WHY each cosignature that did not count fell out. Four exits from this loop all ended
    # in one number, so a court read "1 vs required 2" and could not tell a bad signature
    # from a witness below the floor THEY typed, or from two rows that were the same
    # identity twice. Three of those four are facts about the reader's own file.
    excluded: list[str] = []
    for cosig in anchor.cosignatures:
        named = f"{cosig.witness_id}/{cosig.org}"
        if policy.min_witness_last_seen is not None and (
            cosig.last_seen_size is None or cosig.last_seen_size < policy.min_witness_last_seen
        ):
            # A court demanding continuity means the head the witness had ALREADY attested, not
            # merely that the attestation is of the newer shape. `None` is the legacy body, which
            # states nothing; `0` is a cold start, which states that it checked nothing.
            excluded.append(
                f"{named} states {_state_of_continuity(cosig)}, under the "
                f"min_witness_last_seen {policy.min_witness_last_seen} this policy "
                "asks for"
            )
            continue
        if not verify_cosignature_against_registry(sc, cosig, policy.trusted_registry, trusted_at):
            # Was it the SIGNATURE that failed, or only the calendar? Asking the same
            # predicate again at the moment the anchor attests separates the two, and the
            # difference is the whole of `reference_time` below. Only asked for a cosignature
            # that has already been rejected, so an honest exhibit pays nothing for it.
            if attested is not None and verify_cosignature_against_registry(
                sc, cosig, policy.trusted_registry, attested
            ):
                lost_to_the_calendar.append(named)
                excluded.append(f"{named} verifies at {attested} and not at the reference time")
            else:
                excluded.append(
                    f"{named} is not a registered key of that witness at "
                    f"{trusted_at}, or its signature does not verify"
                )
            continue
        label = (cosig.witness_id, cosig.org)
        key = cosig.signature.public_key  # == the registered key (bound above)
        if label in seen_labels or key in seen_keys:
            excluded.append(f"{named} is the same identity or key as one already counted")
            continue
        seen_labels.add(label)
        seen_keys.add(key)
        valid.append(cosig)

    # The court's own reference date, and whether it COST anything.
    #
    # `as_of` decides which trust roots are valid. A date before the moment the anchor attests
    # judges this exhibit at an instant when it did not exist, and a witness registered since
    # is then dropped for its registration date rather than for anything wrong with it —
    # after which the report says the EVIDENCE failed. That is exactly right when a court is
    # deliberately excluding a compromised key, which is what the key-compromise playbook
    # asks a reader to do, and it is a typo in the reader's own file the rest of the time.
    # Nothing here can tell those apart, so it does not try: it says WHICH cosignatures the
    # date excluded, and leaves the reader to know whether they meant to.
    #
    # Only when one was actually lost. An earlier draft fired on the dates alone and turned
    # healthy exhibits NOT VERIFIED — a false alarm in the one document a court reads,
    # which is worse than the gap it was closing. `unstated`, because a reference time the
    # reader chose is not a fact about the evidence: `----` and NOT VERIFIED say "you have not
    # told me what to trust", and an exhibit excluded by a revocation window has not been
    # shown to be forged either.
    checks.append(
        CheckResult(
            "reference_time",
            not lost_to_the_calendar,
            (
                f"the court's reference time {trusted_at} precedes {attested}, the moment "
                f"this anchor attests, and that alone excluded {', '.join(lost_to_the_calendar)}"
                ". Each of those cosignatures verifies at the attested moment and is "
                "dropped here for its registration date. Deliberate when you are "
                "excluding a compromised key; otherwise check the date."
                if lost_to_the_calendar
                else f"key validity judged at {trusted_at}"
                + ("" if attested is None else f", and this anchor attests {attested}")
            ),
            unstated=True,
        )
    )

    # The bundle's own threshold can only RAISE the required quorum, never lower the floor.
    required = max(policy.min_quorum, anchor.threshold)
    quorum_ok = len(valid) >= required
    # A quorum the READER'S DATE emptied is not a finding about the evidence. When the cosignatures
    # excluded by `as_of` would have met the threshold at the moment the anchor attests, this line
    # is `----` rather than FAIL, and the verdict is NOT VERIFIED rather than INVALID. Otherwise a
    # court that typed the wrong year — or one deliberately excluding a compromised key, which is
    # the same operation — reads an accusation against an operator who did nothing. `reference_time`
    # above names exactly which cosignatures those were, so the two lines are read together.
    quorum_unstated = not quorum_ok and len(valid) + len(lost_to_the_calendar) >= required
    heads = ", ".join(_state_of_continuity(c) for c in valid) or "none"
    checks.append(
        CheckResult(
            "cosignature_quorum",
            quorum_ok,
            f"{len(valid)} distinct registered cosignatures vs required {required} "
            f"(policy min {policy.min_quorum}, bundle threshold {anchor.threshold}, "
            f"as-of {trusted_at}); stated prior heads: {heads}"
            # Named, because "1 vs required 2" is a number and a court needs the reason.
            + (f"; excluded: {'; '.join(excluded)}" if excluded else "")
            + (
                f". {len(lost_to_the_calendar)} more verify at {attested} and were excluded by the "
                "reference time alone — see reference_time"
                if quorum_unstated
                else ""
            ),
            unstated=quorum_unstated,
        )
    )

    # Separation judged against the operator OF THIS LOG, over the SET of organizations — see the
    # module docstring for why the list was wrong, and TrustedLog for why the operator is not a
    # single field on the policy.
    origin = sc.checkpoint.origin
    operator = policy.operator_of(origin)
    accepted_orgs = {c.org for c in valid}
    missing_required = policy.required_orgs - accepted_orgs
    separated_unstated = quorum_unstated
    if policy.directory is not None:
        separated_ok, separated_unstated = _separation_by_legal_entity(
            origin,
            valid,
            trusted_at,
            quorum_unstated,
            len(lost_to_the_calendar),
            policy,
            policy.directory,
            checks,
            roles,
        )
    elif operator is None:
        # The court never named this log, so it cannot say who runs it — and "separated from an
        # operator nobody named" is not a finding, it is an empty sentence. Fail rather than count
        # every witness as separated. checkpoint_identity has already failed for the same reason;
        # this refuses to quietly supply the property that check was denying.
        checks.append(
            CheckResult(
                "organizational_separation",
                False,
                f"the court's policy names no log '{origin}', so it states no operator to be "
                "separated FROM — separation is not decidable, not satisfied",
            )
        )
        separated_ok = False
    else:
        separated_orgs = accepted_orgs - policy.disqualified_orgs(origin)
        separated_ok = len(separated_orgs) >= policy.min_separated and not missing_required
        detail = (
            f"{len(separated_orgs)} organizationally-separated organization(s) "
            f"{sorted(separated_orgs)} vs required {policy.min_separated} "
            f"(operator of '{origin}' is '{operator}'"
            f"{'' if not policy.also_disqualified_orgs else f', also disqualified {sorted(policy.also_disqualified_orgs)}'})"
        )
        if operator in accepted_orgs:
            # Worth saying out loud rather than leaving as arithmetic: the organization that runs
            # the log cosigned its own log. It is already subtracted, but a reader of the report
            # should see the role collision named, not infer it from a count.
            detail += f"; '{operator}' cosigned a log it operates and does NOT count"
        if missing_required:
            detail += f"; required organization(s) absent: {sorted(missing_required)}"
        # Same rule as the quorum above: separation counted over a set the reader's date
        # emptied is not a finding about the evidence either. Both lines carry one flag, so
        # they cannot disagree about whose input decided the outcome.
        checks.append(
            CheckResult(
                "organizational_separation",
                separated_ok,
                detail
                + (
                    "; counted at the court's reference time, which excluded "
                    f"{len(lost_to_the_calendar)} cosignature(s) — see reference_time"
                    if quorum_unstated
                    else ""
                ),
                unstated=quorum_unstated,
            )
        )

    # `external_anchor` summarises the four checks above, so it is unstated by exactly the rule
    # the report applies one level up (:attr:`VerificationReport.incomplete`): every FAILING
    # input was unstated. It used to be `silent`, a property of the POLICY rather than of what
    # was decided — so a definitively refuted timestamp printed `----  external_anchor:
    # not checkable` on the line under `FAIL  timestamp_over_root`, in the document a court
    # reads. The quorum and separation checks are never unstated by the time they get here:
    # `_anchor_fails` has already returned for every case where nobody could look.
    decided = (
        (ts_ok, ts_unstated),
        (authority_ok, authority_unstated),
        (quorum_ok, quorum_unstated),
        (separated_ok, separated_unstated),
    )
    anchor_ok = all(ok for ok, _ in decided)
    anchor_unstated = not anchor_ok and all(un for ok, un in decided if not ok)
    checks.append(
        CheckResult(
            "external_anchor",
            anchor_ok,
            _anchor_verified(policy, len(valid))
            if anchor_ok
            # NOT "FAILED" when nothing was checkable. With the per-check marker distinguishing
            # ---- from FAIL, a line reading "---- external_anchor: ... FAILED" contradicts itself
            # in the one document a court reads: the marker says nobody could tell, the sentence
            # says it did not hold.
            else (
                "not checkable: the anchor's time is not rooted in anything this policy names, so "
                "whether the anchor holds was not decided here"
                if anchor_unstated
                else "external anchor verification FAILED"
            ),
            unstated=anchor_unstated,
        )
    )


def _anchor_verified(policy: VerifierPolicy, counted: int) -> str:
    """What a verified anchor is said to include: never a quorum or a separation nobody established.

    "+ separation" was printed under every floor, 0 included. 0 is the floor a hosted export proposes,
    and where the host and the witness are one legal entity the line above it reads "0 legal entities
    separated" -- under a summary saying the anchor was verified with separation. Separation is claimed
    here only where the policy requires a legal entity to be separated; a legal entity required to be
    PRESENT is not one required to be separated, so ``required_legal_entities`` does not count.

    "witnessed quorum" was printed the same way, with ``counted`` -- the cosignatures the quorum check
    accepted -- at 0: a policy may require no cosignature, and the anchor then holds with nobody's.
    With none counted, nobody is separated either, so neither is claimed.

    Schema 1 says what it said: every report it produces is pinned byte for byte, and whether
    its floors of 0 are worded the same way is the owner's decision, not this function's.
    """
    if policy.directory is None:
        return "external anchor verified (trusted time + registered witnessed quorum + separation)"
    if not counted:
        return (
            "external anchor verified (trusted time); no witnessed quorum and no separation are claimed, "
            "because no witness cosignature was counted and this policy requires none — "
            "cosignature_quorum states what was counted"
        )
    if policy.min_separated > 0:
        return "external anchor verified (trusted time + registered witnessed quorum + separation)"
    return (
        "external anchor verified (trusted time + registered witnessed quorum); no separation is "
        "claimed, because this policy requires none — organizational_separation states what was counted"
    )


def _separation_by_legal_entity(
    origin: str,
    valid: list[Cosignature],
    trusted_at: str,
    quorum_unstated: bool,
    lost: int,
    policy: VerifierPolicy,
    directory: TrustDirectory,
    checks: list[CheckResult],
    roles: list[str],
) -> tuple[bool, bool]:
    """Separation under a schema-2 policy: counted over LEGAL ENTITIES, never over labels.

    Every role is resolved through the court's directory at ``trusted_at``, the instant the witness
    keys were judged at, so an exhibit made before a change of legal entity is counted against the
    binding that held when it was made. A cosignature whose witness resolves to nobody (no binding,
    another environment, not yet started, already ended) does not count, and the report says which.
    The legal entities of the log's log host identity and of its log host do not count, whatever
    label their witness signs under. Returns (passed, unstated); unstated when the shortfall is a gap
    in the court's directory or its reference time rather than a finding about the evidence.

    THE ROLE IS NAMED FOR WHAT IT IS. ``trusted_logs[].operator_org`` and a binding of kind
    ``operator`` are the policy file's words, kept as they are because a file is bytes somebody
    wrote. What they name is the LOG HOST IDENTITY: the identity the witness admitted to enrol this
    log, and the label the log is enrolled under. Hosted, that is the log host's own; run by the
    customer itself, the customer's. "Operator" also names the party running the witness, so this
    report does not use the word for either.
    """
    role = directory.role_of(origin)
    if role is None:
        # Schema 2 requires a role for every log the court names, so this is a log it did not name.
        checks.append(
            CheckResult(
                "organizational_separation",
                False,
                f"the court's policy names no log '{origin}', so it states no log host identity or log "
                "host to be separated FROM — separation is not decidable, not satisfied",
            )
        )
        roles.append(f"log '{origin}' is not named by this policy, so no role was resolved")
        return False, False

    def described(entity: LegalEntity | None, why: str) -> str:
        return entity.describe() if entity is not None else f"not resolved ({why})"

    operator_org = policy.operator_of(origin) or ""
    operator, operator_why = directory.resolve(("operator", operator_org), role.environment, trusted_at)
    host: LegalEntity | None = None
    host_why = ""
    if role.mode == "hosted" and role.host_id is not None:
        host, host_why = directory.resolve(("log_host", role.host_id), role.environment, trusted_at)

    roles.append(
        f"log '{origin}' ({role.mode}), bindings read in environment '{role.environment}' at {trusted_at}"
    )
    roles.append(
        f"log host '{role.host_id}': {described(host, host_why)}"
        if role.mode == "hosted"
        else "log host: none, the log host identity runs this log itself"
    )
    roles.append(f"log host identity '{operator_org}': {described(operator, operator_why)}")
    roles.append(
        f"deployer: {role.deployer_as_stated!r} as stated in the policy, not verified"
        if role.deployer_as_stated is not None
        else "deployer: not stated"
    )

    counted: set[str] = set()
    unresolved: list[str] = []
    for cosig in valid:
        entity, why = directory.resolve(
            ("witness", cosig.witness_id, cosig.org), role.environment, trusted_at
        )
        roles.append(f"witness {cosig.witness_id}/{cosig.org}: {described(entity, why)}")
        if entity is None:
            unresolved.append(f"{cosig.witness_id}/{cosig.org} ({why})")
        else:
            counted.add(entity.id)
    if not valid:
        roles.append("witnesses: no cosignature verified at the reference time")

    own_side = {entity.id for entity in (operator, host) if entity is not None}
    excluded = own_side | policy.also_disqualified_legal_entities
    separated = sorted(counted - excluded)
    missing_required = sorted(policy.required_legal_entities - counted)
    demanded = policy.min_separated > 0 or bool(policy.required_legal_entities)
    decidable = operator is not None and (role.mode == "own" or host is not None)
    passed = not demanded or (
        decidable and len(separated) >= policy.min_separated and not missing_required
    )
    could_reach = len(separated) + len(unresolved) >= policy.min_separated and len(
        missing_required
    ) <= len(unresolved)
    unstated = not passed and (quorum_unstated or not decidable or (bool(unresolved) and could_reach))

    count = len(separated)
    detail = (
        f"{count} legal {'entity' if count == 1 else 'entities'} separated {separated} vs required "
        f"{policy.min_separated}, counted over legal entities at {trusted_at} in environment "
        f"'{role.environment}' (log host identity '{operator_org}' is "
        f"{described(operator, operator_why)}"
        + (
            f", log host '{role.host_id}' is {described(host, host_why)}"
            if role.mode == "hosted"
            else ", no separate log host"
        )
        + (
            f", also disqualified {sorted(policy.also_disqualified_legal_entities)}"
            if policy.also_disqualified_legal_entities
            else ""
        )
        + ")"
    )
    if counted & own_side:
        detail += (
            f"; {sorted(counted & own_side)} cosigned as the legal entity of this log's own log host "
            "identity or log host and does NOT count, whatever label its witness signs under"
        )
    if unresolved:
        detail += f"; not counted, no binding resolved: {'; '.join(unresolved)}"
    if missing_required:
        detail += f"; required legal entities absent: {missing_required}"
    if demanded and not decidable:
        detail += (
            "; separation is not decidable while the log host identity"
            + (" or the log host" if role.mode == "hosted" else "")
            + " resolves to no legal entity"
        )
    if quorum_unstated:
        detail += (
            f"; counted at the court's reference time, which excluded {lost} cosignature(s) — see "
            "reference_time"
        )
    checks.append(CheckResult("organizational_separation", passed, detail, unstated=unstated))
    return passed, unstated


def is_valid(bundle: EvidenceBundle, policy: VerifierPolicy) -> bool:
    """Convenience boolean wrapper around :func:`verify_bundle`."""
    return verify_bundle(bundle, policy).ok
