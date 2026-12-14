# SPDX-License-Identifier: Apache-2.0
"""What a witness signs when it attests, and how anyone re-checks it offline.

A cosignature is a witness's signed statement that it saw a log at a size with a root, after the
head it had already attested (:func:`attestation_bytes`). The body names the witness and its
organization, so the identity a court counts is signed by the witness that made it. A court checks a
cosignature against the witness keys it registered out of band (:class:`TrustRootRegistry`), at a
reference time it trusts, which keeps organizational separation re-checkable rather than
self-asserted. How a witness decides, and what it signs when it refuses, are not part of the
verifier.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone

from tallwright_core.canonical import canonicalize

from .checkpoint import Checkpoint, SignedCheckpoint, checkpoint_bytes
from .signature import Signature, verify


@dataclass(frozen=True)
class TrustedLog:
    """A log's IDENTITY: its origin, and the checkpoint key(s) accepted for it.

    Used by both sides of the system, for the same reason and from the same kind of out-of-band
    directory:

    * a COURT names the log it is examining, so that a checkpoint whose signature merely verifies
      under the key carried inside the artifact — which any producer can mint — is not mistaken for
      the log under investigation. Without it, a log stood up from scratch after the incident yields
      a verdict identical to the real exhibit's;
    * a WITNESS names the log it has agreed to witness, so that whoever holds that key is the only
      party who can advance that origin's head. Without it, anyone could claim an origin string
      already in use and poison the memory the real log's continuity is measured against.

    Several keys per origin is the ordinary case, not an edge one: a checkpoint-key rotation leaves
    earlier exhibits signed by the earlier key, and both must stay verifiable.

    ``operator_org`` is who RUNS this log, and it is required because separation is a statement
    about a pair — this witness is not that operator — and a pair cannot be checked from one half.
    Held here rather than on the policy because it is a fact about the LOG, not about the court's
    opinion: a policy naming several logs has one operator field and would judge every one of them
    against whichever operator happened to be typed, so a witness belonging to log B's operator
    would count as separated from log B. Bound to the origin, that is not expressible.
    """

    origin: str
    public_keys: tuple[bytes, ...]
    operator_org: str

    def __post_init__(self) -> None:
        if not isinstance(self.operator_org, str) or not self.operator_org.strip():
            raise ValueError(
                f"log '{self.origin}' must name the organization that operates it — separation is "
                "judged against it, and an unnamed operator cannot be excluded from a quorum"
            )


@dataclass(frozen=True)
class Cosignature:
    """A witness's signed attestation about one checkpoint.

    ``last_seen_size`` is the head this witness had ALREADY attested before signing this one, and it
    is INSIDE the signed body (see :func:`attestation_bytes`). ``0`` means a cold start — the witness
    had no prior view, so it checked nothing for consistency, and the court can see that.
    ``prev_link_hash`` is the hash of this witness's previous signed body for this log.

    Both are ``None`` together, and only together: that is the LEGACY form, where the signature
    covers the checkpoint body alone. Frozen exports keep verifying, and a court that wants the
    stronger form demands it through the policy rather than trusting the producer to supply it.

    ``attested_at`` is a THIRD form, and it is a deliberate exception to the rule this docstring
    used to state ("one discriminator, two forms, no third"). That rule was written against one
    hazard — a head stated without its predecessor, whose chain cannot be recomputed — and this
    field does not create it: a time may only appear ALONGSIDE the head form, never instead of it.

    Why it exists. The witness signed WHAT it saw and never WHEN, so the only time in an exhibit
    came from an RFC 3161 token minted on the producer's own machine: the party being examined
    stating the hour. For the tiers that do not buy an accredited timestamp, this is the whole
    answer to "when" — a separate organization's signed statement of the instant it saw that head.
    It is not an eIDAS-qualified timestamp and carries no presumption; it is evidence a court
    weighs, made by somebody with no interest in the dispute.

    It cannot be retrofitted, which is why it is additive rather than required: demanding a time
    in the current form would stop every cosignature already made from verifying, and destroying
    evidence by upgrading is the one thing this product may never do.

    Before this, the signature covered ``checkpoint_bytes`` alone, which had two consequences. A
    cold-start attestation was byte-indistinguishable from one backed by a real consistency check,
    so an operator who recreates witnesses obtained attestations carrying less than they appeared
    to. And ``witness_id``/``org`` were UNSIGNED labels used in a trust decision —
    separation is judged on ``org`` — bound only by the registry lookup happening to disagree. Both
    claims are now signed by the witness that made them.
    """

    witness_id: str
    org: str
    signature: Signature
    last_seen_size: int | None = None
    prev_link_hash: bytes | None = None
    #: When this witness saw that head, RFC 3339 UTC, INSIDE the signed body. ``None`` for every
    #: cosignature made before witnesses stated a time.
    attested_at: str | None = None

    def __post_init__(self) -> None:
        if (self.last_seen_size is None) != (self.prev_link_hash is None):
            raise ValueError(
                "a cosignature states both its last-seen head and its predecessor link, or neither "
                "(the legacy form) — a head with no recomputable predecessor is not a chain"
            )
        if self.attested_at is not None and self.last_seen_size is None:
            # A time on the legacy body would be a fourth shape: a witness stating WHEN it saw a
            # head, in a form that does not state WHICH head it had seen before. Unrepresentable
            # rather than merely discouraged.
            raise ValueError(
                "a cosignature that states when it was made must also state the head it follows "
                "— a time without a chain says when somebody signed something, not what"
            )


def _b64(data: bytes) -> str:
    return base64.standard_b64encode(data).decode("ascii")


def attestation_bytes(
    cp: Checkpoint,
    witness_id: str,
    org: str,
    last_seen_size: int,
    prev_link_hash: bytes,
    attested_at: str | None = None,
) -> bytes:
    """The canonical body a witness signs: WHO attested WHAT, after what, and following what.

    RFC 8785 JCS over a structured object rather than another line-structured format — the
    checkpoint body already taught this project what an ambiguous line-structured signed payload
    costs (``AmbiguousCheckpointError``), and canonical JSON is unambiguous whatever the origin or
    org strings contain.
    """
    return canonicalize(
        {
            "blackbox_witness_attestation": 1,
            "origin": cp.origin,
            "tree_size": cp.tree_size,
            "root": _b64(cp.root_hash),
            "witness_id": witness_id,
            "org": org,
            "last_seen_size": last_seen_size,
            "prev_link_hash": _b64(prev_link_hash),
            # ADDED ONLY WHEN PRESENT, so a body without a time is byte-identical to the one this
            # function produced before the field existed. Every cosignature ever made keeps
            # verifying — the format-continuity guarantee, which an evidence product may not break
            # by upgrading itself.
            **({} if attested_at is None else {"attested_at": attested_at}),
        }
    )


def verify_cosignature(sc: SignedCheckpoint, cosig: Cosignature) -> bool:
    """Verify the attestation against the body the witness actually signed.

    ``last_seen_size is None`` is the LEGACY body (the checkpoint alone, with the identity unsigned),
    kept so frozen exports still verify — the format-continuity guarantee: no exhibit ever made
    stops verifying. It is
    strictly weaker and a court can refuse it through its policy.

    ``attested_at`` is passed through exactly as carried. It is INSIDE the signed body, so a
    carried time that does not match what was signed fails here rather than being believed: the
    field cannot be edited after the fact by whoever holds the exhibit.
    """
    if cosig.last_seen_size is None or cosig.prev_link_hash is None:
        return verify(checkpoint_bytes(sc.checkpoint), cosig.signature)
    body = attestation_bytes(
        sc.checkpoint,
        cosig.witness_id,
        cosig.org,
        cosig.last_seen_size,
        cosig.prev_link_hash,
        cosig.attested_at,
    )
    return verify(body, cosig.signature)


def to_utc(t: str) -> datetime:
    """Parse an ISO-8601 time; a naive (offset-less) value is treated as UTC.

    Public because the verifier holds the court's reference time against the moment an anchor
    attests, and both sides of that comparison must be read the same way. A second parser in
    the verifier would be a second answer to "is this naive stamp UTC", which is how one
    instant written two ways becomes a forgery (see :func:`_same_instant`).
    """
    dt = datetime.fromisoformat(t)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


@dataclass(frozen=True)
class TrustRoot:
    """A registered witness verifying key with a validity interval (for long-term validation).

    Times are ISO 8601; ``not_after`` empty means open-ended. A key rotation is a new
    TrustRoot; a revocation shortens ``not_after`` — so a signature made after revocation
    (or before registration) fails even though the raw signature is cryptographically valid.
    """

    witness_id: str
    org: str
    public_key: bytes
    not_before: str
    not_after: str = ""

    def valid_at(self, at: str) -> bool:
        try:
            moment = to_utc(at)
            start = to_utc(self.not_before)
            end = to_utc(self.not_after) if self.not_after else None
        except ValueError:
            return False  # malformed time -> fail closed (never accept)
        if moment < start:
            return False  # before not_before (inclusive lower bound)
        return end is None or moment < end  # not_after is exclusive


@dataclass(frozen=True)
class TrustRootRegistry:
    """The out-of-band set of trusted witness keys the verifier checks cosignatures against.

    Cosignatures are bound to a REGISTERED key (not the key embedded in the signature),
    so organizational separation is re-checkable offline and cannot be self-asserted.
    """

    roots: tuple[TrustRoot, ...]

    def lookup_all(self, witness_id: str, org: str, at: str) -> list[TrustRoot]:
        """EVERY root valid at ``at`` for this identity.

        A key rotation is a new TrustRoot (see the class docstring and the key-compromise playbook),
        so a registry legitimately holds OVERLAPPING roots for one identity. Returning only the first
        made a genuine exhibit verify or fail depending on the registry TUPLE ORDER — registry
        ordering is not a security-relevant input and must never decide a verdict (found in review).
        """
        return [
            root
            for root in self.roots
            if root.witness_id == witness_id and root.org == org and root.valid_at(at)
        ]

    def keys_of(self, witness_id: str, org: str) -> frozenset[bytes]:
        """Every key this directory lists for this identity, whatever interval it was listed for.

        The question no date can change: whether a cosignature was made with a key this witness held
        at all. Which of them was valid at a given moment is :meth:`lookup_all`, and a verdict about
        an anchor needs both answers.
        """
        return frozenset(
            root.public_key
            for root in self.roots
            if root.witness_id == witness_id and root.org == org
        )


def verify_cosignature_against_registry(
    sc: SignedCheckpoint, cosig: Cosignature, registry: TrustRootRegistry, at: str
) -> bool:
    """Verify the cosignature AND bind it to a registered key valid at time ``at`` (LTV)."""
    roots = registry.lookup_all(cosig.witness_id, cosig.org, at)
    if not any(cosig.signature.public_key == root.public_key for root in roots):
        return False  # not bound to ANY key this identity holds at the trusted reference time
    return verify_cosignature(sc, cosig)
