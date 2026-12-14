# SPDX-License-Identifier: Apache-2.0
"""Timestamp tokens, and how they are checked against an authority the verifier names.

Two kinds, both checked offline:

- a simplified token (``local-ed25519-ts``): an Ed25519 signature over a named, canonical body. It
  is NOT an RFC 3161 CMS token and carries no eIDAS presumption;
- a genuine RFC 3161 CMS ``TimeStampToken`` (``rfc3161-cms``), checked against the TSA certificate
  supplied out of band (:mod:`.rfc3161_cms`). Whether it is eIDAS-qualified depends on that
  certificate being an accredited QTSP's, which nothing here can assert.

Issuing tokens, and asking an authority for one, is not part of the verifier.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime

from tallwright_core.canonical import canonicalize

from .rfc3161_cms import TimestampVerificationError, verify_tst
from .signature import Signature, verify


ALGO_RFC3161_CMS = "rfc3161-cms"  # a genuine RFC 3161 CMS token
ALGO_LOCAL_TS = "local-ed25519-ts"  # simplified dev/test token


@dataclass(frozen=True)
class TimestampToken:
    algorithm: str
    tsa_id: str
    gen_time: str  # ISO 8601 UTC
    digest: bytes  # the digest that was timestamped
    # LocalTSA carries an Ed25519 Signature; a real RFC 3161 token carries the raw CMS DER.
    signature: Signature | None = None
    cms_token: bytes = b""

    def __post_init__(self) -> None:
        """A token carries the proof material of the kind it declares, and not the other.

        The KIND of a token was decided in two places: :func:`verify_timestamp` reads
        ``algorithm``, while :func:`timestamped_by_a_trusted_authority` and the verifier's
        report read ``signature is None``. On every honest token those agree, so nothing
        noticed. Writing one junk ``signature`` onto a genuine QTSP token — a field no
        signature covers — split them: the CMS was still verified against the court's
        certificate and still bound the root, and the authority question then looked for that
        junk key in ``trusted_tsa_keys``, did not find it, and the exhibit read INVALID. One
        unauthenticated field destroyed a token the court had accepted.

        Refused here rather than by picking a winner downstream, so the two readings cannot
        disagree at all. The verifier's decoder raises ``MalformedBundleError`` from this,
        which exits 2 — unreadable, not invalid — and that is the honest verdict: a
        container that contradicts itself is not a statement about the evidence.

        Only CONTRADICTIONS are refused, never absences. A CMS token with no DER, or a
        simplified token with no signature, proves nothing — and ``verify_timestamp``
        already says so, statedly, which is a STRONGER verdict than 'unreadable'. Refusing
        those here would downgrade a failed proof to an unopened one.
        """
        if self.algorithm == ALGO_RFC3161_CMS and self.signature is not None:
            raise ValueError(
                "an RFC 3161 CMS token is signed inside its DER and carries no separate "
                "signature; this one carries both, so its kind cannot be decided"
            )
        if self.algorithm == ALGO_LOCAL_TS and self.cms_token:
            raise ValueError(
                "a simplified timestamp token carries no CMS DER; this one carries both, "
                "so its kind cannot be decided"
            )


def _same_instant(carried: str, verified: str) -> bool:
    """Do two RFC 3339 strings name the same moment?

    They were compared as TEXT, so `...T08:00:00+00:00` and `...T10:00:00+02:00` — one instant,
    written twice — read as a forgery, and `...Z` did too. An accredited provider formats its
    genTime the way its own library does, which is the one thing about a purchased timestamp we do
    not control; the check that exists to bind the carried field would have refused correct tokens.
    The mutation lane found the seam: replacing `astimezone(timezone.utc)` with `astimezone(None)`
    survives on a UTC runner and fails on any host with an offset, because the comparison was about
    spelling.

    An unparseable value is not the same instant as anything, which is the fail-closed answer.

    No `Z` -> `+00:00` fix-up: `fromisoformat` has read the military zone itself since 3.11, and
    this package requires 3.11. The mutation lane found the dead code by surviving five different
    corruptions of that replacement — none of them could change an answer, because the answer never
    depended on it.
    """
    try:
        return datetime.fromisoformat(carried) == datetime.fromisoformat(verified)
    except ValueError:
        return False


def _token_bytes(tsa_id: str, gen_time: str, digest: bytes) -> bytes:
    """The canonical body a timestamp authority signs — NAMED as one, and unambiguous.

    This was three lines: ``tsa_id``, ``gen_time``, base64 digest. ``checkpoint_bytes`` is also
    three lines: ``origin``, ``tree_size``, base64 root. Same shape, no name — so a log's own
    checkpoint signature IS a valid signature over a timestamp token reading
    ``tsa_id=origin, gen_time=str(tree_size), digest=root``, and the verifier accepted it as trusted
    time. Reproduced against the frozen golden bundle under the court's own policy, which reported
    ``timestamp binds the signed root``.

    RFC 8785 JCS over a structured object, exactly as ``attestation_bytes`` already does and for the
    reason recorded there: this project had already learned what an ambiguous line-structured signed
    payload costs. The lesson was applied to what the WITNESS signs and not to this. A signed body
    that does not say what it is can always be read as something else.
    """
    return canonicalize(
        {
            "blackbox_timestamp_token": 1,
            "tsa_id": tsa_id,
            "gen_time": gen_time,
            "digest": base64.standard_b64encode(digest).decode("ascii"),
        }
    )


def timestamped_by_a_trusted_authority(
    token: TimestampToken,
    trusted_tsa_keys: frozenset[bytes] | set[bytes] | tuple[bytes, ...],
    tsa_anchor: bytes | None,
) -> bool:
    """Is this token rooted in an authority the VERIFIER named out of band?

    Separate from :func:`verify_timestamp`, which asks only whether the token binds the digest.
    Both questions have to be asked, and the bundle verifier — the one a court runs — asked only
    the first, so a token signed by a key nobody ever registered passed as trusted time. The
    archive's long-term record (RFC 4998) has always asked both; it held this rule as a private
    helper of its own, which is why nothing noticed that the court-facing path lacked it.

    The two token kinds have different trust roots:

    * CMS token — the trust root is a CERTIFICATE. :func:`verify_timestamp` binds the token to the
      verifier-supplied ``tsa_anchor`` and returns False when none is supplied, so that IS the trust
      decision. Requiring an anchor here keeps it fail-closed rather than trusting the blob.
    * Simplified token — there is no certificate; the trust root is the raw public key, which must
      appear in the verifier's out-of-band ``trusted_tsa_keys``. Empty means the verifier named
      nobody, and naming nobody trusts nobody.
    * Any other tag — a kind this build cannot verify has no trust root here to be rooted
      in. It used to reach one anyway: the kind was read as ``signature is None``, so a token
      with an unrecognised algorithm and no signature answered ``tsa_anchor is not None`` —
      "stamped by an authority the court named" about a token nothing here can check.
    """
    if token.algorithm == ALGO_RFC3161_CMS:  # rooted in the certificate, not in a key set
        return tsa_anchor is not None
    if token.algorithm == ALGO_LOCAL_TS:
        return token.signature is not None and token.signature.public_key in trusted_tsa_keys
    return False


def verify_timestamp(token: TimestampToken, digest: bytes, tsa_anchor: bytes | None = None) -> bool:
    """Verify a timestamp token covers ``digest``.

    A LocalTSA token verifies with its embedded Ed25519 signature. A real RFC 3161 CMS token is
    verified against ``tsa_anchor`` (the trusted TSA certificate, DER) supplied out of band —
    without it the self-asserted CMS token cannot be trusted and verification fails closed.
    """
    if token.algorithm == ALGO_LOCAL_TS:
        if token.digest != digest or token.signature is None:
            return False
        return verify(_token_bytes(token.tsa_id, token.gen_time, token.digest), token.signature)
    if token.algorithm == ALGO_RFC3161_CMS:
        if tsa_anchor is None or not token.cms_token:
            return False
        try:
            verified_gen_time = verify_tst(token.cms_token, digest, tsa_anchor)
        except TimestampVerificationError:
            return False
        # Bind the carried (unsigned) gen_time to the CMS-authenticated genTime. Otherwise a
        # tampered bundle field could drive the LTV reference time (trusted_at) and revive a
        # revoked/rotated witness key — the moat's separation guarantee (see verify.py). Also bind
        # the carried digest to the digest actually checked against the CMS messageImprint, so no
        # carried field of the token is left unverified (defense in depth; a legit token sets both).
        return _same_instant(token.gen_time, verified_gen_time) and token.digest == digest
    return False
