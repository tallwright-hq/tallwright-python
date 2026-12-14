# SPDX-License-Identifier: Apache-2.0
"""The portable, offline-verifiable evidence bundle.

A bundle is everything a court-appointed expert needs to verify one record with no
access to any live operator service: the record, its position in the batch, the
inclusion proof, the signed checkpoint, and — the moat — the external-anchor evidence
(the timestamp token + witness cosignatures + quorum metadata). It (de)serializes to
canonical JSON (bytes as base64) so it survives in cold storage independent of this
codebase. The bundle carries a ``bundle_schema_version`` so a later shape change is a
versioned migration; a v0 bundle (no anchor) still deserializes and verifies.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from tallwright_core.document import load_document
from tallwright_core.schema import Record

from .attestation import Cosignature
from .checkpoint import Checkpoint, SignedCheckpoint
from .rfc3161 import TimestampToken
from .signature import Signature

BUNDLE_SCHEMA_VERSION = "1"

#: Every shape this build can read. ``"0"`` is not a version anyone wrote — it is how
#: an exhibit sealed before the field existed reads back, and a format that refused its own
#: history would be the worse rule.
#:
#: The published format tells other implementations to "refuse a `bundle_schema_version` it
#: does not recognise rather than guess" (docs/exhibit-format.md §8). This one guessed: a
#: bundle marked `99-from-the-future` was read field by field and given a full eight-check
#: verdict. A verdict about a shape we do not know is a verdict about fields that may not
#: mean what we read them to mean, printed for a court, from the implementation the
#: specification holds everyone else to.
READABLE_BUNDLE_SCHEMA_VERSIONS = frozenset({"0", BUNDLE_SCHEMA_VERSION})


@dataclass(frozen=True)
class Disclosure:
    """What the OPERATOR hands a court to say which plaintext an address stands for.

    No bundle carries a payload. It carries the address the payload was committed to, and that is
    deliberate: the exhibit can be filed, copied and archived without carrying the conversation
    itself. But it means the sealed evidence alone never says WHAT was recorded, only that whatever
    it was has not changed since. The missing half is this: the plaintext, and the salt it was
    committed under, disclosed by whoever holds them.

    It is a separate document from a separate party on purpose. A disclosure that opens the address
    is the operator's own statement, checkable by anyone; one that does not open it is a disclosure
    the sealed record contradicts, which is exactly the thing a court needs to be able to find out.
    """

    salt: bytes
    plaintext: bytes

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> Disclosure:
        with _reading("disclosure"):
            return cls(salt=_b64d(str(data["salt"])), plaintext=_b64d(str(data["payload_b64"])))

    @classmethod
    def from_json(cls, text: str) -> Disclosure:
        try:
            data = load_document(text)
        except ValueError as exc:
            raise MalformedBundleError(f"disclosure is not readable as JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise MalformedBundleError(
                f"disclosure top level is {type(data).__name__}, expected a JSON object"
            )
        return cls.from_dict(data)


class MalformedBundleError(ValueError):
    """A serialized bundle cannot be READ as one.

    Distinct from a verification failure: a malformed bundle never reaches a verdict, so it must
    not be reported as "INVALID" — the caller cannot tell "this evidence was tampered with" from
    "this file is not a bundle" unless the two are different outcomes.

    Deserialization used to leak whatever the first bad field happened to raise — ``KeyError`` for a
    missing key, ``AssertionError`` for a wrong type, ``TypeError`` for the same wrong type under
    ``python -O`` (assertions are stripped, so the type guards silently disappeared), plus
    ``binascii.Error`` and pydantic's ``ValidationError``. This is the parse surface an opposing
    party controls: a court expert handed a corrupted export got an uncaught traceback.
    Subclasses ``ValueError`` so existing ``except ValueError`` callers keep working.
    """


@contextmanager
def _reading(what: str) -> Iterator[None]:
    """Normalize any structural failure while reading ``what`` into one typed error."""
    try:
        yield
    except MalformedBundleError:
        raise  # already precise; do not re-wrap and lose the field name
    # ArithmeticError is here because it was not: JSON's `1e4001` parses to float infinity, and
    # `int(inf)` raises OverflowError, which is an ArithmeticError and not a ValueError — so it
    # escaped this normalizer and every caller's handler. Found by fuzzing this parser.
    except (
        KeyError,
        TypeError,
        ValueError,
        AttributeError,
        ArithmeticError,
        RecursionError,
    ) as exc:
        raise MalformedBundleError(f"{what}: {type(exc).__name__}: {exc}") from exc


#: The largest integer RFC 8785 canonicalisation represents exactly. It is I-JSON's bound, and
#: it is the reader's business because a number that PARSES but cannot be re-serialised is
#: not a number this format can carry.
#:
#: Measured: `tree_size = 2**53` in a checkpoint parsed here, survived every check in this
#: module, and then died inside canonicalisation as an uncaught `CanonicalizationError` with
#: exit 1 — which reads as "this evidence was tampered with". That is exactly the
#: confusion exit 2 was split out to remove, arriving one layer deeper.
_I_JSON_MAX = 2**53 - 1


def _count(value: object, field: str) -> int:
    """A whole, non-negative number this format can carry back out again."""
    number: int = int(value)  # type: ignore[call-overload]  # inside `_reading`
    if not 0 <= number <= _I_JSON_MAX:
        raise MalformedBundleError(
            f"{field} is {number}, outside 0..{_I_JSON_MAX}. A bundle carries numbers that "
            "survive canonicalisation; one that does not cannot be re-serialised to check "
            "its own signature."
        )
    return number


def _obj(value: object, field: str) -> dict[str, object]:
    """A JSON object, checked at runtime (an ``assert`` here is removed by ``python -O``)."""
    if not isinstance(value, dict):
        raise MalformedBundleError(f"{field} must be a JSON object, got {type(value).__name__}")
    return value


def _arr(value: object, field: str) -> list[object]:
    if not isinstance(value, list):
        raise MalformedBundleError(f"{field} must be a JSON array, got {type(value).__name__}")
    return value


def _b64e(data: bytes) -> str:
    return base64.standard_b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    """Strict base64: a character outside the alphabet is an error, not something to skip.

    ``standard_b64decode`` takes no ``validate`` argument and delegates to the default
    ``validate=False``, which DISCARDS non-alphabet characters — so a ``root_hash`` of ``"%%%%"``
    decoded silently to ``b""`` and the bundle parsed. Verification then failed, which looks like
    the right answer for the wrong reason: it reports "this evidence does not verify" about a file
    that was never a bundle. Framing errors belong to the parser.
    """
    return base64.b64decode(text, validate=True)


def _sig_to_dict(sig: Signature) -> dict[str, str]:
    return {
        "algorithm": sig.algorithm,
        "public_key": _b64e(sig.public_key),
        "signature": _b64e(sig.signature),
    }


def _sig_from_dict(d: dict[str, object]) -> Signature:
    return Signature(str(d["algorithm"]), _b64d(str(d["public_key"])), _b64d(str(d["signature"])))


def _cosignature(c: dict[str, object]) -> Cosignature:
    seen = c.get("last_seen_size")
    link = c.get("prev_link_hash")
    # Both keys or neither: Cosignature rejects the half-stated form at construction, so a bundle
    # carrying a head with no recomputable predecessor is a MalformedBundleError, not a cosignature
    # whose chain silently cannot be checked.
    return Cosignature(
        str(c["witness_id"]),
        str(c["org"]),
        _sig_from_dict(_obj(c["signature"], "cosignature.signature")),
        None if seen is None else _count(seen, "cosignature.last_seen_size"),
        None if link is None else _b64d(str(link)),
        None if (when := c.get("attested_at")) is None else str(when),
    )


@dataclass(frozen=True)
class BundleAnchor:
    """External-anchor evidence carried in the bundle (verified offline in verify.py)."""

    timestamp_token: TimestampToken
    cosignatures: tuple[Cosignature, ...]
    operator_org: str
    threshold: int

    def to_dict(self) -> dict[str, object]:
        tok = self.timestamp_token
        token_dict: dict[str, object] = {
            "algorithm": tok.algorithm,
            "tsa_id": tok.tsa_id,
            "gen_time": tok.gen_time,
            "digest": _b64e(tok.digest),
        }
        if tok.signature is not None:  # LocalTSA (Ed25519) token
            token_dict["signature"] = _sig_to_dict(tok.signature)
        if tok.cms_token:  # a real RFC 3161 CMS token carries its DER
            token_dict["cms_token"] = _b64e(tok.cms_token)
        return {
            "timestamp_token": token_dict,
            "cosignatures": [
                # The continuity pair is OMITTED when absent, so a legacy export serializes
                # byte-identically and the frozen goldens keep round-tripping.
                {
                    "witness_id": c.witness_id,
                    "org": c.org,
                    "signature": _sig_to_dict(c.signature),
                    **({} if c.last_seen_size is None else {"last_seen_size": c.last_seen_size}),
                    **(
                        {}
                        if c.prev_link_hash is None
                        else {"prev_link_hash": _b64e(c.prev_link_hash)}
                    ),
                    # Omitted when absent, for the same reason as the pair above: a cosignature
                    # made before witnesses stated a time must serialize byte-identically, or the
                    # frozen goldens stop round-tripping.
                    **({} if c.attested_at is None else {"attested_at": c.attested_at}),
                }
                for c in self.cosignatures
            ],
            "operator_org": self.operator_org,
            "threshold": self.threshold,
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> BundleAnchor:
        with _reading("anchor"):
            tok = _obj(data["timestamp_token"], "anchor.timestamp_token")
            cosigs = _arr(data["cosignatures"], "anchor.cosignatures")
            sig = tok.get("signature")
            cms = tok.get("cms_token")
            return cls(
                timestamp_token=TimestampToken(
                    algorithm=str(tok["algorithm"]),
                    tsa_id=str(tok["tsa_id"]),
                    gen_time=str(tok["gen_time"]),
                    digest=_b64d(str(tok["digest"])),
                    signature=_sig_from_dict(sig) if isinstance(sig, dict) else None,
                    cms_token=_b64d(str(cms)) if cms is not None else b"",
                ),
                cosignatures=tuple(_cosignature(_obj(c, "anchor.cosignatures[]")) for c in cosigs),
                operator_org=str(data["operator_org"]),
                threshold=_count(data["threshold"], "anchor.threshold"),
            )


def unwrap(data: dict[str, Any]) -> dict[str, Any]:
    """Accept a bare EvidenceBundle OR a court export, which nests one under ``bundle``.

    The spine's verifier could not read the file the product actually emits: a court export
    has the top-level keys ``bundle`` and ``producer_asserted_trust``, so handing one to the
    CLI raised ``KeyError: 'checkpoint'``. That made the product's central promise —
    anyone can re-run the verifier against the exhibit — false in the most literal
    way, for the exact artifact a court receives. Unwrapping here needs no closed code; the
    producer-asserted context is ignored exactly as the trust model requires (found in review).

    It lives beside :meth:`EvidenceBundle.from_dict` because the HTML page and the verdict
    must open the same file the same way. It used to be private to the CLI, so `render` did
    its own unwrapping and its own field reads, and could draw a green page over a file
    `from_dict` refuses.
    """
    inner = data.get("bundle")
    return inner if isinstance(inner, dict) else data


@dataclass(frozen=True)
class EvidenceBundle:
    """A self-contained, offline-verifiable proof that one record was sealed and anchored."""

    record: Record
    leaf_index: int
    inclusion_proof: list[bytes]
    signed_checkpoint: SignedCheckpoint
    anchor: BundleAnchor | None = None
    bundle_schema_version: str = BUNDLE_SCHEMA_VERSION

    def to_dict(self) -> dict[str, object]:
        sc = self.signed_checkpoint
        out: dict[str, object] = {
            "bundle_schema_version": self.bundle_schema_version,
            "record": self.record.model_dump(mode="json"),
            "leaf_index": self.leaf_index,
            "inclusion_proof": [_b64e(p) for p in self.inclusion_proof],
            "checkpoint": {
                "origin": sc.checkpoint.origin,
                "tree_size": sc.checkpoint.tree_size,
                "root_hash": _b64e(sc.checkpoint.root_hash),
            },
            "signature": _sig_to_dict(sc.signature),
        }
        if self.anchor is not None:
            out["anchor"] = self.anchor.to_dict()
        return out

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> EvidenceBundle:
        with _reading("bundle"):
            cp = _obj(data["checkpoint"], "bundle.checkpoint")
            signed = SignedCheckpoint(
                checkpoint=Checkpoint(
                    origin=str(cp["origin"]),
                    tree_size=_count(cp["tree_size"], "checkpoint.tree_size"),
                    root_hash=_b64d(str(cp["root_hash"])),
                ),
                signature=_sig_from_dict(_obj(data["signature"], "bundle.signature")),
            )
            version = str(data.get("bundle_schema_version", "0"))
            if version not in READABLE_BUNDLE_SCHEMA_VERSIONS:
                # Refused, not guessed. MalformedBundleError is exit 2 — "this file
                # could not be read as a bundle" — which is the honest answer: a shape
                # this build does not know is not an exhibit it may pass judgement on.
                raise MalformedBundleError(
                    f"bundle_schema_version {version!r} is not one this build reads "
                    f"({', '.join(sorted(READABLE_BUNDLE_SCHEMA_VERSIONS))}). "
                    "Refused rather than read field by field: a later shape may reuse "
                    "a name for something else, and a verdict computed from that would "
                    "be about fields nobody agreed on. Use a verifier that names this "
                    "version."
                )
            proof = _arr(data["inclusion_proof"], "bundle.inclusion_proof")
            anchor_data = data.get("anchor")
            anchor = BundleAnchor.from_dict(anchor_data) if isinstance(anchor_data, dict) else None
            return cls(
                record=Record.model_validate(data["record"]),
                leaf_index=_count(data["leaf_index"], "leaf_index"),
                inclusion_proof=[_b64d(str(p)) for p in proof],
                signed_checkpoint=signed,
                anchor=anchor,
                bundle_schema_version=version,
            )

    @classmethod
    def from_json(cls, text: str) -> EvidenceBundle:
        with _reading("bundle JSON"):  # json.loads' own JSONDecodeError is a ValueError
            data = load_document(text)
        return cls.from_dict(_obj(data, "bundle"))
