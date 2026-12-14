# SPDX-License-Identifier: Apache-2.0
"""Signatures in the format, and how they are checked (algorithm-tagged for agility).

Every signature carries its ``algorithm``. V1 uses Ed25519 (RFC 8032); post-quantum ML-DSA-44 (FIPS
204, the C2SP checkpoint migration target) travels in the same :class:`Signature`, so stored proofs
keep their format across that migration. Verification fails closed on an unknown algorithm, and an
installation that cannot check ML-DSA raises :class:`UnsupportedAlgorithm` rather than answering.

This module holds the signature format and its check, and nothing that holds a private key: making
signatures, and keeping the keys that make them, is not part of the verifier.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from types import ModuleType

from cryptography.exceptions import InvalidSignature
from cryptography.exceptions import UnsupportedAlgorithm as _BackendCannot
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


ALGO_ED25519 = "ed25519"
# Post-quantum signature (FIPS 204), the C2SP checkpoint migration target. Carried through
# the same algorithm-tagged Signature so a court verifier dispatches on the tag.
ALGO_ML_DSA_44 = "ml-dsa-44"


class UnsupportedAlgorithm(RuntimeError):
    """A signature of a kind the format defines, which this installation cannot check.

    Not a verdict about the signature, and never to be reported as one: `False` from :func:`verify`
    says the signature did not hold, and nothing here has looked at it.
    """


def _ml_dsa() -> ModuleType:
    """The ML-DSA module, loaded when a signature needs it rather than when this file is imported.

    It was imported at the top, so an installation whose `cryptography` cannot provide it could not
    import this module at all -- and with it went every verifier checking an Ed25519 exhibit, which
    needs nothing from ML-DSA.
    """
    try:
        return importlib.import_module("cryptography.hazmat.primitives.asymmetric.mldsa")
    except ImportError as missing:
        raise UnsupportedAlgorithm(
            f"{ALGO_ML_DSA_44} needs a cryptography release that provides ML-DSA, and this "
            f"installation cannot load it ({missing}). Nothing was decided about the signature."
        ) from missing


@dataclass(frozen=True)
class Signature:
    """A detached signature plus the public key needed to verify it."""

    algorithm: str
    public_key: bytes  # raw verifying key — 32 B for Ed25519, 1312 B for ML-DSA-44 (see `algorithm`)
    signature: bytes


def verify(message: bytes, signature: Signature) -> bool:
    """Verify a :class:`Signature` over ``message``; unknown algorithms fail closed."""
    if signature.algorithm == ALGO_ED25519:
        try:
            Ed25519PublicKey.from_public_bytes(signature.public_key).verify(signature.signature, message)
        except (InvalidSignature, ValueError):
            return False
        return True
    if signature.algorithm == ALGO_ML_DSA_44:
        # Outside the `try`: an installation that cannot check this says so, and does not answer False.
        ml_dsa = _ml_dsa()
        try:
            ml_dsa.MLDSA44PublicKey.from_public_bytes(signature.public_key).verify(
                signature.signature, message
            )
        except (InvalidSignature, ValueError):
            return False
        except _BackendCannot as refused:
            # The module imported and its backend has no ML-DSA: cryptography 47.0.0, measured, or any
            # build against a system OpenSSL without it. Escaping, that was a traceback and exit 1,
            # which says the evidence failed; nothing here has looked at it.
            raise UnsupportedAlgorithm(
                f"{ALGO_ML_DSA_44} needs a cryptography whose backend provides ML-DSA, and this "
                f"installation's does not ({refused}). Nothing was decided about the signature."
            ) from refused
        return True
    return False
