# SPDX-License-Identifier: Apache-2.0
"""tallwright_verifier — the offline evidence verifier.

Verifies a sealed :class:`EvidenceBundle` with no access to any live service, which
is what lets a court-appointed expert check a record years later. Also re-exports
``verify_chain`` for checking hash-chain continuity across an ordered set of records.

Each name below is resolved the first time it is used rather than when the package is imported.
The modules holding the format's primitives are imported on their own by the code that makes
evidence, and importing one of them (the signature check, say) runs this file first: had it
imported the whole verifier, that would have loaded the timestamp check and with it
``cryptography.x509``, which needs ML-DSA, into code that only signs.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from tallwright_core.schema import verify_chain

    from .attestation import TrustRoot, TrustRootRegistry
    from .bundle import BundleAnchor, EvidenceBundle
    from .policy import VerifierPolicy, registry_from_list, registry_to_list
    from .verify import CheckResult, VerificationReport, is_valid, verify_bundle

#: Every name of this package's API, by the module that defines it.
_EXPORTS = {
    "EvidenceBundle": ".bundle",
    "BundleAnchor": ".bundle",
    "verify_bundle": ".verify",
    "VerifierPolicy": ".policy",
    "registry_to_list": ".policy",
    "registry_from_list": ".policy",
    "is_valid": ".verify",
    "CheckResult": ".verify",
    "VerificationReport": ".verify",
    "verify_chain": "tallwright_core.schema",
    "TrustRoot": ".attestation",
    "TrustRootRegistry": ".attestation",
}

__all__ = [
    "EvidenceBundle",
    "BundleAnchor",
    "verify_bundle",
    "VerifierPolicy",
    "registry_to_list",
    "registry_from_list",
    "is_valid",
    "CheckResult",
    "VerificationReport",
    "verify_chain",
    "TrustRoot",
    "TrustRootRegistry",
]


def __getattr__(name: str) -> Any:
    try:
        module = _EXPORTS[name]
    except KeyError:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None
    value = getattr(importlib.import_module(module, __name__), name)
    globals()[name] = value
    return value
