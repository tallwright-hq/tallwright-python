# tallwright-verifier

The OFFLINE verifier — validates a sealed evidence bundle with **no
access to any live operator service**. That is what lets a court-appointed expert
check a record years later, and what survives cross-examination.

- **`bundle.py`** — `EvidenceBundle`: the portable artifact (record + leaf index +
  inclusion proof + signed checkpoint). (De)serializes to canonical JSON (bytes as
  base64) so it survives in cold storage independent of this codebase.
- **`verify.py`** — `verify_bundle(bundle, policy)` returns a structured `VerificationReport`.
  It takes a `VerifierPolicy` (there is no other way to verify) and produces eight checks, or
  nine when a disclosure is supplied:
  1. the signed checkpoint's signature verifies,
  2. the record is the leaf at `leaf_index` under the signed Merkle root, and
  3. the external anchor: the bundle carries a `BundleAnchor` (RFC 3161 timestamp +
     witness cosignatures), and the timestamp is verified to bind the signed root while
     every cosignature is verified against the court's registry at a trusted reference
     time, de-duplicated by both `(witness_id, org)` and registered key, then counted
     against the quorum and separation floors.
  Every trust input comes from the caller's out-of-band `VerifierPolicy`, never from a
  self-asserted field in the bundle. `require_anchor` defaults to True and fails closed
  when the anchor is absent.
- **The format's primitives** — `signature.py` (Ed25519 and ML-DSA-44 signatures and their
  check), `checkpoint.py` (the signed checkpoint and its body), `attestation.py` (a witness's
  cosignature, its body, and the trust roots a court registers), and `rfc3161.py` with
  `rfc3161_cms.py` (timestamp tokens, genuine RFC 3161 CMS tokens among them, and their check).
  They check; nothing in this package signs, issues a token or holds a key.

It needs `tallwright-core` and nothing else of ours.

Status: **implemented + tested** (ruff + mypy clean; 100% branch coverage enforced in CI).

## License

Copyright 2026 David Jöbstl. Licensed under the Apache License, Version 2.0: the package carries the license
text and the NOTICE. The exhibit
format's specification and its test vectors are under the same license; the rest of Tallwright is
proprietary.
