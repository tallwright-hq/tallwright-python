# SPDX-License-Identifier: Apache-2.0
"""Checking a genuine RFC 3161 CMS ``TimeStampToken``, fully offline.

A ``TSTInfo`` in a CMS ``SignedData``, signed by a TSA whose certificate carries the
id-kp-timeStamping EKU. :func:`verify_tst` checks the signature over the signed attributes, binds
the content to them and the imprint to the digest, requires the signing certificate to BE the trust
anchor supplied out of band, and requires genTime inside that certificate's validity window.
RSA-2048 + PKCS#1 v1.5 + SHA-256, the most reliably CMS-verifiable path with ``cryptography``.
Issuing a token is not part of the verifier.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from asn1crypto import cms, tsp
from asn1crypto import x509 as asn1_x509
from cryptography import x509 as cx509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID


OID_CT_TST_INFO = "1.2.840.113549.1.9.16.1.4"  # id-ct-TSTInfo


class TimestampVerificationError(Exception):
    """An RFC 3161 CMS timestamp token failed verification."""


def _signer_cert(signed_data: cms.SignedData, signer_info: cms.SignerInfo) -> asn1_x509.Certificate:
    # The raises below are defense-in-depth: a well-formed token from a real TSA (or our issuer)
    # always carries an issuer+serial SignerIdentifier and the matching signing certificate.
    sid = signer_info["sid"]
    if sid.name != "issuer_and_serial_number":  # pragma: no cover - defensive
        raise TimestampVerificationError("unsupported SignerIdentifier form")
    want = (sid.chosen["issuer"], sid.chosen["serial_number"].native)
    matches = [
        choice.chosen
        for choice in signed_data["certificates"]
        if choice.name == "certificate"
        and (choice.chosen.issuer, choice.chosen.serial_number) == want
    ]
    if not matches:
        raise TimestampVerificationError("signer certificate not found in token")
    if len(matches) != 1:
        # AMBIGUOUS, so refused rather than resolved by position. A CertificateSet is a SET: an
        # attacker may add a certificate carrying the SAME issuer+serial as the real signer but
        # their own public key, and then whichever one `matches[0]` happens to pick decides which
        # key verifies the token. Selecting by index makes the outcome depend on DER ordering the
        # producer controls. Found because `matches[0]` -> `matches[-1]` survived mutation: with a
        # single match the two are identical, which is exactly the assumption an attacker breaks.
        raise TimestampVerificationError(
            f"SignerIdentifier is ambiguous: {len(matches)} certificates share that issuer+serial"
        )
    return matches[0]


def verify_tst(token_der: bytes, digest: bytes, anchor_cert_der: bytes) -> str:
    """Verify an RFC 3161 CMS token binds ``digest`` and chains to ``anchor_cert_der``.

    Returns the genTime (ISO-8601 UTC) on success; raises TimestampVerificationError otherwise.
    """
    try:
        content_info = cms.ContentInfo.load(token_der)
        if content_info["content_type"].native != "signed_data":
            raise TimestampVerificationError("not a SignedData token")
        signed_data = content_info["content"]
        signer_info = signed_data["signer_infos"][0]
        tsa_cert = _signer_cert(signed_data, signer_info)

        # 1. SignerInfo signature over DER(signedAttrs re-encoded as universal SET OF).
        signed_attrs = signer_info["signed_attrs"]
        if not signed_attrs:  # pragma: no cover - defensive; a TST always carries signed attrs
            raise TimestampVerificationError("no signed attributes")
        signed_attrs_der = signed_attrs.untag().dump()  # implicit [0] -> SET OF (0x31)
        public_key = serialization.load_der_public_key(tsa_cert.public_key.dump())
        if not isinstance(public_key, rsa.RSAPublicKey):  # pragma: no cover - RSA-only issuer
            raise TimestampVerificationError("unsupported TSA public-key type")
        try:
            public_key.verify(
                signer_info["signature"].native, signed_attrs_der, padding.PKCS1v15(), hashes.SHA256()
            )
        except InvalidSignature as exc:
            raise TimestampVerificationError("signerInfo signature invalid") from exc

        # 2. eContent <-> messageDigest / contentType signed-attr consistency. These are
        # defense-in-depth: the enforced step-1 signature already binds the signed attrs, so a
        # genuine token cannot reach them; they guard a maliciously-issued/hand-crafted token.
        econtent = signed_data["encap_content_info"]["content"].contents
        attrs = {attr["type"].native: attr["values"] for attr in signed_attrs}
        if attrs.get("message_digest") is None:  # pragma: no cover - defensive
            raise TimestampVerificationError("missing messageDigest attribute")
        # Binds eContent to the signature: swapping the timestamped TSTInfo is caught here.
        if attrs["message_digest"][0].native != hashlib.sha256(econtent).digest():
            raise TimestampVerificationError("messageDigest attr != SHA-256(eContent)")
        # Not defensive-only: a token can be MADE to reach this by re-signing the modified
        # attributes, which is exactly the forgery RFC 5652 binds contentType to prevent.
        if attrs.get("content_type") is None or attrs["content_type"][0].dotted != OID_CT_TST_INFO:
            raise TimestampVerificationError("contentType attr != id-ct-TSTInfo")

        # 3. TSTInfo imprint binds our digest.
        tst_info = tsp.TSTInfo.load(econtent)
        imprint = tst_info["message_imprint"]
        if imprint["hash_algorithm"]["algorithm"].native != "sha256":  # pragma: no cover - defensive
            raise TimestampVerificationError("imprint hash algorithm is not sha256")
        if imprint["hashed_message"].native != digest:
            raise TimestampVerificationError("messageImprint != supplied digest")

        # 4. Trust anchor: the signing cert must BE the configured anchor with a timeStamping EKU.
        if tsa_cert.dump() != anchor_cert_der:
            raise TimestampVerificationError("signing cert does not match trust anchor")
        anchor = cx509.load_der_x509_certificate(anchor_cert_der)
        eku = anchor.extensions.get_extension_for_class(cx509.ExtendedKeyUsage)
        if ExtendedKeyUsageOID.TIME_STAMPING not in eku.value:  # pragma: no cover - issuer sets EKU
            raise TimestampVerificationError("anchor lacks id-kp-timeStamping EKU")

        # 5. genTime must fall INSIDE the anchor certificate's validity window. Without this a
        # backdated (or post-dated) token verifies, and verify.py adopts that genTime as the
        # long-term-validation reference time — reviving witness keys that were expired or revoked at
        # the claimed instant. OpenSSL's `ts -verify` performs this check; ours did not until the
        # a review proved the full court chain rendered VALID for a 2019 genTime under
        # a 2026 certificate.
        gen_time: datetime = tst_info["gen_time"].native
        gen_utc = gen_time.astimezone(timezone.utc)
        not_before = anchor.not_valid_before_utc
        not_after = anchor.not_valid_after_utc
        if not not_before <= gen_utc <= not_after:
            raise TimestampVerificationError(
                f"genTime {gen_utc.isoformat()} is outside the trusted TSA certificate's validity "
                f"window ({not_before.isoformat()} .. {not_after.isoformat()})"
            )
        return gen_utc.isoformat()
    except TimestampVerificationError:
        raise
    except Exception as exc:  # malformed DER etc. -> a typed verification failure, never a crash
        raise TimestampVerificationError(f"malformed timestamp token: {exc}") from exc
