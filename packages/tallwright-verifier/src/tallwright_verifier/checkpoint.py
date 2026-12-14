# SPDX-License-Identifier: Apache-2.0
"""Signed checkpoints over an RFC 6962 Merkle root, and how their signature is checked.

A checkpoint commits a log (``origin``) at a size to a Merkle root. Its signature covers
:func:`checkpoint_bytes`, the C2SP tlog-checkpoint note body, so inclusion proofs stay portable and
offline-verifiable. Committing a batch of records and signing the checkpoint over it is not part of
the verifier.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass

from .signature import Signature, verify


class AmbiguousCheckpointError(ValueError):
    """A checkpoint whose signed body would be ambiguous (the format is line-structured)."""


@dataclass(frozen=True)
class Checkpoint:
    """A commitment to a batch: log identity, size, and the Merkle root."""

    origin: str
    tree_size: int
    root_hash: bytes

    def __post_init__(self) -> None:
        # The signed body is LINE-STRUCTURED, so a line break in `origin` would split one signed body
        # into a DIFFERENT (origin, tree_size, root) triple — one signature verifying for two
        # meanings. The rule belongs to the TYPE, not to one serializer: the checkpoint body is
        # deliberately implemented twice (here and in the independent verifier, which must share no
        # code), so a check in one copy would leave the other exposed. An ambiguous checkpoint is now
        # unrepresentable (found in a root-cause review).
        if chr(10) in self.origin or chr(13) in self.origin:
            raise AmbiguousCheckpointError("checkpoint origin must not contain a line break")


@dataclass(frozen=True)
class SignedCheckpoint:
    checkpoint: Checkpoint
    signature: Signature


def checkpoint_bytes(cp: Checkpoint) -> bytes:
    """Canonical C2SP-style note body: origin, size, base64(root) — one per line.

    Total by construction: ``Checkpoint`` rejects a line break in ``origin`` at construction time, so
    no ``Checkpoint`` value can encode ambiguously (see ``Checkpoint.__post_init__``).
    """
    root_b64 = base64.standard_b64encode(cp.root_hash).decode("ascii")
    return f"{cp.origin}\n{cp.tree_size}\n{root_b64}\n".encode()


def verify_signed_checkpoint(sc: SignedCheckpoint) -> bool:
    """Verify the checkpoint signature over its canonical bytes."""
    return verify(checkpoint_bytes(sc.checkpoint), sc.signature)
