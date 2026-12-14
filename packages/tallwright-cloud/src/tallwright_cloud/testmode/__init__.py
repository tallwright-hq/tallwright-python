# SPDX-License-Identifier: Apache-2.0
"""``tallwright-cloud dev``: Tallwright's test mode, on this computer.

A recording door on the loopback address (``server.py``) with a log, its key and a test witness of its own
(``ledger.py``), and a page that walks through recording, verifying and connecting an agent. The proofs it
makes are real: the same record format, Merkle log, signatures and checks as a live proof, checked by the
published verifier. What differs is who holds the keys: this computer does, so a proof made here shows how
Tallwright works and proves nothing to anyone else.

Needs the verifier and ``cryptography``: ``pip install "tallwright-cloud[dev]"``.
"""
