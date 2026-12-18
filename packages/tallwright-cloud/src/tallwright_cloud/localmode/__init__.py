# SPDX-License-Identifier: Apache-2.0
"""Tallwright's Local Mode: recording and looking on this computer, without an account (``local.py`` starts it).

A recording door on the loopback address (``server.py``) with a log, its key and a witness of its own
(``ledger.py``), and a page (``static/page.html``) over what was recorded (``entries.py``): its conversations, a
search, the check of every entry, and a guide for the first minute. The proofs it makes are real: the same record
format, Merkle log, signatures and checks as a live proof, checked by the published verifier. What differs is who
holds the keys: this computer does, so it shows whoever runs it when an entry was changed, and proves nothing to
anyone else.

Needs the verifier and ``cryptography``: ``pip install "tallwright-cloud[local]"``.
"""
