# SPDX-License-Identifier: Apache-2.0
"""Local Mode's log and its witness: what the fleet and the witness do live, on this computer.

**One log per customer**, as live: a record per line the door accepts, chained by ``prev_record_hash``, its
leaf the record's hash, answered with the same ``tallwright-receipt/1`` a live door gives. The fields a live
deployment fills in (the agent, its version, the operator, the retention class) name Local Mode instead.

**Sealed in seconds, not every fifteen minutes.** :meth:`Book.seal` does what a live anchor run does: a
checkpoint over the log signed with the log's key, the witness's attestation of it (chained to its previous
one, a cold start the first time) and a timestamp over its root. Three Ed25519 keys made on first use and
kept in :func:`~tallwright_cloud.local.home`, so all three are this computer's: the policy names one
organization for log and witness and asks for no separation (``min_separated=0``), which is the truth here.

**A log changed on disk is sealed no further.** The witness signs a log only while it still begins with what
it signed before, as a live one does. :meth:`Book.audit` reads the files again and names the entries that are
not what was recorded.

**A proof is the published format.** :meth:`Book.proof` builds the evidence bundle and the policy the
verifier reads, from the verifier's own types, and :meth:`Book.verify` runs the verifier on them. Nothing
here checks anything itself: what the page says passed is what ``evidence-verify`` says.
"""

from __future__ import annotations

import base64
import bisect
import hashlib
import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError
from tallwright_core import merkle
from tallwright_core.canonical import canonicalize
from tallwright_core.hashing import is_content_address
from tallwright_core.schema import EventType, Record
from tallwright_verifier.attestation import Cosignature, TrustedLog, TrustRoot, TrustRootRegistry, attestation_bytes
from tallwright_verifier.bundle import BundleAnchor, Disclosure, EvidenceBundle
from tallwright_verifier.checkpoint import Checkpoint, SignedCheckpoint, checkpoint_bytes
from tallwright_verifier.policy import VerifierPolicy
from tallwright_verifier.rfc3161 import TimestampToken, _token_bytes
from tallwright_verifier.signature import Signature
from tallwright_verifier.signature import verify as verify_signature
from tallwright_verifier.verify import VerificationReport, verify_bundle

from ..ids import agent_named, checked_ref

#: Who runs this log and its witness: this computer, both. Named once, so the policy cannot claim two.
OPERATOR = "this-computer"
WITNESS_ID = "local-witness"
TSA_ID = "local-timestamp"
ORIGIN = "localhost/tallwright-local/"
#: What a live deployment fills into every record, here.
DEPLOYED = {
    "agent_system_id": "tallwright-local",
    "agent_version": "local",
    "deployer_operator_id": OPERATOR,
    "retention_class": "local",
}
LINE_FIELDS = frozenset({"record_id", "payload_hash", "action_type", "actor_authority", "agent_id", "timestamp"})
RECEIPT_SCHEMA = "tallwright-receipt/1"
RECEIPT_NOTE = (
    "a confirmation, not a proof: unsigned, and no witness has seen this record until an anchor "
    "covers its leaf_index"
)


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _b64(data: bytes) -> str:
    return base64.standard_b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.standard_b64decode(text)


class Refused(ValueError):
    """A line the door does not take, in the words a live door would answer with (400)."""


class Conflict(ValueError):
    """A record id already held for a different event (409)."""


class Unreadable(OSError):
    """A log whose file holds a line no record can be read from: nothing is added to it (503)."""


@dataclass(frozen=True)
class Audit:
    """What a log's files say against what was recorded and sealed: the ids of entries changed, how many are
    gone, and whether the file can be read to its end."""

    changed: tuple[str, ...] = ()
    missing: int = 0
    readable: bool = True

    @property
    def intact(self) -> bool:
        return not self.changed and not self.missing and self.readable


class Keys:
    """The log's, the witness's and the timestamp's Ed25519 keys, made once and kept in ``home``."""

    def __init__(self, home: Path) -> None:
        path = home / "keys.json"
        try:
            held = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            made = {"made": now()} | {
                role: _b64(Ed25519PrivateKey.generate().private_bytes_raw()) for role in ("log", "witness", "tsa")
            }
            home.mkdir(parents=True, exist_ok=True)
            try:
                # Create-only: two starts at once keep the first set of keys, never a mix.
                with open(path, "x", encoding="utf-8") as written:
                    json.dump(made, written)
                os.chmod(path, 0o600)
            except FileExistsError:
                pass
            held = json.loads(path.read_text(encoding="utf-8"))
        self.made: str = held["made"]
        self._private = {role: Ed25519PrivateKey.from_private_bytes(_unb64(held[role])) for role in ("log", "witness", "tsa")}

    def public(self, role: str) -> bytes:
        return self._private[role].public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def sign(self, role: str, message: bytes) -> Signature:
        return Signature("ed25519", self.public(role), self._private[role].sign(message))


@dataclass(frozen=True)
class Anchor:
    """One sealing: the checkpoint at ``size``, the witness's attestation and the timestamp over its root."""

    checkpoint: SignedCheckpoint
    cosignature: Cosignature
    token: TimestampToken
    link: bytes

    @property
    def size(self) -> int:
        return self.checkpoint.checkpoint.tree_size

    def to_dict(self) -> dict[str, Any]:
        cp, cosig, token = self.checkpoint, self.cosignature, self.token
        assert cosig.prev_link_hash is not None and token.signature is not None
        return {
            "size": cp.checkpoint.tree_size,
            "root": _b64(cp.checkpoint.root_hash),
            "log_signature": _b64(cp.signature.signature),
            "last_seen_size": cosig.last_seen_size,
            "prev_link_hash": _b64(cosig.prev_link_hash),
            "attested_at": cosig.attested_at,
            "witness_signature": _b64(cosig.signature.signature),
            "gen_time": token.gen_time,
            "tsa_signature": _b64(token.signature.signature),
            "link": _b64(self.link),
        }

    @classmethod
    def from_dict(cls, held: dict[str, Any], origin: str, keys: Keys) -> Anchor:
        cp = Checkpoint(origin, int(held["size"]), _unb64(held["root"]))
        return cls(
            SignedCheckpoint(cp, Signature("ed25519", keys.public("log"), _unb64(held["log_signature"]))),
            Cosignature(
                WITNESS_ID,
                OPERATOR,
                Signature("ed25519", keys.public("witness"), _unb64(held["witness_signature"])),
                int(held["last_seen_size"]),
                _unb64(held["prev_link_hash"]),
                held["attested_at"],
            ),
            TimestampToken(
                "local-ed25519-ts",
                TSA_ID,
                held["gen_time"],
                cp.root_hash,
                Signature("ed25519", keys.public("tsa"), _unb64(held["tsa_signature"])),
            ),
            _unb64(held["link"]),
        )


def genesis_link(origin: str) -> bytes:
    """The link a witness's first attestation of ``origin`` follows: a cold start."""
    return hashlib.sha256(
        canonicalize({"blackbox_witness_genesis": 1, "origin": origin, "witness_id": WITNESS_ID, "org": OPERATOR})
    ).digest()


class Book:
    """One customer's log, in ``folder``: ``records.jsonl`` and ``anchors.jsonl``, each appended to only."""

    def __init__(self, customer: str, folder: Path, keys: Keys) -> None:
        self.customer = customer
        self.origin = ORIGIN + customer
        self._folder = folder
        self._keys = keys
        self._lock = threading.RLock()
        self._mend("records.jsonl")
        self._mend("anchors.jsonl")
        self._records, self._readable = self._read()
        #: Each record's hash, once: a log kept for months is sealed and proven over them, not hashed again.
        self._hashes = [record.record_hash() for record in self._records]
        self._anchors: list[Anchor] = []
        for line in self._lines("anchors.jsonl"):
            try:
                self._anchors.append(Anchor.from_dict(json.loads(line), self.origin, keys))
            except (ValueError, KeyError, TypeError):
                self._readable = False
                break
        self._index = {record.record_id: i for i, record in enumerate(self._records)}
        #: Whether the log still begins with what its witness last signed; it seals nothing more once it does not.
        self.sealing = self._readable and self._holds(self._hashes)

    def _lines(self, name: str) -> list[str]:
        try:
            return [line for line in (self._folder / name).read_text(encoding="utf-8").splitlines() if line.strip()]
        except FileNotFoundError:
            return []

    def _read(self) -> tuple[list[Record], bool]:
        """The records on disk, and whether every line of the file is one; those before a line that is not."""
        records: list[Record] = []
        for line in self._lines("records.jsonl"):
            try:
                records.append(Record.model_validate_json(line))
            except ValidationError:
                return records, False
        return records, True

    def _mend(self, name: str) -> None:
        """Cut a last line that was never finished, as a power cut leaves one: nobody was told it was recorded, and
        the next line would be written onto it."""
        path = self._folder / name
        try:
            held = path.read_bytes()
        except FileNotFoundError:
            return
        if held and not held.endswith(b"\n"):
            with open(path, "r+b") as file:
                file.truncate(held.rfind(b"\n") + 1)

    def _holds(self, hashes: list[bytes]) -> bool:
        """Whether ``hashes`` begins with the log the witness last signed, under this log's own signature."""
        if not self._anchors:
            return True
        last = self._anchors[-1].checkpoint
        size = last.checkpoint.tree_size
        return (
            len(hashes) >= size
            and merkle.merkle_root(hashes[:size]) == last.checkpoint.root_hash
            and verify_signature(checkpoint_bytes(last.checkpoint), last.signature)
        )

    def audit(self) -> Audit:
        """Read the log's file again and say which entries are not what was recorded.

        An entry is named where its hash differs from the one held since it was recorded, or, for a log changed
        before this start, where the entry after it no longer follows it. A change the chain cannot place (to the
        last entry, or to a file rewritten from one entry on) still breaks the seal: the last entry is named then.
        """
        with self._lock:
            held, sealing = [(record.record_id, known) for record, known in zip(self._records, self._hashes, strict=True)], self.sealing
            records, readable = self._read()
            readable = readable and self._readable
        changed = {name for (name, known), record in zip(held, records, strict=False) if record.record_hash() != known}
        if not sealing:
            changed |= {
                records[i].record_id
                for i in range(len(records) - 1)
                if records[i + 1].prev_record_hash != records[i].record_hash_address()
            }
            if not changed and records and readable and len(records) >= (self._anchors[-1].size if self._anchors else 0):
                changed.add(records[-1].record_id)
        sealed = self._anchors[-1].size if self._anchors else 0
        return Audit(tuple(sorted(changed)), max(0, max(len(held), sealed) - len(records)) if readable else 0, readable)

    def _append(self, name: str, lines: list[str]) -> None:
        self._folder.mkdir(parents=True, exist_ok=True)
        with open(self._folder / name, "a", encoding="utf-8") as held:
            held.write("".join(line + "\n" for line in lines))
            held.flush()
            os.fsync(held.fileno())

    # --- the door ------------------------------------------------------------------------------

    def record(self, lines: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Take ``lines``, all or none; one receipt per line, in the order sent."""
        with self._lock:
            if not self._readable:
                raise Unreadable(f"the log of {self.customer} cannot be read past entry {len(self._records)}, so nothing is added to it")
            fresh: list[Record] = []
            minted: dict[str, Record] = {}
            sent: list[tuple[Record, bool, bool]] = []
            for number, line in enumerate(lines, 1):
                record_id = line.get("record_id")
                stated = bool(line.get("timestamp"))
                held = self._held(record_id) or minted.get(str(record_id))
                if held is not None:
                    if not _same_event(held, line):
                        raise Conflict(f"line {number}: record_id {record_id!r} is already held for another event")
                    sent.append((held, False, stated))
                    continue
                made = self._made(number, line, fresh[-1] if fresh else (self._records[-1] if self._records else None))
                fresh.append(made)
                minted[made.record_id] = made
                sent.append((made, True, stated))
            if fresh:
                self._append("records.jsonl", [record.model_dump_json() for record in fresh])
                for record in fresh:
                    self._index[record.record_id] = len(self._records)
                    self._records.append(record)
                    self._hashes.append(record.record_hash())
            size = len(self._records)
            return [
                {
                    "schema": RECEIPT_SCHEMA,
                    "record_id": record.record_id,
                    "status": "recorded" if new else "already_held",
                    "leaf_index": self._index[record.record_id],
                    "record_hash": record.record_hash_address(),
                    "prev_record_hash": record.prev_record_hash,
                    "timestamp": record.timestamp,
                    "timestamp_source": "sender" if stated else ("archive" if new else "unknown"),
                    "log_size": size,
                    "note": RECEIPT_NOTE,
                }
                for record, new, stated in sent
            ]

    def held(self, record_id: str) -> Record | None:
        """The record by that id, or None."""
        with self._lock:
            return self._held(record_id)

    def _held(self, record_id: object) -> Record | None:
        index = self._index.get(record_id) if isinstance(record_id, str) else None
        return None if index is None else self._records[index]

    def _made(self, number: int, line: dict[str, Any], previous: Record | None) -> Record:
        unknown = sorted(set(line) - LINE_FIELDS)
        if unknown:
            raise Refused(f"line {number} is not a usable record: unknown field(s) {', '.join(unknown)}")
        record_id, address = line.get("record_id"), line.get("payload_hash")
        if not isinstance(record_id, str) or not record_id.strip():
            raise Refused(f"line {number} is not a usable record: record_id must be a non-empty string")
        if not isinstance(address, str) or not is_content_address(address):
            raise Refused(f"line {number} is not a usable record: payload_hash is not a content address")
        if "agent_id" in line and (not isinstance(line["agent_id"], str) or agent_named(line["agent_id"]) != line["agent_id"]):
            raise Refused(f"line {number} is not a usable record: agent_id is 1 to 120 printable ASCII characters")
        action = line.get("action_type")
        try:
            return Record(
                record_id=record_id,
                prev_record_hash=None if previous is None else previous.record_hash_address(),
                payload_hash=address,
                timestamp=str(line.get("timestamp") or now()),
                event_type=EventType.ACTION_TRIGGERED if action else EventType.CONTEXT_RECEIVED,
                action_type=action or None,
                actor_authority=line.get("actor_authority"),
                **{**DEPLOYED, **({"agent_system_id": line["agent_id"]} if "agent_id" in line else {})},
            )
        except ValidationError as refused:
            first = refused.errors()[0]
            raise Refused(f"line {number} is not a usable record: {first.get('msg', 'refused')}") from None

    # --- the witness ---------------------------------------------------------------------------

    def seal(self) -> Anchor | None:
        """Seal what is not sealed yet: one anchor over the whole log, or None when nothing is new."""
        with self._lock:
            size = len(self._records)
            last = self._anchors[-1] if self._anchors else None
            if size == 0 or (last is not None and last.size >= size) or not self.sealing:
                return None
            cp = Checkpoint(self.origin, size, merkle.merkle_root(self._hashes))
            signed = SignedCheckpoint(cp, self._keys.sign("log", checkpoint_bytes(cp)))
            seen, follows = (0, genesis_link(self.origin)) if last is None else (last.size, last.link)
            attested = now()
            body = attestation_bytes(cp, WITNESS_ID, OPERATOR, seen, follows, attested)
            cosig = Cosignature(WITNESS_ID, OPERATOR, self._keys.sign("witness", body), seen, follows, attested)
            stamped = now()
            token = TimestampToken(
                "local-ed25519-ts", TSA_ID, stamped, cp.root_hash, self._keys.sign("tsa", _token_bytes(TSA_ID, stamped, cp.root_hash))
            )
            anchor = Anchor(signed, cosig, token, hashlib.sha256(body).digest())
            self._append("anchors.jsonl", [json.dumps(anchor.to_dict())])
            self._anchors.append(anchor)
            return anchor

    # --- proofs --------------------------------------------------------------------------------

    def records(self) -> list[tuple[Record, Anchor | None]]:
        """Every record, oldest first, with the anchor that first sealed it, or None."""
        with self._lock:
            return [(record, self._covering(i)) for i, record in enumerate(self._records)]

    def _covering(self, index: int) -> Anchor | None:
        at = bisect.bisect_right(self._anchors, index, key=lambda anchor: anchor.size)
        return self._anchors[at] if at < len(self._anchors) else None

    def __len__(self) -> int:
        return len(self._records)

    def sealed(self) -> int:
        """How many entries, from the first, the witness has sealed."""
        with self._lock:
            return self._anchors[-1].size if self._anchors else 0

    def sealed_at(self, record_id: str) -> str | None:
        """When ``record_id`` was first sealed, or None."""
        with self._lock:
            index = self._index.get(record_id)
            anchor = None if index is None else self._covering(index)
            return None if anchor is None else anchor.token.gen_time

    def proof(self, record_id: str) -> tuple[EvidenceBundle, VerifierPolicy] | None:
        """The evidence bundle of ``record_id`` and the policy to read it with; None until it is sealed."""
        with self._lock:
            index = self._index.get(record_id)
            anchor = None if index is None else self._covering(index)
            if index is None or anchor is None:
                return None
            leaves = self._hashes[: anchor.size]
            bundle = EvidenceBundle(
                self._records[index],
                index,
                merkle.inclusion_proof(leaves, index),
                anchor.checkpoint,
                BundleAnchor(anchor.token, (anchor.cosignature,), OPERATOR, 1),
            )
        policy = VerifierPolicy(
            TrustRootRegistry((TrustRoot(WITNESS_ID, OPERATOR, self._keys.public("witness"), self._keys.made, ""),)),
            (TrustedLog(self.origin, (self._keys.public("log"),), OPERATOR),),
            as_of=anchor.token.gen_time,
            trusted_tsa_keys=(self._keys.public("tsa"),),
            min_quorum=1,
            # One organization runs this log and its witness: no separation is claimed, and none is asked for.
            min_separated=0,
        )
        return bundle, policy

    def verify(self, record_id: str, disclosure: Disclosure | None) -> VerificationReport | None:
        """What the published verifier says of ``record_id``'s proof, opened with ``disclosure``."""
        made = self.proof(record_id)
        return None if made is None else verify_bundle(made[0], made[1], disclosure)


def _same_event(held: Record, line: dict[str, Any]) -> bool:
    """Whether ``line`` is the event ``held`` records: a retry, not a second event under its id."""
    return (
        held.payload_hash == line.get("payload_hash")
        and held.action_type == (line.get("action_type") or None)
        and held.actor_authority == line.get("actor_authority")
        and ("agent_id" not in line or held.agent_system_id == line["agent_id"])
        and (not line.get("timestamp") or held.timestamp == str(line["timestamp"]))
    )


class Ledger:
    """Every customer's :class:`Book`, kept in ``home / "log"``, under one set of keys."""

    def __init__(self, home: Path) -> None:
        self.home = home
        self.keys = Keys(home)
        self._books: dict[str, Book] = {}
        self._lock = threading.Lock()
        folder = home / "log"
        if folder.is_dir():
            for each in sorted(folder.iterdir()):
                if each.is_dir():
                    self.book(each.name)

    def book(self, customer: str) -> Book:
        ref = checked_ref(customer)
        with self._lock:
            made = self._books.get(ref)
            if made is None:
                made = self._books[ref] = Book(ref, self.home / "log" / ref, self.keys)
            return made

    def books(self) -> list[Book]:
        with self._lock:
            return list(self._books.values())

    def seal(self) -> list[tuple[Book, Anchor]]:
        """Seal every book with something new; what was sealed."""
        return [(book, anchor) for book in self.books() if (anchor := book.seal()) is not None]
