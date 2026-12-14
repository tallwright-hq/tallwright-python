# SPDX-License-Identifier: Apache-2.0
"""Out-of-band verifier trust policy — the court-supplied basis for every trust decision.

A court (or any independent verifier) supplies this itself: it knows the operator it is holding to
account, which LOG it is examining, and it holds the authoritative witness-key directory. Trust
decisions are driven ONLY by a ``VerifierPolicy``, never by self-asserted fields carried inside an
(untrusted) evidence bundle or court export. ``trusted_registry`` binds each witness key to its real
org, so organizational separation is judged against the court's directory rather than a producer's
labels; ``trusted_logs`` does the same for the log itself; ``min_quorum`` / ``min_separated`` are the
court's required floors (a bundle threshold may only raise them).

The policy is itself a portable artifact (``to_json`` / ``from_json``) that travels out of band,
separate from the evidence it authorizes verification of. It is NOT evidence and carries no
format-continuity guarantee — tightening what a court demands is not a format break.
"""

from __future__ import annotations

from datetime import datetime

import base64
import difflib
import json
from dataclasses import dataclass
from typing import Any

from tallwright_core.document import load_document

from .attestation import TrustedLog, TrustRoot, TrustRootRegistry, to_utc


def _b64e(data: bytes) -> str:
    return base64.standard_b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.standard_b64decode(text)


def registry_to_list(registry: TrustRootRegistry) -> list[dict[str, Any]]:
    """Serialize a trust registry to plain JSON-able rows (witness key -> org directory)."""
    return [
        {
            "witness_id": r.witness_id,
            "org": r.org,
            "public_key": _b64e(r.public_key),
            "not_before": r.not_before,
            "not_after": r.not_after,
        }
        for r in registry.roots
    ]


def _window(row: dict[str, Any]) -> None:
    """Refuse a trust root whose validity window this verifier cannot read, or that holds at no instant.

    ``not_before`` must be a time; ``not_after`` must be a time or the empty string, which is
    the shipped spelling of open-ended. A non-string is refused by the same rule — it used
    to reach ``datetime.fromisoformat`` inside ``valid_at`` and raise ``TypeError`` out of a
    verification, which is a crash rather than a verdict.

    A ``not_after`` no later than ``not_before`` is refused too, read as instants the way
    ``valid_at`` reads them: such a root is valid at no instant, which has exactly the consequence an
    unreadable date has. A service binding's window has been refused by the same rule since it existed.

    Names the witness so a court can find the row. A message that says only "a date is wrong"
    in a registry of forty roots is a message that sends somebody reading all forty.
    """
    who = row.get("witness_id", "<unnamed>")
    for field, may_be_empty in (("not_before", False), ("not_after", True)):
        value = row.get(field)
        if may_be_empty and value == "":
            continue
        if not isinstance(value, str):
            raise InvalidPolicyError(
                f"trust root {who!r} has {field} of type {type(value).__name__}, not a time. "
                "Refused rather than used: a root whose window cannot be read is "
                "treated as invalid at every instant, and the report would then say "
                "the EVIDENCE failed."
            )
        try:
            datetime.fromisoformat(value)
        except ValueError as exc:
            raise InvalidPolicyError(
                f"trust root {who!r} has {field}={value!r}, which this verifier "
                "cannot read as a time. Refused rather than used: that root would "
                "be invalid at every instant, its cosignature would drop out of the "
                "quorum, and the report would say the EVIDENCE failed \u2014 which "
                "would be an accusation against the operator for a typo in this "
                "file. Use RFC 3339, e.g. '2026-08-24T18:00:00+00:00'."
            ) from exc
    if row["not_after"] and to_utc(row["not_after"]) <= to_utc(row["not_before"]):
        raise InvalidPolicyError(
            f"trust root {who!r} ends ({row['not_after']}) no later than it starts "
            f"({row['not_before']}), so it is valid at no instant. Refused rather than used, for the "
            "reason an unreadable date is: its cosignature would drop out of the quorum, and the "
            "report would say the EVIDENCE failed. A key that was withdrawn ends where it was "
            "withdrawn, and one that was never valid is left out."
        )


def registry_from_list(rows: list[dict[str, Any]]) -> TrustRootRegistry:
    return TrustRootRegistry(
        tuple(
            TrustRoot(
                r["witness_id"], r["org"], _b64d(r["public_key"]), r["not_before"], r["not_after"]
            )
            for r in rows
        )
    )


__all__ = [
    "BINDING_KINDS",
    "InvalidPolicyError",
    "LOG_MODES",
    "LegalEntity",
    "LogRole",
    "ServiceBinding",
    "TrustDirectory",
    "TrustedLog",  # re-exported: the policy is where a court assembles one
    "VerifierPolicy",
    "registry_from_list",
    "registry_to_list",
]


class InvalidPolicyError(ValueError):
    """A policy that cannot decide the questions a verifier would ask of it."""


def _nearest(name: str, known: frozenset[str] | set[str]) -> str | None:
    """The closest known key, so a typo names its own fix instead of failing mysteriously."""
    matches = difflib.get_close_matches(name, sorted(known), n=1, cutoff=0.6)
    return matches[0] if matches else None


# --- policy schema 2: who stands behind a service identity, and when ----------------------------
#
# Schema 1 counts separation over ORGANIZATION LABELS: the `org` string a witness signs under and the
# `operator_org` a court names for a log. A label is chosen by whoever runs the service, so one
# company running a witness under a second label counted as a second, separated organization. A
# label also outlives the company behind it: when a service changes hands, the string in every
# earlier cosignature stays what it was.
#
# Schema 2 counts over LEGAL ENTITIES, and never by reading one out of the evidence. The signed record,
# the checkpoint and the cosignature carry service identities only, exactly as before. A court's
# directory BINDS each service identity to a legal entity for an interval, in an environment. A binding
# is read at the same reference time the witness keys are judged at, so an exhibit made before a change
# of legal entity keeps verifying against the binding that held then. The values come from the court's
# file; none is written here.

#: The roles a binding attaches a legal entity to, and the identity fields each is keyed by.
BINDING_KINDS: dict[str, tuple[str, ...]] = {
    "witness": ("witness_id", "org"),
    "log_host": ("host_id",),
    "operator": ("org",),
}
#: How a log is run: on a host that stands between the operator and the log, or by the operator.
LOG_MODES = ("hosted", "own")


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _readable_time(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return False
    return True


#: The fields a schema-2 row carries: the ones it must, and the ones it may.
_ENTITY_KEYS = frozenset({"id", "name"})
_BINDING_KEYS = frozenset({"kind", "legal_entity", "environment", "not_before"})
_BINDING_OPTIONAL = frozenset({"not_after", "witness_id", "org", "host_id"})
_ROLE_KEYS = frozenset({"origin", "mode", "environment"})
_ROLE_OPTIONAL = frozenset({"host_id", "deployer_as_stated"})


def _row(
    row: object, what: str, required: frozenset[str], optional: frozenset[str] = frozenset()
) -> dict[str, Any]:
    """One row of a schema-2 list, with exactly the fields it may carry.

    Strict for the reason unknown top-level keys are refused: a field this verifier does not read is a
    demand it would silently not check. A reader older than the field would drop it the same way,
    which is why a new field is a new schema and never a quiet addition to a row.
    """
    if not isinstance(row, dict):
        raise InvalidPolicyError(
            f"a {what} is an object with named fields, and this one is {type(row).__name__}"
        )
    missing = sorted(required - set(row))
    if missing:
        raise InvalidPolicyError(f"a {what} needs {missing}, and this one has only {sorted(row)}")
    unknown = sorted(set(row) - required - optional)
    if unknown:
        raise InvalidPolicyError(
            f"a {what} carries {unknown}, which this verifier does not understand. Refused rather "
            "than ignored: a demand that is silently dropped verifies as though it had been met."
        )
    return dict(row)


@dataclass(frozen=True)
class LegalEntity:
    """A legal person a service identity can be bound to. Named by the court's file, never by code."""

    id: str
    name: str

    def __post_init__(self) -> None:
        for field in ("id", "name"):
            if not _text(getattr(self, field)):
                raise InvalidPolicyError(
                    f"a legal entity needs a non-empty {field}, and this one has "
                    f"{getattr(self, field)!r}. A legal entity nobody can name is one nothing is "
                    "measured against."
                )

    def describe(self) -> str:
        return f"{self.id} ({self.name})"


@dataclass(frozen=True)
class ServiceBinding:
    """One service identity, bound to one legal entity, in one environment, for one interval.

    ``not_before`` is inclusive and ``not_after`` exclusive, exactly as on :class:`TrustRoot`; an
    empty ``not_after`` is open-ended. The identity fields are the ones :data:`BINDING_KINDS` names
    for ``kind``, and every other identity field must be absent — a witness binding that also named
    a host would be a binding to two things at once.
    """

    kind: str
    legal_entity: str
    environment: str
    not_before: str
    not_after: str = ""
    witness_id: str | None = None
    org: str | None = None
    host_id: str | None = None

    def __post_init__(self) -> None:
        if self.kind not in BINDING_KINDS:
            raise InvalidPolicyError(
                f"a service binding's kind is one of {sorted(BINDING_KINDS)}, and this one is "
                f"{self.kind!r}"
            )
        keyed_by = BINDING_KINDS[self.kind]
        for field in ("witness_id", "org", "host_id"):
            value = getattr(self, field)
            if field in keyed_by and not _text(value):
                raise InvalidPolicyError(
                    f"a {self.kind} binding is keyed by {', '.join(keyed_by)}, and its {field} is "
                    f"{value!r}"
                )
            if field not in keyed_by and value is not None:
                raise InvalidPolicyError(
                    f"a {self.kind} binding is keyed by {', '.join(keyed_by)} only, and this one "
                    f"also names {field}={value!r}. Refused rather than ignored: a reader cannot "
                    "tell which of the two identities the legal entity stands behind."
                )
        for field in ("legal_entity", "environment"):
            if not _text(getattr(self, field)):
                raise InvalidPolicyError(
                    f"the {self.kind} binding for {self.subject()} has {field}="
                    f"{getattr(self, field)!r}, which names nothing"
                )
        if not _readable_time(self.not_before) or not (
            self.not_after == "" or _readable_time(self.not_after)
        ):
            raise InvalidPolicyError(
                f"the {self.kind} binding for {self.subject()} has a window this verifier cannot "
                f"read (not_before={self.not_before!r}, not_after={self.not_after!r}). Refused "
                "rather than used: a binding whose window cannot be read holds at no instant, and "
                "the report would then blame the evidence for a typo in this file. Use RFC 3339, "
                "and an empty not_after for open-ended."
            )
        if self.not_after and to_utc(self.not_after) <= to_utc(self.not_before):
            raise InvalidPolicyError(
                f"the {self.kind} binding for {self.subject()} ends ({self.not_after}) no later "
                f"than it starts ({self.not_before}), so it holds at no instant"
            )

    @property
    def identity(self) -> tuple[str, ...]:
        """The kind and the fields it is keyed by: the service identity this binding is about."""
        return (self.kind, *(str(getattr(self, field)) for field in BINDING_KINDS[self.kind]))

    def subject(self) -> str:
        if self.kind == "witness":
            return f"witness {self.witness_id}/{self.org}"
        if self.kind == "log_host":
            return f"log host {self.host_id!r}"
        return f"operator {self.org!r}"

    def holds_at(self, at: str) -> bool:
        """Whether this binding holds at ``at``. An instant nobody can read holds nothing."""
        try:
            moment = to_utc(at)
        except (TypeError, ValueError):
            return False
        if moment < to_utc(self.not_before):
            return False
        return not self.not_after or moment < to_utc(self.not_after)


@dataclass(frozen=True)
class LogRole:
    """How the court says a log it names is run, and in which environment its bindings are read.

    ``hosted``: a log host stands between the operator and the log, and its legal entity cannot count
    toward separation. ``own``: the operator runs the log itself, and there is no host to name.
    ``deployer_as_stated`` is reported as stated and verified by nothing.
    """

    origin: str
    mode: str
    environment: str
    host_id: str | None = None
    deployer_as_stated: str | None = None

    def __post_init__(self) -> None:
        if not _text(self.origin):
            raise InvalidPolicyError(f"a log role needs a non-empty origin, and this one has {self.origin!r}")
        if self.mode not in LOG_MODES:
            raise InvalidPolicyError(
                f"the log role for '{self.origin}' has mode {self.mode!r}; a log is 'hosted' or 'own'"
            )
        if not _text(self.environment):
            raise InvalidPolicyError(
                f"the log role for '{self.origin}' has environment={self.environment!r}, which names nothing"
            )
        if self.mode == "hosted" and not _text(self.host_id):
            raise InvalidPolicyError(
                f"the log role for '{self.origin}' says the log is hosted and names no host_id. A host "
                "nobody names is a legal entity nothing excludes from separation."
            )
        if self.mode == "own" and self.host_id is not None:
            raise InvalidPolicyError(
                f"the log role for '{self.origin}' says the operator runs the log itself and also names "
                f"host_id={self.host_id!r}; say 'hosted' if a host stands between them"
            )
        if self.deployer_as_stated is not None and not _text(self.deployer_as_stated):
            raise InvalidPolicyError(
                f"the log role for '{self.origin}' has deployer_as_stated={self.deployer_as_stated!r}; "
                "leave it out when nobody stated a deployer"
            )


@dataclass(frozen=True)
class TrustDirectory:
    """The court's legal entities, the bindings to them, and the roles of the logs it names."""

    legal_entities: tuple[LegalEntity, ...]
    service_bindings: tuple[ServiceBinding, ...]
    log_roles: tuple[LogRole, ...]

    def __post_init__(self) -> None:
        for field, kind in (
            ("legal_entities", LegalEntity),
            ("service_bindings", ServiceBinding),
            ("log_roles", LogRole),
        ):
            rows = getattr(self, field)
            if not isinstance(rows, tuple) or not all(isinstance(row, kind) for row in rows):
                raise InvalidPolicyError(f"{field} must be a tuple of {kind.__name__}")
        ids = [entity.id for entity in self.legal_entities]
        twice = sorted({i for i in ids if ids.count(i) > 1})
        if twice:
            raise InvalidPolicyError(
                f"legal_entities names an id twice: {twice}. Two entries for one id are two answers "
                "to who that is."
            )
        for binding in self.service_bindings:
            if binding.legal_entity not in ids:
                raise InvalidPolicyError(
                    f"the {binding.kind} binding for {binding.subject()} names legal entity "
                    f"{binding.legal_entity!r}, which legal_entities does not declare"
                )
        # AMBIGUITY IS NOT REPRESENTABLE. Two bindings for one service identity in one environment
        # whose windows overlap would give two answers to "who stands behind it" at the same instant,
        # and a verifier choosing between them would be choosing by list order. Refused here, whether
        # the two name different legal entities or the same one twice.
        by_identity: dict[tuple[tuple[str, ...], str], list[ServiceBinding]] = {}
        for binding in self.service_bindings:
            by_identity.setdefault((binding.identity, binding.environment), []).append(binding)
        for (_identity, environment), rows in by_identity.items():
            rows = sorted(rows, key=lambda row: to_utc(row.not_before))
            for earlier, later in zip(rows, rows[1:]):
                if not earlier.not_after or to_utc(earlier.not_after) > to_utc(later.not_before):
                    raise InvalidPolicyError(
                        f"two bindings for {earlier.subject()} in environment '{environment}' "
                        f"overlap: {earlier.legal_entity} from {earlier.not_before} to "
                        f"{earlier.not_after or 'open-ended'}, and {later.legal_entity} from "
                        f"{later.not_before}. A reader could not tell which legal entity stands "
                        "behind it; end the earlier binding where the later one starts."
                    )
        origins = [role.origin for role in self.log_roles]
        twice = sorted({o for o in origins if origins.count(o) > 1})
        if twice:
            raise InvalidPolicyError(f"log_roles names an origin twice: {twice}")

    def entity(self, legal_entity: str) -> LegalEntity:
        (found,) = [entity for entity in self.legal_entities if entity.id == legal_entity]
        return found

    def role_of(self, origin: str) -> LogRole | None:
        for role in self.log_roles:
            if role.origin == origin:
                return role
        return None

    def resolve(
        self, identity: tuple[str, ...], environment: str, at: str
    ) -> tuple[LegalEntity | None, str]:
        """The legal entity bound to ``identity`` in ``environment`` at ``at``, or why there is none.

        A binding that is missing, from another environment, not yet started or already ended
        resolves to nobody, and says which of the four it was. At most one binding can hold: the
        constructor refuses overlapping windows.
        """
        try:
            moment = to_utc(at)
        except (TypeError, ValueError):
            return None, f"no binding holds at {at!r}, which is not an instant this verifier can read"
        rows = [binding for binding in self.service_bindings if binding.identity == identity]
        here = [binding for binding in rows if binding.environment == environment]
        holding = [binding for binding in here if binding.holds_at(at)]
        if holding:
            return self.entity(holding[0].legal_entity), ""
        if not rows:
            return None, "no binding names it"
        if not here:
            elsewhere = sorted({binding.environment for binding in rows})
            return None, f"bound only in environment {elsewhere}, not in '{environment}'"
        ended = [row for row in here if row.not_after and to_utc(row.not_after) <= moment]
        starts = [row for row in here if to_utc(row.not_before) > moment]
        said = []
        if ended:
            said.append(f"its binding ended {max(ended, key=lambda row: to_utc(row.not_after)).not_after}")
        if starts:
            said.append(f"its binding starts {min(starts, key=lambda row: to_utc(row.not_before)).not_before}")
        return None, f"no binding holds at {at}: " + " and ".join(said)


@dataclass(frozen=True)
class VerifierPolicy:
    """The court's OUT-OF-BAND trust inputs — the authoritative basis for every trust decision."""

    trusted_registry: TrustRootRegistry
    # WHICH LOG, whose checkpoint key, and WHO OPERATES IT. Required together, because a verifier
    # that does not know what it is looking at cannot tell it from a replacement — and because
    # separation is judged against the operator OF THE LOG IN HAND. That used to be one
    # `trusted_operator_org` field on this policy, which was wrong the moment a court named two
    # logs: both were judged against whichever operator was typed, so a witness belonging to the
    # second log's operator counted as separated from it. See TrustedLog.
    trusted_logs: tuple[TrustedLog, ...]
    as_of: str | None = None
    tsa_anchor: bytes | None = None
    #: Raw public keys of simplified (non-CMS) timestamp authorities the court accepts.
    #:
    #: Empty means the court named nobody, and naming nobody trusts nobody — such a token
    #: then fails closed. It used to pass: the bundle verifier checked only that the token's
    #: signature verified against the key CARRIED IN THE TOKEN, which any party can produce.
    #: The long-term-record path had the rule; the path a court runs did not.
    trusted_tsa_keys: tuple[bytes, ...] = ()
    require_qualified: bool = False
    # eIDAS-qualified status is an OUT-OF-BAND fact about the anchor certificate (is it an accredited
    # QTSP's?), never inferable from the token — the court asserts it here or it does not hold.
    tsa_is_accredited_qtsp: bool = False
    require_anchor: bool = True
    min_quorum: int = 1
    # Counted over DISTINCT ORGANIZATIONS, never over cosignatures. Three cosignatures from two
    # witness IDs of one firm are ONE organization, and a court raising this floor to 2 is asking
    # for two independent parties, not for two keys.
    min_separated: int = 1
    # Organizations that are NOT the operator and still must not count toward separation — the
    # vendor, its affiliates, anyone the court considers interested. Empty by default, so the
    # default semantics stay exactly "everyone except the operator counts"; excluding the vendor is
    # then an explicit judicial act rather than a box someone forgot to tick.
    also_disqualified_orgs: frozenset[str] = frozenset()
    # Organizations that MUST appear among the accepted cosignatures — "the appointed auditor
    # cosigned this, or I am not interested".
    required_orgs: frozenset[str] = frozenset()
    # The minimum head a witness must state it had ALREADY attested. None accepts everything,
    # including the legacy body that states nothing at all. 0 requires the head to be STATED (which
    # rejects the legacy form). 1 or more additionally refuses a cold start, whose attestation
    # checked no continuity whatsoever.
    #
    # This replaced a BOOLEAN `require_witness_continuity`, which filtered only the legacy body: a
    # cold-started witness states 0, not None, so it sailed straight through a flag a court had set
    # precisely to demand a checked head.
    min_witness_last_seen: int | None = None
    # POLICY SCHEMA 2 (see the block above LegalEntity). Every schema-1 policy leaves these at their
    # defaults and keeps exactly the semantics, and the reports, it had before they existed.
    policy_schema: int = 1
    directory: TrustDirectory | None = None
    # The schema-2 counterparts of also_disqualified_orgs and required_orgs, by legal entity id.
    also_disqualified_legal_entities: frozenset[str] = frozenset()
    required_legal_entities: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        """Reject a policy that cannot decide what a verifier will ask it.

        The verifier deleted its "no operator identity supplied" fail-closed branch on the grounds
        that a mandatory ``VerifierPolicy`` makes the state unrepresentable. That was true of the
        CONSTRUCTOR and false of :meth:`from_json`, which parses a file: a dataclass does not
        enforce its annotations at runtime, so a null operator produced a policy under which EVERY
        cosignature counts as organizationally separated — a self-witnessed anchor verifying as
        VALID. The operator now lives on each :class:`TrustedLog`, which validates it there, and
        this method keeps the same duty for everything else. Validating here rather than restoring that one branch closes the
        whole class: an empty org, a non-bool ``require_anchor`` (None is falsy, so the anchor
        silently stopped being required) and a negative floor all failed open the same way, and the
        branch would have caught only ``None``.

        What this CANNOT check, and does not pretend to: whether the values are TRUE. A court that
        names the wrong operator, or registers a key under the wrong org, gets a well-formed policy
        and a confidently wrong verdict. The policy is the verifier's own root of trust; this
        rejects the vacuous, not the mistaken.
        """
        if not isinstance(self.trusted_registry, TrustRootRegistry):
            raise InvalidPolicyError("trusted_registry must be a TrustRootRegistry")
        if not self.trusted_logs:
            raise InvalidPolicyError(
                "trusted_logs must name at least one log and its accepted checkpoint key(s) — "
                "without it a bundle from a log created after the incident verifies identically"
            )
        for log in self.trusted_logs:
            if not isinstance(log, TrustedLog) or not log.origin.strip() or not log.public_keys:
                raise InvalidPolicyError(
                    "every trusted log needs a non-empty origin and at least one accepted key"
                )
        origins = [log.origin for log in self.trusted_logs]
        if len(set(origins)) != len(origins):
            # Two entries for one origin means two answers to "who operates it", settled by list
            # order. Which organization is disqualified from a quorum is not a thing to settle by
            # list order.
            raise InvalidPolicyError(
                f"trusted_logs names an origin twice: "
                f"{sorted({o for o in origins if origins.count(o) > 1})}"
            )
        for name in ("require_qualified", "tsa_is_accredited_qtsp", "require_anchor"):
            if not isinstance(getattr(self, name), bool):
                raise InvalidPolicyError(
                    f"{name} must be a bool — a non-bool fails OPEN when falsy"
                )
        for name in ("min_quorum", "min_separated"):
            value = getattr(self, name)
            # 0 is a legitimate court choice (it does not REQUIRE that property) and is reported
            # honestly in the verdict; a negative floor is meaningless and always satisfied.
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise InvalidPolicyError(f"{name} must be a non-negative int")
        seen = self.min_witness_last_seen
        if seen is not None and (not isinstance(seen, int) or isinstance(seen, bool) or seen < 0):
            raise InvalidPolicyError("min_witness_last_seen must be None or a non-negative int")
        self._check_schema()

    def _check_schema(self) -> None:
        """Schema 1 names nothing of schema 2; schema 2 names a directory that covers every log."""
        schema = self.policy_schema
        if type(schema) is not int or schema not in (1, 2):
            raise InvalidPolicyError(f"policy_schema is 1 or 2, and this policy says {schema!r}")
        if schema == 1:
            if (
                self.directory is not None
                or self.also_disqualified_legal_entities
                or self.required_legal_entities
            ):
                raise InvalidPolicyError(
                    "legal entities, service bindings and log roles belong to policy_schema 2, and "
                    "this policy is schema 1. Refused rather than ignored: schema 1 counts "
                    "separation over organization labels and would not read them."
                )
            return
        directory = self.directory
        if not isinstance(directory, TrustDirectory):
            raise InvalidPolicyError(
                "a policy_schema 2 policy needs its legal entities, service bindings and log roles"
            )
        if self.also_disqualified_orgs or self.required_orgs:
            raise InvalidPolicyError(
                "policy_schema 2 counts separation over legal entities, and this policy also names "
                "organizations by label (also_disqualified_orgs, required_orgs). Refused rather than "
                "mixed: name the legal entities in also_disqualified_legal_entities and "
                "required_legal_entities."
            )
        logs = {log.origin for log in self.trusted_logs}
        roles = {role.origin for role in directory.log_roles}
        if logs - roles:
            raise InvalidPolicyError(
                f"policy_schema 2 needs a log role for every log it names, and {sorted(logs - roles)} "
                "has none. Without one, nobody says who hosts that log, and nothing excludes the "
                "host's legal entity from separation."
            )
        if roles - logs:
            raise InvalidPolicyError(
                f"log_roles names {sorted(roles - logs)}, which trusted_logs does not name"
            )
        declared = {entity.id for entity in directory.legal_entities}
        for field in ("also_disqualified_legal_entities", "required_legal_entities"):
            value = getattr(self, field)
            if not isinstance(value, frozenset) or not all(_text(item) for item in value):
                raise InvalidPolicyError(f"{field} must be a set of legal entity ids")
            if value - declared:
                raise InvalidPolicyError(
                    f"{field} names {sorted(value - declared)}, which legal_entities does not declare"
                )

    def accepted_checkpoint_keys(self, origin: str) -> tuple[bytes, ...]:
        """The checkpoint keys this court accepts for ``origin`` — empty if it never named it."""
        for log in self.trusted_logs:
            if log.origin == origin:
                return log.public_keys
        return ()

    def operator_of(self, origin: str) -> str | None:
        """Who this court says operates ``origin`` — None if it never named the log."""
        for log in self.trusted_logs:
            if log.origin == origin:
                return log.operator_org
        return None

    def disqualified_orgs(self, origin: str) -> frozenset[str]:
        """Organizations that cannot count toward separation FOR THIS LOG.

        The operator of ``origin`` plus whatever else the court excluded. An unnamed origin
        disqualifies nothing here — and separation must not be judged for it at all, which the
        caller enforces; see verify.py, where an unknown log fails separation outright rather than
        counting every witness as separated from an operator nobody named.
        """
        operator = self.operator_of(origin)
        return frozenset(() if operator is None else {operator}) | self.also_disqualified_orgs

    def _shared_json(self) -> dict[str, Any]:
        """The fields both schemas write the same way."""
        return {
            "trusted_registry": registry_to_list(self.trusted_registry),
            "trusted_logs": [
                {
                    "origin": log.origin,
                    "public_keys": [_b64e(k) for k in log.public_keys],
                    "operator_org": log.operator_org,
                }
                for log in self.trusted_logs
            ],
            "as_of": self.as_of,
            "tsa_anchor": None if self.tsa_anchor is None else _b64e(self.tsa_anchor),
            "trusted_tsa_keys": [_b64e(k) for k in self.trusted_tsa_keys],
            "require_qualified": self.require_qualified,
            "tsa_is_accredited_qtsp": self.tsa_is_accredited_qtsp,
            "require_anchor": self.require_anchor,
            "min_quorum": self.min_quorum,
            "min_separated": self.min_separated,
            "min_witness_last_seen": self.min_witness_last_seen,
        }

    def to_json(self) -> str:
        """Serialize the court's trust directory (a portable out-of-band artifact of its own)."""
        if self.directory is not None:
            return json.dumps(
                {**self._shared_json(), **_directory_json(self, self.directory)},
                sort_keys=True,
                separators=(",", ":"),
            )
        return json.dumps(
            {
                **self._shared_json(),
                "also_disqualified_orgs": sorted(self.also_disqualified_orgs),
                "required_orgs": sorted(self.required_orgs),
            },
            sort_keys=True,
            separators=(",", ":"),
        )

    @classmethod
    def from_json(cls, text: str) -> VerifierPolicy:
        """Parse a court's policy FILE. Every way it can be malformed raises InvalidPolicyError.

        One error type because this is a trust boundary: a caller that catches InvalidPolicyError
        and falls back, or reports, must not be bypassed by a KeyError from a missing field or a
        ValueError from a log whose operator is blank. __post_init__ already refuses the vacuous
        values; this makes sure a caller hears about the malformed ones in the same words.
        """
        try:
            return cls._from_data(load_document(text))
        except InvalidPolicyError:
            raise
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            raise InvalidPolicyError(f"the policy file cannot be read: {exc!r}") from exc

    #: Every key a policy file may carry. A key outside this set is REFUSED, not ignored.
    _KNOWN = frozenset(
        {
            "trusted_registry",
            "trusted_logs",
            "as_of",
            "tsa_anchor",
            "trusted_tsa_keys",
            "require_qualified",
            "tsa_is_accredited_qtsp",
            "require_anchor",
            "min_quorum",
            "min_separated",
            "also_disqualified_orgs",
            "required_orgs",
            "min_witness_last_seen",
        }
    )
    #: Every key a policy_schema 2 file may carry: schema 1's, less the two that name organizations
    #: by label, plus the directory. A reader that knows only :attr:`_KNOWN` refuses such a file.
    _KNOWN_V2 = (_KNOWN - {"also_disqualified_orgs", "required_orgs"}) | {
        "policy_schema",
        "legal_entities",
        "service_bindings",
        "log_roles",
        "also_disqualified_legal_entities",
        "required_legal_entities",
    }

    @classmethod
    def _from_data(cls, data: dict[str, Any]) -> VerifierPolicy:
        # WHICH SCHEMA. A file without `policy_schema` is schema 1 and is read exactly as it was
        # before schema 2 existed. A schema this verifier does not implement is refused: read as
        # schema 1, a policy written for another schema asks for things nothing here would check.
        if isinstance(data, dict) and "policy_schema" in data:
            schema = data["policy_schema"]
            if type(schema) is int and schema == 2:
                return cls._from_data_v2(data)
            if type(schema) is not int or schema != 1:
                raise InvalidPolicyError(
                    f"this verifier reads policy_schema 1 and 2, and this policy says {schema!r}. "
                    "Refused rather than read as schema 1: a policy written for another schema "
                    "asks for things this verifier would silently not check."
                )
            data = {key: value for key, value in data.items() if key != "policy_schema"}
        # A policy is not evidence. It is the READER's demands, supplied out of band, and it runs in
        # the opposite direction to the bundle: an unknown field in what a producer sends may be
        # ignored, because ignoring it can only make the verdict weaker. An unknown field in what a
        # court DEMANDS must be refused, because ignoring it makes the verdict stronger than the
        # court asked for — silently.
        #
        # Found 2026-08-25. The threat model named a policy field that had been renamed, and a court
        # following it wrote `require_witness_continuity: true` into its file. The file loaded, the
        # key was dropped, and the exhibit verified with NO continuity requirement at all — the
        # court believing it had armed exactly the control the threat model told it to arm. A single
        # missing underscore in `min_witness_last_seen` did the same thing.
        # The VALUES, not only the key names. `frozenset("acme-bank")` is a set of eight
        # single characters, and a court that wrote its one excluded organization as a string
        # instead of a one-element list disqualified nothing at all — while the very
        # organization it named went on to satisfy `min_separated`. The guard below covered
        # which keys exist and never what was in them, which is the same failure it exists to
        # refuse, one level down.
        for field in ("also_disqualified_orgs", "required_orgs"):
            value = data.get(field)
            if value is None:
                continue
            if isinstance(value, str) or not isinstance(value, (list, tuple, set, frozenset)):
                raise InvalidPolicyError(
                    f"{field!r} must be a list of organization names, not {type(value).__name__}"
                    ". Written as a bare string it becomes a set of single characters, "
                    "so nothing named in it is disqualified and the verdict comes out "
                    "stronger than the court asked for. Refused rather than coerced: a "
                    "demand that is silently dropped verifies as though it had been met."
                )
            if any(not isinstance(name, str) or not name.strip() for name in value):
                raise InvalidPolicyError(
                    f"{field!r} holds an empty or non-string organization name. An "
                    "organization nobody can be is one nothing is measured against."
                )

        _check_as_of(data)
        _refuse_unknown(data, cls._KNOWN)
        _check_windows(data)
        return cls(
            **_shared_fields(data),
            also_disqualified_orgs=frozenset(data.get("also_disqualified_orgs", ())),
            required_orgs=frozenset(data.get("required_orgs", ())),
        )

    @classmethod
    def _from_data_v2(cls, data: dict[str, Any]) -> VerifierPolicy:
        """A policy_schema 2 file: every check schema 1 makes, and a directory read row by row."""
        for label, instead in (
            ("also_disqualified_orgs", "also_disqualified_legal_entities"),
            ("required_orgs", "required_legal_entities"),
        ):
            if label in data:
                raise InvalidPolicyError(
                    f"{label!r} names organizations by label, and policy_schema 2 counts "
                    f"separation over legal entities. Refused rather than mixed: name them in "
                    f"{instead!r}."
                )
        for field in ("legal_entities", "service_bindings", "log_roles"):
            if not isinstance(data.get(field), list):
                raise InvalidPolicyError(
                    f"a policy_schema 2 file states {field} as a list, even an empty one, and "
                    f"this one has {type(data.get(field)).__name__}"
                )
        for field in ("also_disqualified_legal_entities", "required_legal_entities"):
            value = data.get(field)
            if value is None:
                continue
            if not isinstance(value, list):
                raise InvalidPolicyError(
                    f"{field!r} must be a list of legal entity ids, not {type(value).__name__}. "
                    "Written as a bare string it becomes a set of single characters, and nothing "
                    "named in it is excluded."
                )
            if not all(_text(item) for item in value):
                raise InvalidPolicyError(f"{field!r} holds an empty or non-string legal entity id")
        _check_as_of(data)
        _refuse_unknown(data, cls._KNOWN_V2)
        _check_windows(data)
        directory = TrustDirectory(
            legal_entities=tuple(
                LegalEntity(**_row(row, "legal entity", _ENTITY_KEYS))
                for row in data["legal_entities"]
            ),
            service_bindings=tuple(
                ServiceBinding(**_row(row, "service binding", _BINDING_KEYS, _BINDING_OPTIONAL))
                for row in data["service_bindings"]
            ),
            log_roles=tuple(
                LogRole(**_row(row, "log role", _ROLE_KEYS, _ROLE_OPTIONAL))
                for row in data["log_roles"]
            ),
        )
        return cls(
            **_shared_fields(data),
            policy_schema=2,
            directory=directory,
            also_disqualified_legal_entities=frozenset(
                data.get("also_disqualified_legal_entities", ())
            ),
            required_legal_entities=frozenset(data.get("required_legal_entities", ())),
        )


def _check_as_of(data: dict[str, Any]) -> None:
    # `as_of` decides which trust roots were valid, and `TrustRoot.valid_at` fails CLOSED
    # on a time it cannot read — correctly. The consequence was not correct: every
    # cosignature dropped silently and the report said "0 distinct registered
    # cosignatures", "organizational_separation FAILED", "bundle: INVALID". That is an
    # accusation of forgery against the operator, produced by a typo in the READER's own
    # file. This module built `unstated`, the `----` marker, NOT VERIFIED and exit 3 for
    # exactly the difference between those two things, and none of them fired.
    #
    # Refused rather than rendered as `unstated`, because it is neither: the court DID
    # state a time and spelled it wrong, and the only honest answer is to say so.
    stamp = data.get("as_of")
    if stamp is not None:
        if not isinstance(stamp, str):
            raise InvalidPolicyError(
                f"'as_of' must be an RFC 3339 timestamp, not {type(stamp).__name__}"
            )
        try:
            datetime.fromisoformat(stamp)
        except ValueError as exc:
            raise InvalidPolicyError(
                f"'as_of' is not a timestamp this verifier can read: {stamp!r}. "
                "Refused rather than used, because a time nobody can read makes every "
                "trust root invalid and the report would then say the EVIDENCE failed "
                "\u2014 which would be an accusation against the operator for a typo in "
                "this file. Use RFC 3339, e.g. '2026-08-24T18:00:00+00:00'."
            ) from exc


def _refuse_unknown(data: dict[str, Any], known: frozenset[str]) -> None:
    unknown = sorted(set(data) - known)
    if unknown:
        raise InvalidPolicyError(
            f"this policy asks for something this verifier does not understand: "
            f"{', '.join(repr(k) for k in unknown)}"
            + (
                f". Did you mean {_nearest(unknown[0], known)!r}?"
                if _nearest(unknown[0], known)
                else ""
            )
            + ". Refused rather than ignored: a demand that is silently dropped verifies as "
            "though it had been met."
        )


def _check_windows(data: dict[str, Any]) -> None:
    # Every validity window in the registry, for the reason `as_of` above is checked:
    # `TrustRoot.valid_at` fails CLOSED on a time it cannot read, which is correct, and
    # the consequence is not. A typo in ONE row's `not_before` drops that cosignature
    # silently, the quorum falls short, and the report says the EVIDENCE failed —
    # an accusation against the operator, produced by the reader's own file. That is
    # what `unstated`, `----` and exit 3 exist to separate, and none of them fire for a
    # date nobody can parse.
    #
    # Refused rather than rendered as unstated, exactly as `as_of` is: the court DID
    # state a window and spelled it wrong, and the only honest answer is to say so.
    for row in data["trusted_registry"]:
        _window(row)


def _shared_fields(data: dict[str, Any]) -> dict[str, Any]:
    """The fields both schemas read the same way, in the order they were always read."""
    anchor = data.get("tsa_anchor")
    return {
        "trusted_registry": registry_from_list(data["trusted_registry"]),
        "trusted_logs": tuple(
            # operator_org is read with [] and not .get(): a policy file that omits it cannot be
            # loaded at all, rather than loading as a policy that disqualifies nobody.
            TrustedLog(
                row["origin"],
                tuple(_b64d(k) for k in row["public_keys"]),
                row["operator_org"],
            )
            for row in data.get("trusted_logs", ())
        ),
        "as_of": data.get("as_of"),
        "tsa_anchor": None if anchor is None else _b64d(anchor),
        "trusted_tsa_keys": tuple(_b64d(k) for k in data.get("trusted_tsa_keys", ())),
        "require_qualified": data.get("require_qualified", False),
        "tsa_is_accredited_qtsp": data.get("tsa_is_accredited_qtsp", False),
        "require_anchor": data.get("require_anchor", True),
        "min_quorum": data.get("min_quorum", 1),
        "min_separated": data.get("min_separated", 1),
        "min_witness_last_seen": data.get("min_witness_last_seen"),
    }


def _directory_json(policy: VerifierPolicy, directory: TrustDirectory) -> dict[str, Any]:
    """The schema-2 fields, written so that from_json reads back the same policy."""
    return {
        "policy_schema": policy.policy_schema,
        "legal_entities": [{"id": entity.id, "name": entity.name} for entity in directory.legal_entities],
        "service_bindings": [
            {
                key: value
                for key, value in (
                    ("kind", binding.kind),
                    ("legal_entity", binding.legal_entity),
                    ("environment", binding.environment),
                    ("not_before", binding.not_before),
                    ("not_after", binding.not_after),
                    ("witness_id", binding.witness_id),
                    ("org", binding.org),
                    ("host_id", binding.host_id),
                )
                if value is not None
            }
            for binding in directory.service_bindings
        ],
        "log_roles": [
            {
                key: value
                for key, value in (
                    ("origin", role.origin),
                    ("mode", role.mode),
                    ("environment", role.environment),
                    ("host_id", role.host_id),
                    ("deployer_as_stated", role.deployer_as_stated),
                )
                if value is not None
            }
            for role in directory.log_roles
        ],
        "also_disqualified_legal_entities": sorted(policy.also_disqualified_legal_entities),
        "required_legal_entities": sorted(policy.required_legal_entities),
    }
