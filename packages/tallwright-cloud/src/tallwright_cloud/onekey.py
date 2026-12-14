# SPDX-License-Identifier: Apache-2.0
"""One key for every end customer: the account's recording key, and each customer's key derived from it.

The established shape (Sentry's DSN, PostHog's project key): an account sets ONE value where its agents
run, and every event names the end customer it is about. Here each end customer is more than a field —
it has its own Environment, its own log and its own countersignature — so the one key DERIVES each
customer's own recording key, ``fk_`` and the HMAC-SHA256 of the customer's reference under it, and
records with that. The fleet host never sees the account's key or the customer's reference; the door
still learns the Environment from the key alone.

**One value.** The key is ``tw_<book>_<secret>``: it carries the book it records into, so the ingest
address follows from it (``https://ingest.tallwright.com/<book>``), and nothing else has to be set.

**Made on first use.** The first time a customer's key is refused (401: no Environment holds it yet),
:class:`Customers` asks the backoffice, ``POST /v1/customers``, for that customer's Environment: found and
opened to the derived key, or made — with every check the backoffice applies to a new Environment — and
the record is sent again. A 404 that is not the door's own answer (no body, or none of its JSON) is the
host's, for an account whose book is not there yet, and is met the same way; a 404 the door itself
answers keeps its meaning. A refusal the backoffice states (the company's details before a fourth
Environment, a closed Environment) is said in the problem and the records stay pending; one that decides
nothing is tried again later, as any answer that decides nothing is.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
import re
from base64 import urlsafe_b64encode
from collections.abc import Callable
from typing import Literal

from . import local, transport
from .client import Problem, Tallwright
from .environments import Environments
from .ids import checked_ref
from .sender import Flushed
from .store import EvidenceStore

#: ``tw_``, the book id (``b`` and 26 of base32, derived from the account's UUID), ``_``, 43 of base64url.
RECORD_KEY = re.compile(r"^tw_([be][a-z2-7]{26})_([A-Za-z0-9_-]{43})$")
#: What the derivation is bound to. Pinned by a test vector the backoffice carries too (lib/record-keys.ts).
CONTEXT = "tallwright/customer-key/v1\n"
INGEST = "https://ingest.tallwright.com"
APP = "https://app.tallwright.com"

#: What asking for a customer's Environment came to: done, or why not and whether to try again later.
Provisioned = None | tuple[Literal["retry", "stop"], str]


def is_record_key(key: str) -> bool:
    return bool(RECORD_KEY.fullmatch(key))


def ingest_of(key: str) -> str | None:
    """The door a recording key records through, named by the book it carries; None for any other key."""
    found = RECORD_KEY.fullmatch(key)
    return f"{INGEST}/{found.group(1)}" if found else None


#: The longest name the backoffice gives an Environment, trimmed.
NAME_LIMIT = 60


def display_name(name: object) -> str:
    """``name`` trimmed, when it is what the backoffice takes for an Environment's name: 1 to 60 characters."""
    if not isinstance(name, str):
        raise TypeError(f"a customer's name is text, not {type(name).__name__}")
    trimmed = name.strip()
    if not 1 <= len(trimmed) <= NAME_LIMIT:
        raise ValueError(f"a customer's name is what your screens call it, 1 to {NAME_LIMIT} characters once trimmed")
    return trimmed


def customer_key(record_key: str, customer: str) -> str:
    """The end customer's own recording key, derived from the account's recording key."""
    mac = hmac.new(record_key.encode("ascii"), (CONTEXT + customer).encode("utf-8"), hashlib.sha256).digest()
    return "fk_" + urlsafe_b64encode(mac).decode("ascii").rstrip("=")


class Customers:
    """Every end customer's client, each recording under the key derived for it, from one recording key.

    ``key`` is the account's recording key (``tw_…``), ``evidence`` the store every customer's evidence
    lives in, each beneath its own reference. ``ingest`` and ``app`` default to the addresses the key and
    this package name, and to ``TALLWRIGHT_INGEST`` and ``TALLWRIGHT_APP`` when those are set. ``names``, given a
    customer's reference, gives the name the backoffice names its Environment by when it makes it, or None.
    """

    def __init__(
        self,
        key: str,
        evidence: str | os.PathLike[str] | EvidenceStore,
        *,
        ingest: str | None = None,
        app: str | None = None,
        timeout: float = 30.0,
        on_problem: Problem | None = None,
        names: Callable[[str], str | None] | None = None,
    ) -> None:
        # Test mode (`local.py`): the door is `tallwright-cloud dev` on this computer, each customer's key is
        # `local.<customer>`, and there is no backoffice to make an Environment in.
        self._local = key == local.KEY
        found = RECORD_KEY.fullmatch(key)
        if found is None and not self._local:
            raise ValueError("this is not an account's recording key (tw_…); make one on Settings · Account keys")
        self._key = transport.Key(key)
        del key  # from here on no frame holds the key, only its Key, whose repr is its face
        door = local.INGEST if found is None else f"{INGEST}/{found.group(1)}"
        self.url = (ingest or os.environ.get("TALLWRIGHT_INGEST") or door).rstrip("/")
        self.app = (app or os.environ.get("TALLWRIGHT_APP") or APP).rstrip("/")
        transport.checked_address(self.app, "the backoffice")
        self._timeout = timeout
        self._names = names
        self._environments = Environments(
            self.url,
            self._derived,
            evidence,
            timeout=timeout,
            on_problem=on_problem,
            provision_for=None if self._local else self._provision_for,
        )

    def __repr__(self) -> str:
        return f"Customers(url={self.url!r}, key={self._key!r})"

    def client(self, customer: str) -> Tallwright:
        """The client of ``customer``'s Environment, made on the first record if there is none yet."""
        return self._environments.client(customer)

    def flush(self, timeout: float | None = 30.0) -> Flushed:
        """Wait up to ``timeout`` seconds for what every customer's client submitted; what is still to be sent."""
        return self._environments.flush(timeout)

    def close(self, timeout: float | None = 10.0) -> Flushed:
        """Flush, and end the one sending thread every customer's client shares."""
        return self._environments.close(timeout)

    def _derived(self, customer: str) -> str:
        if self._local:
            return local.key_for(customer)
        return customer_key(self._key.reveal(), customer)

    def _provision_for(self, customer: str) -> Callable[[], Provisioned]:
        return lambda: self._provision(customer)

    def _provision(self, customer: str) -> Provisioned:
        """Ask the backoffice for this customer's Environment, opened to its derived key."""
        ref = checked_ref(customer)
        name = self._names(ref) if self._names is not None else None
        body = json.dumps({"customer": ref} | ({"name": name} if name else {})).encode("utf-8")
        try:
            status, raw, _ = transport.exchange(
                "POST", f"{self.app}/v1/customers", self._key, body, "application/json", self._timeout, transport.MAX_ANSWER
            )
        except (OSError, http.client.HTTPException) as failed:
            return "retry", f"the backoffice could not be asked for {ref}'s Environment ({type(failed).__name__})"
        answer = transport.object_in(raw) or {}
        said = answer.get("error") if isinstance(answer.get("error"), str) else "without the backoffice's sentence"
        if status in (200, 201):
            return None
        if status in (408, 425, 429) or status >= 500:
            return "retry", f"the backoffice answered {status} for {ref}'s Environment ({said})"
        return "stop", f"{ref}'s Environment: the backoffice answered {status} ({said})"
