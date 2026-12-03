# SPDX-License-Identifier: Apache-2.0
"""Every framework :func:`~tallwright_cloud.init` finds is recorded, without a line of its own.

The established shape: Sentry's default integrations and Datadog's automatic instrumentation turn on what
is installed when the SDK starts. Here each framework's integration lives in its own package, installed
as an extra of this one (``pip install "tallwright-cloud[langgraph]"``…), and each package says how it turns
itself on, in a function
called ``auto``. This module only finds them: a framework that is installed, with its integration beside
it, is turned on; one without its integration is named in the log with the line that installs it. The
OpenAI and Anthropic clients, called directly by an agent built without a framework, are recorded by this
package itself (``providers``), whenever the client is installed.

Call ``init()`` as early as the established SDKs ask, before your agent framework is imported or used:
what is turned on is the framework's own entry point (``create_agent``, ``Runner.run``, an MCP session's
``initialize``, the tracer provider), and code that took a reference to it before is not changed.

**Nothing is imported for it.** A framework is installed when Python can find it, which imports nothing; an
integration is turned on when the program imports its framework, at once if it has already (``imports.py``).
So ``init()`` costs no import of a framework the program never uses, and none at all on a voice agent's event
loop beyond this package's own.
"""

from __future__ import annotations

import functools
import logging
import sys
from importlib import import_module
from importlib.machinery import PathFinder
from importlib.util import find_spec
from types import ModuleType
from typing import Any

from . import imports

LOG = logging.getLogger("tallwright_cloud")

#: What records the model clients called directly: this package, with nothing more to install.
BUILT_IN = "tallwright-cloud"

#: The integrations: what pip installs, the module it brings, and the package whose presence means the
#: framework is in use.
KNOWN: tuple[tuple[str, str, str], ...] = (
    ("tallwright-langgraph", "tallwright_langgraph", "langchain"),
    ("tallwright-openai-agents", "tallwright_openai_agents", "agents"),
    ("tallwright-mcp", "tallwright_mcp", "mcp"),
    ("tallwright-otel", "tallwright_otel", "opentelemetry.sdk"),
    (BUILT_IN, "tallwright_cloud.providers.openai", "openai"),
    (BUILT_IN, "tallwright_cloud.providers.anthropic", "anthropic"),
)


#: Where an integration is turned on, when that is not its framework's own import: the module the program imports
#: to use what the integration records (LangChain's agents, OpenTelemetry's tracer provider). Found without an
#: import, by the framework's name in ``KNOWN``.
TRIGGERS = {"tallwright-langgraph": "langchain.agents", "tallwright-otel": "opentelemetry.sdk.trace"}


def install_line(package: str) -> str:
    """The line that installs an integration: this package with it as its extra, as ``sentry-sdk[fastapi]``."""
    return f'pip install "{BUILT_IN}[{package.removeprefix("tallwright-")}]"'


def _installed(name: str) -> bool:
    """Whether Python can find ``name``, without importing it or a package above it: ``find_spec`` on a dotted name
    imports its parents, so a submodule is looked for in its parent's folders instead."""
    parts = name.split(".")
    try:
        spec = find_spec(parts[0])
        for depth in range(2, len(parts) + 1):
            if spec is None or spec.submodule_search_locations is None:
                return False
            try:
                spec = PathFinder.find_spec(".".join(parts[:depth]), list(spec.submodule_search_locations))
            except KeyError:
                # Found, as a namespace package: its path is made from its parent's module, which is not imported.
                return depth == len(parts)
    except (ImportError, ValueError):
        return False
    return spec is not None


def enable(recorder: Any) -> tuple[str, ...]:
    """Turn on every integration whose framework is installed; the names of those turned on: the pip name of an
    integration's package, or the client's for one this package records itself (``openai``, ``anthropic``).

    Nothing the program has not imported is imported here (``imports.py``). A framework the program imported
    already is turned on now; one it imports later is turned on right after its import, and is named here all the
    same. The model clients' modules are waited for by this package's own, which imports nothing of the client.
    """
    on: list[str] = []
    for package, module, framework in KNOWN:
        if not _installed(framework):
            continue
        if not _installed(module):
            LOG.info("%s is installed and not recorded: %s, and init() turns it on", framework, install_line(package))
            continue
        name = framework if package == BUILT_IN else package
        trigger = TRIGGERS.get(package, framework)
        if package == BUILT_IN or trigger in sys.modules:
            if _turned_on(package, module, recorder):
                on.append(name)
            continue
        imports.when_imported(trigger, functools.partial(_on_import, package, module, recorder))
        on.append(name)
    return tuple(on)


def _on_import(package: str, module: str, recorder: Any, _framework: ModuleType) -> None:
    _turned_on(package, module, recorder)


def _turned_on(package: str, module: str, recorder: Any) -> bool:
    """Turn one integration on, now; whether it was. What stops it is said, and stops no other."""
    try:
        auto = getattr(import_module(module), "auto", None)
        if auto is None:
            LOG.warning("%s is older than this tallwright-cloud and cannot be turned on: upgrade it", package)
            return False
        auto(recorder)
    except Exception as failed:  # noqa: BLE001 - one integration that cannot start must not stop the others
        LOG.warning("%s was not turned on: %s", package, failed)
        return False
    return True
