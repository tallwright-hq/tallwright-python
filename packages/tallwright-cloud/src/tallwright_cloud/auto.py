# SPDX-License-Identifier: Apache-2.0
"""Every framework :func:`~tallwright_cloud.init` finds is recorded, without a line of its own.

The established shape: Sentry's default integrations and Datadog's automatic instrumentation turn on what
is installed when the SDK starts. Here each framework's integration lives in its own package, installed
with it (``pip install tallwright-langgraph``…), and each package says how it turns itself on, in a function
called ``auto``. This module only finds them: a framework that is installed, with its integration beside
it, is turned on; one without its integration is named in the log with the line that installs it.

Call ``init()`` as early as the established SDKs ask, before your agent framework is imported or used:
what is turned on is the framework's own entry point (``create_agent``, ``Runner.run``, an MCP session's
``initialize``, the tracer provider), and code that took a reference to it before is not changed.
"""

from __future__ import annotations

import logging
from importlib import import_module
from importlib.util import find_spec
from typing import Any

LOG = logging.getLogger("tallwright_cloud")

#: The integrations: what pip installs, the module it brings, and the package whose presence means the
#: framework is in use.
KNOWN: tuple[tuple[str, str, str], ...] = (
    ("tallwright-langgraph", "tallwright_langgraph", "langchain"),
    ("tallwright-openai-agents", "tallwright_openai_agents", "agents"),
    ("tallwright-mcp", "tallwright_mcp", "mcp"),
    ("tallwright-otel", "tallwright_otel", "opentelemetry.sdk"),
)


def _installed(name: str) -> bool:
    try:
        return find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def enable(recorder: Any) -> tuple[str, ...]:
    """Turn on every integration whose framework is installed; the pip names of those turned on."""
    on: list[str] = []
    for package, module, framework in KNOWN:
        if not _installed(framework):
            continue
        if not _installed(module):
            LOG.info("%s is installed and not recorded: pip install %s, and init() turns it on", framework, package)
            continue
        try:
            auto = getattr(import_module(module), "auto", None)
            if auto is None:
                LOG.warning("%s is older than this tallwright-cloud and cannot be turned on: upgrade it", package)
                continue
            auto(recorder)
        except Exception as failed:  # noqa: BLE001 - one integration that cannot start must not stop the others
            LOG.warning("%s was not turned on: %s", package, failed)
            continue
        on.append(package)
    return tuple(on)
