# SPDX-License-Identifier: Apache-2.0
"""Turned on by ``tallwright_cloud.init()``: every MCP client session records its tool calls once initialized.

The established shape (Sentry's MCP integration, Datadog's): the SDK's ``init`` turns recording on for the
framework, and the agent code keeps no line of its own. Here that is ``ClientSession.initialize``: once a
session is initialized, it is instrumented (:func:`instrument`) under the name the server gave itself in its
answer, so every ``call_tool`` through it is recorded. A session instrumented by hand is left as it is, and
:func:`instrument` called by hand on a session instrumented here replaces what was chosen here with what it asks
(``fail_closed``, the server's name, the client).

The MCP SDK is imported by :func:`auto`, which ``init()`` calls only once the program has imported it, never by
this module: ``import tallwright_mcp`` needs no MCP SDK, as :func:`instrument` needs none.
"""

from __future__ import annotations

import functools
from typing import Any

from .session import instrument_automatically

_MARK = "__tallwright_auto__"


def auto(client: Any) -> None:
    """Every MCP client session initialized from now on records into ``client`` (``tallwright_cloud.recorder``)."""
    from mcp import ClientSession  # noqa: PLC0415 - the framework's, imported where it is patched and not before

    original = ClientSession.initialize
    if getattr(original, _MARK, False):
        return

    @functools.wraps(original)
    async def initialize(self: Any, *args: Any, **kwargs: Any) -> Any:
        answer = await original(self, *args, **kwargs)
        # `server_info` from the MCP SDK 2.x, `serverInfo` before it.
        info = getattr(answer, "server_info", None) or getattr(answer, "serverInfo", None)
        server = getattr(info, "name", None) or "mcp"
        instrument_automatically(self, client=client, server=str(server))
        return answer

    setattr(initialize, _MARK, True)
    ClientSession.initialize = initialize  # type: ignore[method-assign]
