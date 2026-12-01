# SPDX-License-Identifier: Apache-2.0
"""Turned on by ``tallwright_cloud.init()``: every agent ``create_agent`` makes gets the middleware, last.

The established shape (Sentry's LangChain integration, Datadog's): the SDK's ``init`` turns the framework's
recording on, and the agent code keeps no line of its own. Here that is ``langchain.agents.create_agent``:
replaced by one that appends :class:`TallwrightMiddleware` to the agent's middleware, last in the list as
its README asks, unless the list holds one already. Code that imported ``create_agent`` before ``init()``
holds the function as it was, which is why ``init()`` comes first.
"""

from __future__ import annotations

import functools
from typing import Any

from .middleware import TallwrightMiddleware

_MARK = "__tallwright_auto__"


def auto(client: Any) -> None:
    """Every agent made with ``create_agent`` from now on records into ``client`` (``tallwright_cloud.recorder``)."""
    import langchain.agents as agents
    import langchain.agents.factory as factory

    original = factory.create_agent
    if getattr(original, _MARK, False):
        return

    @functools.wraps(original)
    def create_agent(*args: Any, middleware: Any = (), **kwargs: Any) -> Any:
        given = list(middleware or ())
        if not any(isinstance(one, TallwrightMiddleware) for one in given):
            given.append(TallwrightMiddleware(client))
        return original(*args, middleware=given, **kwargs)

    setattr(create_agent, _MARK, True)
    factory.create_agent = create_agent
    agents.create_agent = create_agent
