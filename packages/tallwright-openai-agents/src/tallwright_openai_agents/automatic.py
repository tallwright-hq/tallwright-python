# SPDX-License-Identifier: Apache-2.0
"""Turned on by ``tallwright_cloud.init()``: every ``Runner`` run records, without ``hooks=`` of its own.

The established shape (Sentry's OpenAI Agents integration, Datadog's): the SDK's ``init`` turns recording on
for the framework, and the agent code keeps no line of its own. Here that is ``Runner.run``, ``run_sync`` and
``run_streamed``: each is given :class:`TallwrightHooks` when it is called without hooks, and the hooks it was
given and ours, one after the other, when it was given some. A run that passes ``TallwrightHooks`` itself is
left as it is. The run happens inside ``tallwright_cloud.hub.recorded_by("openai-agents")``: the OpenAI client
the SDK calls underneath is not recorded a second time by ``tallwright_cloud.init()``.
"""

from __future__ import annotations

from typing import Any

from agents import RunHooks, Runner
from tallwright_cloud.hub import recorded_by

from .hooks import TallwrightHooks

_MARK = "__tallwright_auto__"
_RUNS = ("run", "run_sync", "run_streamed")


class _Both(RunHooks[Any]):
    """The hooks a run was given, then ours: every hook of the SDK is called on both, theirs first."""

    def __init__(self, theirs: RunHooks[Any], ours: TallwrightHooks) -> None:
        self._theirs = theirs
        self._ours = ours


def _both(name: str) -> Any:
    async def hook(self: _Both, *args: Any, **kwargs: Any) -> None:
        await getattr(self._theirs, name)(*args, **kwargs)
        await getattr(self._ours, name)(*args, **kwargs)

    hook.__name__ = name
    return hook


for _name in [n for n in dir(RunHooks) if n.startswith("on_")]:
    setattr(_Both, _name, _both(_name))


def _with_ours(given: RunHooks[Any] | None, client: Any) -> RunHooks[Any]:
    if isinstance(given, TallwrightHooks) or isinstance(given, _Both):
        return given
    ours = TallwrightHooks(client)
    return ours if given is None else _Both(given, ours)


def _run(name: str, original: Any, client: Any) -> Any:
    """``original`` given our hooks, inside ``recorded_by``: ``run`` awaited in it, the other two called in it.

    ``run_sync`` and ``run_streamed`` start the run's task inside the block, and a task keeps the context it was
    started in, so every model call of the run is made inside it.
    """
    if name == "run":

        async def awaited(cls: type[Any], /, *args: Any, hooks: RunHooks[Any] | None = None, **kwargs: Any) -> Any:
            with recorded_by("openai-agents"):
                return await original(cls, *args, hooks=_with_ours(hooks, client), **kwargs)

        return awaited

    def called(cls: type[Any], /, *args: Any, hooks: RunHooks[Any] | None = None, **kwargs: Any) -> Any:
        with recorded_by("openai-agents"):
            return original(cls, *args, hooks=_with_ours(hooks, client), **kwargs)

    return called


def auto(client: Any) -> None:
    """Every ``Runner`` run from now on records into ``client`` (``tallwright_cloud.recorder``)."""
    for name in _RUNS:
        held = Runner.__dict__.get(name)
        original = getattr(held, "__func__", None)
        if original is None or getattr(original, _MARK, False):
            continue
        run = _run(name, original, client)
        run.__name__ = name
        run.__doc__ = original.__doc__
        setattr(run, _MARK, True)
        setattr(Runner, name, classmethod(run))
