# SPDX-License-Identifier: Apache-2.0
"""Turned on by ``tallwright_cloud.init()``: every ``Runner`` run records, without ``hooks=`` of its own.

The established shape (Sentry's OpenAI Agents integration, Datadog's): the SDK's ``init`` turns recording on
for the framework, and the agent code keeps no line of its own. Here that is ``Runner.run``, ``run_sync`` and
``run_streamed``: each is given :class:`TallwrightHooks` when it is called without hooks, and the hooks it was
given and ours, one after the other, when it was given some. A run that passes ``TallwrightHooks`` itself is
left as it is.
"""

from __future__ import annotations

from typing import Any

from agents import RunHooks, Runner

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


def auto(client: Any) -> None:
    """Every ``Runner`` run from now on records into ``client`` (``tallwright_cloud.recorder``)."""
    for name in _RUNS:
        held = Runner.__dict__.get(name)
        original = getattr(held, "__func__", None)
        if original is None or getattr(original, _MARK, False):
            continue

        def run(cls: type[Any], /, *args: Any, _original: Any = original, hooks: RunHooks[Any] | None = None, **kwargs: Any) -> Any:
            return _original(cls, *args, hooks=_with_ours(hooks, client), **kwargs)

        run.__name__ = name
        run.__doc__ = original.__doc__
        setattr(run, _MARK, True)
        setattr(Runner, name, classmethod(run))
