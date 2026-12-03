# SPDX-License-Identifier: Apache-2.0
"""What ``init()`` turns on, turned on where the program imports it: ``init()`` itself imports nothing for it.

The established shape: wrapt's post-import hooks and ddtrace's module watchdog. A module the program has imported
already is patched at once; one it imports later is patched right after its own code has run, before the import
that asked for it returns; one it never imports is never imported. ``init()`` runs first in a voice agent's
entrypoint, on its event loop, and an import there is a wait at every call's start: on a LiveKit voice agent's
staging call (2026-12-03), LiveKit's loop monitor measured 0.2 s for ``openai.resources.responses``, which that
agent never used.

- :func:`when_imported` ``(name, hook)``: ``hook(module)`` now if ``name`` is imported, else once it is. Each hook
  runs once.
- Watching costs an import one lookup in a dict, and only a watched module's own import goes further: the finder
  asks the others for its spec and wraps its loader for that one import, putting the original loader back on
  the module before its code runs.
- A hook that raises is logged and the import goes on: what records a module never stops the program using it.
"""

from __future__ import annotations

import importlib.abc
import logging
import sys
import threading
from collections.abc import Callable, Sequence
from importlib.machinery import ModuleSpec
from types import ModuleType
from typing import Any

LOG = logging.getLogger("tallwright_cloud")

#: Called with a module once it is imported.
Hook = Callable[[ModuleType], None]

#: The hooks waiting for each module name.
_waiting: dict[str, list[Hook]] = {}
_lock = threading.RLock()
#: The names this thread is finding a spec for now: the finder asks the others, never itself again.
_finding = threading.local()


def when_imported(name: str, hook: Hook) -> None:
    """``hook(module)`` now if the module ``name`` is imported, else right after the program imports it; once."""
    with _lock:
        module = sys.modules.get(name)
        if module is None:
            _waiting.setdefault(name, []).append(hook)
            if not any(isinstance(finder, _Watcher) for finder in sys.meta_path):
                sys.meta_path.insert(0, _Watcher())
            return
    _run(name, hook, module)


def waiting(name: str) -> bool:
    """Whether a hook waits for ``name`` to be imported."""
    with _lock:
        return bool(_waiting.get(name))


def _run(name: str, hook: Hook, module: ModuleType) -> None:
    try:
        hook(module)
    except Exception as failed:  # noqa: BLE001 - recording a module must never stop its import
        LOG.warning("%s was imported, and what records it could not be turned on: %s", name, failed)


def _imported(name: str, module: ModuleType) -> None:
    with _lock:
        hooks = _waiting.pop(name, [])
    for hook in hooks:
        _run(name, hook, module)


class _Loader(importlib.abc.Loader):
    """A watched module's own loader, for its one import: runs its code, then the hooks waiting for it."""

    def __init__(self, loader: Any, name: str) -> None:
        self._loader = loader
        self._name = name

    def create_module(self, spec: ModuleSpec) -> ModuleType | None:
        made: ModuleType | None = self._loader.create_module(spec)
        return made

    def exec_module(self, module: ModuleType) -> None:
        # The module keeps its own loader: what reads its source or its resources later never meets this one.
        module.__loader__ = self._loader
        if module.__spec__ is not None:
            module.__spec__.loader = self._loader
        self._loader.exec_module(module)
        _imported(self._name, module)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._loader, name)


class _Watcher(importlib.abc.MetaPathFinder):
    """First on ``sys.meta_path``: steps in for a watched module's import only, and finds nothing itself."""

    def find_spec(self, fullname: str, path: Sequence[str] | None, target: ModuleType | None = None) -> ModuleSpec | None:
        if fullname not in _waiting:
            return None
        finding: set[str] = _finding.__dict__.setdefault("names", set())
        if fullname in finding:
            return None
        finding.add(fullname)
        try:
            spec: ModuleSpec | None = None
            for finder in list(sys.meta_path):
                find = getattr(finder, "find_spec", None)
                if isinstance(finder, _Watcher) or find is None:
                    continue
                spec = find(fullname, path, target)
                if spec is not None:
                    break
        finally:
            finding.discard(fullname)
        if spec is None or spec.loader is None or not hasattr(spec.loader, "exec_module"):
            return spec
        spec.loader = _Loader(spec.loader, fullname)
        return spec
