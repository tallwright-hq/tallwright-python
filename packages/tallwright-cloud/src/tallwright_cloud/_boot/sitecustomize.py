# SPDX-License-Identifier: Apache-2.0
"""Imported at the start of every Python that ``tallwright-run`` starts (``run.py``), before the program.

First the ``sitecustomize`` this one stands in front of, if there is one further along the path: the program's
environment is set up as it would be without ``tallwright-run``. Then ``tallwright_cloud.init()``.

Neither stops the program. A ``sitecustomize`` that raises is said on standard error, as Python says it, and an
``init()`` that cannot record (no key, evidence it cannot keep) logs why, which reaches standard error too while the
program has not set up its logging yet; the program then runs, and is not recorded. Anything ``init()`` still raises
is said there as well.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import sys


def _chain() -> None:
    """The next ``sitecustomize`` on ``sys.path``, run as Python would have run it."""
    here = os.path.dirname(os.path.abspath(__file__))
    further = [entry for entry in sys.path if os.path.abspath(entry or os.curdir) != here]
    spec = importlib.machinery.PathFinder.find_spec("sitecustomize", further)
    if spec is None or spec.loader is None:
        return
    module = importlib.util.module_from_spec(spec)
    sys.modules["sitecustomize"] = module  # what `import sitecustomize` gives from now on, as without this one
    try:
        spec.loader.exec_module(module)
    except Exception as failed:  # noqa: BLE001 - as site.py does: said, and the start goes on
        sys.stderr.write(f"Error in sitecustomize; set PYTHONVERBOSE for traceback:\n{type(failed).__name__}: {failed}\n")


def _start() -> None:
    try:
        import tallwright_cloud  # noqa: PLC0415 - imported once the program's own sitecustomize has run

        tallwright_cloud.init()
    except Exception as failed:  # noqa: BLE001 - the program runs unrecorded rather than not at all, and is told
        sys.stderr.write(f"tallwright-run: not recording: {type(failed).__name__}: {failed}\n")


_chain()
_start()
