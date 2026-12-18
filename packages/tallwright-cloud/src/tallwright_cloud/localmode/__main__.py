# SPDX-License-Identifier: Apache-2.0
"""``python -m tallwright_cloud.localmode``: Local Mode in the background, as ``local.start`` runs it.

It says nothing of what is recorded: its output goes to a file (``local-mode.log``), which holds what went wrong
and never what an agent said.
"""

from __future__ import annotations

import argparse

from .. import local
from .server import serve


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=local.PORT)
    serve(local.home(), parser.parse_args().port, say=lambda line: None)


if __name__ == "__main__":
    main()
