"""Module entrypoint for `python -m upgrade_atlas`."""

from __future__ import annotations

import sys

from upgrade_atlas.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
