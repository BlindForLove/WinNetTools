"""Entry point script for WinNetTools (used both directly and by PyInstaller)."""

from __future__ import annotations

import os
import sys


def _ensure_src_on_path() -> None:
    if getattr(sys, "frozen", False):
        return
    repo_root = os.path.dirname(os.path.abspath(__file__))
    src_dir = os.path.join(repo_root, "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)


def main() -> None:
    _ensure_src_on_path()
    from winnettools.app import main as app_main

    app_main()


if __name__ == "__main__":
    main()
