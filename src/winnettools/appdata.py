"""Carpeta de datos de la aplicación en %APPDATA% y migración desde el nombre anterior."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from winnettools import __app_name__

LEGACY_DIR_NAME = "NetworkGUI"  # nombre del proyecto hasta la v1.0.1


def _appdata_base() -> Path:
    return Path(os.environ.get("APPDATA") or str(Path.home()))


def migrate_legacy_data() -> bool:
    """Copia %APPDATA%\\NetworkGUI a %APPDATA%\\WinNetTools si aún no existe.

    Se copia (no se mueve) para no perder nada si algo falla. Devuelve True si migró.
    """
    base = _appdata_base()
    legacy, current = base / LEGACY_DIR_NAME, base / __app_name__
    if current.exists() or not legacy.is_dir():
        return False
    try:
        shutil.copytree(legacy, current)
        return True
    except OSError:
        return False
