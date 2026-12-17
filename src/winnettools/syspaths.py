"""Resolución segura de rutas absolutas de ejecutables del sistema bajo System32.

Evita vulnerabilidades de binary planting cuando el ejecutable elevado se lanza desde
directorios escribibles por el usuario (por ejemplo, Descargas).
"""

from __future__ import annotations

import ctypes
import os
import sys
from functools import lru_cache


@lru_cache(maxsize=1)
def get_system32_dir() -> str:
    """Devuelve la ruta absoluta de System32 usando GetSystemDirectoryW con respaldo SystemRoot."""
    if sys.platform == "win32":
        try:
            kernel32 = ctypes.windll.kernel32
            size = 260
            buf = ctypes.create_unicode_buffer(size)
            length = kernel32.GetSystemDirectoryW(buf, size)
            if length > size:
                buf = ctypes.create_unicode_buffer(length + 1)
                length = kernel32.GetSystemDirectoryW(buf, length + 1)
            if length > 0 and buf.value:
                return os.path.abspath(buf.value)
        except Exception:
            pass

    sys_root = (
        os.environ.get("SystemRoot")
        or os.environ.get("WINDIR")
        or r"C:\Windows"
    )
    return os.path.abspath(os.path.join(sys_root, "System32"))


def system32_path(*parts: str) -> str:
    """Construye una ruta absoluta dentro de System32."""
    return os.path.join(get_system32_dir(), *parts)


def powershell_exe() -> str:
    """Ruta absoluta de Windows PowerShell bajo System32."""
    return system32_path("WindowsPowerShell", "v1.0", "powershell.exe")


def netsh_exe() -> str:
    """Ruta absoluta de netsh.exe bajo System32."""
    return system32_path("netsh.exe")


def ipconfig_exe() -> str:
    """Ruta absoluta de ipconfig.exe bajo System32."""
    return system32_path("ipconfig.exe")


def ping_exe() -> str:
    """Ruta absoluta de ping.exe bajo System32."""
    return system32_path("ping.exe")


def tracert_exe() -> str:
    """Ruta absoluta de tracert.exe bajo System32."""
    return system32_path("tracert.exe")


def cmd_exe() -> str:
    """Ruta absoluta de cmd.exe bajo System32."""
    return system32_path("cmd.exe")


def safe_subprocess_cwd() -> str | None:
    """Directorio de trabajo seguro (System32) para subprocesos del sistema."""
    s32 = get_system32_dir()
    return s32 if os.path.isdir(s32) else None
