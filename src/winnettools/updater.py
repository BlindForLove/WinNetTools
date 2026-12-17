"""Comprobación e instalación de actualizaciones desde GitHub Releases.

Flujo:
1. ``check_for_update()`` consulta la última release pública del repositorio.
2. Si hay una versión más nueva con ``WinNetTools.exe`` y ``WinNetTools.exe.sha256``,
   ``download_and_install()`` descarga el ejecutable junto al actual, verifica su
   SHA-256, renombra el .exe en ejecución a ``.old`` (Windows lo permite), coloca el
   nuevo en su lugar y lo lanza. Si algo falla, se restaura el ejecutable original.
3. En el siguiente arranque ``cleanup_old_executable()`` borra el ``.old``.

Solo se descarga por HTTPS desde dominios de GitHub. Los ajustes (activar o no la
comprobación al iniciar) se guardan en ``%APPDATA%\\WinNetTools\\settings.json``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from winnettools import __app_name__, __version__

REPO = "BlindForLove/WinNetTools"
LATEST_API_URL = f"https://api.github.com/repos/{REPO}/releases/latest"
RELEASES_PAGE_URL = f"https://github.com/{REPO}/releases/latest"
EXE_ASSET_NAME = "WinNetTools.exe"
SHA_ASSET_NAME = "WinNetTools.exe.sha256"
# Nombre anterior del proyecto (hasta v1.0.1). Las releases siguen publicando una
# copia con este nombre para que las versiones antiguas puedan actualizarse.
LEGACY_EXE_ASSET_NAME = "NetworkGUI.exe"
LEGACY_SHA_ASSET_NAME = "NetworkGUI.exe.sha256"
USER_AGENT = f"{__app_name__}-updater/{__version__}"

_ALLOWED_HOSTS = (
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
)

_MAX_EXE_BYTES = 300 * 1024 * 1024  # límite de seguridad para la descarga


@dataclass
class UpdateInfo:
    version: str
    tag: str
    notes_url: str
    exe_url: str
    sha_url: str
    size: int = 0


# ----------------------------------------------------------------------
# Ajustes persistentes
# ----------------------------------------------------------------------
def _settings_path() -> Path:
    base = os.environ.get("APPDATA") or str(Path.home())
    return Path(base) / "WinNetTools" / "settings.json"


def load_settings() -> dict:
    try:
        data = json.loads(_settings_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_settings(settings: dict) -> None:
    path = _settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="settings-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(settings, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def is_auto_check_enabled() -> bool:
    return bool(load_settings().get("check_updates", True))


def set_auto_check_enabled(enabled: bool) -> None:
    settings = load_settings()
    settings["check_updates"] = bool(enabled)
    save_settings(settings)


# ----------------------------------------------------------------------
# Versiones
# ----------------------------------------------------------------------
def parse_version(text: str) -> Optional[tuple[int, ...]]:
    """'v1.2.3' -> (1, 2, 3). Devuelve None si no es una versión numérica."""
    m = re.fullmatch(r"\s*v?(\d+(?:\.\d+){0,3})\s*", text or "")
    if not m:
        return None
    parts = tuple(int(p) for p in m.group(1).split("."))
    return parts + (0,) * (3 - len(parts)) if len(parts) < 3 else parts


def is_newer(remote: str, local: Optional[str] = None) -> bool:
    r, l = parse_version(remote), parse_version(__version__ if local is None else local)
    return r is not None and l is not None and r > l


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


# ----------------------------------------------------------------------
# Red
# ----------------------------------------------------------------------
def _check_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host not in _ALLOWED_HOSTS:
        raise ValueError(f"URL de descarga no permitida: {url}")


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        _check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_opener = urllib.request.build_opener(_SafeRedirect())


def _open(url: str, timeout: float, accept: str = "*/*"):
    _check_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": accept})
    return _opener.open(req, timeout=timeout)


def parse_release(data: dict) -> Optional[UpdateInfo]:
    """Extrae la información útil de la respuesta JSON de /releases/latest."""
    if not isinstance(data, dict) or data.get("draft") or data.get("prerelease"):
        return None
    tag = str(data.get("tag_name") or "")
    if parse_version(tag) is None:
        return None
    assets = {
        str(a.get("name")): a for a in (data.get("assets") or []) if isinstance(a, dict)
    }
    exe_url = sha_url = ""
    size = 0
    for exe_name, sha_name in (
        (EXE_ASSET_NAME, SHA_ASSET_NAME),
        (LEGACY_EXE_ASSET_NAME, LEGACY_SHA_ASSET_NAME),
    ):
        exe_asset, sha_asset = assets.get(exe_name), assets.get(sha_name)
        if exe_asset and sha_asset:
            exe_url = str(exe_asset.get("browser_download_url") or "")
            sha_url = str(sha_asset.get("browser_download_url") or "")
            size = int(exe_asset.get("size") or 0)
            if exe_url and sha_url:
                break
    if not exe_url or not sha_url:
        return None
    version = tag.lstrip("vV")
    return UpdateInfo(
        version=version,
        tag=tag,
        notes_url=str(data.get("html_url") or RELEASES_PAGE_URL),
        exe_url=exe_url,
        sha_url=sha_url,
        size=size,
    )


def check_for_update(timeout: float = 6.0) -> Optional[UpdateInfo]:
    """Devuelve UpdateInfo si hay una versión más nueva publicada; None si no.

    Lanza excepción solo en errores de red/formato (el llamador decide si mostrarlos).
    """
    with _open(LATEST_API_URL, timeout, accept="application/vnd.github+json") as resp:
        data = json.loads(resp.read(2 * 1024 * 1024).decode("utf-8"))
    info = parse_release(data)
    if info is None or not is_newer(info.version):
        return None
    return info


def parse_sha256_file(text: str) -> str:
    """Acepta 'HASH', 'HASH  WinNetTools.exe' o la salida de Get-FileHash."""
    m = re.search(r"\b([0-9a-fA-F]{64})\b", text or "")
    if not m:
        raise ValueError("El archivo de verificación SHA-256 no es válido.")
    return m.group(1).lower()


# ----------------------------------------------------------------------
# Instalación
# ----------------------------------------------------------------------
def current_executable() -> Path:
    return Path(sys.executable).resolve()


def cleanup_old_executable() -> None:
    """Borra restos de una actualización anterior (WinNetTools.exe.old / .new)."""
    if not is_frozen():
        return
    exe = current_executable()
    for suffix in (".old", ".new"):
        leftover = exe.with_name(exe.name + suffix)
        try:
            if leftover.exists():
                leftover.unlink()
        except OSError:
            pass


def download_and_install(
    info: UpdateInfo,
    progress: Optional[Callable[[int, int], None]] = None,
    timeout: float = 30.0,
) -> Path:
    """Descarga, verifica e instala la nueva versión. Devuelve la ruta del nuevo .exe.

    No lanza el nuevo ejecutable: eso lo hace ``launch_and_exit``.
    """
    if not is_frozen():
        raise RuntimeError("La actualización automática solo funciona con WinNetTools.exe.")

    exe = current_executable()
    new_path = exe.with_name(exe.name + ".new")
    old_path = exe.with_name(exe.name + ".old")

    with _open(info.sha_url, timeout) as resp:
        expected = parse_sha256_file(resp.read(4096).decode("utf-8", errors="replace"))

    hasher = hashlib.sha256()
    total = info.size
    done = 0
    try:
        with _open(info.exe_url, timeout) as resp, open(new_path, "wb") as out:
            if not total:
                try:
                    total = int(resp.headers.get("Content-Length") or 0)
                except ValueError:
                    total = 0
            while True:
                chunk = resp.read(256 * 1024)
                if not chunk:
                    break
                done += len(chunk)
                if done > _MAX_EXE_BYTES:
                    raise ValueError("La descarga supera el tamaño máximo permitido.")
                hasher.update(chunk)
                out.write(chunk)
                if progress is not None:
                    progress(done, total)
        if hasher.hexdigest() != expected:
            raise ValueError(
                "La verificación SHA-256 del archivo descargado no coincide. "
                "No se ha instalado nada."
            )
    except BaseException:
        try:
            new_path.unlink()
        except OSError:
            pass
        raise

    # Sustituir: el .exe en ejecución se puede renombrar pero no sobrescribir.
    try:
        if old_path.exists():
            old_path.unlink()
    except OSError:
        pass
    os.replace(exe, old_path)
    try:
        os.replace(new_path, exe)
    except BaseException:
        os.replace(old_path, exe)  # restaurar la versión original
        raise
    return exe


def launch_and_exit(exe: Path) -> None:
    """Lanza el nuevo ejecutable (el proceso actual ya está elevado) y termina."""
    subprocess.Popen(
        [str(exe)],
        cwd=str(exe.parent),
        close_fds=True,
        creationflags=getattr(subprocess, "DETACHED_PROCESS", 0)
        | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
    )
    os._exit(0)
