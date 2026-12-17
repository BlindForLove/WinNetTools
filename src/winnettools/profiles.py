"""Gestión de perfiles predefinidos de configuración IP guardados en %APPDATA%\\WinNetTools\\profiles.json."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass
class NetworkProfile:
    """Perfil reutilizable de configuración IPv4."""

    name: str
    mode: str  # "dhcp" | "static"
    ip: str = ""
    mask: str = ""
    gateway: str = ""
    dns1: str = ""
    dns2: str = ""


def get_profiles_path() -> Path:
    appdata = os.environ.get("APPDATA")
    base = Path(appdata) if appdata else (Path.home() / "AppData" / "Roaming")
    return base / "WinNetTools" / "profiles.json"


def _is_corrupt_profiles_file(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return not isinstance(raw, dict)
    except Exception:
        return True


def _backup_corrupt_profiles_file(path: Path) -> Path | None:
    """Si profiles.json existe pero está dañado, crea una copia en profiles.json.bak."""
    if not _is_corrupt_profiles_file(path):
        return None
    bak_path = path.with_name(f"{path.name}.bak")
    shutil.copy2(path, bak_path)
    return bak_path


def load_profiles() -> dict[str, NetworkProfile]:
    """Carga los perfiles guardados desde disco. Devuelve dict vacío si no existe o está dañado."""
    path = get_profiles_path()
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(raw, dict):
        return {}

    profiles: dict[str, NetworkProfile] = {}
    for key, val in raw.items():
        if not isinstance(val, dict):
            continue
        name = str(val.get("name") or key).strip()
        if not name:
            continue
        mode = str(val.get("mode") or "static").lower()
        if mode not in ("dhcp", "static"):
            mode = "static"
        profiles[name] = NetworkProfile(
            name=name,
            mode=mode,
            ip=str(val.get("ip") or ""),
            mask=str(val.get("mask") or ""),
            gateway=str(val.get("gateway") or ""),
            dns1=str(val.get("dns1") or ""),
            dns2=str(val.get("dns2") or ""),
        )
    return profiles


def _write_profiles(profiles: dict[str, NetworkProfile]) -> None:
    """Escribe profiles.json de forma atómica (archivo temporal + os.replace) respaldando si estaba corrupto."""
    path = get_profiles_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    _backup_corrupt_profiles_file(path)

    payload = {
        name: asdict(prof)
        for name, prof in sorted(profiles.items(), key=lambda kv: kv[0].lower())
    }
    serialized = json.dumps(payload, indent=2, ensure_ascii=False)

    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=".profiles_",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = tmp_file.name
            tmp_file.write(serialized)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def save_profile(profile: NetworkProfile) -> None:
    """Guarda o actualiza un perfil en profiles.json."""
    profiles = load_profiles()
    profiles[profile.name.strip()] = profile
    _write_profiles(profiles)


def delete_profile(name: str) -> bool:
    """Elimina un perfil por nombre. Devuelve True si existía."""
    profiles = load_profiles()
    if name not in profiles:
        return False
    del profiles[name]
    _write_profiles(profiles)
    return True
