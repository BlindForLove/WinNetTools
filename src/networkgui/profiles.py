"""Gestión de perfiles predefinidos de configuración IP guardados en %APPDATA%\\NetworkGUI\\profiles.json."""

from __future__ import annotations

import json
import os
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
    return base / "NetworkGUI" / "profiles.json"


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
    path = get_profiles_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {name: asdict(prof) for name, prof in sorted(profiles.items(), key=lambda kv: kv[0].lower())}
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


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
