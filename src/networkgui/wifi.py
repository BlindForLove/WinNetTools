"""Lectura y gestión de perfiles Wi-Fi guardados en Windows mediante netsh wlan."""

from __future__ import annotations

import ctypes
import locale
import re
import subprocess
import unicodedata
from dataclasses import dataclass
from typing import Optional

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


@dataclass
class WifiProfileDetails:
    """Detalles de un perfil Wi-Fi guardado en el sistema."""

    name: str
    ssid: str
    authentication: str = ""
    cipher: str = ""
    connection_mode: str = ""
    password: Optional[str] = None
    connected: bool = False
    raw_error: Optional[str] = None


def _get_oem_encoding() -> str:
    """Obtiene la página de códigos OEM activa de Windows (ej. cp850 en español)."""
    try:
        cp = ctypes.windll.kernel32.GetOEMCP()
        if cp:
            return f"cp{cp}"
    except Exception:
        pass
    return locale.getpreferredencoding(False) or "cp850"


def decode_console_bytes(data: bytes) -> str:
    """Decodifica salida de netsh/ipconfig de forma robusta sin fallar por bytes inválidos."""
    if not data:
        return ""

    oem_enc = _get_oem_encoding()
    candidates = ["utf-8", oem_enc, "cp850", "cp1252"]
    seen: set[str] = set()
    for enc in candidates:
        enc_lower = enc.lower()
        if enc_lower in seen:
            continue
        seen.add(enc_lower)
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue

    return data.decode(oem_enc, errors="replace")


def _normalize_key(text: str) -> str:
    """Normaliza una etiqueta quitando tildes, espacios extra y pasando a minúsculas."""
    decomposed = unicodedata.normalize("NFD", text)
    stripped = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    return " ".join(stripped.lower().strip().split())


def _run_netsh_wlan(args: list[str], timeout: int = 15) -> tuple[int, str, str]:
    """Ejecuta `netsh wlan <args>` sin ventana de consola y sin shell=True."""
    cmd = ["netsh", "wlan", *args]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=False,
            shell=False,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
        stdout = decode_console_bytes(proc.stdout or b"")
        stderr = decode_console_bytes(proc.stderr or b"")
        return proc.returncode, stdout, stderr
    except FileNotFoundError:
        return -1, "", "No se encontró el comando netsh en el sistema."
    except subprocess.TimeoutExpired:
        return -1, "", "Tiempo de espera agotado al ejecutar netsh wlan."
    except Exception as exc:
        return -1, "", str(exc)


def parse_wlan_interfaces_output(output: str) -> dict[str, str]:
    """Extrae un mapa {alias_interfaz: ssid_conectado} desde `netsh wlan show interfaces`."""
    result: dict[str, str] = {}
    current_name: Optional[str] = None
    current_state: str = ""
    current_ssid: str = ""

    def _flush() -> None:
        if current_name and current_ssid:
            state_norm = _normalize_key(current_state)
            disconnected_markers = ("desconect", "disconnect", "getrennt", "deconnect")
            if not any(m in state_norm for m in disconnected_markers):
                result[current_name] = current_ssid

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if ":" not in line:
            continue
        raw_key, raw_val = line.split(":", 1)
        key = _normalize_key(raw_key)
        val = raw_val.strip()

        if key in ("name", "nombre", "nom"):
            _flush()
            current_name = val
            current_state = ""
            current_ssid = ""
        elif key in ("state", "estado", "etat", "status"):
            current_state = val
        elif key == "ssid":
            # Excluye explícitamente BSSID porque key == "ssid" es exacto
            current_ssid = val

    _flush()
    return result


def get_connected_ssids() -> dict[str, str]:
    """Devuelve {alias_interfaz: ssid} para las interfaces Wi-Fi conectadas."""
    rc, stdout, _ = _run_netsh_wlan(["show", "interfaces"])
    if rc != 0 and not stdout.strip():
        return {}
    return parse_wlan_interfaces_output(stdout)


def parse_saved_profiles_output(output: str) -> list[str]:
    """Parsea la salida localizada de `netsh wlan show profiles`."""
    profiles: list[str] = []
    seen: set[str] = set()

    lines = output.splitlines()
    in_user_section = False
    in_group_section = False

    empty_placeholders = {"<none>", "<ninguno>", "<kein>", "<aucun>", "none", "ninguno"}
    group_keywords = (
        "group policy",
        "directiva de grupo",
        "gruppenrichtlinie",
        "strategie de groupe",
        "read only",
        "solo lectura",
    )
    user_keywords = (
        "user profile",
        "perfil de usuario",
        "perfiles de usuario",
        "benutzerprofil",
        "profil utilisateur",
        "profils utilisateur",
    )
    known_profile_labels = (
        "all user profile",
        "perfil de todos los usuarios",
        "current user profile",
        "perfil de usuario actual",
        "profil tous les utilisateurs",
        "profil fur alle benutzer",
    )

    for idx, raw_line in enumerate(lines):
        stripped = raw_line.strip()
        if not stripped:
            continue

        # Detecta encabezados de sección seguidos de línea de guiones "-----"
        if set(stripped) <= {"-", "="} and len(stripped) >= 3:
            prev_header = ""
            for back in range(idx - 1, -1, -1):
                candidate = lines[back].strip()
                if candidate:
                    prev_header = _normalize_key(candidate)
                    break

            if any(k in prev_header for k in group_keywords):
                in_group_section = True
                in_user_section = False
            elif any(k in prev_header for k in user_keywords):
                in_user_section = True
                in_group_section = False
            else:
                # Sección con subrayado desconocida que no es directiva de grupo:
                # asumir perfiles de usuario en otros idiomas.
                in_user_section = True
                in_group_section = False
            continue

        # Nueva interfaz (ej. "Perfiles en la interfaz Wi-Fi:") reinicia estado de sección
        if stripped.endswith(":") and not raw_line.startswith(" "):
            in_user_section = False
            in_group_section = False
            continue

        if ":" not in raw_line:
            continue

        left, right = raw_line.split(":", 1)
        left_norm = _normalize_key(left)
        profile_name = right.strip()

        if not profile_name or profile_name.lower() in empty_placeholders:
            continue

        is_known_label = any(lbl in left_norm for lbl in known_profile_labels)
        if (in_user_section and not in_group_section) or is_known_label:
            if profile_name not in seen:
                seen.add(profile_name)
                profiles.append(profile_name)

    return profiles


def list_saved_profiles() -> list[str]:
    """Devuelve la lista de nombres de perfiles Wi-Fi guardados en Windows."""
    rc, stdout, _ = _run_netsh_wlan(["show", "profiles"])
    if not stdout.strip():
        return []
    return parse_saved_profiles_output(stdout)


_KEY_FALLBACK_RE = re.compile(
    r"^\s*(?:key\s+content|contenido\s+de\s+la\s+clave|contenu\s+de\s+la\s+cl.|schl.sselinhalt)\s*:\s?(.*)$",
    re.IGNORECASE,
)


def parse_profile_details_output(
    name: str,
    output: str,
    connected: bool = False,
) -> WifiProfileDetails:
    """Parsea la salida localizada de `netsh wlan show profile name="..." key=clear`."""
    ssid = name
    authentication = ""
    cipher = ""
    connection_mode = ""
    password: Optional[str] = None

    for raw_line in output.splitlines():
        line_no_eol = raw_line.rstrip("\r\n")
        if ":" not in line_no_eol:
            continue

        left, right = line_no_eol.split(":", 1)
        key = _normalize_key(left)
        # Quita solo el espacio separador tras ':' para no perder espacios finales en contraseñas raras
        val_raw = right[1:] if right.startswith(" ") else right
        val_clean = val_raw.strip()

        if key in ("ssid name", "nombre de ssid", "nom du ssid", "ssid-name"):
            cleaned = val_clean
            if len(cleaned) >= 2 and cleaned.startswith('"') and cleaned.endswith('"'):
                cleaned = cleaned[1:-1]
            if cleaned:
                ssid = cleaned
        elif key in ("authentication", "autenticacion", "authentification", "authentifizierung"):
            if not authentication:
                authentication = val_clean
        elif key in ("cipher", "cifrado", "chiffrement", "verschlusselung"):
            if not cipher:
                cipher = val_clean
        elif key in (
            "connection mode",
            "modo de conexion",
            "mode de connexion",
            "verbindungsmodus",
        ):
            if not connection_mode:
                connection_mode = val_clean
        elif key in (
            "key content",
            "contenido de la clave",
            "contenu de la cle",
            "schlusselinhalt",
        ):
            if val_raw != "":
                password = val_raw
        else:
            if password is None:
                m = _KEY_FALLBACK_RE.match(line_no_eol)
                if m and m.group(1) != "":
                    password = m.group(1)

    return WifiProfileDetails(
        name=name,
        ssid=ssid,
        authentication=authentication or "Desconocida",
        cipher=cipher or "Desconocido",
        connection_mode=connection_mode or "Desconocido",
        password=password,
        connected=connected,
    )


def get_profile_details(
    name: str,
    connected_ssids: Optional[set[str]] = None,
) -> WifiProfileDetails:
    """Obtiene los detalles (y contraseña si está disponible) de un perfil Wi-Fi guardado."""
    rc, stdout, stderr = _run_netsh_wlan(["show", "profile", f"name={name}", "key=clear"])
    if rc != 0 and not stdout.strip():
        err_msg = (stderr or stdout or "No se pudo leer el perfil Wi-Fi.").strip()
        return WifiProfileDetails(
            name=name,
            ssid=name,
            connected=bool(connected_ssids and name in connected_ssids),
            raw_error=err_msg,
        )

    details = parse_profile_details_output(name=name, output=stdout)
    if connected_ssids is not None:
        details.connected = (details.ssid in connected_ssids) or (details.name in connected_ssids)
    if rc != 0 and not details.authentication:
        details.raw_error = (stderr or stdout).strip()
    return details


def delete_profile(name: str) -> tuple[bool, str]:
    """Elimina un perfil Wi-Fi guardado en Windows."""
    rc, stdout, stderr = _run_netsh_wlan(["delete", "profile", f"name={name}"])
    combined = "\n".join(p.strip() for p in (stdout, stderr) if p and p.strip())
    if rc == 0:
        return True, combined or f'Perfil "{name}" eliminado correctamente.'
    return False, combined or f'No se pudo eliminar el perfil "{name}".'


def connect_profile(name: str) -> tuple[bool, str]:
    """Solicita a Windows conectarse a un perfil Wi-Fi guardado."""
    rc, stdout, stderr = _run_netsh_wlan(["connect", f"name={name}"])
    combined = "\n".join(p.strip() for p in (stdout, stderr) if p and p.strip())
    if rc == 0:
        return True, combined or f'Solicitud de conexión enviada para "{name}".'
    return False, combined or f'No se pudo conectar al perfil "{name}".'
