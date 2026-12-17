"""Consulta de puertos abiertos, conexiones activas y gestión protegida de procesos en Windows."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import subprocess
import sys
from dataclasses import dataclass
from typing import Any, Optional

import psutil

from winnettools.netconfig import is_admin
from winnettools.syspaths import powershell_exe, safe_subprocess_cwd

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

DEV_PORTS: frozenset[int] = frozenset(
    list(range(3000, 3011))
    + [
        4200,
        5000,
        5173,
        5174,
        5432,
        6379,
        8000,
        8080,
        8081,
        8443,
        8888,
        9000,
        9229,
        27017,
        3306,
        1433,
    ]
)

# Procesos críticos del sistema protegidos contra terminación (explorer.exe permitido)
PROTECTED_PROCESS_NAMES: frozenset[str] = frozenset(
    {
        "system",
        "system idle process",
        "idle",
        "registry",
        "secure system",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "lsaiso.exe",
        "svchost.exe",
        "dwm.exe",
        "fontdrvhost.exe",
        "memory compression",
        "spoolsv.exe",
        "msmpeng.exe",
        "sihost.exe",
    }
)

_PROTECTED_PROCESS_STEMS: frozenset[str] = frozenset(
    n[:-4] if n.endswith(".exe") else n for n in PROTECTED_PROCESS_NAMES
)

# Cuentas de servicio del sistema Windows (en inglés y localización en español)
_PROTECTED_USERNAMES: frozenset[str] = frozenset(
    {
        "nt authority\\system",
        "nt authority\\local service",
        "nt authority\\network service",
        "nt authority\\sistema",
        "nt authority\\servicio local",
        "nt authority\\servicio de red",
        "autoridad nt\\system",
        "autoridad nt\\sistema",
        "autoridad nt\\local service",
        "autoridad nt\\servicio local",
        "autoridad nt\\network service",
        "autoridad nt\\servicio de red",
    }
)

# Nombres ocultados por el filtro "Ocultar sistema"
SYSTEM_PROCESS_NAMES: frozenset[str] = frozenset(
    {
        "svchost",
        "system",
        "system idle process",
        "idle",
        "registry",
        "secure system",
        "smss",
        "csrss",
        "wininit",
        "winlogon",
        "services",
        "lsass",
        "lsaiso",
        "dwm",
        "fontdrvhost",
        "memory compression",
        "spoolsv",
        "msmpeng",
        "sihost",
    }
)

_KERNEL_NAMES_NO_EXE: frozenset[str] = frozenset(
    {
        "system",
        "idle",
        "system idle process",
        "registry",
        "memory compression",
        "secure system",
    }
)

_PS_LISTENING_QUERY_TEMPLATE = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$procs = @{}
Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
    $pPath = $null
    try { $pPath = $_.Path } catch { $pPath = $null }
    $procs[[int]$_.Id] = @{
        Name = [string]$_.Name
        Path = if ($pPath) { [string]$pPath } else { "" }
    }
}

$tcp = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
    $procId = [int]$_.OwningProcess
    $p = $procs[$procId]
    [PSCustomObject]@{
        Protocol     = "TCP"
        LocalAddress = [string]$_.LocalAddress
        LocalPort    = [int]$_.LocalPort
        State        = [string]$_.State
        PID          = $procId
        ProcessName  = if ($p) { $p.Name } else { "" }
        ProcessPath  = if ($p) { $p.Path } else { "" }
    }
})

$udp = @()
if (__INCLUDE_UDP__) {
    $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object {
        $procId = [int]$_.OwningProcess
        $p = $procs[$procId]
        [PSCustomObject]@{
            Protocol     = "UDP"
            LocalAddress = [string]$_.LocalAddress
            LocalPort    = [int]$_.LocalPort
            State        = "UDP"
            PID          = $procId
            ProcessName  = if ($p) { $p.Name } else { "" }
            ProcessPath  = if ($p) { $p.Path } else { "" }
        }
    })
}

[PSCustomObject]@{
    TCP = $tcp
    UDP = $udp
} | ConvertTo-Json -Depth 4 -Compress
"""

_PS_ESTABLISHED_QUERY = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$procs = @{}
Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
    $pPath = $null
    try { $pPath = $_.Path } catch { $pPath = $null }
    $procs[[int]$_.Id] = @{
        Name = [string]$_.Name
        Path = if ($pPath) { [string]$pPath } else { "" }
    }
}

$rows = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | ForEach-Object {
    $procId = [int]$_.OwningProcess
    $p = $procs[$procId]
    [PSCustomObject]@{
        Protocol      = "TCP"
        LocalAddress  = [string]$_.LocalAddress
        LocalPort     = [int]$_.LocalPort
        RemoteAddress = [string]$_.RemoteAddress
        RemotePort    = [int]$_.RemotePort
        State         = [string]$_.State
        PID           = $procId
        ProcessName   = if ($p) { $p.Name } else { "" }
        ProcessPath   = if ($p) { $p.Path } else { "" }
    }
})

[PSCustomObject]@{
    Connections = $rows
} | ConvertTo-Json -Depth 4 -Compress
"""


@dataclass
class PortEntry:
    """Representa un puerto en escucha o una conexión TCP activa."""

    protocol: str  # "TCP" | "UDP"
    local_address: str
    port: int
    state: str
    pid: int
    process_name: str
    process_path: str
    scope: str  # "Solo local" | "Todas las interfaces" | "Interfaz específica"
    ip_version: int  # 4 | 6
    remote_address: str = ""
    remote_port: Optional[int] = None
    create_time: Optional[float] = None
    username: str = ""
    is_protected: bool = False
    protected_reason: str = ""


def _normalize_proc_stem(name: str) -> str:
    low = (name or "").strip().lower()
    if low.endswith(".exe"):
        return low[:-4]
    return low


def is_dev_port(port: int) -> bool:
    """Devuelve True si el puerto corresponde a un servicio habitual de desarrollo."""
    return int(port) in DEV_PORTS


def is_dev_entry(entry: PortEntry, *, established: bool = False) -> bool:
    """Devuelve True si el puerto local (o remoto en conexiones activas) es de desarrollo."""
    if is_dev_port(entry.port):
        return True
    if established and entry.remote_port is not None and is_dev_port(entry.remote_port):
        return True
    return False


def is_protected_process_name(name: str) -> bool:
    """Devuelve True si el nombre corresponde a un proceso crítico protegido de Windows."""
    stem = _normalize_proc_stem(name)
    return bool(stem) and stem in _PROTECTED_PROCESS_STEMS


def is_protected_username(username: Optional[str]) -> bool:
    """Devuelve True si la cuenta propietaria es SYSTEM, LOCAL SERVICE o NETWORK SERVICE."""
    if not username:
        return False
    return username.strip().lower() in _PROTECTED_USERNAMES


def is_system_port(entry: PortEntry) -> bool:
    """Devuelve True si el puerto pertenece a un proceso de sistema de Windows."""
    if entry.pid <= 4:
        return True
    return _normalize_proc_stem(entry.process_name) in SYSTEM_PROCESS_NAMES


def get_own_protected_pids() -> set[int]:
    """Devuelve PID propio, procesos hijos (ej. flet.exe) y PID padre (bootloader PyInstaller si frozen)."""
    own_pid = os.getpid()
    pids: set[int] = {own_pid}
    if getattr(sys, "frozen", False):
        ppid = os.getppid()
        if ppid > 0:
            pids.add(ppid)
    try:
        for child in psutil.Process(own_pid).children(recursive=True):
            pids.add(child.pid)
    except Exception:
        pass
    return pids


def check_process_protection(
    pid: int,
    process_name: str = "",
    *,
    username: Optional[str] = None,
    username_access_denied: bool = False,
    elevated: Optional[bool] = None,
    own_pids: Optional[set[int]] = None,
) -> tuple[bool, str]:
    """
    Evalúa si un proceso está protegido contra terminación.
    Devuelve (esta_protegido, razon_en_espanol).
    """
    if pid <= 4:
        return True, "Proceso protegido del sistema"

    app_pids = get_own_protected_pids() if own_pids is None else own_pids
    if pid in app_pids:
        return True, "Proceso protegido del sistema"

    if is_protected_process_name(process_name):
        return True, "Proceso protegido del sistema"

    if is_protected_username(username):
        return True, "Proceso protegido del sistema"

    if username_access_denied:
        is_elev = is_admin() if elevated is None else elevated
        if is_elev:
            return True, "Proceso protegido del sistema"

    return False, ""


def is_entry_protected(
    entry: PortEntry,
    *,
    own_pids: Optional[set[int]] = None,
) -> tuple[bool, str]:
    """Determina si una fila PortEntry tiene prohibido terminar el proceso desde la UI."""
    if entry.is_protected:
        return True, entry.protected_reason or "Proceso protegido del sistema"
    return check_process_protection(
        entry.pid,
        entry.process_name,
        username=entry.username or None,
        own_pids=own_pids,
    )


def format_host_port(address: str, port: Optional[int] = None) -> str:
    """Formatea host:puerto encerrando direcciones IPv6 entre corchetes."""
    addr = (address or "").strip()
    if not addr:
        return "—"
    is_ipv6 = ":" in addr and not (addr.startswith("[") and addr.endswith("]"))
    if port is not None and port > 0:
        return f"[{addr}]:{port}" if is_ipv6 else f"{addr}:{port}"
    return addr


def build_port_url(entry: PortEntry) -> str:
    """
    Construye la URL para abrir/copiar desde un puerto TCP en escucha.
    Usa https para 443/8443 y la dirección enlazada (entre corchetes si es IPv6)
    cuando el alcance es 'Interfaz específica'.
    """
    scheme = "https" if entry.port in (443, 8443) else "http"
    if entry.scope == "Interfaz específica" and (entry.local_address or "").strip():
        clean_addr = entry.local_address.split("%", 1)[0].strip()
        host = f"[{clean_addr}]" if (":" in clean_addr and not clean_addr.startswith("[")) else clean_addr
    else:
        host = "localhost"
    return f"{scheme}://{host}:{entry.port}"


def classify_scope(address: str) -> tuple[str, int]:
    """Determina (alcance, ip_version) a partir de la dirección local enlazada."""
    raw = (address or "").strip()
    if not raw:
        return "Todas las interfaces", 4

    # Eliminar identificador de zona IPv6 (p.ej. fe80::1%15)
    clean = raw.split("%", 1)[0].strip()
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        if clean in ("0.0.0.0", "*"):
            return "Todas las interfaces", 4
        if clean in ("::",):
            return "Todas las interfaces", 6
        if clean in ("::1", "localhost"):
            return "Solo local", 6 if ":" in clean else 4
        return "Interfaz específica", 6 if ":" in clean else 4

    ip_ver = ip.version
    check_ip = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped else ip
    if check_ip.is_loopback:
        return "Solo local", ip_ver
    if check_ip.is_unspecified:
        return "Todas las interfaces", ip_ver
    return "Interfaz específica", ip_ver


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _resolve_process_info(pid: int, raw_name: str, raw_path: str) -> tuple[str, str]:
    """Normaliza nombre y ruta del proceso (gestiona PID 0/4 y rutas nulas sin admin)."""
    path = (raw_path or "").strip()
    name = (raw_name or "").strip()

    if pid == 0:
        return "System Idle Process", ""
    if pid == 4:
        return "System", ""

    if path:
        base = os.path.basename(path)
        if base:
            return base, path

    if name:
        low = name.lower()
        if low in _KERNEL_NAMES_NO_EXE:
            return name, path
        if not low.endswith(".exe"):
            return f"{name}.exe", path
        return name, path

    return f"PID {pid}", path


def _enrich_entries_with_process_meta(entries: list[PortEntry]) -> None:
    """Rellena create_time, username y protección por PID único usando psutil."""
    elevated = is_admin()
    own_pids = get_own_protected_pids()
    # pid -> (create_time, username, username_access_denied)
    meta_cache: dict[int, tuple[Optional[float], str, bool]] = {}

    for entry in entries:
        pid = entry.pid
        if pid not in meta_cache:
            if pid <= 4:
                meta_cache[pid] = (None, "", False)
            else:
                ct: Optional[float] = None
                user = ""
                user_denied = False
                try:
                    proc = psutil.Process(pid)
                    try:
                        ct = float(proc.create_time())
                    except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                        ct = None
                    try:
                        user = proc.username() or ""
                    except psutil.AccessDenied:
                        user_denied = True
                    except (psutil.NoSuchProcess, OSError):
                        pass
                except (psutil.NoSuchProcess, psutil.AccessDenied, ValueError, OSError):
                    pass
                meta_cache[pid] = (ct, user, user_denied)

        ct, user, user_denied = meta_cache[pid]
        entry.create_time = ct
        entry.username = user
        protected, reason = check_process_protection(
            pid,
            entry.process_name,
            username=user or None,
            username_access_denied=user_denied,
            elevated=elevated,
            own_pids=own_pids,
        )
        entry.is_protected = protected
        entry.protected_reason = reason


def _run_powershell_json(script: str, timeout: int = 20) -> dict[str, Any]:
    """Ejecuta un script de PowerShell sin ventana de consola y decodifica UTF-8 directamente."""
    cmd = [
        powershell_exe(),
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        cwd=safe_subprocess_cwd(),
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )
    stdout = (proc.stdout or "").strip()
    stderr = (proc.stderr or "").strip()

    if proc.returncode != 0 and not stdout:
        raise RuntimeError(stderr or f"PowerShell finalizó con código {proc.returncode}.")

    if not stdout:
        return {}

    start_idx = stdout.find("{")
    if start_idx > 0:
        stdout = stdout[start_idx:]

    payload = json.loads(stdout)
    if not isinstance(payload, dict):
        raise ValueError("La salida JSON de PowerShell no es un objeto válido.")
    return payload


def _psutil_proc_info(pid: int, cache: dict[int, tuple[str, str]]) -> tuple[str, str]:
    if pid in cache:
        return cache[pid]
    if pid == 0:
        info = ("System Idle Process", "")
        cache[pid] = info
        return info
    if pid == 4:
        info = ("System", "")
        cache[pid] = info
        return info

    raw_name = ""
    raw_path = ""
    try:
        proc = psutil.Process(pid)
        try:
            raw_name = proc.name() or ""
        except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
            pass
        try:
            raw_path = proc.exe() or ""
        except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
            pass
    except (psutil.NoSuchProcess, psutil.AccessDenied, ValueError, OSError):
        pass

    info = _resolve_process_info(pid, raw_name, raw_path)
    cache[pid] = info
    return info


def _list_listening_ports_psutil(include_udp: bool = True) -> list[PortEntry]:
    """Fallback mediante psutil.net_connections(kind='inet') si PowerShell falla."""
    entries: list[PortEntry] = []
    seen: set[tuple[str, str, int, int]] = set()
    proc_cache: dict[int, tuple[str, str]] = {}

    for conn in psutil.net_connections(kind="inet"):
        if not conn.laddr:
            continue
        is_tcp = conn.type == socket.SOCK_STREAM
        is_udp = conn.type == socket.SOCK_DGRAM

        if is_tcp:
            if conn.status != psutil.CONN_LISTEN:
                continue
            proto = "TCP"
            state = "Listen"
        elif is_udp and include_udp:
            proto = "UDP"
            state = "UDP"
        else:
            continue

        local_addr = str(conn.laddr.ip or "")
        local_port = int(conn.laddr.port)
        pid = int(conn.pid or 0)
        key = (proto, local_addr, local_port, pid)
        if key in seen:
            continue
        seen.add(key)

        scope, ip_ver = classify_scope(local_addr)
        proc_name, proc_path = _psutil_proc_info(pid, proc_cache)
        entries.append(
            PortEntry(
                protocol=proto,
                local_address=local_addr,
                port=local_port,
                state=state,
                pid=pid,
                process_name=proc_name,
                process_path=proc_path,
                scope=scope,
                ip_version=ip_ver,
            )
        )

    _enrich_entries_with_process_meta(entries)
    entries.sort(key=lambda e: (e.port, e.protocol, e.local_address, e.pid))
    return entries


def list_listening_ports(include_udp: bool = True) -> list[PortEntry]:
    """Lista los puertos TCP en escucha (y opcionalmente UDP) con el proceso propietario."""
    script = _PS_LISTENING_QUERY_TEMPLATE.replace(
        "__INCLUDE_UDP__", "$true" if include_udp else "$false"
    )
    try:
        payload = _run_powershell_json(script)
    except Exception:
        return _list_listening_ports_psutil(include_udp=include_udp)

    raw_rows = _as_list(payload.get("TCP"))
    if include_udp:
        raw_rows.extend(_as_list(payload.get("UDP")))

    entries: list[PortEntry] = []
    seen: set[tuple[str, str, int, int]] = set()

    for item in raw_rows:
        if not isinstance(item, dict):
            continue
        proto = str(item.get("Protocol") or "TCP").strip().upper()
        if proto not in ("TCP", "UDP"):
            proto = "TCP"
        if proto == "UDP" and not include_udp:
            continue

        local_addr = str(item.get("LocalAddress") or "").strip()
        try:
            port = int(item.get("LocalPort") or 0)
        except (ValueError, TypeError):
            continue
        if port <= 0:
            continue

        try:
            pid = int(item.get("PID") or 0)
        except (ValueError, TypeError):
            pid = 0

        key = (proto, local_addr, port, pid)
        if key in seen:
            continue
        seen.add(key)

        state = str(item.get("State") or ("Listen" if proto == "TCP" else "UDP")).strip()
        raw_name = str(item.get("ProcessName") or "")
        raw_path = str(item.get("ProcessPath") or "")
        proc_name, proc_path = _resolve_process_info(pid, raw_name, raw_path)
        scope, ip_ver = classify_scope(local_addr)

        entries.append(
            PortEntry(
                protocol=proto,
                local_address=local_addr,
                port=port,
                state=state,
                pid=pid,
                process_name=proc_name,
                process_path=proc_path,
                scope=scope,
                ip_version=ip_ver,
            )
        )

    _enrich_entries_with_process_meta(entries)
    entries.sort(key=lambda e: (e.port, e.protocol, e.local_address, e.pid))
    return entries


def _list_established_psutil() -> list[PortEntry]:
    """Fallback mediante psutil para conexiones TCP establecidas."""
    entries: list[PortEntry] = []
    seen: set[tuple[str, int, str, int, int]] = set()
    proc_cache: dict[int, tuple[str, str]] = {}

    for conn in psutil.net_connections(kind="inet"):
        if conn.type != socket.SOCK_STREAM or conn.status != psutil.CONN_ESTABLISHED:
            continue
        if not conn.laddr:
            continue

        local_addr = str(conn.laddr.ip or "")
        local_port = int(conn.laddr.port)
        remote_addr = str(conn.raddr.ip or "") if conn.raddr else ""
        remote_port = int(conn.raddr.port) if conn.raddr else 0
        pid = int(conn.pid or 0)

        key = (local_addr, local_port, remote_addr, remote_port, pid)
        if key in seen:
            continue
        seen.add(key)

        scope, ip_ver = classify_scope(local_addr)
        proc_name, proc_path = _psutil_proc_info(pid, proc_cache)
        entries.append(
            PortEntry(
                protocol="TCP",
                local_address=local_addr,
                port=local_port,
                state="Established",
                pid=pid,
                process_name=proc_name,
                process_path=proc_path,
                scope=scope,
                ip_version=ip_ver,
                remote_address=remote_addr,
                remote_port=remote_port if remote_port > 0 else None,
            )
        )

    _enrich_entries_with_process_meta(entries)
    entries.sort(key=lambda e: (e.port, e.remote_address, e.remote_port or 0, e.pid))
    return entries


def list_established_connections() -> list[PortEntry]:
    """Lista las conexiones TCP en estado Established con destino remoto y proceso."""
    try:
        payload = _run_powershell_json(_PS_ESTABLISHED_QUERY)
    except Exception:
        return _list_established_psutil()

    raw_rows = _as_list(payload.get("Connections"))
    entries: list[PortEntry] = []
    seen: set[tuple[str, int, str, int, int]] = set()

    for item in raw_rows:
        if not isinstance(item, dict):
            continue
        local_addr = str(item.get("LocalAddress") or "").strip()
        remote_addr = str(item.get("RemoteAddress") or "").strip()
        try:
            local_port = int(item.get("LocalPort") or 0)
        except (ValueError, TypeError):
            continue
        try:
            remote_port = int(item.get("RemotePort") or 0)
        except (ValueError, TypeError):
            remote_port = 0
        try:
            pid = int(item.get("PID") or 0)
        except (ValueError, TypeError):
            pid = 0

        key = (local_addr, local_port, remote_addr, remote_port, pid)
        if key in seen:
            continue
        seen.add(key)

        raw_name = str(item.get("ProcessName") or "")
        raw_path = str(item.get("ProcessPath") or "")
        proc_name, proc_path = _resolve_process_info(pid, raw_name, raw_path)
        scope, ip_ver = classify_scope(local_addr)

        entries.append(
            PortEntry(
                protocol="TCP",
                local_address=local_addr,
                port=local_port,
                state=str(item.get("State") or "Established").strip() or "Established",
                pid=pid,
                process_name=proc_name,
                process_path=proc_path,
                scope=scope,
                ip_version=ip_ver,
                remote_address=remote_addr,
                remote_port=remote_port if remote_port > 0 else None,
            )
        )

    _enrich_entries_with_process_meta(entries)
    entries.sort(key=lambda e: (e.port, e.remote_address, e.remote_port or 0, e.pid))
    return entries


def _names_match(expected_name: str, actual_name: str) -> bool:
    exp = _normalize_proc_stem(expected_name)
    act = _normalize_proc_stem(actual_name)
    return bool(exp) and bool(act) and exp == act


def kill_process(
    pid: int,
    expected_name: str,
    expected_create_time: Optional[float] = None,
) -> tuple[bool, str]:
    """
    Finaliza un proceso por PID verificando nombre, create_time y protecciones críticas.
    Rechaza PIDs <= 4, propio proceso/hijos/bootloader, procesos críticos del sistema y
    cuentas SYSTEM / LOCAL SERVICE / NETWORK SERVICE.
    """
    if isinstance(pid, bool):
        return False, f"PID no válido: {pid!r}."
    try:
        target_pid = int(pid)
    except (ValueError, TypeError):
        return False, f"PID no válido: {pid!r}."

    clean_expected = (expected_name or "").strip()
    if not clean_expected:
        return False, "Se debe especificar el nombre esperado del proceso para finalizarlo con seguridad."

    if target_pid <= 4:
        return False, f"No se permite terminar procesos críticos del sistema (PID {target_pid})."

    own_pids = get_own_protected_pids()
    if target_pid in own_pids:
        return False, "No se permite terminar procesos de la propia aplicación WinNetTools."

    if is_protected_process_name(clean_expected):
        return (
            False,
            f"No se permite terminar el proceso protegido del sistema {clean_expected} (PID {target_pid}).",
        )

    try:
        proc = psutil.Process(target_pid)
    except psutil.NoSuchProcess:
        return False, f"El proceso con PID {target_pid} ya no está en ejecución."
    except psutil.AccessDenied:
        return (
            False,
            f"Permiso denegado al acceder al proceso PID {target_pid}. "
            "Puede tratarse de un proceso protegido o requerir permisos de administrador.",
        )
    except Exception as exc:
        return False, f"No se pudo acceder al proceso PID {target_pid}: {exc}"

    try:
        proc_name = proc.name()
    except psutil.NoSuchProcess:
        return False, f"El proceso con PID {target_pid} ya no está en ejecución."
    except psutil.AccessDenied:
        return (
            False,
            f"Proceso protegido del sistema o sin permisos para inspeccionar PID {target_pid}.",
        )
    except Exception as exc:
        return False, f"No se pudo leer el nombre del proceso PID {target_pid}: {exc}"

    try:
        actual_ct = float(proc.create_time())
    except psutil.NoSuchProcess:
        return False, f"El proceso con PID {target_pid} ya no está en ejecución."
    except psutil.AccessDenied:
        return (
            False,
            f"Proceso protegido del sistema o sin permisos para verificar PID {target_pid}.",
        )
    except Exception as exc:
        return False, f"No se pudo verificar la identidad del proceso PID {target_pid}: {exc}"

    user: Optional[str] = None
    user_denied = False
    try:
        user = proc.username()
    except psutil.NoSuchProcess:
        return False, f"El proceso con PID {target_pid} ya no está en ejecución."
    except psutil.AccessDenied:
        user_denied = True
    except Exception:
        user = None

    elevated = is_admin()
    protected, _reason = check_process_protection(
        target_pid,
        proc_name,
        username=user,
        username_access_denied=user_denied,
        elevated=elevated,
        own_pids=own_pids,
    )
    if protected:
        return (
            False,
            f"No se permite terminar el proceso protegido del sistema {proc_name} (PID {target_pid}).",
        )

    if not _names_match(clean_expected, proc_name):
        return (
            False,
            f"El PID {target_pid} ya no corresponde a {clean_expected} (ahora es {proc_name}). "
            "Operación cancelada por seguridad.",
        )

    if expected_create_time is not None and abs(actual_ct - float(expected_create_time)) > 1.0:
        return (
            False,
            f"El PID {target_pid} ha sido reutilizado por otro proceso. Operación cancelada por seguridad.",
        )

    # Re-verificación inmediata justo antes de terminate() para mitigar reutilización de PID
    try:
        recheck_name = proc.name()
        recheck_ct = float(proc.create_time())
    except psutil.NoSuchProcess:
        return True, f"El proceso {proc_name} (PID {target_pid}) ya había finalizado."
    except psutil.AccessDenied:
        return False, f"Proceso protegido del sistema o permiso denegado para PID {target_pid}."

    ref_ct = float(expected_create_time) if expected_create_time is not None else actual_ct
    if not _names_match(clean_expected, recheck_name) or abs(recheck_ct - ref_ct) > 1.0:
        return (
            False,
            f"El PID {target_pid} cambió antes de finalizarlo. Operación cancelada por seguridad.",
        )

    try:
        proc.terminate()
    except psutil.NoSuchProcess:
        return True, f"El proceso {proc_name} (PID {target_pid}) ya había finalizado."
    except psutil.AccessDenied:
        return (
            False,
            f"Permiso denegado al terminar {proc_name} (PID {target_pid}). "
            "Ejecuta WinNetTools como administrador para terminar procesos de otros usuarios o servicios.",
        )
    except Exception as exc:
        return False, f"Error al terminar {proc_name} (PID {target_pid}): {exc}"

    try:
        proc.wait(timeout=3.0)
        return True, f"Proceso {proc_name} (PID {target_pid}) terminado correctamente."
    except psutil.TimeoutExpired:
        try:
            if abs(float(proc.create_time()) - ref_ct) > 1.0:
                return True, f"Proceso {proc_name} (PID {target_pid}) finalizado."
            proc.kill()
            proc.wait(timeout=2.0)
            return True, f"Proceso {proc_name} (PID {target_pid}) finalizado forzosamente."
        except psutil.NoSuchProcess:
            return True, f"Proceso {proc_name} (PID {target_pid}) finalizado."
        except psutil.AccessDenied:
            return (
                False,
                f"Permiso denegado al forzar el cierre de {proc_name} (PID {target_pid}). "
                "Puede requerir privilegios de administrador.",
            )
        except Exception as exc:
            return False, f"No se pudo forzar el cierre de {proc_name} (PID {target_pid}): {exc}"
    except psutil.NoSuchProcess:
        return True, f"Proceso {proc_name} (PID {target_pid}) terminado correctamente."
    except Exception as exc:
        return False, f"Error al esperar el cierre de {proc_name} (PID {target_pid}): {exc}"


def port_owner(
    port: int,
    protocol: Optional[str] = None,
    include_udp: bool = True,
) -> list[PortEntry]:
    """Devuelve las entradas en escucha que ocupan el puerto indicado."""
    try:
        target_port = int(port)
    except (ValueError, TypeError):
        return []

    proto_filter = protocol.strip().upper() if protocol else None
    want_udp = include_udp and (proto_filter != "TCP")
    entries = list_listening_ports(include_udp=want_udp)
    return [
        entry
        for entry in entries
        if entry.port == target_port
        and (proto_filter is None or entry.protocol == proto_filter)
    ]
