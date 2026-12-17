"""Consulta de puertos abiertos, conexiones activas y gestión de procesos en Windows."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import subprocess
from dataclasses import dataclass
from typing import Any, Optional

import psutil

from networkgui.wifi import decode_console_bytes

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

SYSTEM_PROCESS_NAMES: frozenset[str] = frozenset(
    {
        "svchost",
        "system",
        "system idle process",
        "idle",
        "lsass",
        "wininit",
        "services",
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


def is_dev_port(port: int) -> bool:
    """Devuelve True si el puerto corresponde a un servicio habitual de desarrollo."""
    return int(port) in DEV_PORTS


def is_system_port(entry: PortEntry) -> bool:
    """Devuelve True si el puerto pertenece a un proceso de sistema de Windows."""
    if entry.pid in (0, 4):
        return True
    name = (entry.process_name or "").strip().lower()
    if name.endswith(".exe"):
        name = name[:-4]
    return name in SYSTEM_PROCESS_NAMES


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


def _run_powershell_json(script: str, timeout: int = 20) -> dict[str, Any]:
    """Ejecuta un script de PowerShell sin ventana de consola y parsea su JSON."""
    cmd = [
        "powershell.exe",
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
        text=False,
        shell=False,
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )
    stdout = decode_console_bytes(proc.stdout or b"").strip()
    stderr = decode_console_bytes(proc.stderr or b"").strip()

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

    entries.sort(key=lambda e: (e.port, e.remote_address, e.remote_port or 0, e.pid))
    return entries


def kill_process(pid: int) -> tuple[bool, str]:
    """Finaliza un proceso por PID (terminate -> espera 3s -> kill). Protege PID <= 4 y el propio."""
    try:
        target_pid = int(pid)
    except (ValueError, TypeError):
        return False, f"PID no válido: {pid!r}."

    if target_pid <= 4:
        return False, f"No se permite terminar procesos críticos del sistema (PID {target_pid})."

    own_pid = os.getpid()
    if target_pid == own_pid:
        return False, "No se permite terminar el proceso de la propia aplicación NetworkGUI."
    try:
        # La ventana de Flet (flet.exe) es un proceso hijo: matarla cerraría la propia app.
        own_children = {c.pid for c in psutil.Process(own_pid).children(recursive=True)}
    except Exception:
        own_children = set()
    if target_pid in own_children:
        return False, "No se permite terminar procesos de la propia aplicación NetworkGUI."

    try:
        proc = psutil.Process(target_pid)
    except psutil.NoSuchProcess:
        return False, f"El proceso con PID {target_pid} ya no está en ejecución."
    except psutil.AccessDenied:
        return (
            False,
            f"Permiso denegado al acceder al proceso PID {target_pid}. "
            "Puede requerir ejecutar NetworkGUI como administrador.",
        )
    except Exception as exc:
        return False, f"No se pudo acceder al proceso PID {target_pid}: {exc}"

    try:
        proc_name = proc.name()
    except Exception:
        proc_name = f"PID {target_pid}"

    try:
        proc.terminate()
    except psutil.NoSuchProcess:
        return True, f"El proceso {proc_name} (PID {target_pid}) ya había finalizado."
    except psutil.AccessDenied:
        return (
            False,
            f"Permiso denegado al terminar {proc_name} (PID {target_pid}). "
            "Ejecuta NetworkGUI como administrador para terminar procesos de otros usuarios o servicios.",
        )
    except Exception as exc:
        return False, f"Error al terminar {proc_name} (PID {target_pid}): {exc}"

    try:
        proc.wait(timeout=3.0)
        return True, f"Proceso {proc_name} (PID {target_pid}) terminado correctamente."
    except psutil.TimeoutExpired:
        try:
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
