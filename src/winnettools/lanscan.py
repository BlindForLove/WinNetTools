"""Descubrimiento de dispositivos en la red local de una interfaz.

- Solo escanea la subred IPv4 de la interfaz elegida (máximo /22, 1022 equipos). Si la
  subred es mayor, se propone la /24 que contiene la IP del PC.
- Ping ICMP con ``IcmpSendEcho2Ex`` de ``iphlpapi.dll`` (no requiere administrador),
  en paralelo y atado a la IP de la interfaz.
- Tabla de vecinos (ARP) con ``Get-NetNeighbor`` para encontrar equipos que no responden
  al ping.
- Fabricante por OUI (base IEEE comprimida en ``data/oui.tsv.gz``), nombre por DNS inverso.
"""

from __future__ import annotations

import concurrent.futures
import ctypes
import gzip
import ipaddress
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from ctypes import wintypes
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

from winnettools.syspaths import powershell_exe, safe_subprocess_cwd, system32_path

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

MAX_HOSTS = 1022  # /22
MIN_PREFIX = 22
DEFAULT_WORKERS = 64
DEFAULT_TIMEOUT_MS = 500
RANDOM_MAC_VENDOR = "Privada/aleatoria"


@dataclass
class LanDevice:
    ip: str
    mac: str = ""
    vendor: str = ""
    name: str = ""
    latency_ms: Optional[float] = None
    is_self: bool = False
    is_gateway: bool = False
    is_random_mac: bool = False
    via_arp_only: bool = False

    @property
    def ip_key(self) -> int:
        try:
            return int(ipaddress.IPv4Address(self.ip))
        except ValueError:
            return 0


@dataclass
class LanScanResult:
    network: str = ""
    devices: list[LanDevice] = field(default_factory=list)
    error: Optional[str] = None
    cancelled: bool = False
    scanned: int = 0
    duration_s: float = 0.0


# ----------------------------------------------------------------------
# Planificación de la subred (pura)
# ----------------------------------------------------------------------
@dataclass
class ScanPlan:
    network: Optional[ipaddress.IPv4Network]
    too_large: bool = False
    suggested: Optional[ipaddress.IPv4Network] = None
    error: str = ""


def plan_scan(ip: str, prefix: Optional[int], *, force_24: bool = False) -> ScanPlan:
    """Calcula la subred a escanear. Rechaza subredes mayores que /22 y propone la /24."""
    try:
        addr = ipaddress.IPv4Address((ip or "").strip())
    except ValueError:
        return ScanPlan(None, error="La interfaz no tiene una IPv4 válida.")
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return ScanPlan(None, error=f"No se puede escanear desde {addr} (dirección especial).")
    if prefix is None:
        return ScanPlan(None, error="No se conoce la máscara de la interfaz.")
    p = int(prefix)
    if not 0 <= p <= 32:
        return ScanPlan(None, error=f"Prefijo no válido: /{p}.")
    suggested = ipaddress.IPv4Network(f"{addr}/24", strict=False)
    if force_24:
        return ScanPlan(suggested)
    net = ipaddress.IPv4Network(f"{addr}/{p}", strict=False)
    if p < MIN_PREFIX:
        return ScanPlan(None, too_large=True, suggested=suggested)
    if p >= 31:
        return ScanPlan(net, error="La subred no tiene otros equipos que escanear.")
    return ScanPlan(net)


def enumerate_hosts(net: ipaddress.IPv4Network, exclude: Iterable[str] = ()) -> list[str]:
    """Hosts utilizables de la red (sin dirección de red ni broadcast)."""
    skip = {str(x) for x in exclude}
    if net.prefixlen >= 31:
        return [str(h) for h in net if str(h) not in skip]
    return [str(h) for h in net.hosts() if str(h) not in skip]


# ----------------------------------------------------------------------
# OUI / MAC
# ----------------------------------------------------------------------
_oui_table: Optional[dict[str, str]] = None
_oui_lock = threading.Lock()


def _oui_path() -> str:
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "oui.tsv.gz")
    if os.path.isfile(here):
        return here
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        alt = os.path.join(meipass, "winnettools", "data", "oui.tsv.gz")
        if os.path.isfile(alt):
            return alt
    return here


def load_oui_table(path: Optional[str] = None) -> dict[str, str]:
    """Carga (una sola vez) la tabla prefijo→fabricante. Devuelve {} si falta el archivo."""
    global _oui_table
    if path is None and _oui_table is not None:
        return _oui_table
    with _oui_lock:
        if path is None and _oui_table is not None:
            return _oui_table
        table: dict[str, str] = {}
        try:
            with gzip.open(path or _oui_path(), "rt", encoding="utf-8") as fh:
                for line in fh:
                    prefix, _, vendor = line.rstrip("\n").partition("\t")
                    if len(prefix) == 6 and vendor:
                        table[prefix.upper()] = vendor
        except OSError:
            table = {}
        if path is None:
            _oui_table = table
        return table


def normalize_mac(mac: str) -> str:
    """Normaliza a ``AA:BB:CC:DD:EE:FF``; devuelve "" si no es una MAC de 6 bytes."""
    hexchars = "".join(c for c in (mac or "") if c.isalnum()).upper()
    if len(hexchars) != 12 or any(c not in "0123456789ABCDEF" for c in hexchars):
        return ""
    return ":".join(hexchars[i : i + 2] for i in range(0, 12, 2))


def is_locally_administered(mac: str) -> bool:
    norm = normalize_mac(mac)
    if not norm:
        return False
    return bool(int(norm[0:2], 16) & 0x02)


def is_multicast_mac(mac: str) -> bool:
    norm = normalize_mac(mac)
    return bool(norm) and bool(int(norm[0:2], 16) & 0x01)


def lookup_vendor(mac: str, table: Optional[dict[str, str]] = None) -> tuple[str, bool]:
    """Devuelve (fabricante, es_aleatoria). Las MAC locales/aleatorias no tienen fabricante."""
    norm = normalize_mac(mac)
    if not norm:
        return "", False
    if is_locally_administered(norm):
        return RANDOM_MAC_VENDOR, True
    tbl = table if table is not None else load_oui_table()
    return tbl.get(norm.replace(":", "")[:6], ""), False


# ----------------------------------------------------------------------
# Tabla de vecinos (Get-NetNeighbor)
# ----------------------------------------------------------------------
_BAD_NEIGHBOR_STATES = {"unreachable", "incomplete", "invalid"}


def parse_neighbor_json(
    raw: str,
    network: Optional[ipaddress.IPv4Network] = None,
) -> dict[str, str]:
    """Parsea la salida JSON de Get-NetNeighbor → {ip: mac}. Filtra entradas no útiles."""
    text = (raw or "").strip()
    if not text:
        return {}
    start = min((i for i in (text.find("["), text.find("{")) if i >= 0), default=-1)
    if start < 0:
        return {}
    try:
        data = json.loads(text[start:])
    except json.JSONDecodeError:
        return {}
    items = data if isinstance(data, list) else [data]
    out: dict[str, str] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        ip = str(item.get("IPAddress") or "").strip()
        mac = normalize_mac(str(item.get("LinkLayerAddress") or ""))
        state = str(item.get("State") or "").strip().lower()
        if not ip or not mac or state in _BAD_NEIGHBOR_STATES:
            continue
        try:
            addr = ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        if addr.is_multicast or str(addr) == "255.255.255.255":
            continue
        if mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF") or is_multicast_mac(mac):
            continue
        if network is not None:
            if addr not in network:
                continue
            if network.prefixlen < 31 and addr in (network.network_address, network.broadcast_address):
                continue
        out[str(addr)] = mac
    return out


def read_neighbor_table(interface_index: int, network: ipaddress.IPv4Network) -> dict[str, str]:
    idx = int(interface_index)
    if idx <= 0:
        return {}
    script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
        f"@(Get-NetNeighbor -InterfaceIndex {idx} -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
        "ForEach-Object { [PSCustomObject]@{ IPAddress = [string]$_.IPAddress; "
        "LinkLayerAddress = [string]$_.LinkLayerAddress; State = [string]$_.State } }) | "
        "ConvertTo-Json -Compress\n"
    )
    cmd = [powershell_exe(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
            cwd=safe_subprocess_cwd(),
            timeout=20,
            creationflags=CREATE_NO_WINDOW,
        )
    except Exception:
        return {}
    return parse_neighbor_json(proc.stdout or "", network)


# ----------------------------------------------------------------------
# ICMP (iphlpapi.dll)
# ----------------------------------------------------------------------
class IP_OPTION_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Ttl", ctypes.c_ubyte),
        ("Tos", ctypes.c_ubyte),
        ("Flags", ctypes.c_ubyte),
        ("OptionsSize", ctypes.c_ubyte),
        ("OptionsData", ctypes.c_void_p),
    ]


class ICMP_ECHO_REPLY(ctypes.Structure):
    _fields_ = [
        ("Address", ctypes.c_uint32),
        ("Status", ctypes.c_uint32),
        ("RoundTripTime", ctypes.c_uint32),
        ("DataSize", ctypes.c_uint16),
        ("Reserved", ctypes.c_uint16),
        ("Data", ctypes.c_void_p),
        ("Options", IP_OPTION_INFORMATION),
    ]


IP_SUCCESS = 0
_INVALID_HANDLE = ctypes.c_void_p(-1).value

_icmp_dll: Optional[ctypes.WinDLL] = None


def _get_icmp() -> ctypes.WinDLL:
    global _icmp_dll
    if _icmp_dll is not None:
        return _icmp_dll
    if sys.platform != "win32":
        raise OSError("El ping ICMP nativo solo está disponible en Windows.")
    dll = ctypes.WinDLL(system32_path("iphlpapi.dll"))
    dll.IcmpCreateFile.argtypes = []
    dll.IcmpCreateFile.restype = wintypes.HANDLE
    dll.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
    dll.IcmpCloseHandle.restype = wintypes.BOOL
    dll.IcmpSendEcho2Ex.argtypes = [
        wintypes.HANDLE,  # IcmpHandle
        wintypes.HANDLE,  # Event
        ctypes.c_void_p,  # ApcRoutine
        ctypes.c_void_p,  # ApcContext
        ctypes.c_uint32,  # SourceAddress (IPAddr)
        ctypes.c_uint32,  # DestinationAddress (IPAddr)
        ctypes.c_void_p,  # RequestData
        wintypes.WORD,  # RequestSize
        ctypes.c_void_p,  # RequestOptions
        ctypes.c_void_p,  # ReplyBuffer
        wintypes.DWORD,  # ReplySize
        wintypes.DWORD,  # Timeout
    ]
    dll.IcmpSendEcho2Ex.restype = wintypes.DWORD
    _icmp_dll = dll
    return dll


def _ipaddr(ip: str) -> int:
    """IPAddr en orden de red tal y como lo espera iphlpapi (bytes de inet_aton leídos en little-endian)."""
    return struct.unpack("<I", socket.inet_aton(ip))[0]


_icmp_local = threading.local()


def _thread_icmp_handle(dll: ctypes.WinDLL, registry: list[int], lock: threading.Lock) -> int:
    handle = getattr(_icmp_local, "handle", None)
    if handle is None:
        handle = dll.IcmpCreateFile()
        if not handle or handle == _INVALID_HANDLE:
            raise OSError("IcmpCreateFile falló.")
        _icmp_local.handle = handle
        with lock:
            registry.append(handle)
    return handle


def icmp_ping(
    dll: ctypes.WinDLL,
    handle: int,
    source_ip: str,
    target_ip: str,
    timeout_ms: int,
) -> Optional[float]:
    """Envía un eco ICMP. Devuelve el RTT en ms o None si no hay respuesta."""
    payload = b"WinNetTools-scan.."
    req = ctypes.create_string_buffer(payload, len(payload))
    reply_size = ctypes.sizeof(ICMP_ECHO_REPLY) + len(payload) + 8 + 64
    reply = ctypes.create_string_buffer(reply_size)
    n = dll.IcmpSendEcho2Ex(
        handle,
        None,
        None,
        None,
        _ipaddr(source_ip),
        _ipaddr(target_ip),
        ctypes.cast(req, ctypes.c_void_p),
        len(payload),
        None,
        ctypes.cast(reply, ctypes.c_void_p),
        reply_size,
        int(timeout_ms),
    )
    if not n:
        return None
    rep = ICMP_ECHO_REPLY.from_buffer_copy(reply.raw[: ctypes.sizeof(ICMP_ECHO_REPLY)])
    if rep.Status != IP_SUCCESS or rep.Address != _ipaddr(target_ip):
        return None
    return float(rep.RoundTripTime)


# ----------------------------------------------------------------------
# DNS inverso
# ----------------------------------------------------------------------
def reverse_lookup_many(
    ips: list[str],
    timeout_s: float = 2.5,
    stop_event: Optional[threading.Event] = None,
) -> dict[str, str]:
    """gethostbyaddr en hilos daemon con límite global de tiempo."""
    results: dict[str, str] = {}
    lock = threading.Lock()
    queue = list(ips)

    def _worker() -> None:
        while True:
            with lock:
                if not queue:
                    return
                ip = queue.pop()
            if stop_event is not None and stop_event.is_set():
                return
            try:
                name = socket.gethostbyaddr(ip)[0]
            except Exception:
                continue
            if name and name != ip:
                with lock:
                    results[ip] = name.rstrip(".")

    threads = [threading.Thread(target=_worker, daemon=True) for _ in range(min(24, max(1, len(ips))))]
    for th in threads:
        th.start()
    deadline = time.perf_counter() + timeout_s
    for th in threads:
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            break
        th.join(remaining)
    with lock:
        return dict(results)


# ----------------------------------------------------------------------
# Escaneo completo
# ----------------------------------------------------------------------
def build_device(
    ip: str,
    mac: str,
    *,
    own_ip: str,
    own_mac: str,
    gateway: str,
    latency_ms: Optional[float],
    table: Optional[dict[str, str]] = None,
) -> LanDevice:
    is_self = ip == own_ip
    mac_n = normalize_mac(own_mac if is_self and not mac else mac)
    vendor, random_mac = lookup_vendor(mac_n, table) if mac_n else ("", False)
    return LanDevice(
        ip=ip,
        mac=mac_n,
        vendor=vendor,
        latency_ms=latency_ms,
        is_self=is_self,
        is_gateway=bool(gateway) and ip == gateway,
        is_random_mac=random_mac,
        via_arp_only=latency_ms is None and not is_self,
    )


def scan_lan(
    source_ip: str,
    prefix: Optional[int],
    interface_index: int,
    *,
    gateway: str = "",
    own_mac: str = "",
    force_24: bool = False,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    device_cb: Optional[Callable[[LanDevice], None]] = None,
    stop_event: Optional[threading.Event] = None,
    timeout_ms: int = DEFAULT_TIMEOUT_MS,
    workers: int = DEFAULT_WORKERS,
    second_pass: bool = True,
) -> LanScanResult:
    """Escanea la subred local de la interfaz y devuelve los dispositivos encontrados."""
    ev = stop_event or threading.Event()
    t_start = time.perf_counter()
    plan = plan_scan(source_ip, prefix, force_24=force_24)
    if plan.too_large:
        return LanScanResult(
            error=(
                f"La subred /{prefix} es demasiado grande para escanearla entera "
                f"(máximo /{MIN_PREFIX}). Puedes escanear {plan.suggested}."
            )
        )
    if plan.network is None or plan.error:
        return LanScanResult(network=str(plan.network or ""), error=plan.error or "Subred no válida.")
    net = plan.network
    hosts = enumerate_hosts(net, exclude=[source_ip])
    total = len(hosts)
    result = LanScanResult(network=str(net))
    table = load_oui_table()

    try:
        dll = _get_icmp()
    except OSError as exc:
        result.error = f"No se pudo cargar iphlpapi.dll: {exc}"
        return result

    found: dict[str, LanDevice] = {}
    found_lock = threading.Lock()
    handles: list[int] = []
    handles_lock = threading.Lock()
    done = 0
    done_lock = threading.Lock()

    # El propio PC primero
    me = build_device(
        source_ip, own_mac, own_ip=source_ip, own_mac=own_mac, gateway=gateway, latency_ms=None, table=table
    )
    found[source_ip] = me
    if device_cb is not None:
        device_cb(me)

    def _probe(ip: str, pass_no: int) -> None:
        nonlocal done
        if ev.is_set():
            return
        rtt: Optional[float] = None
        try:
            handle = _thread_icmp_handle(dll, handles, handles_lock)
            rtt = icmp_ping(dll, handle, source_ip, ip, timeout_ms)
        except OSError:
            rtt = None
        if rtt is not None:
            with found_lock:
                is_new = ip not in found
                if is_new:
                    dev = build_device(
                        ip, "", own_ip=source_ip, own_mac=own_mac, gateway=gateway, latency_ms=rtt, table=table
                    )
                    found[ip] = dev
            if is_new and device_cb is not None:
                device_cb(dev)
        if pass_no == 1:
            with done_lock:
                done += 1
                cur = done
            if progress_cb is not None and (cur % 4 == 0 or cur == total):
                progress_cb(cur, total)

    def _run_pass(targets: list[str], pass_no: int) -> None:
        if not targets:
            return
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(workers, len(targets)))) as pool:
            futures = [pool.submit(_probe, ip, pass_no) for ip in targets]
            for fut in futures:
                if ev.is_set():
                    for f in futures:
                        f.cancel()
                    break
                try:
                    fut.result()
                except Exception:
                    pass

    try:
        if progress_cb is not None:
            progress_cb(0, total)
        _run_pass(hosts, 1)
        if second_pass and not ev.is_set():
            with found_lock:
                missing = [ip for ip in hosts if ip not in found]
            _run_pass(missing, 2)
    finally:
        for h in handles:
            try:
                dll.IcmpCloseHandle(h)
            except Exception:
                pass

    if ev.is_set():
        result.cancelled = True
        result.devices = sorted(found.values(), key=lambda d: d.ip_key)
        result.scanned = done
        result.duration_s = time.perf_counter() - t_start
        return result

    # Tabla ARP: MAC de los que respondieron y equipos que bloquean el ping
    neighbors = read_neighbor_table(interface_index, net)
    for ip, mac in neighbors.items():
        if ip == source_ip:
            continue
        with found_lock:
            existing = found.get(ip)
            if existing is None:
                dev = build_device(
                    ip, mac, own_ip=source_ip, own_mac=own_mac, gateway=gateway, latency_ms=None, table=table
                )
                found[ip] = dev
                is_new = True
            else:
                vendor, rnd = lookup_vendor(mac, table)
                existing.mac = normalize_mac(mac)
                existing.vendor = vendor
                existing.is_random_mac = rnd
                dev = existing
                is_new = False
        if device_cb is not None:
            device_cb(dev)

    if not ev.is_set():
        names = reverse_lookup_many([ip for ip in found], stop_event=ev)
        for ip, name in names.items():
            dev = found.get(ip)
            if dev is not None:
                dev.name = name
                if device_cb is not None:
                    device_cb(dev)

    result.cancelled = ev.is_set()
    result.devices = sorted(found.values(), key=lambda d: d.ip_key)
    result.scanned = done
    result.duration_s = time.perf_counter() - t_start
    return result
