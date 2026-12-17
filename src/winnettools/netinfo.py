"""Lectura de interfaces de red de Windows mediante PowerShell (Get-NetAdapter, etc.)."""

from __future__ import annotations

import ipaddress
import json
import subprocess
from dataclasses import dataclass, field
from typing import Any, Optional

import psutil

from winnettools.syspaths import powershell_exe, safe_subprocess_cwd
from winnettools.wifi import get_connected_ssids

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

_VIRTUAL_KEYWORDS = (
    "hyper-v virtual",
    "vethernet",
    "vmware virtual ethernet",
    "vmnet",
    "virtualbox host-only",
    "vboxnet",
    "tap-windows",
    "tap-nordvpn",
    "wintun",
    "wireguard",
    "tailscale",
    "zerotier",
    "openvpn",
    "nordlynx",
    "fortinet",
    "cisco anyconnect",
    "juniper",
    "palo alto",
    "globalprotect",
    "wan miniport",
    "microsoft wi-fi direct",
    "bluetooth device",
    "dispositivo bluetooth",
    "teredo",
    "isatap",
    "6to4",
    "km-test",
    "loopback",
)

_WIFI_KEYWORDS = (
    "wi-fi",
    "wifi",
    "wireless",
    "wlan",
    "802.11",
    "inalambric",
    "inalámbric",
)

_PS_QUERY = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$adapters = @(Get-NetAdapter -IncludeHidden:$false -ErrorAction SilentlyContinue | ForEach-Object {
    [PSCustomObject]@{
        Name                 = $_.Name
        InterfaceDescription = $_.InterfaceDescription
        InterfaceIndex       = [int]$_.InterfaceIndex
        Status               = [string]$_.Status
        MacAddress           = [string]$_.MacAddress
        LinkSpeed            = [string]$_.LinkSpeed
        MediaType            = [string]$_.MediaType
        PhysicalMediaType    = [string]$_.PhysicalMediaType
        Virtual              = [bool]$_.Virtual
        HardwareInterface    = [bool]$_.HardwareInterface
        ConnectorPresent     = [bool]$_.ConnectorPresent
        NdisPhysicalMedium   = [int]$_.NdisPhysicalMedium
    }
})

$ipConfigs = @(Get-NetIPConfiguration -All -ErrorAction SilentlyContinue | ForEach-Object {
    $ipv4List = @($_.IPv4Address | ForEach-Object {
        [PSCustomObject]@{
            IPAddress    = [string]$_.IPAddress
            PrefixLength = [int]$_.PrefixLength
        }
    })
    $gwList = @($_.IPv4DefaultGateway | ForEach-Object { [string]$_.NextHop } | Where-Object { $_ })
    $dnsList = @($_.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ })
    [PSCustomObject]@{
        InterfaceIndex     = [int]$_.InterfaceIndex
        InterfaceAlias     = [string]$_.InterfaceAlias
        IPv4Address        = $ipv4List
        IPv4DefaultGateway = $gwList
        DNSServer          = $dnsList
    }
})

$ipAddresses = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object {
    [PSCustomObject]@{
        InterfaceIndex = [int]$_.InterfaceIndex
        IPAddress      = [string]$_.IPAddress
        PrefixLength   = [int]$_.PrefixLength
        SkipAsSource   = [bool]$_.SkipAsSource
    }
})

$persistentGws = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "0.0.0.0/0" -PolicyStore PersistentStore -ErrorAction SilentlyContinue | ForEach-Object {
    [PSCustomObject]@{
        InterfaceIndex = [int]$_.InterfaceIndex
        NextHop        = [string]$_.NextHop
    }
})

$ipIfaces = @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object {
    [PSCustomObject]@{
        InterfaceIndex  = [int]$_.InterfaceIndex
        InterfaceAlias  = [string]$_.InterfaceAlias
        Dhcp            = [string]$_.Dhcp
        ConnectionState = [string]$_.ConnectionState
    }
})

$dnsClients = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object {
    [PSCustomObject]@{
        InterfaceIndex  = [int]$_.InterfaceIndex
        InterfaceAlias  = [string]$_.InterfaceAlias
        ServerAddresses = @($_.ServerAddresses | Where-Object { $_ })
    }
})

[PSCustomObject]@{
    Adapters       = $adapters
    IPConfigs      = $ipConfigs
    IPv4Addresses  = $ipAddresses
    PersistentGws  = $persistentGws
    IPInterfaces   = $ipIfaces
    DnsClients     = $dnsClients
} | ConvertTo-Json -Depth 4 -Compress
"""


@dataclass
class NetInterface:
    """Representa el estado y configuración IPv4 de una interfaz de red de Windows."""

    alias: str
    description: str
    type: str  # "Ethernet" | "Wi-Fi" | "Otro"
    status: str  # "Up" | "Down"
    mac: str
    speed: str
    ipv4: str
    prefix: Optional[int]
    mask: str
    gateway: str
    dns: list[str] = field(default_factory=list)
    dhcp: bool = True
    ssid: Optional[str] = None
    interface_index: int = 0
    is_virtual: bool = False
    raw_status: str = ""
    bytes_sent: Optional[int] = None
    bytes_recv: Optional[int] = None
    ipv4_addresses: list[tuple[str, Optional[int]]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.ipv4_addresses and self.ipv4:
            self.ipv4_addresses = [(self.ipv4, self.prefix)]

    @property
    def secondary_ipv4s(self) -> list[tuple[str, Optional[int]]]:
        """Direcciones IPv4 secundarias configuradas además de la principal."""
        return self.ipv4_addresses[1:] if len(self.ipv4_addresses) > 1 else []


def _as_list(value: Any) -> list[Any]:
    """Normaliza la salida JSON de PowerShell (objeto único, lista o null) a lista."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def prefix_to_mask(prefix: Optional[int]) -> str:
    """Convierte un prefijo CIDR (0..32) a máscara decimal con puntos."""
    if prefix is None:
        return ""
    try:
        p = int(prefix)
        if 0 <= p <= 32:
            return str(ipaddress.IPv4Network(f"0.0.0.0/{p}", strict=False).netmask)
    except Exception:
        pass
    return ""


def _parse_dhcp_flag(raw: Any) -> bool:
    """Interpreta el campo Dhcp de Get-NetIPInterface (1/0, Enabled/Disabled, bool)."""
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, int):
        return raw == 1
    text = str(raw).strip().lower()
    if text in ("enabled", "1", "true", "yes", "si", "sí"):
        return True
    if text in ("disabled", "0", "false", "no"):
        return False
    return True


def _is_loopback(name: str, desc: str) -> bool:
    combined = f"{name} {desc}".lower()
    return "loopback" in combined


def _classify_adapter(adapter: dict[str, Any]) -> tuple[str, bool]:
    """Determina (tipo: Ethernet/Wi-Fi/Otro, is_virtual: bool)."""
    name = str(adapter.get("Name") or "")
    desc = str(adapter.get("InterfaceDescription") or "")
    combined = f"{name} {desc}".lower()
    phys_media = str(adapter.get("PhysicalMediaType") or "").lower()
    media_type = str(adapter.get("MediaType") or "").lower()
    ndis_medium = int(adapter.get("NdisPhysicalMedium") or 0)
    virtual_flag = bool(adapter.get("Virtual", False))
    hw_flag = bool(adapter.get("HardwareInterface", True))

    is_virtual = (
        virtual_flag
        or (not hw_flag)
        or any(kw in combined for kw in _VIRTUAL_KEYWORDS)
    )

    if is_virtual:
        return "Otro", True

    is_wifi = (
        ndis_medium in (1, 9)
        or "802.11" in phys_media
        or "wireless" in phys_media
        or "802.11" in media_type
        or any(kw in combined for kw in _WIFI_KEYWORDS)
    )
    if is_wifi:
        return "Wi-Fi", False

    is_ethernet = (
        ndis_medium == 14
        or "802.3" in phys_media
        or "802.3" in media_type
        or "ethernet" in combined
    )
    if is_ethernet:
        return "Ethernet", False

    return "Otro", False


def _run_powershell_json() -> dict[str, Any]:
    """Ejecuta el script de PowerShell y parsea el resultado JSON."""
    cmd = [
        powershell_exe(),
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        _PS_QUERY,
    ]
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
    if proc.returncode != 0 and not proc.stdout.strip():
        raise RuntimeError(
            f"Error al consultar interfaces con PowerShell: {(proc.stderr or '').strip()}"
        )

    raw_output = (proc.stdout or "").strip()
    if not raw_output:
        return {}

    # Localiza el inicio del JSON por si algún perfil de PowerShell emitió texto previo
    start_idx = raw_output.find("{")
    if start_idx > 0:
        raw_output = raw_output[start_idx:]

    data = json.loads(raw_output)
    return data if isinstance(data, dict) else {}


def _get_io_stats() -> dict[str, tuple[int, int]]:
    """Obtiene bytes enviados/recibidos por adaptador mediante psutil."""
    stats: dict[str, tuple[int, int]] = {}
    try:
        counters = psutil.net_io_counters(pernic=True)
        for name, c in counters.items():
            stats[name] = (int(c.bytes_sent), int(c.bytes_recv))
    except Exception:
        pass
    return stats


def list_interfaces(include_virtual: bool = False) -> list[NetInterface]:
    """Lista las interfaces de red del sistema con su configuración IPv4 actual."""
    data = _run_powershell_json()
    adapters = _as_list(data.get("Adapters"))
    ip_configs = _as_list(data.get("IPConfigs"))
    ip_addresses_raw = _as_list(data.get("IPv4Addresses"))
    persistent_gws_raw = _as_list(data.get("PersistentGws"))
    ip_ifaces = _as_list(data.get("IPInterfaces"))
    dns_clients = _as_list(data.get("DnsClients"))

    ip_cfg_by_idx: dict[int, dict[str, Any]] = {}
    for cfg in ip_configs:
        if isinstance(cfg, dict) and "InterfaceIndex" in cfg:
            ip_cfg_by_idx[int(cfg["InterfaceIndex"])] = cfg

    # Dirección IPv4 completa por interfaz desde Get-NetIPAddress (incluye secundarias y desconectadas)
    ip_addrs_by_idx: dict[int, list[tuple[bool, str, Optional[int]]]] = {}
    for entry in ip_addresses_raw:
        if not isinstance(entry, dict) or "InterfaceIndex" not in entry:
            continue
        ip_str = str(entry.get("IPAddress") or "").strip()
        if not ip_str:
            continue
        try:
            ipaddress.IPv4Address(ip_str)
        except ValueError:
            continue
        raw_p = entry.get("PrefixLength")
        pref: Optional[int] = None
        if raw_p is not None:
            try:
                pref = int(raw_p)
            except (ValueError, TypeError):
                pref = None
        skip = bool(entry.get("SkipAsSource", False))
        ip_addrs_by_idx.setdefault(int(entry["InterfaceIndex"]), []).append((skip, ip_str, pref))

    persistent_gw_by_idx: dict[int, str] = {}
    for entry in persistent_gws_raw:
        if not isinstance(entry, dict) or "InterfaceIndex" not in entry:
            continue
        nh = str(entry.get("NextHop") or "").strip()
        if nh and nh != "0.0.0.0":
            persistent_gw_by_idx.setdefault(int(entry["InterfaceIndex"]), nh)

    ip_iface_by_idx: dict[int, dict[str, Any]] = {}
    for iface in ip_ifaces:
        if isinstance(iface, dict) and "InterfaceIndex" in iface:
            ip_iface_by_idx[int(iface["InterfaceIndex"])] = iface

    dns_by_idx: dict[int, list[str]] = {}
    for entry in dns_clients:
        if isinstance(entry, dict) and "InterfaceIndex" in entry:
            servers = [str(s).strip() for s in _as_list(entry.get("ServerAddresses")) if str(s).strip()]
            dns_by_idx[int(entry["InterfaceIndex"])] = servers

    # Clasificar primero para saber si hay adaptadores Wi-Fi y consultar SSID solo si hace falta
    classified: list[tuple[dict[str, Any], str, bool]] = []
    has_wifi = False
    for ad in adapters:
        if not isinstance(ad, dict):
            continue
        name = str(ad.get("Name") or "").strip()
        desc = str(ad.get("InterfaceDescription") or "").strip()
        if not name or _is_loopback(name, desc):
            continue
        iface_type, is_virtual = _classify_adapter(ad)
        if iface_type == "Wi-Fi":
            has_wifi = True
        classified.append((ad, iface_type, is_virtual))

    connected_ssids: dict[str, str] = get_connected_ssids() if has_wifi else {}
    io_stats = _get_io_stats()

    interfaces: list[NetInterface] = []
    for ad, iface_type, is_virtual in classified:
        if is_virtual and not include_virtual:
            continue

        idx = int(ad.get("InterfaceIndex") or 0)
        alias = str(ad.get("Name") or "").strip()
        desc = str(ad.get("InterfaceDescription") or "").strip()
        raw_status = str(ad.get("Status") or "").strip()
        status = "Up" if raw_status.lower() == "up" else "Down"
        mac = str(ad.get("MacAddress") or "").strip()
        speed = str(ad.get("LinkSpeed") or "").strip()
        if not speed or speed == "0 bps":
            speed = "—"

        cfg = ip_cfg_by_idx.get(idx, {})
        ipv4_entries = _as_list(cfg.get("IPv4Address"))
        all_ipv4s: list[tuple[str, Optional[int]]] = []
        seen_ips: set[str] = set()

        for item in ipv4_entries:
            if not isinstance(item, dict):
                continue
            cand_ip = str(item.get("IPAddress") or "").strip()
            if not cand_ip or cand_ip in seen_ips:
                continue
            try:
                ipaddress.IPv4Address(cand_ip)
            except ValueError:
                continue
            cand_pref: Optional[int] = None
            raw_prefix = item.get("PrefixLength")
            if raw_prefix is not None:
                try:
                    cand_pref = int(raw_prefix)
                except (ValueError, TypeError):
                    cand_pref = None
            seen_ips.add(cand_ip)
            all_ipv4s.append((cand_ip, cand_pref))

        # Completar con Get-NetIPAddress (no SkipAsSource primero) para secundarias y desconectadas
        extra_addrs = sorted(ip_addrs_by_idx.get(idx, []), key=lambda t: (1 if t[0] else 0))
        for _skip, cand_ip, cand_pref in extra_addrs:
            if cand_ip not in seen_ips:
                seen_ips.add(cand_ip)
                all_ipv4s.append((cand_ip, cand_pref))

        ipv4 = all_ipv4s[0][0] if all_ipv4s else ""
        prefix: Optional[int] = all_ipv4s[0][1] if all_ipv4s else None
        mask = prefix_to_mask(prefix)

        gw_entries = _as_list(cfg.get("IPv4DefaultGateway"))
        gateway = str(gw_entries[0]).strip() if gw_entries else ""
        if not gateway:
            gateway = persistent_gw_by_idx.get(idx, "")

        # Preferir Get-DnsClientServerAddress (IPv4) con fallback a Get-NetIPConfiguration
        dns_list = dns_by_idx.get(idx)
        if not dns_list:
            dns_list = [str(d).strip() for d in _as_list(cfg.get("DNSServer")) if str(d).strip()]
        # Filtrar solo IPv4 válidos
        valid_dns: list[str] = []
        for d in dns_list:
            try:
                ipaddress.IPv4Address(d)
                if d not in valid_dns:
                    valid_dns.append(d)
            except ValueError:
                continue

        ip_iface = ip_iface_by_idx.get(idx, {})
        dhcp = _parse_dhcp_flag(ip_iface.get("Dhcp", True))

        ssid: Optional[str] = None
        if iface_type == "Wi-Fi":
            ssid = connected_ssids.get(alias)
            if ssid is None:
                for k, v in connected_ssids.items():
                    if k.lower() == alias.lower():
                        ssid = v
                        break

        sent, recv = io_stats.get(alias, (None, None))

        interfaces.append(
            NetInterface(
                alias=alias,
                description=desc,
                type=iface_type,
                status=status,
                mac=mac or "—",
                speed=speed,
                ipv4=ipv4,
                prefix=prefix,
                mask=mask,
                gateway=gateway,
                dns=valid_dns,
                dhcp=dhcp,
                ssid=ssid,
                interface_index=idx,
                is_virtual=is_virtual,
                raw_status=raw_status,
                bytes_sent=sent,
                bytes_recv=recv,
                ipv4_addresses=all_ipv4s,
            )
        )

    type_order = {"Ethernet": 0, "Wi-Fi": 1, "Otro": 2}
    interfaces.sort(
        key=lambda i: (
            0 if i.status == "Up" else 1,
            type_order.get(i.type, 3),
            i.alias.lower(),
        )
    )
    return interfaces
