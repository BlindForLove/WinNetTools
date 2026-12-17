"""Modo demostración con datos ficticios realistas y acciones seguras sin efectos secundarios."""

from __future__ import annotations

import ipaddress
import os
import random
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Optional

from winnettools.diag import (
    PingStats,
    ping_stream as real_ping_stream,
    tracert_stream as real_tracert_stream,
    validate_source_ip,
    validate_target,
)
from winnettools.netconfig import (
    is_admin as real_is_admin,
    release_dhcp as real_release_dhcp,
    renew_dhcp as real_renew_dhcp,
    restart_as_admin as real_restart_as_admin,
    set_dhcp as real_set_dhcp,
    set_static as real_set_static,
    validate_static_config,
)
from winnettools.netinfo import NetInterface, list_interfaces as real_list_interfaces
from winnettools.ports import (
    PortEntry,
    check_process_protection,
    classify_scope,
    kill_process as real_kill_process,
    list_established_connections as real_list_established_connections,
    list_listening_ports as real_list_listening_ports,
)
from winnettools.profiles import (
    NetworkProfile,
    delete_profile as real_delete_ip_profile,
    load_profiles as real_load_ip_profiles,
    save_profile as real_save_ip_profile,
)
from winnettools.routes import (
    Route,
    add_route as real_add_route,
    delete_route as real_delete_route,
    list_routes as real_list_routes,
    validate_route_input,
)
from winnettools import lanscan as _lanscan
from winnettools import speedtest as _speedtest
from winnettools import troubleshoot as _troubleshoot
from winnettools.lanscan import LanDevice, LanScanResult
from winnettools.speedtest import SpeedtestProgress, SpeedtestResult
from winnettools.troubleshoot import DnsBackup, DnsQueryResult, Probes, WebProbeResult
from winnettools.wifi import (
    NearbyNetwork,
    WifiScanResult,
    WifiProfileDetails,
    connect_profile as real_connect_wifi_profile,
    delete_profile as real_delete_wifi_profile,
    get_connected_ssids as real_get_connected_ssids,
    get_profile_details as real_get_wifi_profile_details,
    list_saved_profiles as real_list_wifi_profiles,
    scan_nearby_networks as real_scan_nearby_networks,
)


def is_demo_mode() -> bool:
    """Devuelve True si WINNETTOOLS_DEMO está activado en el entorno."""
    val = os.environ.get("WINNETTOOLS_DEMO", "").strip().lower()
    return val in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class DataProvider:
    """Indirección ligera para fuentes de datos y operaciones del sistema."""

    is_admin: Callable[[], bool]
    restart_as_admin: Callable[[], tuple[bool, str]]
    list_interfaces: Callable[[bool], list[NetInterface]]
    set_dhcp: Callable[..., tuple[bool, str]]
    set_static: Callable[..., tuple[bool, str]]
    renew_dhcp: Callable[..., tuple[bool, str]]
    release_dhcp: Callable[..., tuple[bool, str]]
    load_ip_profiles: Callable[[], dict[str, NetworkProfile]]
    save_ip_profile: Callable[[NetworkProfile], None]
    delete_ip_profile: Callable[[str], bool]
    list_routes: Callable[[], list[Route]]
    add_route: Callable[..., tuple[bool, str]]
    delete_route: Callable[..., tuple[bool, str]]
    list_listening_ports: Callable[[bool], list[PortEntry]]
    list_established_connections: Callable[[], list[PortEntry]]
    kill_port_process: Callable[..., tuple[bool, str]]
    ping_stream: Callable[..., PingStats]
    tracert_stream: Callable[..., tuple[bool, str]]
    list_wifi_profiles: Callable[[], list[str]]
    get_connected_ssids: Callable[[], dict[str, str]]
    get_wifi_profile_details: Callable[..., WifiProfileDetails]
    connect_wifi_profile: Callable[..., tuple[bool, str]]
    delete_wifi_profile: Callable[..., tuple[bool, str]]
    # v1.1.0
    run_speedtest: Callable[..., SpeedtestResult]
    load_speedtest_history: Callable[[], list[dict[str, Any]]]
    save_speedtest_result: Callable[[SpeedtestResult], list[dict[str, Any]]]
    clear_speedtest_history: Callable[[], None]
    scan_nearby_wifi: Callable[..., WifiScanResult]
    make_troubleshoot_probes: Callable[[], Probes]
    change_dns: Callable[[int, str, list[str]], tuple[bool, str]]
    restore_dns: Callable[[], tuple[bool, str]]
    load_dns_backup: Callable[[], Optional[DnsBackup]]
    flush_dns_cache: Callable[[], tuple[bool, str]]
    restart_adapter: Callable[[int, str], tuple[bool, str]]
    reset_network_stack: Callable[[], tuple[bool, str]]
    scan_lan: Callable[..., LanScanResult]


# ----------------------------------------------------------------------
# Datos ficticios realistas para modo demostración (sin datos reales del equipo)
# ----------------------------------------------------------------------
def _demo_is_admin() -> bool:
    return True


def _demo_restart_as_admin() -> tuple[bool, str]:
    return True, "Ejecutando con privilegios de administrador (demo)."


_DEMO_STATE: dict[str, Any] = {"dns_override": {}, "dns_backup": None}


def _demo_list_interfaces(include_virtual: bool = False) -> list[NetInterface]:
    all_ifaces = [
        NetInterface(
            alias="Ethernet",
            description="Realtek PCIe 2.5GbE Family Controller",
            type="Ethernet",
            status="Up",
            mac="3C-7C-3F-12-AB-01",
            speed="1 Gbps",
            ipv4="192.168.1.50",
            prefix=24,
            mask="255.255.255.0",
            gateway="192.168.1.1",
            dns=["1.1.1.1", "8.8.8.8"],
            dhcp=False,
            ssid=None,
            interface_index=12,
            is_virtual=False,
            raw_status="Up",
            bytes_sent=1_932_735_283,
            bytes_recv=15_461_882_265,
        ),
        NetInterface(
            alias="Wi-Fi",
            description="Intel(R) Wi-Fi 6E AX211 160MHz",
            type="Wi-Fi",
            status="Up",
            mac="3C-7C-3F-12-AB-02",
            speed="866.7 Mbps",
            ipv4="192.168.1.73",
            prefix=24,
            mask="255.255.255.0",
            gateway="192.168.1.1",
            dns=list(_DEMO_STATE["dns_override"].get(17, ["192.168.1.1"])),
            dhcp=True,
            ssid="Casa_5G",
            interface_index=17,
            is_virtual=False,
            raw_status="Up",
            bytes_sent=428_910_400,
            bytes_recv=3_412_550_120,
        ),
        NetInterface(
            alias="vEthernet (WSL)",
            description="Hyper-V Virtual Ethernet Adapter",
            type="Otro",
            status="Up",
            mac="3C-7C-3F-12-AB-03",
            speed="10 Gbps",
            ipv4="172.24.160.1",
            prefix=20,
            mask="255.255.240.0",
            gateway="",
            dns=[],
            dhcp=False,
            ssid=None,
            interface_index=24,
            is_virtual=True,
            raw_status="Up",
            bytes_sent=96_400_128,
            bytes_recv=241_820_512,
        ),
    ]
    if include_virtual:
        return all_ifaces
    return [iface for iface in all_ifaces if not iface.is_virtual]


def _demo_set_dhcp(alias: str, index: int = 0) -> tuple[bool, str]:
    return True, f'Interfaz "{alias}" configurada en modo DHCP (demo).'


def _demo_set_static(
    alias: str,
    ip: str,
    mask: str,
    gateway: str = "",
    dns1: str = "",
    dns2: str = "",
    index: int = 0,
) -> tuple[bool, str]:
    ok, msg, cfg = validate_static_config(ip, mask, gateway, dns1, dns2)
    if not ok or cfg is None:
        return False, msg
    return True, f'Interfaz "{alias}" configurada con IP estática {cfg.ip}/{cfg.prefix} (demo).'


def _demo_renew_dhcp(alias: str, index: int = 0) -> tuple[bool, str]:
    return True, f'Concesión DHCP renovada correctamente en "{alias}" (demo).'


def _demo_release_dhcp(alias: str, index: int = 0) -> tuple[bool, str]:
    return True, f'Concesión DHCP liberada correctamente en "{alias}" (demo).'


def _demo_load_ip_profiles() -> dict[str, NetworkProfile]:
    profiles = [
        NetworkProfile(
            name="Oficina (IP fija)",
            mode="static",
            ip="192.168.1.50",
            mask="255.255.255.0",
            gateway="192.168.1.1",
            dns1="1.1.1.1",
            dns2="8.8.8.8",
        ),
        NetworkProfile(
            name="Casa (DHCP automático)",
            mode="dhcp",
        ),
        NetworkProfile(
            name="Laboratorio VLAN 20",
            mode="static",
            ip="10.20.0.45",
            mask="255.255.255.0",
            gateway="10.20.0.1",
            dns1="10.20.0.2",
            dns2="1.1.1.1",
        ),
        NetworkProfile(
            name="Switch gestión directa",
            mode="static",
            ip="192.168.88.10",
            mask="255.255.255.0",
            gateway="192.168.88.1",
            dns1="",
            dns2="",
        ),
    ]
    return {p.name: p for p in profiles}


def _demo_save_ip_profile(_profile: NetworkProfile) -> None:
    return None


def _demo_delete_ip_profile(_name: str) -> bool:
    return True


def _demo_list_routes() -> list[Route]:
    return [
        Route(
            destination="0.0.0.0/0",
            next_hop="192.168.1.1",
            interface_alias="Ethernet",
            interface_index=12,
            route_metric=0,
            interface_metric=25,
            metric=25,
            protocol="NetMgmt",
            persistent=True,
        ),
        Route(
            destination="0.0.0.0/0",
            next_hop="192.168.1.1",
            interface_alias="Wi-Fi",
            interface_index=17,
            route_metric=0,
            interface_metric=45,
            metric=45,
            protocol="NetMgmt",
            persistent=False,
        ),
        Route(
            destination="10.20.0.0/16",
            next_hop="192.168.1.254",
            interface_alias="Ethernet",
            interface_index=12,
            route_metric=10,
            interface_metric=25,
            metric=35,
            protocol="NetMgmt",
            persistent=True,
        ),
        Route(
            destination="172.16.10.0/24",
            next_hop="192.168.1.10",
            interface_alias="Ethernet",
            interface_index=12,
            route_metric=15,
            interface_metric=25,
            metric=40,
            protocol="NetMgmt",
            persistent=True,
        ),
        Route(
            destination="192.168.1.0/24",
            next_hop="0.0.0.0",
            interface_alias="Ethernet",
            interface_index=12,
            route_metric=256,
            interface_metric=25,
            metric=281,
            protocol="Local",
            persistent=False,
        ),
        Route(
            destination="192.168.1.0/24",
            next_hop="0.0.0.0",
            interface_alias="Wi-Fi",
            interface_index=17,
            route_metric=256,
            interface_metric=45,
            metric=301,
            protocol="Local",
            persistent=False,
        ),
        Route(
            destination="172.24.160.0/20",
            next_hop="0.0.0.0",
            interface_alias="vEthernet (WSL)",
            interface_index=24,
            route_metric=256,
            interface_metric=5000,
            metric=5256,
            protocol="Local",
            persistent=False,
        ),
        Route(
            destination="224.0.0.0/4",
            next_hop="0.0.0.0",
            interface_alias="Ethernet",
            interface_index=12,
            route_metric=256,
            interface_metric=25,
            metric=281,
            protocol="Local",
            persistent=False,
        ),
        Route(
            destination="255.255.255.255/32",
            next_hop="0.0.0.0",
            interface_alias="Ethernet",
            interface_index=12,
            route_metric=256,
            interface_metric=25,
            metric=281,
            protocol="Local",
            persistent=False,
        ),
    ]


def _demo_add_route(
    destination_cidr: str,
    next_hop: str,
    interface_index: int,
    metric: int,
    persistent: bool = True,
) -> tuple[bool, str]:
    ok, msg, validated = validate_route_input(
        destination_cidr, next_hop, interface_index, metric, persistent
    )
    if not ok or validated is None:
        return False, msg
    tipo = "persistente" if validated.persistent else "activa"
    return True, f"Ruta {validated.destination} vía {validated.next_hop} añadida ({tipo}) (demo)."


def _demo_delete_route(
    destination_cidr: str,
    interface_index: int,
    next_hop: str,
) -> tuple[bool, str]:
    return True, f"Ruta {destination_cidr} vía {next_hop} eliminada correctamente (demo)."


def _mk_port(
    protocol: str,
    local_address: str,
    port: int,
    state: str,
    pid: int,
    process_name: str,
    process_path: str,
    remote_address: str = "",
    remote_port: Optional[int] = None,
) -> PortEntry:
    scope, ip_ver = classify_scope(local_address)
    protected, reason = check_process_protection(pid, process_name, elevated=True)
    return PortEntry(
        protocol=protocol,
        local_address=local_address,
        port=port,
        state=state,
        pid=pid,
        process_name=process_name,
        process_path=process_path,
        scope=scope,
        ip_version=ip_ver,
        remote_address=remote_address,
        remote_port=remote_port,
        is_protected=protected,
        protected_reason=reason,
    )


def _demo_list_listening_ports(include_udp: bool = True) -> list[PortEntry]:
    rows = [
        _mk_port("TCP", "0.0.0.0", 135, "Listen", 1048, "svchost.exe", r"C:\Windows\System32\svchost.exe"),
        _mk_port("TCP", "0.0.0.0", 445, "Listen", 4, "System", ""),
        _mk_port("TCP", "127.0.0.1", 3000, "Listen", 14820, "node.exe", r"C:\Program Files\nodejs\node.exe"),
        _mk_port("TCP", "127.0.0.1", 5040, "Listen", 3212, "svchost.exe", r"C:\Windows\System32\svchost.exe"),
        _mk_port("TCP", "127.0.0.1", 5173, "Listen", 16244, "node.exe", r"C:\Program Files\nodejs\node.exe"),
        _mk_port("TCP", "127.0.0.1", 5432, "Listen", 5120, "postgres.exe", r"C:\Program Files\PostgreSQL\16\bin\postgres.exe"),
        _mk_port("TCP", "127.0.0.1", 6379, "Listen", 7840, "redis-server.exe", r"C:\Tools\Redis\redis-server.exe"),
        _mk_port("TCP", "127.0.0.1", 8000, "Listen", 18312, "python.exe", r"C:\Dev\api-backend\.venv\Scripts\python.exe"),
        _mk_port("TCP", "0.0.0.0", 8080, "Listen", 19408, "java.exe", r"C:\Program Files\Eclipse Adoptium\jdk-21\bin\java.exe"),
        _mk_port("TCP", "127.0.0.1", 27017, "Listen", 6412, "mongod.exe", r"C:\Program Files\MongoDB\Server\7.0\bin\mongod.exe"),
    ]
    if include_udp:
        rows.append(
            _mk_port("UDP", "0.0.0.0", 5353, "UDP", 11204, "chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe")
        )
    rows.sort(key=lambda e: (e.port, e.protocol, e.local_address, e.pid))
    return rows


def _demo_list_established_connections() -> list[PortEntry]:
    rows = [
        _mk_port("TCP", "192.168.1.50", 54120, "Established", 9420, "Code.exe", r"C:\Users\demo\AppData\Local\Programs\Microsoft VS Code\Code.exe", "140.82.121.4", 443),
        _mk_port("TCP", "192.168.1.50", 54188, "Established", 11204, "chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe", "1.1.1.1", 443),
        _mk_port("TCP", "192.168.1.50", 54215, "Established", 15300, "ssh.exe", r"C:\Windows\System32\OpenSSH\ssh.exe", "192.168.1.10", 22),
        _mk_port("TCP", "127.0.0.1", 54302, "Established", 18312, "python.exe", r"C:\Dev\api-backend\.venv\Scripts\python.exe", "127.0.0.1", 5432),
        _mk_port("TCP", "127.0.0.1", 54310, "Established", 14820, "node.exe", r"C:\Program Files\nodejs\node.exe", "127.0.0.1", 6379),
        _mk_port("TCP", "192.168.1.50", 54401, "Established", 11204, "chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe", "104.21.48.12", 443),
    ]
    rows.sort(key=lambda e: (e.port, e.remote_address, e.remote_port or 0, e.pid))
    return rows


def _demo_kill_process(
    pid: int,
    expected_name: str = "",
    expected_create_time: Optional[float] = None,
) -> tuple[bool, str]:
    protected, _reason = check_process_protection(pid, expected_name, elevated=True)
    if protected:
        return (
            False,
            f"No se permite terminar el proceso protegido del sistema {expected_name or pid} (PID {pid}).",
        )
    return True, f"Proceso {expected_name or f'PID {pid}'} (PID {pid}) terminado correctamente (demo)."


_DEMO_WIFI_DATA: dict[str, WifiProfileDetails] = {
    "Casa_5G": WifiProfileDetails(
        name="Casa_5G",
        ssid="Casa_5G",
        authentication="WPA2-Personal",
        cipher="CCMP",
        connection_mode="Conexión automática",
        password="demo-password-123",
        connected=True,
    ),
    "Oficina-Invitados": WifiProfileDetails(
        name="Oficina-Invitados",
        ssid="Oficina-Invitados",
        authentication="WPA2-Personal",
        cipher="CCMP",
        connection_mode="Conexión automática",
        password="oficina-demo-2026",
        connected=False,
    ),
    "Cafeteria_Free": WifiProfileDetails(
        name="Cafeteria_Free",
        ssid="Cafeteria_Free",
        authentication="Abierta",
        cipher="Ninguno",
        connection_mode="Conexión manual",
        password=None,
        connected=False,
    ),
    "iPhone de Ana": WifiProfileDetails(
        name="iPhone de Ana",
        ssid="iPhone de Ana",
        authentication="WPA3-Personal",
        cipher="GCMP",
        connection_mode="Conexión manual",
        password="hotspot-demo-9876",
        connected=False,
    ),
    "Laboratorio_IoT": WifiProfileDetails(
        name="Laboratorio_IoT",
        ssid="Laboratorio_IoT",
        authentication="WPA2-Personal",
        cipher="CCMP",
        connection_mode="Conexión manual",
        password="lab-iot-demo-42",
        connected=False,
    ),
    "Fibra_Salon_2.4G": WifiProfileDetails(
        name="Fibra_Salon_2.4G",
        ssid="Fibra_Salon_2.4G",
        authentication="WPA2-Personal",
        cipher="CCMP",
        connection_mode="Conexión automática",
        password="salon-demo-2026",
        connected=False,
    ),
}


def _demo_list_wifi_profiles() -> list[str]:
    return list(_DEMO_WIFI_DATA.keys())


def _demo_get_connected_ssids() -> dict[str, str]:
    return {"Wi-Fi": "Casa_5G"}


def _demo_get_wifi_profile_details(
    name: str,
    connected_ssids: Optional[set[str]] = None,
    *,
    include_key: bool = True,
    interface_guid: Optional[str] = None,
) -> WifiProfileDetails:
    base = _DEMO_WIFI_DATA.get(name)
    if base is None:
        return WifiProfileDetails(
            name=name,
            ssid=name,
            authentication="Desconocida",
            cipher="Desconocido",
            connection_mode="Desconocido",
            password=None,
            connected=bool(connected_ssids and name in connected_ssids),
            interface_guid=interface_guid,
        )
    connected = base.connected
    if connected_ssids is not None:
        connected = (base.ssid in connected_ssids) or (base.name in connected_ssids)
    return WifiProfileDetails(
        name=base.name,
        ssid=base.ssid,
        authentication=base.authentication,
        cipher=base.cipher,
        connection_mode=base.connection_mode,
        password=base.password if include_key else None,
        connected=connected,
        interface_guid=base.interface_guid or interface_guid or "{DEMO-WIFI-INTERFACE}",
        interface_name=base.interface_name or "Wi-Fi",
        is_group_policy=base.is_group_policy,
    )


def _demo_connect_wifi_profile(
    name: str, interface_guid: Optional[str] = None
) -> tuple[bool, str]:
    return True, f'Solicitud de conexión enviada para "{name}" (demo).'


def _demo_delete_wifi_profile(
    name: str, interface_guid: Optional[str] = None
) -> tuple[bool, str]:
    base = _DEMO_WIFI_DATA.get(name)
    if base is not None and base.is_group_policy:
        return (
            False,
            f'El perfil "{name}" está administrado por Directiva de Grupo (solo lectura) y no se puede eliminar.',
        )
    return True, f'Perfil "{name}" eliminado correctamente (demo).'


def _demo_ping_stream(
    target: str,
    source_ip: str,
    count: int = 4,
    size: int = 32,
    timeout_ms: int = 1000,
    callback_line: Optional[Callable[[str], None]] = None,
    stop_event: Optional[threading.Event] = None,
    *,
    continuous: bool = False,
    allowed_source_ips: Optional[Iterable[str]] = None,
    callback_stats: Optional[Callable[[PingStats], None]] = None,
) -> PingStats:
    """Simula un ping realista en streaming sin generar tráfico real de red."""
    stats = PingStats()

    ok_t, msg_t, clean_target = validate_target(target)
    if not ok_t:
        stats.error = msg_t
        return stats

    ok_s, msg_s, clean_src = validate_source_ip(source_ip, allowed_source_ips)
    if not ok_s:
        stats.error = msg_s
        return stats

    if not continuous and not (1 <= int(count) <= 1000):
        stats.error = "El número de paquetes debe estar entre 1 y 1000."
        return stats
    if not (0 <= int(size) <= 65500):
        stats.error = "El tamaño de paquete debe estar entre 0 y 65500 bytes."
        return stats
    if not (100 <= int(timeout_ms) <= 30000):
        stats.error = "El tiempo de espera debe estar entre 100 y 30000 ms."
        return stats

    ev = stop_event or threading.Event()
    is_local = clean_target.startswith(("192.168.", "10.", "172.16.", "172.24."))
    rng = random.Random(42 if os.environ.get("WINNETTOOLS_DEMO_PING") else None)

    header = f"Haciendo ping a {clean_target} desde {clean_src} con {int(size)} bytes de datos (demo):"
    if callback_line is not None:
        callback_line("")
        callback_line(header)

    # Perfil de latencias con jitter natural para una gráfica limpia y realista
    base_pattern = (
        [1.2, 1.8, 1.4, 2.1, 1.5, 1.3, 2.4, 1.6, 1.4, 1.9, 1.5, 1.3]
        if is_local
        else [12.4, 14.1, 13.0, 16.8, 12.9, 11.7, 15.3, 13.6, 18.2, 12.8, 13.4, 12.1]
    )
    ttl = 64 if is_local else 56
    step_delay = 0.06 if os.environ.get("WINNETTOOLS_DEMO_PING") else 0.25

    idx = 0
    total = None if continuous else int(count)
    while total is None or idx < total:
        if ev.wait(timeout=step_delay):
            stats.stopped = True
            break

        base = base_pattern[idx % len(base_pattern)]
        jitter = rng.uniform(-0.8, 0.9) if not is_local else rng.uniform(-0.2, 0.3)
        rtt = max(0.5, round(base + jitter, 1))
        rtt_display = int(round(rtt)) if rtt >= 1.0 else 1

        line = f"Respuesta desde {clean_target}: bytes={int(size)} tiempo={rtt_display}ms TTL={ttl}"
        if callback_line is not None:
            callback_line(line)

        stats.record_reply(rtt)
        if callback_stats is not None:
            callback_stats(stats.snapshot())
        idx += 1

    if not stats.stopped and stats.sent > 0 and callback_line is not None:
        callback_line("")
        callback_line(f"Estadísticas de ping para {clean_target}:")
        callback_line(
            f"    Paquetes: enviados = {stats.sent}, recibidos = {stats.received}, "
            f"perdidos = {stats.lost} ({stats.loss_pct:.0f}% perdidos),"
        )
        if stats.min_ms is not None and stats.max_ms is not None and stats.avg_ms is not None:
            callback_line("Tiempos aproximados de ida y vuelta en milisegundos:")
            callback_line(
                f"    Mínimo = {round(stats.min_ms)}ms, Máximo = {round(stats.max_ms)}ms, "
                f"Media = {round(stats.avg_ms)}ms"
            )

    if callback_stats is not None:
        callback_stats(stats.snapshot())
    return stats


def _demo_tracert_stream(
    target: str,
    timeout_ms: int = 1000,
    max_hops: int = 30,
    callback_line: Optional[Callable[[str], None]] = None,
    stop_event: Optional[threading.Event] = None,
) -> tuple[bool, str]:
    ok_t, msg_t, clean_target = validate_target(target)
    if not ok_t:
        return False, msg_t
    ev = stop_event or threading.Event()
    hops = [
        f"Traza a {clean_target} sobre un máximo de {int(max_hops)} saltos (demo):",
        "",
        "  1     1 ms     1 ms     1 ms  192.168.1.1",
        "  2     5 ms     4 ms     5 ms  10.42.0.1",
        "  3    10 ms    11 ms    10 ms  198.51.100.14",
        f"  4    13 ms    12 ms    13 ms  {clean_target}",
        "",
        "Traza completa.",
    ]
    for line in hops:
        if ev.wait(timeout=0.12):
            return True, "Tracert detenido por el usuario (demo)."
        if callback_line is not None:
            callback_line(line)
    return True, "Tracert completado (demo)."


# ----------------------------------------------------------------------
# v1.1.0: velocidad, Wi-Fi cercanas, asistente y dispositivos (todo simulado)
# ----------------------------------------------------------------------
def _demo_fast() -> bool:
    return bool(os.environ.get("WINNETTOOLS_DEMO_FAST"))


def _demo_run_speedtest(
    source_ip: Optional[str] = None,
    *,
    interface_alias: str = "",
    interface_type: str = "",
    progress_cb: Optional[Callable[[SpeedtestProgress], None]] = None,
    stop_event: Optional[threading.Event] = None,
) -> SpeedtestResult:
    """Simula una prueba de velocidad animada (fibra 600/300) sin generar tráfico."""
    ev = stop_event or threading.Event()
    rng = random.Random(7)
    server = "Cloudflare · Madrid (MAD)"
    result = SpeedtestResult(
        timestamp=time.strftime("%Y-%m-%dT%H:%M:%S"),
        interface_alias=interface_alias or "Automática",
        interface_type=interface_type,
        source_ip=source_ip or "",
        server=server,
    )
    speed = 0.35 if _demo_fast() else 1.0

    def _emit(p: SpeedtestProgress) -> None:
        if progress_cb is not None:
            progress_cb(p)

    samples: list[float] = []
    for i in range(_speedtest.LATENCY_SAMPLES):
        if ev.wait(0.06 * speed):
            result.cancelled = True
            return result
        samples.append(9.2 + rng.uniform(-0.9, 1.6))
        ping, jitter = _speedtest.compute_latency_stats(samples)
        _emit(SpeedtestProgress(phase="latency", fraction=(i + 1) / 20, ping_ms=ping, jitter_ms=jitter, server=server))
    result.ping_ms, result.jitter_ms = _speedtest.compute_latency_stats(samples)

    def _phase(name: str, target: float, seconds: float, base: SpeedtestProgress) -> tuple[float, list[float]]:
        series: list[float] = []
        steps = int(seconds / 0.2)
        for k in range(steps):
            if ev.wait(0.2 * speed):
                raise _DemoCancel()
            t = (k + 1) * 0.2
            ramp = min(1.0, t / 1.4)
            val = target * (0.25 + 0.75 * ramp) * (1 + rng.uniform(-0.05, 0.04))
            series.append(round(val, 2))
            _emit(
                SpeedtestProgress(
                    phase=name,
                    mbps=val,
                    elapsed=t,
                    fraction=(k + 1) / steps,
                    ping_ms=base.ping_ms,
                    jitter_ms=base.jitter_ms,
                    down_mbps=base.down_mbps,
                    up_mbps=base.up_mbps,
                    server=server,
                )
            )
        tail = series[5:] or series
        return sum(tail) / len(tail), series

    try:
        base = SpeedtestProgress(phase="download", ping_ms=result.ping_ms, jitter_ms=result.jitter_ms)
        result.down_mbps, result.down_series = _phase("download", 612.0, 6.0, base)
        base = SpeedtestProgress(
            phase="upload", ping_ms=result.ping_ms, jitter_ms=result.jitter_ms, down_mbps=result.down_mbps
        )
        result.up_mbps, result.up_series = _phase("upload", 287.0, 5.0, base)
    except _DemoCancel:
        result.cancelled = True
        return result
    result.bytes_used = 214_000_000
    _emit(
        SpeedtestProgress(
            phase="done",
            fraction=1.0,
            ping_ms=result.ping_ms,
            jitter_ms=result.jitter_ms,
            down_mbps=result.down_mbps,
            up_mbps=result.up_mbps,
            server=server,
        )
    )
    return result


class _DemoCancel(Exception):
    pass


_DEMO_HISTORY: list[dict[str, Any]] = [
    {"timestamp": "2026-12-09T08:12:40", "interface_alias": "Ethernet", "interface_type": "Ethernet", "server": "Cloudflare · Madrid (MAD)", "down_mbps": 598.4, "up_mbps": 291.2, "ping_ms": 9.6, "jitter_ms": 1.1},
    {"timestamp": "2026-12-10T21:40:03", "interface_alias": "Wi-Fi", "interface_type": "Wi-Fi", "server": "Cloudflare · Madrid (MAD)", "down_mbps": 312.7, "up_mbps": 176.5, "ping_ms": 14.2, "jitter_ms": 3.8},
    {"timestamp": "2026-12-11T09:05:51", "interface_alias": "Ethernet", "interface_type": "Ethernet", "server": "Cloudflare · Madrid (MAD)", "down_mbps": 604.9, "up_mbps": 288.0, "ping_ms": 9.9, "jitter_ms": 0.9},
    {"timestamp": "2026-12-12T22:18:27", "interface_alias": "Wi-Fi", "interface_type": "Wi-Fi", "server": "Cloudflare · Madrid (MAD)", "down_mbps": 241.3, "up_mbps": 150.8, "ping_ms": 18.7, "jitter_ms": 6.2},
    {"timestamp": "2026-12-14T10:31:09", "interface_alias": "Ethernet", "interface_type": "Ethernet", "server": "Cloudflare · Madrid (MAD)", "down_mbps": 611.0, "up_mbps": 293.4, "ping_ms": 9.4, "jitter_ms": 1.0},
    {"timestamp": "2026-12-15T19:47:55", "interface_alias": "Wi-Fi", "interface_type": "Wi-Fi", "server": "Cloudflare · Barcelona (BCN)", "down_mbps": 355.6, "up_mbps": 181.9, "ping_ms": 12.8, "jitter_ms": 2.7},
    {"timestamp": "2026-12-16T08:02:14", "interface_alias": "Ethernet", "interface_type": "Ethernet", "server": "Cloudflare · Madrid (MAD)", "down_mbps": 587.2, "up_mbps": 284.6, "ping_ms": 10.1, "jitter_ms": 1.3},
]


def _demo_load_speedtest_history() -> list[dict[str, Any]]:
    return [dict(e) for e in _DEMO_HISTORY]


def _demo_save_speedtest_result(result: SpeedtestResult) -> list[dict[str, Any]]:
    if not result.error and not result.cancelled and result.down_mbps is not None:
        _DEMO_HISTORY.append(_speedtest.result_to_history_entry(result))
        del _DEMO_HISTORY[:-_speedtest.HISTORY_LIMIT]
    return _demo_load_speedtest_history()


def _demo_clear_speedtest_history() -> None:
    _DEMO_HISTORY.clear()


_DEMO_NEARBY: list[tuple[str, str, int, int, str, str, bool, bool]] = [
    # ssid, bssid, rssi, freq_mhz, auth, cipher, connected, has_profile
    ("Casa_5G", "3C:7C:3F:A1:10:04", -43, 5500, "WPA2-Personal", "AES", True, True),
    ("Casa_2.4G", "3C:7C:3F:A1:10:00", -47, 2437, "WPA2-Personal", "AES", False, True),
    ("Fibra_Salon_2.4G", "D8:0D:17:4B:22:91", -58, 2462, "WPA2-Personal", "AES", False, True),
    ("MOVISTAR_PLUS_8C21", "C4:E9:0A:7E:8C:21", -66, 2412, "WPA2-Personal", "AES", False, False),
    ("MOVISTAR_PLUS_8C21_5G", "C4:E9:0A:7E:8C:25", -71, 5180, "WPA2-Personal", "AES", False, False),
    ("vodafone2A9F", "E4:3E:D7:19:2A:9F", -69, 2437, "WPA2-Personal", "AES", False, False),
    ("DIGIFIBRA-PLUS-7XQ2", "B0:4E:26:83:7F:12", -74, 2462, "WPA3-Personal", "AES", False, False),
    ("DIGIFIBRA-PLUS-7XQ2-5G", "B0:4E:26:83:7F:16", -79, 5660, "WPA3-Personal", "AES", False, False),
    ("Orange-A41C", "F8:08:4F:22:A4:1C", -77, 2442, "WPA2-Personal", "TKIP", False, False),
    ("", "62:45:B1:0C:33:E0", -63, 5240, "WPA2-Personal", "AES", False, False),
    ("Impresora_HP_Salon", "9C:B6:54:8E:01:7A", -61, 2437, "WPA2-Personal", "AES", False, False),
    ("Vecino_6E", "A8:42:A1:9D:00:6E", -80, 6115, "WPA3-Personal", "GCMP-256", False, False),
    ("Cafeteria_Free", "00:1D:7E:55:91:03", -84, 2412, "Abierta", "Ninguno", False, True),
    ("LowiF2B1", "48:8D:36:F2:B1:07", -82, 2427, "WPA2-Personal", "AES", False, False),
    ("Casa_5G", "3C:7C:3F:A1:10:14", -73, 5745, "WPA2-Personal", "AES", False, True),
]


def _demo_scan_nearby_wifi(
    wait_seconds: float = 3.5,
    stop_event: Optional[threading.Event] = None,
) -> WifiScanResult:
    from winnettools.wifi import freq_to_channel_band, rssi_to_quality, security_label

    ev = stop_event or threading.Event()
    ev.wait(0.3 if _demo_fast() else 1.2)
    rng = random.Random()
    nets: list[NearbyNetwork] = []
    for ssid, bssid, rssi, freq, auth, cipher, connected, has_profile in _DEMO_NEARBY:
        r = rssi + rng.randint(-2, 2)
        channel, band = freq_to_channel_band(freq * 1000)
        nets.append(
            NearbyNetwork(
                ssid=ssid,
                bssid=bssid,
                rssi_dbm=r,
                quality=rssi_to_quality(r),
                channel=channel,
                band=band,
                freq_mhz=freq,
                security=security_label(auth != "Abierta", auth, cipher),
                auth=auth,
                cipher=cipher,
                connected=connected,
                has_profile=has_profile,
                interface_name="Wi-Fi",
            )
        )
    nets.sort(key=lambda n: (-n.rssi_dbm, n.ssid.lower(), n.bssid))
    return WifiScanResult(networks=nets, interfaces=["Wi-Fi"])


def _demo_make_troubleshoot_probes() -> Probes:
    """Sondas simuladas: el DNS del router (192.168.x) no responde hasta aplicar el arreglo."""
    delay = 0.12 if _demo_fast() else 0.45
    public = {"1.1.1.1": 11.8, "1.0.0.1": 12.4, "8.8.8.8": 17.9, "8.8.4.4": 18.3, "9.9.9.9": 24.6, "149.112.112.112": 25.1}

    def _ping(target: str, source_ip: str) -> tuple[bool, Optional[float], str]:
        time.sleep(delay)
        if target.startswith("192.168."):
            return True, 1.6, ""
        return True, 12.3, ""

    def _dns(server: str, name: str, source_ip: Optional[str]) -> DnsQueryResult:
        time.sleep(delay / 2)
        if server in public:
            return DnsQueryResult(server, name, True, ["142.250.184.4"], public[server], 0)
        return DnsQueryResult(server, name, False, error="Sin respuesta en 2 s.")

    def _resolve(name: str) -> tuple[bool, list[str], Optional[float], str]:
        time.sleep(delay)
        dns_ok = any(s in public for s in (_DEMO_STATE["dns_override"].get(17) or []))
        if dns_ok:
            return True, ["13.107.246.51"], 14.0, ""
        return False, [], None, f"Windows no pudo resolver {name}: [Errno 11001] getaddrinfo failed"

    def _web(source_ip: Optional[str]) -> WebProbeResult:
        time.sleep(delay)
        return WebProbeResult(True, status=200, latency_ms=38.0)

    return Probes(ping=_ping, dns_query=_dns, system_resolve=_resolve, web_probe=_web)


def _demo_change_dns(interface_index: int, alias: str, servers: list[str]) -> tuple[bool, str]:
    if _DEMO_STATE["dns_backup"] is None:
        prev = _DEMO_STATE["dns_override"].get(interface_index)
        _DEMO_STATE["dns_backup"] = DnsBackup(
            interface_index=interface_index,
            alias=alias,
            mode="static" if prev else "dhcp",
            servers=list(prev or []),
            timestamp=time.strftime("%Y-%m-%d %H:%M:%S"),
            applied=list(servers),
        )
    _DEMO_STATE["dns_override"][interface_index] = list(servers)
    return True, f"DNS de «{alias}» cambiado a {', '.join(servers)} (demo)."


def _demo_restore_dns() -> tuple[bool, str]:
    backup = _DEMO_STATE["dns_backup"]
    if backup is None:
        return False, "No hay ningún cambio de DNS que deshacer."
    if backup.mode == "dhcp":
        _DEMO_STATE["dns_override"].pop(backup.interface_index, None)
    else:
        _DEMO_STATE["dns_override"][backup.interface_index] = list(backup.servers)
    _DEMO_STATE["dns_backup"] = None
    return True, f"DNS de «{backup.alias}» restaurado (demo)."


def _demo_load_dns_backup() -> Optional[DnsBackup]:
    return _DEMO_STATE["dns_backup"]


def _demo_flush_dns_cache() -> tuple[bool, str]:
    return True, "Caché DNS de Windows vaciada (demo)."


def _demo_restart_adapter(interface_index: int, alias: str = "") -> tuple[bool, str]:
    time.sleep(0.6)
    return True, f"Adaptador «{alias}» reiniciado (demo)."


def _demo_reset_network_stack() -> tuple[bool, str]:
    return True, "Pila de red restablecida (demo). En un equipo real habría que reiniciar Windows."


_DEMO_LAN: list[tuple[str, str, str, Optional[float]]] = [
    # ip, mac, nombre, latencia (None = solo responde por ARP)
    ("192.168.1.1", "3C:7C:3F:A1:10:00", "router.home", 1.0),
    ("192.168.1.10", "00:11:32:8A:4C:19", "nas-salon.home", 1.0),
    ("192.168.1.21", "9C:B6:54:8E:01:7A", "HP-LaserJet-M234.home", 3.0),
    ("192.168.1.34", "00:F6:20:6D:3E:88", "Pixel-8.home", 18.0),
    ("192.168.1.35", "7A:2F:9E:41:C3:5D", "", 42.0),
    ("192.168.1.42", "A8:23:FE:10:77:B2", "LG-webOS-TV.home", 6.0),
    ("192.168.1.47", "D8:BB:C1:5C:02:9A", "PC-ESTUDIO.home", 1.0),
    ("192.168.1.58", "B8:27:EB:3D:91:0C", "raspberrypi.home", 2.0),
    ("192.168.1.66", "00:71:47:1A:8F:47", "", None),
    ("192.168.1.71", "AC:BC:32:7E:55:20", "MacBook-Air.home", 4.0),
    ("192.168.1.88", "68:FF:7B:09:AE:63", "", 9.0),
    ("192.168.1.102", "FC:EC:DA:3B:6E:11", "ap-pasillo.home", 2.0),
]


def _demo_scan_lan(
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
    **_kwargs: Any,
) -> LanScanResult:
    ev = stop_event or threading.Event()
    plan = _lanscan.plan_scan(source_ip, prefix, force_24=force_24)
    if plan.too_large:
        return LanScanResult(error=f"La subred /{prefix} es demasiado grande. Puedes escanear {plan.suggested}.")
    if plan.network is None:
        return LanScanResult(error=plan.error or "Subred no válida.")
    net = plan.network
    table = _lanscan.load_oui_table()
    hosts = _lanscan.enumerate_hosts(net, exclude=[source_ip])
    total = len(hosts)
    found: list[LanDevice] = []
    me = _lanscan.build_device(source_ip, own_mac, own_ip=source_ip, own_mac=own_mac, gateway=gateway, latency_ms=None, table=table)
    found.append(me)
    if device_cb:
        device_cb(me)
    # Reubicar los dispositivos ficticios en la subred real de la interfaz demo
    base = int(net.network_address)
    by_host = {base + int(ip.rsplit(".", 1)[1]): (mac, name, lat) for ip, mac, name, lat in _DEMO_LAN}
    step_delay = 0.004 if _demo_fast() else 0.012
    for n, ip in enumerate(hosts, start=1):
        if ev.is_set():
            return LanScanResult(network=str(net), devices=found, cancelled=True, scanned=n)
        time.sleep(step_delay)
        key = int(ipaddress.IPv4Address(ip))
        if key in by_host:
            mac, name, lat = by_host[key]
            dev = _lanscan.build_device(ip, mac, own_ip=source_ip, own_mac=own_mac, gateway=gateway, latency_ms=lat, table=table)
            dev.name = name
            found.append(dev)
            if device_cb:
                device_cb(dev)
        if progress_cb and (n % 4 == 0 or n == total):
            progress_cb(n, total)
    found.sort(key=lambda d: d.ip_key)
    return LanScanResult(network=str(net), devices=found, scanned=total, duration_s=3.1)


_REAL_PROVIDER = DataProvider(
    is_admin=real_is_admin,
    restart_as_admin=real_restart_as_admin,
    list_interfaces=real_list_interfaces,
    set_dhcp=real_set_dhcp,
    set_static=real_set_static,
    renew_dhcp=real_renew_dhcp,
    release_dhcp=real_release_dhcp,
    load_ip_profiles=real_load_ip_profiles,
    save_ip_profile=real_save_ip_profile,
    delete_ip_profile=real_delete_ip_profile,
    list_routes=real_list_routes,
    add_route=real_add_route,
    delete_route=real_delete_route,
    list_listening_ports=real_list_listening_ports,
    list_established_connections=real_list_established_connections,
    kill_port_process=real_kill_process,
    ping_stream=real_ping_stream,
    tracert_stream=real_tracert_stream,
    list_wifi_profiles=real_list_wifi_profiles,
    get_connected_ssids=real_get_connected_ssids,
    get_wifi_profile_details=real_get_wifi_profile_details,
    connect_wifi_profile=real_connect_wifi_profile,
    delete_wifi_profile=real_delete_wifi_profile,
    run_speedtest=_speedtest.run_speedtest,
    load_speedtest_history=_speedtest.load_history,
    save_speedtest_result=_speedtest.append_history,
    clear_speedtest_history=_speedtest.clear_history,
    scan_nearby_wifi=real_scan_nearby_networks,
    make_troubleshoot_probes=lambda: _troubleshoot.make_real_probes(real_ping_stream),
    change_dns=_troubleshoot.change_dns_with_backup,
    restore_dns=_troubleshoot.restore_dns_backup,
    load_dns_backup=_troubleshoot.load_dns_backup,
    flush_dns_cache=_troubleshoot.flush_dns_cache,
    restart_adapter=_troubleshoot.restart_adapter,
    reset_network_stack=_troubleshoot.reset_network_stack,
    scan_lan=_lanscan.scan_lan,
)

_DEMO_PROVIDER = DataProvider(
    is_admin=_demo_is_admin,
    restart_as_admin=_demo_restart_as_admin,
    list_interfaces=_demo_list_interfaces,
    set_dhcp=_demo_set_dhcp,
    set_static=_demo_set_static,
    renew_dhcp=_demo_renew_dhcp,
    release_dhcp=_demo_release_dhcp,
    load_ip_profiles=_demo_load_ip_profiles,
    save_ip_profile=_demo_save_ip_profile,
    delete_ip_profile=_demo_delete_ip_profile,
    list_routes=_demo_list_routes,
    add_route=_demo_add_route,
    delete_route=_demo_delete_route,
    list_listening_ports=_demo_list_listening_ports,
    list_established_connections=_demo_list_established_connections,
    kill_port_process=_demo_kill_process,
    ping_stream=_demo_ping_stream,
    tracert_stream=_demo_tracert_stream,
    list_wifi_profiles=_demo_list_wifi_profiles,
    get_connected_ssids=_demo_get_connected_ssids,
    get_wifi_profile_details=_demo_get_wifi_profile_details,
    connect_wifi_profile=_demo_connect_wifi_profile,
    delete_wifi_profile=_demo_delete_wifi_profile,
    run_speedtest=_demo_run_speedtest,
    load_speedtest_history=_demo_load_speedtest_history,
    save_speedtest_result=_demo_save_speedtest_result,
    clear_speedtest_history=_demo_clear_speedtest_history,
    scan_nearby_wifi=_demo_scan_nearby_wifi,
    make_troubleshoot_probes=_demo_make_troubleshoot_probes,
    change_dns=_demo_change_dns,
    restore_dns=_demo_restore_dns,
    load_dns_backup=_demo_load_dns_backup,
    flush_dns_cache=_demo_flush_dns_cache,
    restart_adapter=_demo_restart_adapter,
    reset_network_stack=_demo_reset_network_stack,
    scan_lan=_demo_scan_lan,
)


def get_data_provider(demo: Optional[bool] = None) -> DataProvider:
    """Devuelve el proveedor real o el de demostración según WINNETTOOLS_DEMO."""
    use_demo = is_demo_mode() if demo is None else bool(demo)
    return _DEMO_PROVIDER if use_demo else _REAL_PROVIDER
