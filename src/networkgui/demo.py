"""Modo demostración con datos ficticios realistas y acciones seguras sin efectos secundarios."""

from __future__ import annotations

import os
import random
import threading
import time
from dataclasses import dataclass
from typing import Callable, Iterable, Optional

from networkgui.diag import (
    PingStats,
    ping_stream as real_ping_stream,
    tracert_stream as real_tracert_stream,
    validate_source_ip,
    validate_target,
)
from networkgui.netconfig import (
    is_admin as real_is_admin,
    release_dhcp as real_release_dhcp,
    renew_dhcp as real_renew_dhcp,
    restart_as_admin as real_restart_as_admin,
    set_dhcp as real_set_dhcp,
    set_static as real_set_static,
    validate_static_config,
)
from networkgui.netinfo import NetInterface, list_interfaces as real_list_interfaces
from networkgui.ports import (
    PortEntry,
    check_process_protection,
    classify_scope,
    kill_process as real_kill_process,
    list_established_connections as real_list_established_connections,
    list_listening_ports as real_list_listening_ports,
)
from networkgui.profiles import (
    NetworkProfile,
    delete_profile as real_delete_ip_profile,
    load_profiles as real_load_ip_profiles,
    save_profile as real_save_ip_profile,
)
from networkgui.routes import (
    Route,
    add_route as real_add_route,
    delete_route as real_delete_route,
    list_routes as real_list_routes,
    validate_route_input,
)
from networkgui.wifi import (
    WifiProfileDetails,
    connect_profile as real_connect_wifi_profile,
    delete_profile as real_delete_wifi_profile,
    get_connected_ssids as real_get_connected_ssids,
    get_profile_details as real_get_wifi_profile_details,
    list_saved_profiles as real_list_wifi_profiles,
)


def is_demo_mode() -> bool:
    """Devuelve True si NETWORKGUI_DEMO está activado en el entorno."""
    val = os.environ.get("NETWORKGUI_DEMO", "").strip().lower()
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


# ----------------------------------------------------------------------
# Datos ficticios realistas para modo demostración (sin datos reales del equipo)
# ----------------------------------------------------------------------
def _demo_is_admin() -> bool:
    return True


def _demo_restart_as_admin() -> tuple[bool, str]:
    return True, "Ejecutando con privilegios de administrador (demo)."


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
            dns=["192.168.1.1", "1.1.1.1"],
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
    rng = random.Random(42 if os.environ.get("NETWORKGUI_DEMO_PING") else None)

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
    step_delay = 0.06 if os.environ.get("NETWORKGUI_DEMO_PING") else 0.25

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
)


def get_data_provider(demo: Optional[bool] = None) -> DataProvider:
    """Devuelve el proveedor real o el de demostración según NETWORKGUI_DEMO."""
    use_demo = is_demo_mode() if demo is None else bool(demo)
    return _DEMO_PROVIDER if use_demo else _REAL_PROVIDER
