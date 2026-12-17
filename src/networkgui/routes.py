"""Lectura y gestión de la tabla de rutas IPv4 en Windows mediante PowerShell y netsh."""

from __future__ import annotations

import ipaddress
import json
import subprocess
from dataclasses import dataclass
from typing import Any, Optional

from networkgui.wifi import decode_console_bytes

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

_PS_ROUTES_QUERY = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$active = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Select-Object DestinationPrefix,NextHop,InterfaceAlias,InterfaceIndex,RouteMetric,InterfaceMetric,Protocol,Store,PolicyStore |
    ForEach-Object {
        [PSCustomObject]@{
            DestinationPrefix = [string]$_.DestinationPrefix
            NextHop           = [string]$_.NextHop
            InterfaceAlias    = [string]$_.InterfaceAlias
            InterfaceIndex    = [int]$_.InterfaceIndex
            RouteMetric       = [int]$_.RouteMetric
            InterfaceMetric   = [int]$_.InterfaceMetric
            Protocol          = [string]$_.Protocol
            Store             = [string]$_.Store
            PolicyStore       = [string]$_.PolicyStore
        }
    })

$persistent = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
    Select-Object DestinationPrefix,NextHop,InterfaceAlias,InterfaceIndex,RouteMetric,InterfaceMetric,Protocol,Store,PolicyStore |
    ForEach-Object {
        [PSCustomObject]@{
            DestinationPrefix = [string]$_.DestinationPrefix
            NextHop           = [string]$_.NextHop
            InterfaceAlias    = [string]$_.InterfaceAlias
            InterfaceIndex    = [int]$_.InterfaceIndex
            RouteMetric       = [int]$_.RouteMetric
            InterfaceMetric   = [int]$_.InterfaceMetric
            Protocol          = [string]$_.Protocol
            Store             = [string]$_.Store
            PolicyStore       = [string]$_.PolicyStore
        }
    })

[PSCustomObject]@{
    Active     = $active
    Persistent = $persistent
} | ConvertTo-Json -Depth 4 -Compress
"""


@dataclass
class Route:
    """Representa una entrada de la tabla de rutas IPv4 de Windows."""

    destination: str
    next_hop: str
    interface_alias: str
    interface_index: int
    route_metric: int
    interface_metric: int
    metric: int  # métrica efectiva = route_metric + interface_metric
    protocol: str
    persistent: bool

    @property
    def is_default(self) -> bool:
        return self.destination == "0.0.0.0/0"


@dataclass
class ValidatedRoute:
    """Parámetros validados y normalizados para añadir una ruta IPv4."""

    destination: str  # CIDR normalizado, p.ej. "10.0.0.0/8"
    next_hop: str
    interface_index: int
    metric: int
    persistent: bool


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _is_persistent_store(store: str, policy_store: str) -> bool:
    for val in (store, policy_store):
        low = (val or "").strip().lower()
        if low in ("persistentstore", "persistent", "0"):
            return True
    return False


def is_multicast_or_broadcast_route(route: Route) -> bool:
    """
    Devuelve True para rutas multicast (224.0.0.0/4), broadcast (255.255.255.255/32)
    y entradas locales/broadcast /32 generadas por Windows.
    """
    dest = (route.destination or "").strip()
    if not dest:
        return False
    if dest == "255.255.255.255/32":
        return True
    try:
        net = ipaddress.IPv4Network(dest, strict=False)
    except ValueError:
        return False

    if net.is_multicast:
        return True
    if net.prefixlen == 32:
        # Oculta entradas locales/broadcast /32 (ej. IP local, broadcast de subred, 127.x/32)
        if route.protocol.strip().lower() == "local" or route.next_hop in ("0.0.0.0", ""):
            return True
    return False


def parse_destination_network(value: str) -> str:
    """
    Valida y normaliza una red destino IPv4.
    Acepta formato CIDR ('10.0.0.0/8', '0.0.0.0/0'), 'IP/MÁSCARA' ('10.0.0.0/255.0.0.0')
    o 'IP MÁSCARA' ('10.0.0.0 255.0.0.0').
    """
    raw = (value or "").strip()
    if not raw:
        raise ValueError("El destino (CIDR o IP + máscara) es obligatorio.")

    candidate = raw
    if "/" not in raw:
        parts = raw.split()
        if len(parts) == 2:
            candidate = f"{parts[0]}/{parts[1]}"
        else:
            raise ValueError(
                f"Formato de destino no válido: '{raw}'. Use CIDR (ej. 10.0.0.0/8) o IP y máscara (ej. 10.0.0.0 255.0.0.0)."
            )

    try:
        net_strict = ipaddress.IPv4Network(candidate, strict=True)
        return f"{net_strict.network_address}/{net_strict.prefixlen}"
    except ValueError:
        # Comprobar si el problema son solo bits de host activos para dar un mensaje claro
        try:
            net_loose = ipaddress.IPv4Network(candidate, strict=False)
        except ValueError as exc:
            raise ValueError(
                f"Red de destino no válida: '{raw}'. Ejemplo: 10.0.0.0/8 o 192.168.20.0/24."
            ) from exc
        raise ValueError(
            f"La dirección '{raw}' tiene bits de host activos. Use la red '{net_loose.network_address}/{net_loose.prefixlen}'."
        )


def parse_next_hop(value: str) -> str:
    """Valida la dirección IPv4 de puerta de enlace (next hop)."""
    raw = (value or "").strip()
    if not raw:
        raise ValueError("La puerta de enlace (next hop) es obligatoria.")
    try:
        addr = ipaddress.IPv4Address(raw)
    except ValueError as exc:
        raise ValueError(
            f"Puerta de enlace no es una IPv4 válida: '{raw}'."
        ) from exc

    if addr.is_multicast:
        raise ValueError(f"La puerta de enlace no puede ser multicast ({addr}).")
    if addr.is_loopback:
        raise ValueError(f"La puerta de enlace no puede ser loopback ({addr}).")
    if str(addr) == "255.255.255.255":
        raise ValueError("La puerta de enlace no puede ser 255.255.255.255.")
    return str(addr)


def parse_metric(value: int | str) -> int:
    """Valida la métrica de ruta (entero entre 1 y 9999)."""
    raw = str(value).strip() if value is not None else ""
    if not raw:
        raise ValueError("La métrica es obligatoria (entre 1 y 9999).")
    try:
        metric = int(raw)
    except ValueError as exc:
        raise ValueError(f"La métrica debe ser un número entero (recibido: '{raw}').") from exc
    if not (1 <= metric <= 9999):
        raise ValueError("La métrica debe estar entre 1 y 9999.")
    return metric


def validate_route_input(
    destination_cidr: str,
    next_hop: str,
    interface_index: int | str,
    metric: int | str,
    persistent: bool = True,
) -> tuple[bool, str, Optional[ValidatedRoute]]:
    """Valida todos los campos necesarios para añadir una ruta IPv4."""
    try:
        norm_dest = parse_destination_network(destination_cidr)
        norm_nh = parse_next_hop(next_hop)
        try:
            idx = int(interface_index)
        except (ValueError, TypeError) as exc:
            raise ValueError("Debe seleccionar una interfaz válida.") from exc
        if idx <= 0:
            raise ValueError("El índice de interfaz debe ser mayor que 0.")
        norm_metric = parse_metric(metric)
    except ValueError as exc:
        return False, str(exc), None

    return (
        True,
        "Ruta válida.",
        ValidatedRoute(
            destination=norm_dest,
            next_hop=norm_nh,
            interface_index=idx,
            metric=norm_metric,
            persistent=bool(persistent),
        ),
    )


def _run_cmd(cmd: list[str], timeout: int = 20) -> tuple[int, str]:
    try:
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
        combined = "\n".join(part for part in (stdout, stderr) if part)
        return proc.returncode, combined
    except FileNotFoundError:
        return -1, f"No se encontró el ejecutable '{cmd[0]}'."
    except subprocess.TimeoutExpired:
        return -1, f"Tiempo de espera agotado al ejecutar '{cmd[0]}'."
    except Exception as exc:
        return -1, str(exc)


def list_routes() -> list[Route]:
    """Obtiene la tabla de rutas IPv4 del sistema mediante PowerShell Get-NetRoute."""
    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        _PS_ROUTES_QUERY,
    ]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        timeout=20,
        creationflags=CREATE_NO_WINDOW,
    )
    if proc.returncode != 0 and not (proc.stdout or "").strip():
        raise RuntimeError(
            f"Error al consultar rutas IPv4 con PowerShell: {(proc.stderr or '').strip()}"
        )

    raw_output = (proc.stdout or "").strip()
    if not raw_output:
        return []

    start_idx = raw_output.find("{")
    if start_idx > 0:
        raw_output = raw_output[start_idx:]

    payload = json.loads(raw_output)
    if not isinstance(payload, dict):
        return []

    active_rows = _as_list(payload.get("Active"))
    persistent_rows = _as_list(payload.get("Persistent"))

    # Claves presentes en PersistentStore para etiquetar rutas persistentes con precisión
    persistent_keys: set[tuple[str, str, int]] = set()
    for item in persistent_rows:
        if not isinstance(item, dict):
            continue
        dest = str(item.get("DestinationPrefix") or "").strip()
        nh = str(item.get("NextHop") or "").strip()
        idx = int(item.get("InterfaceIndex") or 0)
        if dest:
            persistent_keys.add((dest, nh, idx))

    routes: list[Route] = []
    seen_keys: set[tuple[str, str, int]] = set()

    def _build_route(item: dict[str, Any], force_persistent: bool = False) -> Optional[Route]:
        dest = str(item.get("DestinationPrefix") or "").strip()
        if not dest:
            return None
        nh = str(item.get("NextHop") or "").strip() or "0.0.0.0"
        alias = str(item.get("InterfaceAlias") or "").strip() or f"Interfaz {item.get('InterfaceIndex', 0)}"
        idx = int(item.get("InterfaceIndex") or 0)
        route_metric = int(item.get("RouteMetric") or 0)
        iface_metric = int(item.get("InterfaceMetric") or 0)
        effective_metric = route_metric + iface_metric
        protocol = str(item.get("Protocol") or "").strip() or "—"
        store = str(item.get("Store") or "").strip()
        policy_store = str(item.get("PolicyStore") or "").strip()

        key = (dest, nh, idx)
        persistent = (
            force_persistent
            or (key in persistent_keys)
            or _is_persistent_store(store, policy_store)
        )
        return Route(
            destination=dest,
            next_hop=nh,
            interface_alias=alias,
            interface_index=idx,
            route_metric=route_metric,
            interface_metric=iface_metric,
            metric=effective_metric,
            protocol=protocol,
            persistent=persistent,
        )

    for item in active_rows:
        if not isinstance(item, dict):
            continue
        r = _build_route(item, force_persistent=False)
        if r is not None:
            routes.append(r)
            seen_keys.add((r.destination, r.next_hop, r.interface_index))

    # Incluir rutas únicamente persistentes (ej. de adaptadores desconectados)
    for item in persistent_rows:
        if not isinstance(item, dict):
            continue
        r = _build_route(item, force_persistent=True)
        if r is not None:
            key = (r.destination, r.next_hop, r.interface_index)
            if key not in seen_keys:
                routes.append(r)
                seen_keys.add(key)

    def _sort_key(r: Route) -> tuple[int, int, str, int]:
        is_def = 0 if r.is_default else 1
        return (is_def, r.metric, r.destination, r.interface_index)

    routes.sort(key=_sort_key)
    return routes


def add_route(
    destination_cidr: str,
    next_hop: str,
    interface_index: int,
    metric: int,
    persistent: bool = True,
) -> tuple[bool, str]:
    """Añade una ruta IPv4 mediante `netsh interface ipv4 add route`."""
    ok, msg, validated = validate_route_input(
        destination_cidr, next_hop, interface_index, metric, persistent
    )
    if not ok or validated is None:
        return False, msg

    store = "persistent" if validated.persistent else "active"
    cmd = [
        "netsh",
        "interface",
        "ipv4",
        "add",
        "route",
        f"prefix={validated.destination}",
        f"interface={validated.interface_index}",
        f"nexthop={validated.next_hop}",
        f"metric={validated.metric}",
        f"store={store}",
    ]
    rc, out = _run_cmd(cmd)
    if rc == 0:
        tipo = "persistente" if validated.persistent else "activa"
        return (
            True,
            f"Ruta {validated.destination} vía {validated.next_hop} añadida ({tipo}).",
        )
    return False, out or f"No se pudo añadir la ruta (código {rc})."


def delete_route(
    destination_cidr: str,
    interface_index: int,
    next_hop: str,
) -> tuple[bool, str]:
    """Elimina una ruta IPv4 mediante `netsh interface ipv4 delete route`."""
    try:
        norm_dest = parse_destination_network(destination_cidr)
        norm_nh = parse_next_hop(next_hop)
        idx = int(interface_index)
        if idx <= 0:
            raise ValueError("Índice de interfaz no válido.")
    except (ValueError, TypeError) as exc:
        return False, str(exc)

    cmd = [
        "netsh",
        "interface",
        "ipv4",
        "delete",
        "route",
        f"prefix={norm_dest}",
        f"interface={idx}",
        f"nexthop={norm_nh}",
    ]
    rc, out = _run_cmd(cmd)
    if rc == 0:
        return True, f"Ruta {norm_dest} vía {norm_nh} eliminada correctamente."
    return False, out or f"No se pudo eliminar la ruta (código {rc})."
