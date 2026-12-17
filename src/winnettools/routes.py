"""Lectura y gestión de la tabla de rutas IPv4 en Windows mediante PowerShell y netsh."""

from __future__ import annotations

import ipaddress
import json
import subprocess
from dataclasses import dataclass
from typing import Any, Optional

from winnettools.syspaths import netsh_exe, powershell_exe, safe_subprocess_cwd
from winnettools.wifi import decode_console_bytes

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

_LOOPBACK_NET = ipaddress.IPv4Network("127.0.0.0/8")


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

    @property
    def is_on_link(self) -> bool:
        return self.next_hop in ("", "0.0.0.0")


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


def is_loopback_route(route: Route) -> bool:
    """Devuelve True si el destino pertenece a la red loopback 127.0.0.0/8."""
    try:
        net = ipaddress.IPv4Network((route.destination or "").strip(), strict=False)
        return net.subnet_of(_LOOPBACK_NET) or net == _LOOPBACK_NET
    except ValueError:
        return False


def is_local_onlink_route(route: Route) -> bool:
    """Devuelve True si es una ruta local / en enlace (protocolo Local o next_hop 0.0.0.0)."""
    return (route.protocol or "").strip().lower() == "local" or route.next_hop in ("", "0.0.0.0")


def classify_route_delete_warning(route: Route) -> tuple[Optional[str], str]:
    """
    Devuelve (texto_advertencia_roja | None, titulo_dialogo) para el diálogo de eliminación.
    Advierte sobre ruta por defecto, loopback 127.0.0.0/8 y rutas Local/en enlace.
    """
    if route.is_default:
        return (
            "¡ADVERTENCIA! Estás a punto de eliminar la ruta por defecto (0.0.0.0/0). "
            "Esto desconectará el acceso a Internet y a otras redes hasta que vuelvas "
            "a crearla o renueves DHCP.",
            "Eliminar ruta por defecto (0.0.0.0/0)",
        )
    if is_loopback_route(route):
        return (
            "¡ADVERTENCIA! Estás a punto de eliminar una ruta de loopback (127.0.0.0/8). "
            "Esto romperá las comunicaciones locales entre procesos y servicios del sistema.",
            "Eliminar ruta de loopback",
        )
    if is_local_onlink_route(route):
        return (
            "¡ADVERTENCIA! Estás a punto de eliminar una ruta local/en enlace de subred. "
            "Esto puede interrumpir la conectividad con tu red local y la puerta de enlace.",
            "Eliminar ruta local / en enlace",
        )
    return None, "Eliminar ruta IPv4"


def parse_destination_network(value: str) -> str:
    """
    Valida y normaliza una red destino IPv4.
    Acepta formato CIDR ('10.0.0.0/8', '0.0.0.0/0'), 'IP/MÁSCARA' ('10.0.0.0/255.0.0.0')
    o 'IP MÁSCARA' ('10.0.0.0 255.0.0.0'). Rechaza máscaras comodín/invertidas.
    """
    raw = (value or "").strip()
    if not raw:
        raise ValueError("El destino (CIDR o IP + máscara) es obligatorio.")

    if "/" in raw:
        ip_part, mask_part = (part.strip() for part in raw.split("/", 1))
    else:
        parts = raw.split()
        if len(parts) == 2:
            ip_part, mask_part = parts[0].strip(), parts[1].strip()
        else:
            raise ValueError(
                f"Formato de destino no válido: '{raw}'. Use CIDR (ej. 10.0.0.0/8) o IP y máscara (ej. 10.0.0.0 255.0.0.0)."
            )

    if not ip_part or not mask_part:
        raise ValueError(
            f"Red de destino no válida: '{raw}'. Ejemplo: 10.0.0.0/8 o 192.168.20.0/24."
        )

    try:
        ip_addr = ipaddress.IPv4Address(ip_part)
    except ValueError as exc:
        raise ValueError(
            f"Red de destino no válida: '{raw}'. La dirección '{ip_part}' no es una IPv4 válida."
        ) from exc

    if "." in mask_part:
        try:
            mask_addr = ipaddress.IPv4Address(mask_part)
        except ValueError as exc:
            raise ValueError(
                f"Máscara de destino no válida: '{mask_part}'. Ejemplo: 255.255.255.0."
            ) from exc
        norm_mask = str(mask_addr)
        try:
            mask_net = ipaddress.IPv4Network(f"0.0.0.0/{norm_mask}", strict=False)
        except ValueError as exc:
            raise ValueError(
                f"La máscara de destino '{mask_part}' no es contigua (ej. 255.255.255.0)."
            ) from exc
        if str(mask_net.netmask) != norm_mask:
            raise ValueError(
                f"La máscara de destino '{mask_part}' es una máscara invertida o comodín no válida (use ej. {mask_net.netmask})."
            )
        prefix = mask_net.prefixlen
    else:
        if not (mask_part.isascii() and mask_part.isdigit()):
            raise ValueError(
                f"Prefijo CIDR de destino no válido: '{mask_part}'. Use un número entero entre 0 y 32."
            )
        prefix = int(mask_part)
        if not (0 <= prefix <= 32):
            raise ValueError(
                f"Prefijo CIDR de destino fuera de rango: /{prefix}. Debe estar entre /0 y /32."
            )

    candidate = f"{ip_addr}/{prefix}"
    try:
        net_strict = ipaddress.IPv4Network(candidate, strict=True)
        return f"{net_strict.network_address}/{net_strict.prefixlen}"
    except ValueError:
        net_loose = ipaddress.IPv4Network(candidate, strict=False)
        raise ValueError(
            f"La dirección '{raw}' tiene bits de host activos. Use la red '{net_loose.network_address}/{net_loose.prefixlen}'."
        )


def parse_next_hop(value: str) -> str:
    """Valida la dirección IPv4 de puerta de enlace (next hop). Permite 0.0.0.0 para rutas en enlace."""
    raw = (value or "").strip()
    if not raw:
        raise ValueError("La puerta de enlace (next hop) es obligatoria.")
    try:
        addr = ipaddress.IPv4Address(raw)
    except ValueError as exc:
        raise ValueError(
            f"Puerta de enlace no es una IPv4 válida: '{raw}'."
        ) from exc

    if str(addr) == "255.255.255.255":
        raise ValueError("La puerta de enlace no puede ser 255.255.255.255.")
    if addr.is_multicast:
        raise ValueError(f"La puerta de enlace no puede ser multicast ({addr}).")
    if addr.is_loopback:
        raise ValueError(f"La puerta de enlace no puede ser loopback ({addr}).")
    if addr.is_reserved:
        raise ValueError(
            f"La puerta de enlace no puede ser una dirección reservada Clase E ({addr})."
        )
    return str(addr)


def parse_metric(value: int | str) -> int:
    """Valida la métrica de ruta (entero ASCII entre 1 y 9999)."""
    if isinstance(value, bool):
        raise ValueError("La métrica debe ser un número entero entre 1 y 9999.")
    if isinstance(value, int):
        metric = value
    else:
        raw = str(value).strip() if value is not None else ""
        if not raw:
            raise ValueError("La métrica es obligatoria (entre 1 y 9999).")
        if not (raw.isascii() and raw.isdigit()):
            raise ValueError(
                f"La métrica debe ser un número entero entre 1 y 9999 (recibido: '{raw}')."
            )
        metric = int(raw)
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
        if norm_dest == "0.0.0.0/0" and norm_nh == "0.0.0.0":
            raise ValueError(
                "La puerta de enlace (next hop) para la ruta por defecto (0.0.0.0/0) no puede ser 0.0.0.0."
            )
        if isinstance(interface_index, bool):
            raise ValueError("Debe seleccionar una interfaz válida.")
        if isinstance(interface_index, int):
            idx = interface_index
        else:
            raw_idx = str(interface_index).strip() if interface_index is not None else ""
            if not (raw_idx.isascii() and raw_idx.isdigit()):
                raise ValueError("Debe seleccionar una interfaz válida.")
            idx = int(raw_idx)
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


def build_add_route_cmd(validated: ValidatedRoute) -> list[str]:
    """Construye los argumentos de `netsh interface ipv4 add route` omitiendo nexthop en rutas on-link."""
    store = "persistent" if validated.persistent else "active"
    cmd = [
        netsh_exe(),
        "interface",
        "ipv4",
        "add",
        "route",
        f"prefix={validated.destination}",
        f"interface={validated.interface_index}",
    ]
    if validated.next_hop and validated.next_hop != "0.0.0.0":
        cmd.append(f"nexthop={validated.next_hop}")
    cmd.extend([f"metric={validated.metric}", f"store={store}"])
    return cmd


def build_delete_route_cmd(
    destination_cidr: str,
    interface_index: int,
    next_hop: str,
) -> list[str]:
    """Construye los argumentos de `netsh interface ipv4 delete route` omitiendo nexthop en rutas on-link."""
    cmd = [
        netsh_exe(),
        "interface",
        "ipv4",
        "delete",
        "route",
        f"prefix={destination_cidr}",
        f"interface={interface_index}",
    ]
    if next_hop and next_hop != "0.0.0.0":
        cmd.append(f"nexthop={next_hop}")
    return cmd


def _run_cmd(cmd: list[str], timeout: int = 20) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=False,
            shell=False,
            cwd=safe_subprocess_cwd(),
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
        powershell_exe(),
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
        cwd=safe_subprocess_cwd(),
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

    cmd = build_add_route_cmd(validated)
    rc, out = _run_cmd(cmd)
    if rc == 0:
        tipo = "persistente" if validated.persistent else "activa"
        via = "en enlace" if validated.next_hop == "0.0.0.0" else f"vía {validated.next_hop}"
        return (
            True,
            f"Ruta {validated.destination} {via} añadida ({tipo}).",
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
        raw_nh = (next_hop or "").strip()
        norm_nh = "0.0.0.0" if (not raw_nh or raw_nh == "0.0.0.0") else parse_next_hop(raw_nh)
        if isinstance(interface_index, bool):
            raise ValueError("Índice de interfaz no válido.")
        idx = int(interface_index)
        if idx <= 0:
            raise ValueError("Índice de interfaz no válido.")
    except (ValueError, TypeError) as exc:
        return False, str(exc)

    cmd = build_delete_route_cmd(norm_dest, idx, norm_nh)
    rc, out = _run_cmd(cmd)
    if rc == 0:
        via = "en enlace" if norm_nh == "0.0.0.0" else f"vía {norm_nh}"
        return True, f"Ruta {norm_dest} {via} eliminada correctamente."
    return False, out or f"No se pudo eliminar la ruta (código {rc})."
