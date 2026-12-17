"""Validación y aplicación de configuración IPv4 en Windows mediante netsh/ipconfig."""

from __future__ import annotations

import ctypes
import ipaddress
import os
import subprocess
import sys
from dataclasses import dataclass
from typing import Optional

from networkgui.wifi import decode_console_bytes

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


@dataclass
class ValidatedStaticConfig:
    """Configuración IPv4 estática ya validada y normalizada."""

    ip: str
    mask: str
    prefix: int
    gateway: str
    dns1: str
    dns2: str


def is_admin() -> bool:
    """Devuelve True si el proceso actual se ejecuta con privilegios de administrador."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def restart_as_admin() -> tuple[bool, str]:
    """Relanza la aplicación solicitando elevación UAC mediante ShellExecuteW(runas)."""
    try:
        if getattr(sys, "frozen", False):
            executable = sys.executable
            params = subprocess.list2cmdline(sys.argv[1:])
            working_dir = os.path.dirname(executable)
        else:
            executable = sys.executable
            # Preferir pythonw.exe si existe al lado de python.exe para evitar consola
            pythonw = os.path.join(os.path.dirname(executable), "pythonw.exe")
            if os.path.isfile(pythonw):
                executable = pythonw
            script_path = os.path.abspath(sys.argv[0]) if sys.argv else ""
            if script_path and os.path.isfile(script_path):
                params = subprocess.list2cmdline([script_path, *sys.argv[1:]])
                working_dir = os.path.dirname(script_path)
            else:
                params = subprocess.list2cmdline(["-m", "networkgui", *sys.argv[1:]])
                working_dir = os.getcwd()

        rc = ctypes.windll.shell32.ShellExecuteW(
            None,
            "runas",
            executable,
            params,
            working_dir,
            1,  # SW_SHOWNORMAL
        )
        if rc > 32:
            return True, "Solicitud de elevación enviada."
        if rc == 5:
            return False, "Acceso denegado al solicitar permisos de administrador."
        return False, f"No se pudo elevar el proceso (código ShellExecuteW: {rc})."
    except Exception as exc:
        return False, f"Error al reiniciar como administrador: {exc}"


def parse_mask_or_prefix(value: str) -> tuple[str, int]:
    """
    Acepta una máscara decimal ('255.255.255.0') o un prefijo CIDR ('/24' o '24').
    Valida que la máscara sea válida y contigua, y devuelve (mascara_decimal, prefijo).
    """
    raw = (value or "").strip()
    if not raw:
        raise ValueError("La máscara de subred o prefijo CIDR es obligatoria.")

    if raw.startswith("/"):
        prefix_str = raw[1:].strip()
        if not prefix_str.isdigit():
            raise ValueError(f"Prefijo CIDR no válido: '{raw}'. Use un valor entre /1 y /30.")
        prefix = int(prefix_str)
        if not (1 <= prefix <= 30):
            raise ValueError(
                f"Prefijo CIDR fuera de rango: /{prefix}. Debe estar entre /1 y /30."
            )
        net = ipaddress.IPv4Network(f"0.0.0.0/{prefix}", strict=False)
        return str(net.netmask), prefix

    if raw.isdigit():
        prefix = int(raw)
        if not (1 <= prefix <= 30):
            raise ValueError(
                f"Prefijo CIDR fuera de rango: /{prefix}. Debe estar entre /1 y /30."
            )
        net = ipaddress.IPv4Network(f"0.0.0.0/{prefix}", strict=False)
        return str(net.netmask), prefix

    # Formato decimal con puntos: validar con IPv4Network para asegurar bits contiguos
    try:
        # Asegura que son exactamente 4 octetos IPv4
        ipaddress.IPv4Address(raw)
    except ValueError as exc:
        raise ValueError(
            f"Máscara de subred no válida: '{raw}'. Ejemplo: 255.255.255.0 o /24."
        ) from exc

    try:
        net = ipaddress.IPv4Network(f"0.0.0.0/{raw}", strict=False)
    except ValueError as exc:
        raise ValueError(
            f"La máscara '{raw}' no es contigua (ej. 255.255.255.0)."
        ) from exc

    prefix = net.prefixlen
    if not (1 <= prefix <= 30):
        raise ValueError(
            f"La máscara '{raw}' (/{prefix}) no es válida para un equipo. Use entre /1 y /30."
        )
    return str(net.netmask), prefix


def _parse_ipv4_field(value: str, field_label: str) -> ipaddress.IPv4Address:
    raw = (value or "").strip()
    if not raw:
        raise ValueError(f"El campo '{field_label}' es obligatorio.")
    try:
        addr = ipaddress.IPv4Address(raw)
    except ValueError as exc:
        raise ValueError(f"'{field_label}' no es una dirección IPv4 válida: '{raw}'.") from exc

    if addr.is_unspecified:
        raise ValueError(f"'{field_label}' no puede ser 0.0.0.0.")
    if addr.is_multicast:
        raise ValueError(f"'{field_label}' no puede ser una dirección multicast ({addr}).")
    if addr.is_loopback:
        raise ValueError(f"'{field_label}' no puede ser una dirección loopback ({addr}).")
    if str(addr) == "255.255.255.255":
        raise ValueError(f"'{field_label}' no puede ser 255.255.255.255.")
    return addr


def validate_static_config(
    ip: str,
    mask_or_prefix: str,
    gateway: str = "",
    dns1: str = "",
    dns2: str = "",
) -> tuple[bool, str, Optional[ValidatedStaticConfig]]:
    """
    Valida una configuración IPv4 estática completa.
    Devuelve (es_valida, mensaje, ValidatedStaticConfig | None).
    """
    try:
        ip_addr = _parse_ipv4_field(ip, "Dirección IP")
        mask_str, prefix = parse_mask_or_prefix(mask_or_prefix)
    except ValueError as exc:
        return False, str(exc), None

    network = ipaddress.IPv4Network(f"{ip_addr}/{prefix}", strict=False)
    if ip_addr == network.network_address:
        return (
            False,
            f"La IP {ip_addr} coincide con la dirección de red ({network.network_address}/{prefix}).",
            None,
        )
    if ip_addr == network.broadcast_address:
        return (
            False,
            f"La IP {ip_addr} coincide con la dirección de broadcast ({network.broadcast_address}).",
            None,
        )

    gw_str = (gateway or "").strip()
    if gw_str:
        try:
            gw_addr = _parse_ipv4_field(gw_str, "Puerta de enlace")
        except ValueError as exc:
            return False, str(exc), None
        if gw_addr not in network:
            return (
                False,
                f"La puerta de enlace ({gw_addr}) no pertenece a la misma subred ({network}).",
                None,
            )
        if gw_addr == ip_addr:
            return False, "La puerta de enlace no puede ser igual a la dirección IP.", None
        if gw_addr == network.network_address or gw_addr == network.broadcast_address:
            return (
                False,
                f"La puerta de enlace ({gw_addr}) no puede ser la dirección de red ni de broadcast.",
                None,
            )
        gw_str = str(gw_addr)

    dns1_str = (dns1 or "").strip()
    dns2_str = (dns2 or "").strip()

    if dns1_str:
        try:
            dns1_str = str(_parse_ipv4_field(dns1_str, "DNS primario"))
        except ValueError as exc:
            return False, str(exc), None

    if dns2_str:
        if not dns1_str:
            return False, "Indique un DNS primario antes de configurar un DNS secundario.", None
        try:
            dns2_str = str(_parse_ipv4_field(dns2_str, "DNS secundario"))
        except ValueError as exc:
            return False, str(exc), None
        if dns2_str == dns1_str:
            return False, "El DNS secundario no puede ser igual al DNS primario.", None

    return (
        True,
        "Configuración válida.",
        ValidatedStaticConfig(
            ip=str(ip_addr),
            mask=mask_str,
            prefix=prefix,
            gateway=gw_str,
            dns1=dns1_str,
            dns2=dns2_str,
        ),
    )


def _run_cmd(cmd: list[str], timeout: int = 25) -> tuple[int, str]:
    """Ejecuta un comando del sistema con lista de argumentos (sin shell=True, sin ventana)."""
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


def _is_already_dhcp_message(output: str) -> bool:
    low = output.lower()
    return (
        "dhcp is already enabled" in low
        or "dhcp ya est" in low
        or "ya está habilitado" in low
        or "ya esta habilitado" in low
    )


def _netsh_name(clean_alias: str, index: int) -> str:
    """Referencia para netsh: el índice numérico evita problemas con espacios/acentos."""
    return f"name={index}" if index and index > 0 else f"name={clean_alias}"


def set_dhcp(alias: str, index: int = 0) -> tuple[bool, str]:
    """Configura la interfaz indicada para obtener IP y DNS automáticamente por DHCP."""
    clean_alias = (alias or "").strip()
    if not clean_alias:
        return False, "Nombre de interfaz no válido."
    name_arg = _netsh_name(clean_alias, index)

    rc_ip, out_ip = _run_cmd(
        ["netsh", "interface", "ipv4", "set", "address", name_arg, "source=dhcp"]
    )
    if rc_ip != 0 and not _is_already_dhcp_message(out_ip):
        return False, f"Error al activar DHCP en la dirección IP:\n{out_ip or f'Código {rc_ip}'}"

    rc_dns, out_dns = _run_cmd(
        ["netsh", "interface", "ipv4", "set", "dnsservers", name_arg, "source=dhcp"]
    )
    if rc_dns != 0 and not _is_already_dhcp_message(out_dns):
        return (
            False,
            f"Se activó DHCP para la IP, pero falló al poner DNS en automático:\n{out_dns or f'Código {rc_dns}'}",
        )

    return True, f'Interfaz "{clean_alias}" configurada en modo DHCP (IP y DNS automáticos).'


def set_static(
    alias: str,
    ip: str,
    mask: str,
    gateway: str = "",
    dns1: str = "",
    dns2: str = "",
    index: int = 0,
) -> tuple[bool, str]:
    """Valida y aplica una configuración IPv4 estática mediante netsh."""
    clean_alias = (alias or "").strip()
    if not clean_alias:
        return False, "Nombre de interfaz no válido."
    name_arg = _netsh_name(clean_alias, index)

    ok, msg, cfg = validate_static_config(ip, mask, gateway, dns1, dns2)
    if not ok or cfg is None:
        return False, msg

    addr_cmd = [
        "netsh",
        "interface",
        "ipv4",
        "set",
        "address",
        name_arg,
        "static",
        cfg.ip,
        cfg.mask,
    ]
    if cfg.gateway:
        addr_cmd.append(cfg.gateway)

    rc_ip, out_ip = _run_cmd(addr_cmd)
    if rc_ip != 0:
        return False, f"Error al configurar la dirección IP estática:\n{out_ip or f'Código {rc_ip}'}"

    if cfg.dns1:
        rc_d1, out_d1 = _run_cmd(
            [
                "netsh",
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                name_arg,
                "static",
                cfg.dns1,
                "primary",
                "validate=no",
            ]
        )
        if rc_d1 != 0:
            return (
                False,
                f"IP aplicada, pero falló al establecer DNS primario ({cfg.dns1}):\n{out_d1 or f'Código {rc_d1}'}",
            )

        if cfg.dns2:
            rc_d2, out_d2 = _run_cmd(
                [
                    "netsh",
                    "interface",
                    "ipv4",
                    "add",
                    "dnsservers",
                    name_arg,
                    cfg.dns2,
                    "index=2",
                    "validate=no",
                ]
            )
            if rc_d2 != 0:
                return (
                    False,
                    f"IP y DNS primario aplicados, pero falló al añadir DNS secundario ({cfg.dns2}):\n{out_d2 or f'Código {rc_d2}'}",
                )
    else:
        # Limpiar servidores DNS estáticos si se dejaron vacíos
        rc_d0, out_d0 = _run_cmd(
            [
                "netsh",
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                name_arg,
                "static",
                "none",
            ]
        )
        if rc_d0 != 0:
            return (
                False,
                f"IP aplicada, pero no se pudieron limpiar los servidores DNS:\n{out_d0 or f'Código {rc_d0}'}",
            )

    summary = f'Interfaz "{clean_alias}" configurada con IP estática {cfg.ip}/{cfg.prefix}.'
    return True, summary


def renew_dhcp(alias: str) -> tuple[bool, str]:
    """Renueva la concesión DHCP de la interfaz indicada mediante `ipconfig /renew`."""
    clean_alias = (alias or "").strip()
    if not clean_alias:
        return False, "Nombre de interfaz no válido."
    rc, out = _run_cmd(["ipconfig", "/renew", clean_alias], timeout=35)
    if rc == 0:
        return True, out or f'Concesión DHCP renovada en "{clean_alias}".'
    return False, out or f'Error al renovar DHCP en "{clean_alias}" (código {rc}).'


def release_dhcp(alias: str) -> tuple[bool, str]:
    """Libera la concesión DHCP de la interfaz indicada mediante `ipconfig /release`."""
    clean_alias = (alias or "").strip()
    if not clean_alias:
        return False, "Nombre de interfaz no válido."
    rc, out = _run_cmd(["ipconfig", "/release", clean_alias], timeout=25)
    if rc == 0:
        return True, out or f'Concesión DHCP liberada en "{clean_alias}".'
    return False, out or f'Error al liberar DHCP en "{clean_alias}" (código {rc}).'
