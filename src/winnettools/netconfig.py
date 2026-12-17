"""Validación y aplicación de configuración IPv4 en Windows mediante netsh y PowerShell/CIM."""

from __future__ import annotations

import ctypes
import ipaddress
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from typing import Optional

from winnettools.syspaths import netsh_exe, powershell_exe, safe_subprocess_cwd
from winnettools.wifi import decode_console_bytes

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Códigos de retorno de Win32_NetworkAdapterConfiguration (RenewDHCPLease / ReleaseDHCPLease)
_CIM_DHCP_ERROR_MESSAGES: dict[int, str] = {
    64: "Operación DHCP no compatible en esta plataforma.",
    65: "Error desconocido al ejecutar la operación DHCP.",
    67: "Error al procesar el adaptador de red seleccionado.",
    68: "Parámetro de entrada no válido en la operación DHCP.",
    72: "Error al acceder al registro de Windows.",
    80: "No se pudo configurar el servicio TCP/IP.",
    81: "No se pudo configurar el servicio cliente DHCP.",
    82: "No se pudo renovar la concesión DHCP. Comprueba la conexión con el servidor DHCP.",
    83: "No se pudo liberar la concesión DHCP.",
    84: "IP no está habilitado en este adaptador (puede estar desconectado o deshabilitado).",
    91: "Permiso denegado. Se requieren privilegios de administrador.",
    92: "Memoria insuficiente para completar la operación DHCP.",
    94: "No se encontró el adaptador de red especificado.",
    95: "No se pudo notificar al servicio de red de Windows.",
    96: "No se pudo notificar al servicio cliente DNS.",
    97: "La interfaz no es configurable (puede no tener DHCP habilitado o estar desconectada).",
    98: "No se pudieron completar todas las operaciones de concesión DHCP.",
    100: "DHCP no está habilitado en esta interfaz.",
}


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


def _build_restart_as_admin_launch(
    *,
    frozen: Optional[bool] = None,
    executable: Optional[str] = None,
    argv: Optional[list[str]] = None,
    module_file: Optional[str] = None,
) -> tuple[str, str, str]:
    """Calcula (executable, params, working_dir) para relanzar la app elevada vía ShellExecuteW."""
    is_frozen = getattr(sys, "frozen", False) if frozen is None else frozen
    exe = sys.executable if executable is None else executable
    args = list(sys.argv) if argv is None else list(argv)
    extra_args = args[1:]

    if is_frozen:
        return exe, subprocess.list2cmdline(extra_args), os.path.dirname(exe)

    # Preferir pythonw.exe si existe al lado de python.exe para evitar ventana de consola
    pythonw = os.path.join(os.path.dirname(exe), "pythonw.exe")
    if os.path.isfile(pythonw):
        exe = pythonw

    pkg_dir = os.path.dirname(os.path.abspath(module_file or __file__))
    src_dir = os.path.dirname(pkg_dir)
    repo_root = os.path.dirname(src_dir)
    run_py = os.path.join(repo_root, "run.py")

    script_path = os.path.abspath(args[0]) if args and args[0] else ""
    is_dunder_main = bool(script_path) and os.path.basename(script_path).lower() == "__main__.py"

    if is_dunder_main or not script_path or not os.path.isfile(script_path):
        if os.path.isfile(run_py):
            params = subprocess.list2cmdline([run_py, *extra_args])
            working_dir = repo_root
        else:
            bootstrap = (
                f"import sys, runpy; "
                f"sys.path.insert(0, {src_dir!r}); "
                f"runpy.run_module('winnettools', run_name='__main__')"
            )
            params = subprocess.list2cmdline(["-c", bootstrap, *extra_args])
            working_dir = repo_root if os.path.isdir(repo_root) else src_dir
    else:
        params = subprocess.list2cmdline([script_path, *extra_args])
        working_dir = os.path.dirname(script_path)

    return exe, params, working_dir


def restart_as_admin() -> tuple[bool, str]:
    """Relanza la aplicación solicitando elevación UAC mediante ShellExecuteW(runas)."""
    try:
        executable, params, working_dir = _build_restart_as_admin_launch()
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
    Valida que la máscara sea válida, contigua y no comodín/invertida, y devuelve (mascara, prefijo).
    """
    raw = (value or "").strip()
    if not raw:
        raise ValueError("La máscara de subred o prefijo CIDR es obligatoria.")

    if raw.startswith("/"):
        prefix_str = raw[1:].strip()
        if not (prefix_str.isascii() and prefix_str.isdigit()):
            raise ValueError(f"Prefijo CIDR no válido: '{raw}'. Use un valor entero entre /1 y /30.")
        prefix = int(prefix_str)
        if not (1 <= prefix <= 30):
            raise ValueError(
                f"Prefijo CIDR fuera de rango: /{prefix}. Debe estar entre /1 y /30."
            )
        net = ipaddress.IPv4Network(f"0.0.0.0/{prefix}", strict=False)
        return str(net.netmask), prefix

    if raw.isascii() and raw.isdigit():
        prefix = int(raw)
        if not (1 <= prefix <= 30):
            raise ValueError(
                f"Prefijo CIDR fuera de rango: /{prefix}. Debe estar entre /1 y /30."
            )
        net = ipaddress.IPv4Network(f"0.0.0.0/{prefix}", strict=False)
        return str(net.netmask), prefix

    # Formato decimal con puntos: validar 4 octetos IPv4 y descartar máscaras invertidas/comodín
    try:
        mask_addr = ipaddress.IPv4Address(raw)
    except ValueError as exc:
        raise ValueError(
            f"Máscara de subred no válida: '{raw}'. Ejemplo: 255.255.255.0 o /24."
        ) from exc

    norm_raw = str(mask_addr)
    try:
        net = ipaddress.IPv4Network(f"0.0.0.0/{norm_raw}", strict=False)
    except ValueError as exc:
        raise ValueError(
            f"La máscara '{raw}' no es contigua (ej. 255.255.255.0)."
        ) from exc

    if str(net.netmask) != norm_raw:
        raise ValueError(
            f"La máscara '{raw}' es una máscara invertida o comodín no válida (use ej. {net.netmask})."
        )

    prefix = net.prefixlen
    if not (1 <= prefix <= 30):
        raise ValueError(
            f"La máscara '{raw}' (/{prefix}) no es válida para un equipo. Use entre /1 y /30."
        )
    return str(net.netmask), prefix


def _parse_ipv4_field(
    value: str,
    field_label: str,
    *,
    allow_loopback: bool = False,
) -> ipaddress.IPv4Address:
    raw = (value or "").strip()
    if not raw:
        raise ValueError(f"El campo '{field_label}' es obligatorio.")
    try:
        addr = ipaddress.IPv4Address(raw)
    except ValueError as exc:
        raise ValueError(f"'{field_label}' no es una dirección IPv4 válida: '{raw}'.") from exc

    if addr.is_unspecified:
        raise ValueError(f"'{field_label}' no puede ser 0.0.0.0.")
    if str(addr) == "255.255.255.255":
        raise ValueError(f"'{field_label}' no puede ser 255.255.255.255.")
    if addr.is_multicast:
        raise ValueError(f"'{field_label}' no puede ser una dirección multicast ({addr}).")
    if addr.is_loopback and not allow_loopback:
        raise ValueError(f"'{field_label}' no puede ser una dirección loopback ({addr}).")
    if addr.is_reserved:
        raise ValueError(
            f"'{field_label}' no puede ser una dirección reservada Clase E ({addr})."
        )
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
        ip_addr = _parse_ipv4_field(ip, "Dirección IP", allow_loopback=False)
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
            gw_addr = _parse_ipv4_field(gw_str, "Puerta de enlace", allow_loopback=False)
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
            dns1_str = str(_parse_ipv4_field(dns1_str, "DNS primario", allow_loopback=True))
        except ValueError as exc:
            return False, str(exc), None

    if dns2_str:
        if not dns1_str:
            return False, "Indique un DNS primario antes de configurar un DNS secundario.", None
        try:
            dns2_str = str(_parse_ipv4_field(dns2_str, "DNS secundario", allow_loopback=True))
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
    """Ejecuta un comando del sistema con lista de argumentos (sin shell=True, cwd=System32)."""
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


def _is_already_dhcp_message(output: str) -> bool:
    low = output.lower()
    return (
        "dhcp is already enabled" in low
        or "dhcp ya est" in low
        or "ya está habilitado" in low
        or "ya esta habilitado" in low
    )


def _is_object_already_exists_message(output: str) -> bool:
    low = output.lower()
    return (
        "the object already exists" in low
        or "el objeto ya existe" in low
        or "object already exists" in low
        or "objeto ya existe" in low
    )


def _netsh_name(clean_alias: str, index: int) -> str:
    """Referencia para netsh: el índice numérico evita problemas con espacios/acentos."""
    return f"name={index}" if index and index > 0 else f"name={clean_alias}"


def build_set_static_address_cmd(
    name_arg: str, cfg: ValidatedStaticConfig
) -> list[str]:
    """Construye la lista de argumentos de netsh para fijar IP/máscara y gateway explícito."""
    return [
        netsh_exe(),
        "interface",
        "ipv4",
        "set",
        "address",
        name_arg,
        "source=static",
        f"address={cfg.ip}",
        f"mask={cfg.mask}",
        f"gateway={cfg.gateway}" if cfg.gateway else "gateway=none",
    ]


def set_dhcp(alias: str, index: int = 0) -> tuple[bool, str]:
    """Configura la interfaz indicada para obtener IP y DNS automáticamente por DHCP."""
    clean_alias = (alias or "").strip()
    if not clean_alias:
        return False, "Nombre de interfaz no válido."
    name_arg = _netsh_name(clean_alias, index)

    rc_ip, out_ip = _run_cmd(
        [netsh_exe(), "interface", "ipv4", "set", "address", name_arg, "source=dhcp"]
    )
    if rc_ip != 0 and not _is_already_dhcp_message(out_ip):
        return False, f"Error al activar DHCP en la dirección IP:\n{out_ip or f'Código {rc_ip}'}"

    rc_dns, out_dns = _run_cmd(
        [netsh_exe(), "interface", "ipv4", "set", "dnsservers", name_arg, "source=dhcp"]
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
    """Valida y aplica una configuración IPv4 estática mediante netsh informando cada paso."""
    clean_alias = (alias or "").strip()
    if not clean_alias:
        return False, "Nombre de interfaz no válido."
    name_arg = _netsh_name(clean_alias, index)

    ok, msg, cfg = validate_static_config(ip, mask, gateway, dns1, dns2)
    if not ok or cfg is None:
        return False, msg

    steps: list[str] = []

    addr_cmd = build_set_static_address_cmd(name_arg, cfg)
    rc_ip, out_ip = _run_cmd(addr_cmd)
    if rc_ip == 0:
        gw_note = f"puerta de enlace {cfg.gateway}" if cfg.gateway else "sin puerta de enlace"
        steps.append(f"IP {cfg.ip}/{cfg.prefix} ({gw_note})")
    elif _is_object_already_exists_message(out_ip):
        steps.append(f"IP {cfg.ip}/{cfg.prefix} sin cambios (ya configurada)")
    else:
        return False, f"Error al configurar la dirección IP estática:\n{out_ip or f'Código {rc_ip}'}"

    if cfg.dns1:
        rc_d1, out_d1 = _run_cmd(
            [
                netsh_exe(),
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
                f"Paso 1 OK ({steps[0]}), pero falló al establecer DNS primario ({cfg.dns1}):\n"
                f"{out_d1 or f'Código {rc_d1}'}",
            )
        steps.append(f"DNS primario {cfg.dns1}")

        if cfg.dns2:
            rc_d2, out_d2 = _run_cmd(
                [
                    netsh_exe(),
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
                    f"Pasos aplicados ({'; '.join(steps)}), pero falló al añadir DNS secundario ({cfg.dns2}):\n"
                    f"{out_d2 or f'Código {rc_d2}'}",
                )
            steps.append(f"DNS secundario {cfg.dns2}")
    else:
        # Limpiar servidores DNS estáticos si se dejaron vacíos
        rc_d0, out_d0 = _run_cmd(
            [
                netsh_exe(),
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
                f"Paso 1 OK ({steps[0]}), pero no se pudieron limpiar los servidores DNS:\n"
                f"{out_d0 or f'Código {rc_d0}'}",
            )
        steps.append("DNS limpiados")

    summary = f'Interfaz "{clean_alias}" actualizada: ' + "; ".join(steps) + "."
    return True, summary


def interpret_cim_dhcp_return(
    return_value: int,
    *,
    renew: bool,
    alias: str,
) -> tuple[bool, str]:
    """Traduce ReturnValue de Win32_NetworkAdapterConfiguration a (éxito, mensaje_español)."""
    rv = int(return_value)
    verb_past = "renovada" if renew else "liberada"
    verb_inf = "renovar" if renew else "liberar"
    if rv == 0:
        return True, f'Concesión DHCP {verb_past} correctamente en "{alias}".'
    if rv == 1:
        return (
            True,
            f'Concesión DHCP {verb_past} en "{alias}" (Windows requiere reiniciar para aplicar todos los cambios).',
        )
    detail = _CIM_DHCP_ERROR_MESSAGES.get(
        rv,
        f"Error de Windows/CIM al {verb_inf} la concesión DHCP (código {rv}).",
    )
    return False, f'{detail} (Interfaz: "{alias}", código {rv}).'


def _invoke_cim_dhcp(alias: str, index: int, *, method_name: str, timeout: int) -> tuple[bool, str]:
    clean_alias = (alias or "").strip()
    if not clean_alias:
        return False, "Nombre de interfaz no válido."
    if isinstance(index, bool):
        return False, "Índice de interfaz no válido para la operación DHCP."
    try:
        idx = int(index)
    except (ValueError, TypeError):
        return False, "Índice de interfaz no válido para la operación DHCP."
    if idx <= 0:
        return False, "Índice de interfaz no válido para la operación DHCP."

    renew = method_name == "RenewDHCPLease"
    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
        "$OutputEncoding = [System.Text.Encoding]::UTF8\n"
        f'$cfg = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "InterfaceIndex={idx}" -ErrorAction Stop)\n'
        "if ($cfg.Count -eq 0) {\n"
        "    [PSCustomObject]@{ Found = $false; ReturnValue = -1 } | ConvertTo-Json -Compress\n"
        "    exit 0\n"
        "}\n"
        f"$res = Invoke-CimMethod -InputObject $cfg[0] -MethodName {method_name} -ErrorAction Stop\n"
        "[PSCustomObject]@{ Found = $true; ReturnValue = [int]$res.ReturnValue } | ConvertTo-Json -Compress\n"
    )
    cmd = [
        powershell_exe(),
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        ps_script,
    ]
    try:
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
    except FileNotFoundError:
        return False, f"No se encontró PowerShell en '{cmd[0]}'."
    except subprocess.TimeoutExpired:
        verb = "renovar" if renew else "liberar"
        return False, f'Tiempo de espera agotado al {verb} la concesión DHCP en "{clean_alias}".'
    except Exception as exc:
        return False, str(exc)

    stdout = (proc.stdout or "").strip()
    stderr = (proc.stderr or "").strip()
    if proc.returncode != 0 and not stdout:
        verb = "renovar" if renew else "liberar"
        return False, stderr or f'Error al {verb} DHCP en "{clean_alias}" (código {proc.returncode}).'

    start_idx = stdout.find("{")
    if start_idx > 0:
        stdout = stdout[start_idx:]

    try:
        payload = json.loads(stdout)
    except Exception:
        verb = "renovar" if renew else "liberar"
        return False, stderr or stdout or f'Respuesta inesperada de CIM al {verb} DHCP en "{clean_alias}".'

    if not isinstance(payload, dict) or not payload.get("Found"):
        return False, f'No se encontró la interfaz "{clean_alias}" (índice {idx}) en WMI/CIM.'

    return interpret_cim_dhcp_return(
        int(payload.get("ReturnValue", -1)),
        renew=renew,
        alias=clean_alias,
    )


def renew_dhcp(alias: str, index: int = 0) -> tuple[bool, str]:
    """Renueva la concesión DHCP por InterfaceIndex exacto mediante PowerShell/CIM."""
    return _invoke_cim_dhcp(alias, index, method_name="RenewDHCPLease", timeout=35)


def release_dhcp(alias: str, index: int = 0) -> tuple[bool, str]:
    """Libera la concesión DHCP por InterfaceIndex exacto mediante PowerShell/CIM."""
    return _invoke_cim_dhcp(alias, index, method_name="ReleaseDHCPLease", timeout=25)
