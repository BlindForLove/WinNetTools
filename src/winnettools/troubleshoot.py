"""Asistente "No tengo Internet": comprobaciones ordenadas, veredicto y arreglos sugeridos.

Las comprobaciones son de solo lectura (ping, consultas DNS directas por UDP, resolución del
sistema y una petición HTTP de prueba). Los arreglos (cambiar DNS, renovar IP, vaciar caché
DNS, reiniciar adaptador, restablecer la pila de red) solo se ejecutan cuando la persona lo
confirma desde la interfaz, y siempre sobre la interfaz concreta (por índice).

El veredicto se calcula con una función pura (``compute_verdict``) a partir de los resultados
de las comprobaciones, para poder probarla sin red.
"""

from __future__ import annotations

import ctypes
import http.client
import ipaddress
import json
import os
import random
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from winnettools.syspaths import netsh_exe, powershell_exe, safe_subprocess_cwd, system32_path
from winnettools.wifi import decode_console_bytes

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Estados de cada comprobación
PENDING = "pending"
RUNNING = "running"
OK = "ok"
WARN = "warn"
FAIL = "fail"
SKIPPED = "skipped"

STATUS_LABELS = {
    PENDING: "Pendiente",
    RUNNING: "En curso",
    OK: "OK",
    WARN: "Aviso",
    FAIL: "Fallo",
    SKIPPED: "Omitido",
}

# Claves de comprobación en orden
CHECK_ADAPTER = "adapter"
CHECK_GATEWAY = "gateway"
CHECK_INTERNET_IP = "internet_ip"
CHECK_DNS_CONFIGURED = "dns_configured"
CHECK_DNS_PUBLIC = "dns_public"
CHECK_SYSTEM_RESOLVE = "system_resolve"
CHECK_WEB = "web"

CHECK_ORDER = (
    CHECK_ADAPTER,
    CHECK_GATEWAY,
    CHECK_INTERNET_IP,
    CHECK_DNS_CONFIGURED,
    CHECK_DNS_PUBLIC,
    CHECK_SYSTEM_RESOLVE,
    CHECK_WEB,
)

CHECK_TITLES = {
    CHECK_ADAPTER: "Adaptador de red",
    CHECK_GATEWAY: "Puerta de enlace (router)",
    CHECK_INTERNET_IP: "Internet por IP",
    CHECK_DNS_CONFIGURED: "Servidores DNS configurados",
    CHECK_DNS_PUBLIC: "DNS públicos alternativos",
    CHECK_SYSTEM_RESOLVE: "Resolución de nombres de Windows",
    CHECK_WEB: "Acceso web / portal cautivo",
}

PUBLIC_RESOLVERS: tuple[tuple[str, str, str], ...] = (
    ("Cloudflare", "1.1.1.1", "1.0.0.1"),
    ("Google", "8.8.8.8", "8.8.4.4"),
    ("Quad9", "9.9.9.9", "149.112.112.112"),
)

DNS_TEST_NAMES = ("www.google.com", "www.microsoft.com")
CONNECT_TEST_HOST = "www.msftconnecttest.com"
CONNECT_TEST_PATH = "/connecttest.txt"
CONNECT_TEST_BODY = "Microsoft Connect Test"
CAPTIVE_PORTAL_URL = "http://www.msftconnecttest.com/redirect"

# Tipos de arreglo
FIX_CHANGE_DNS = "change_dns"
FIX_RESTORE_DNS = "restore_dns"
FIX_RENEW_DHCP = "renew_dhcp"
FIX_FLUSH_DNS = "flush_dns"
FIX_RESTART_ADAPTER = "restart_adapter"
FIX_SET_DHCP = "set_dhcp"
FIX_RESET_STACK = "reset_stack"
FIX_OPEN_PORTAL = "open_portal"

ADMIN_FIXES = {
    FIX_CHANGE_DNS,
    FIX_RESTORE_DNS,
    FIX_RENEW_DHCP,
    FIX_FLUSH_DNS,
    FIX_RESTART_ADAPTER,
    FIX_SET_DHCP,
    FIX_RESET_STACK,
}


@dataclass
class CheckResult:
    key: str
    status: str = PENDING
    detail: str = ""
    duration_ms: Optional[float] = None
    data: dict[str, Any] = field(default_factory=dict)

    @property
    def title(self) -> str:
        return CHECK_TITLES.get(self.key, self.key)


@dataclass
class FixSuggestion:
    kind: str
    label: str
    description: str = ""
    params: dict[str, Any] = field(default_factory=dict)
    destructive: bool = False

    @property
    def needs_admin(self) -> bool:
        return self.kind in ADMIN_FIXES


@dataclass
class Verdict:
    severity: str  # "ok" | "warn" | "fail"
    title: str
    summary: str
    hints: list[str] = field(default_factory=list)
    fixes: list[FixSuggestion] = field(default_factory=list)


@dataclass
class DiagnosisContext:
    """Datos de la interfaz analizada que influyen en el veredicto."""

    alias: str = ""
    interface_index: int = 0
    iface_type: str = ""  # Ethernet | Wi-Fi | Otro
    dhcp: bool = True
    ipv4: str = ""
    gateway: str = ""
    dns: list[str] = field(default_factory=list)
    status: str = "Up"
    ssid: Optional[str] = None


@dataclass
class DnsQueryResult:
    server: str
    name: str
    ok: bool
    addresses: list[str] = field(default_factory=list)
    latency_ms: Optional[float] = None
    rcode: Optional[int] = None
    error: str = ""


# ----------------------------------------------------------------------
# DNS mínimo sobre UDP (RFC 1035)
# ----------------------------------------------------------------------
class DnsParseError(ValueError):
    """Respuesta DNS no válida."""


_RCODE_TEXT = {
    1: "error de formato",
    2: "fallo del servidor (SERVFAIL)",
    3: "el nombre no existe (NXDOMAIN)",
    4: "consulta no implementada",
    5: "consulta rechazada (REFUSED)",
}


def build_dns_query(name: str, query_id: int, qtype: int = 1) -> bytes:
    """Construye una consulta DNS estándar (RD=1) para ``name`` con tipo A por defecto."""
    if not (0 <= int(query_id) <= 0xFFFF):
        raise ValueError("El identificador DNS debe estar entre 0 y 65535.")
    labels = [lbl for lbl in name.strip().rstrip(".").split(".") if lbl]
    if not labels:
        raise ValueError("Nombre DNS vacío.")
    qname = b""
    for lbl in labels:
        raw = lbl.encode("idna") if not lbl.isascii() else lbl.encode("ascii")
        if len(raw) > 63:
            raise ValueError(f"Etiqueta DNS demasiado larga: {lbl}")
        qname += bytes([len(raw)]) + raw
    qname += b"\x00"
    header = struct.pack("!HHHHHH", int(query_id), 0x0100, 1, 0, 0, 0)
    return header + qname + struct.pack("!HH", int(qtype), 1)


def _skip_name(data: bytes, offset: int) -> int:
    """Avanza sobre un nombre DNS (con compresión) y devuelve el offset siguiente."""
    jumps = 0
    while True:
        if offset >= len(data):
            raise DnsParseError("Respuesta DNS truncada (nombre incompleto).")
        length = data[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise DnsParseError("Respuesta DNS truncada (puntero incompleto).")
            return offset + 2
        if length & 0xC0:
            raise DnsParseError("Etiqueta DNS no válida.")
        offset += 1 + length
        jumps += 1
        if jumps > 128:
            raise DnsParseError("Nombre DNS demasiado largo.")


def parse_dns_response(data: bytes, expected_id: int) -> tuple[int, list[str]]:
    """
    Valida y parsea una respuesta DNS. Devuelve (rcode, [IPv4 de los registros A]).
    Lanza DnsParseError si el ID no coincide, no es respuesta (QR=0), viene truncada
    (TC=1 o datos incompletos) o tiene formato no válido.
    """
    if len(data) < 12:
        raise DnsParseError("Respuesta DNS truncada (cabecera incompleta).")
    qid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", data[:12])
    if qid != int(expected_id):
        raise DnsParseError("El identificador de la respuesta DNS no coincide.")
    if not flags & 0x8000:
        raise DnsParseError("El paquete recibido no es una respuesta DNS.")
    if flags & 0x0200:
        raise DnsParseError("Respuesta DNS truncada (TC).")
    rcode = flags & 0x000F
    offset = 12
    for _ in range(qdcount):
        offset = _skip_name(data, offset)
        offset += 4
        if offset > len(data):
            raise DnsParseError("Respuesta DNS truncada (pregunta incompleta).")
    addresses: list[str] = []
    for _ in range(ancount):
        offset = _skip_name(data, offset)
        if offset + 10 > len(data):
            raise DnsParseError("Respuesta DNS truncada (registro incompleto).")
        rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", data[offset : offset + 10])
        offset += 10
        if offset + rdlen > len(data):
            raise DnsParseError("Respuesta DNS truncada (datos incompletos).")
        if rtype == 1 and rclass == 1 and rdlen == 4:
            addresses.append(socket.inet_ntoa(data[offset : offset + 4]))
        offset += rdlen
    return rcode, addresses


def dns_query(
    server: str,
    name: str,
    source_ip: Optional[str] = None,
    timeout: float = 2.0,
) -> DnsQueryResult:
    """Consulta A directa a ``server`` por UDP/53 desde ``source_ip`` (sin usar la caché de Windows)."""
    try:
        ipaddress.IPv4Address(server)
    except ValueError:
        return DnsQueryResult(server, name, False, error="Servidor DNS no válido.")
    qid = random.SystemRandom().randint(0, 0xFFFF)
    try:
        packet = build_dns_query(name, qid)
    except ValueError as exc:
        return DnsQueryResult(server, name, False, error=str(exc))

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        if source_ip:
            sock.bind((source_ip, 0))
        t0 = time.perf_counter()
        sock.sendto(packet, (server, 53))
        deadline = t0 + timeout
        while True:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                raise socket.timeout()
            sock.settimeout(remaining)
            data, addr = sock.recvfrom(4096)
            if addr[0] != server:
                continue  # paquete de otro origen: ignorar
            try:
                rcode, addrs = parse_dns_response(data, qid)
            except DnsParseError as exc:
                if "identificador" in str(exc):
                    continue  # respuesta tardía de otra consulta
                return DnsQueryResult(server, name, False, error=str(exc))
            latency = (time.perf_counter() - t0) * 1000.0
            if rcode != 0:
                return DnsQueryResult(
                    server,
                    name,
                    False,
                    latency_ms=latency,
                    rcode=rcode,
                    error=f"Respondió con {_RCODE_TEXT.get(rcode, f'código {rcode}')}.",
                )
            if not addrs:
                return DnsQueryResult(
                    server, name, False, latency_ms=latency, rcode=0, error="Respuesta sin direcciones."
                )
            return DnsQueryResult(server, name, True, addrs, latency, 0)
    except socket.timeout:
        return DnsQueryResult(server, name, False, error=f"Sin respuesta en {timeout:.0f} s.")
    except OSError as exc:
        return DnsQueryResult(server, name, False, error=f"Error de red: {exc}")
    finally:
        sock.close()


def system_resolve(name: str, timeout: float = 5.0) -> tuple[bool, list[str], Optional[float], str]:
    """Resuelve con el sistema (getaddrinfo) en un hilo con límite de tiempo."""
    box: dict[str, Any] = {}

    def _run() -> None:
        t0 = time.perf_counter()
        try:
            infos = socket.getaddrinfo(name, 80, socket.AF_INET, socket.SOCK_STREAM)
            box["ips"] = sorted({i[4][0] for i in infos})
        except Exception as exc:
            box["err"] = str(exc)
        box["ms"] = (time.perf_counter() - t0) * 1000.0

    th = threading.Thread(target=_run, daemon=True)
    th.start()
    th.join(timeout)
    if th.is_alive():
        return False, [], None, f"Windows no resolvió {name} en {timeout:.0f} s."
    if "err" in box:
        return False, [], box.get("ms"), f"Windows no pudo resolver {name}: {box['err']}"
    return True, box.get("ips", []), box.get("ms"), ""


@dataclass
class WebProbeResult:
    ok: bool
    captive: bool = False
    status: Optional[int] = None
    location: str = ""
    latency_ms: Optional[float] = None
    error: str = ""


def interpret_connect_test(status: Optional[int], body: str, location: str = "") -> WebProbeResult:
    """Interpreta la respuesta de connecttest.txt (pura, para tests)."""
    if status is None:
        return WebProbeResult(False, error="Sin respuesta HTTP.")
    if status in (301, 302, 303, 307, 308):
        return WebProbeResult(False, captive=True, status=status, location=location)
    if status == 200 and body.strip().startswith(CONNECT_TEST_BODY):
        return WebProbeResult(True, status=status)
    if status == 200:
        return WebProbeResult(False, captive=True, status=status)
    return WebProbeResult(False, status=status, error=f"El servidor de prueba respondió {status}.")


def web_probe(source_ip: Optional[str] = None, timeout: float = 6.0) -> WebProbeResult:
    """GET http://www.msftconnecttest.com/connecttest.txt desde la IP de la interfaz."""
    src = (source_ip, 0) if source_ip else None
    conn = http.client.HTTPConnection(CONNECT_TEST_HOST, 80, timeout=timeout, source_address=src)
    t0 = time.perf_counter()
    try:
        conn.request("GET", CONNECT_TEST_PATH, headers={"User-Agent": "Microsoft NCSI", "Cache-Control": "no-cache"})
        resp = conn.getresponse()
        body = resp.read(2048).decode("utf-8", errors="replace")
        res = interpret_connect_test(resp.status, body, resp.getheader("Location") or "")
        res.latency_ms = (time.perf_counter() - t0) * 1000.0
        return res
    except socket.timeout:
        return WebProbeResult(False, error=f"Sin respuesta HTTP en {timeout:.0f} s.")
    except OSError as exc:
        return WebProbeResult(False, error=f"No se pudo conectar: {exc}")
    except http.client.HTTPException as exc:
        return WebProbeResult(False, error=f"Respuesta HTTP no válida: {exc}")
    finally:
        conn.close()


def is_apipa(ip: str) -> bool:
    try:
        return ipaddress.IPv4Address(ip) in ipaddress.IPv4Network("169.254.0.0/16")
    except ValueError:
        return False


# ----------------------------------------------------------------------
# Orquestación de comprobaciones
# ----------------------------------------------------------------------
@dataclass
class Probes:
    """Funciones de sondeo inyectables (reales o de demostración)."""

    ping: Callable[[str, str], tuple[bool, Optional[float], str]]
    dns_query: Callable[[str, str, Optional[str]], DnsQueryResult]
    system_resolve: Callable[[str], tuple[bool, list[str], Optional[float], str]]
    web_probe: Callable[[Optional[str]], WebProbeResult]


def make_real_probes(ping_stream_fn: Callable[..., Any]) -> Probes:
    """Sondas reales. ``ping_stream_fn`` es diag.ping_stream (misma lógica que Diagnóstico)."""

    def _ping(target: str, source_ip: str) -> tuple[bool, Optional[float], str]:
        stats = ping_stream_fn(target, source_ip, 3, 32, 1000, None, None, allowed_source_ips=[source_ip])
        if stats.error:
            return False, None, stats.error
        if stats.received > 0:
            return True, stats.avg_ms, ""
        return False, None, f"{stats.lost} de {stats.sent} paquetes perdidos."

    return Probes(
        ping=_ping,
        dns_query=lambda server, name, src: dns_query(server, name, src, 2.0),
        system_resolve=lambda name: system_resolve(name, 5.0),
        web_probe=lambda src: web_probe(src, 6.0),
    )


def _ms(val: Optional[float]) -> str:
    if val is None:
        return "—"
    return "<1 ms" if val < 1 else f"{val:.0f} ms"


def run_diagnosis(
    ctx: DiagnosisContext,
    probes: Probes,
    on_update: Optional[Callable[[CheckResult], None]] = None,
    stop_event: Optional[threading.Event] = None,
) -> dict[str, CheckResult]:
    """Ejecuta las comprobaciones en orden y notifica cada cambio de estado."""
    ev = stop_event or threading.Event()
    results: dict[str, CheckResult] = {k: CheckResult(k) for k in CHECK_ORDER}

    def _notify(res: CheckResult) -> None:
        if on_update is not None:
            try:
                on_update(res)
            except Exception:
                pass

    for res in results.values():
        _notify(res)

    def _start(key: str) -> tuple[CheckResult, float]:
        res = results[key]
        res.status = RUNNING
        res.detail = ""
        _notify(res)
        return res, time.perf_counter()

    def _finish(res: CheckResult, t0: float, status: str, detail: str, **data: Any) -> None:
        res.status = status
        res.detail = detail
        res.duration_ms = (time.perf_counter() - t0) * 1000.0
        res.data.update(data)
        _notify(res)

    def _skip(key: str, reason: str) -> None:
        res = results[key]
        res.status = SKIPPED
        res.detail = reason
        _notify(res)

    def _skip_rest(from_key: str, reason: str) -> None:
        idx = CHECK_ORDER.index(from_key)
        for key in CHECK_ORDER[idx:]:
            if results[key].status == PENDING:
                _skip(key, reason)

    def _cancelled() -> bool:
        if ev.is_set():
            _skip_rest(CHECK_ORDER[0], "Cancelado.")
            return True
        return False

    src = ctx.ipv4 or None

    # a. Adaptador ------------------------------------------------------
    res, t0 = _start(CHECK_ADAPTER)
    if ctx.status != "Up":
        msg = (
            "El adaptador Wi-Fi no está conectado a ninguna red."
            if ctx.iface_type == "Wi-Fi"
            else "El adaptador está desconectado (¿cable suelto?)."
        )
        _finish(res, t0, FAIL, msg, down=True)
        _skip_rest(CHECK_GATEWAY, "Sin conexión en el adaptador.")
        return results
    if not ctx.ipv4:
        _finish(res, t0, FAIL, "El adaptador no tiene dirección IPv4.", no_ip=True)
        _skip_rest(CHECK_GATEWAY, "Sin dirección IPv4.")
        return results
    if is_apipa(ctx.ipv4):
        _finish(
            res,
            t0,
            FAIL,
            f"IP automática {ctx.ipv4}: el router no ha dado IP (DHCP).",
            apipa=True,
        )
        _skip_rest(CHECK_GATEWAY, "Sin IP válida del router.")
        return results
    extra = f" · Wi-Fi «{ctx.ssid}»" if ctx.iface_type == "Wi-Fi" and ctx.ssid else ""
    mode = "DHCP" if ctx.dhcp else "IP fija"
    _finish(res, t0, OK, f"Conectado con {ctx.ipv4} ({mode}){extra}.")
    if _cancelled():
        return results

    # b. Puerta de enlace ---------------------------------------------
    res, t0 = _start(CHECK_GATEWAY)
    if not ctx.gateway:
        _finish(res, t0, FAIL, "No hay puerta de enlace configurada.", missing=True)
        _skip_rest(CHECK_INTERNET_IP, "Sin puerta de enlace no hay salida a Internet.")
        return results
    ok, rtt, err = probes.ping(ctx.gateway, ctx.ipv4)
    if ok:
        _finish(res, t0, OK, f"{ctx.gateway} responde ({_ms(rtt)}).", rtt=rtt)
    else:
        _finish(res, t0, FAIL, f"{ctx.gateway} no responde al ping. {err}".strip())
    gateway_ok = ok
    if _cancelled():
        return results

    # c. Internet por IP -------------------------------------------------
    res, t0 = _start(CHECK_INTERNET_IP)
    answered: list[str] = []
    best: Optional[float] = None
    for target in ("1.1.1.1", "8.8.8.8"):
        if ev.is_set():
            break
        ok, rtt, _err = probes.ping(target, ctx.ipv4)
        if ok:
            answered.append(target)
            best = rtt
            break  # basta con que responda uno
    internet_ok = bool(answered)
    if internet_ok:
        _finish(res, t0, OK, f"Responde {', '.join(answered)} ({_ms(best)}).", answered=answered)
    else:
        note = "" if gateway_ok else " (el router tampoco respondió)"
        _finish(res, t0, FAIL, f"Ni 1.1.1.1 ni 8.8.8.8 responden{note}.")
    if _cancelled():
        return results

    if not internet_ok:
        if gateway_ok:
            reason = "No hay salida a Internet."
        else:
            reason = "Sin acceso al router ni a Internet."
        _skip_rest(CHECK_DNS_CONFIGURED, reason)
        return results

    # d. DNS configurados ----------------------------------------------
    res, t0 = _start(CHECK_DNS_CONFIGURED)
    servers = [s for s in ctx.dns if s]
    per_server: list[dict[str, Any]] = []
    if not servers:
        _finish(res, t0, FAIL, "La interfaz no tiene servidores DNS configurados.", servers=[], working=[])
    else:
        working: list[str] = []
        parts: list[str] = []
        for server in servers:
            if ev.is_set():
                break
            answers: list[DnsQueryResult] = []
            for name in DNS_TEST_NAMES:
                answers.append(probes.dns_query(server, name, src))
            good = [a for a in answers if a.ok]
            lat = min((a.latency_ms for a in good if a.latency_ms is not None), default=None)
            if good:
                working.append(server)
                parts.append(f"{server}: OK ({_ms(lat)})")
            else:
                parts.append(f"{server}: {answers[-1].error or 'sin respuesta'}")
            per_server.append({"server": server, "ok": bool(good), "latency_ms": lat})
        if len(working) == len(servers):
            status = OK
        elif working:
            status = WARN
        else:
            status = FAIL
        _finish(res, t0, status, " · ".join(parts), servers=per_server, working=working)
    dns_ok = results[CHECK_DNS_CONFIGURED].status in (OK, WARN)
    if _cancelled():
        return results

    # d2. DNS públicos (solo si los configurados fallan) ----------------
    if dns_ok:
        _skip(CHECK_DNS_PUBLIC, "No hace falta: tus DNS responden.")
    else:
        res, t0 = _start(CHECK_DNS_PUBLIC)
        candidates: list[dict[str, Any]] = []
        for provider, primary, secondary in PUBLIC_RESOLVERS:
            if ev.is_set():
                break
            r = probes.dns_query(primary, DNS_TEST_NAMES[0], src)
            if r.ok:
                candidates.append(
                    {
                        "provider": provider,
                        "primary": primary,
                        "secondary": secondary,
                        "latency_ms": r.latency_ms,
                    }
                )
        if candidates:
            candidates.sort(key=lambda c: c["latency_ms"] if c["latency_ms"] is not None else 9e9)
            best_c = candidates[0]
            names = ", ".join(f"{c['provider']} {_ms(c['latency_ms'])}" for c in candidates)
            _finish(
                res,
                t0,
                OK,
                f"Funcionan: {names}. El más rápido es {best_c['provider']}.",
                candidates=candidates,
                best=best_c,
            )
        else:
            _finish(res, t0, FAIL, "Tampoco responden 1.1.1.1, 8.8.8.8 ni 9.9.9.9 (¿bloqueo de DNS?).")
    if _cancelled():
        return results

    # e. Resolución del sistema -------------------------------------------
    res, t0 = _start(CHECK_SYSTEM_RESOLVE)
    ok, ips, ms, err = probes.system_resolve("www.microsoft.com")
    if ok:
        _finish(res, t0, OK, f"www.microsoft.com → {ips[0] if ips else '?'} ({_ms(ms)}).")
    else:
        _finish(res, t0, FAIL, err or "Windows no pudo resolver nombres.")
    resolve_ok = ok
    if _cancelled():
        return results

    # f. Acceso web / portal cautivo --------------------------------------
    if not resolve_ok:
        _skip(CHECK_WEB, "Sin resolución de nombres no se puede probar la web.")
        return results
    res, t0 = _start(CHECK_WEB)
    web = probes.web_probe(src)
    if web.ok:
        _finish(res, t0, OK, f"connecttest.txt correcto ({_ms(web.latency_ms)}).")
    elif web.captive:
        loc = f" (redirige a {web.location})" if web.location else ""
        _finish(
            res,
            t0,
            WARN,
            f"La red intercepta la web: parece un portal cautivo{loc}.",
            captive=True,
            location=web.location,
        )
    else:
        _finish(res, t0, FAIL, web.error or "La petición web de prueba falló.")
    return results


# ----------------------------------------------------------------------
# Veredicto (función pura)
# ----------------------------------------------------------------------
def _st(results: dict[str, CheckResult], key: str) -> str:
    res = results.get(key)
    return res.status if res is not None else PENDING


def compute_verdict(results: dict[str, CheckResult], ctx: DiagnosisContext) -> Verdict:
    """Decide el veredicto y los arreglos sugeridos a partir de los resultados."""
    is_wifi = ctx.iface_type == "Wi-Fi"
    alias = ctx.alias
    idx = ctx.interface_index
    restart = FixSuggestion(
        FIX_RESTART_ADAPTER,
        "Reiniciar adaptador",
        f"Desactiva y vuelve a activar «{alias}». La conexión se corta unos segundos.",
        {"interface_index": idx, "alias": alias},
    )
    renew = FixSuggestion(
        FIX_RENEW_DHCP,
        "Renovar IP (DHCP)",
        f"Pide al router una nueva dirección IP para «{alias}».",
        {"interface_index": idx, "alias": alias},
    )
    set_dhcp = FixSuggestion(
        FIX_SET_DHCP,
        "Cambiar a DHCP",
        f"Quita la IP fija de «{alias}» y deja que el router asigne IP y DNS.",
        {"interface_index": idx, "alias": alias},
    )
    reset_stack = FixSuggestion(
        FIX_RESET_STACK,
        "Restablecer pila de red (winsock/IP)",
        "Último recurso: ejecuta «netsh winsock reset» y «netsh int ip reset». "
        "Hay que reiniciar Windows después y se pierden ajustes de red personalizados.",
        {},
        destructive=True,
    )

    adapter = results.get(CHECK_ADAPTER, CheckResult(CHECK_ADAPTER))
    gateway = results.get(CHECK_GATEWAY, CheckResult(CHECK_GATEWAY))

    # a. Adaptador
    if adapter.status == FAIL:
        if adapter.data.get("down"):
            if is_wifi:
                return Verdict(
                    FAIL,
                    "No estás conectado a ninguna red Wi-Fi",
                    "El adaptador Wi-Fi está activo pero sin red. Conéctate a tu Wi-Fi desde el icono de red de Windows.",
                    hints=["Comprueba que el modo avión está desactivado."],
                    fixes=[restart],
                )
            return Verdict(
                FAIL,
                "El cable de red parece desconectado",
                "Windows no detecta enlace en este adaptador.",
                hints=[
                    "Revisa que el cable esté bien encajado en el PC y en el router.",
                    "Prueba otro cable u otro puerto del router.",
                ],
                fixes=[restart],
            )
        if adapter.data.get("apipa") or adapter.data.get("no_ip"):
            if not ctx.dhcp and not adapter.data.get("apipa"):
                return Verdict(
                    FAIL,
                    "La interfaz no tiene IP",
                    "Está en modo IP fija pero no tiene dirección asignada.",
                    fixes=[set_dhcp],
                )
            return Verdict(
                FAIL,
                "El router no ha dado IP (DHCP)",
                "Tu equipo no recibió dirección del router y se asignó una IP automática que no sirve para navegar.",
                hints=["Si persiste, reinicia el router."]
                + (["Acércate al router o vuelve a conectar la Wi-Fi."] if is_wifi else []),
                fixes=[renew, restart],
            )

    # b. Puerta de enlace
    if gateway.status == FAIL:
        if gateway.data.get("missing"):
            return Verdict(
                FAIL,
                "Falta la puerta de enlace",
                "Sin puerta de enlace el equipo no sabe cómo salir a Internet.",
                fixes=[renew] if ctx.dhcp else [set_dhcp],
            )
        if not ctx.dhcp:
            return Verdict(
                FAIL,
                "El router no responde",
                f"La puerta de enlace {ctx.gateway} no contesta. Con IP fija, es posible que la configuración no corresponda a esta red.",
                hints=["Si no configuraste la IP a propósito, vuelve a DHCP."],
                fixes=[set_dhcp, restart],
            )
        if is_wifi:
            return Verdict(
                FAIL,
                "El router no responde",
                f"Tu PC está conectado a la Wi-Fi pero {ctx.gateway} no contesta.",
                hints=[
                    "Desconecta y vuelve a conectar la Wi-Fi.",
                    "Acércate al router o reinícialo.",
                ],
                fixes=[restart],
            )
        return Verdict(
            FAIL,
            "El router no responde",
            f"La puerta de enlace {ctx.gateway} no contesta por cable.",
            hints=["Comprueba el cable y las luces del puerto del router.", "Reinicia el router si sigue igual."],
            fixes=[restart],
        )

    # c. Internet por IP
    if _st(results, CHECK_INTERNET_IP) == FAIL:
        return Verdict(
            FAIL,
            "El router funciona, pero no hay salida a Internet",
            "Tu equipo llega al router, pero nada responde más allá. El problema suele estar en el router o en la línea del proveedor.",
            hints=[
                "Reinicia el router y espera un par de minutos.",
                "Revisa si la luz de Internet del router está apagada o en rojo.",
                "Si sigue igual, llama a tu proveedor.",
            ],
        )

    # d. DNS
    dns_status = _st(results, CHECK_DNS_CONFIGURED)
    if dns_status == FAIL:
        public = results.get(CHECK_DNS_PUBLIC, CheckResult(CHECK_DNS_PUBLIC))
        best = public.data.get("best") if public.status == OK else None
        if best:
            change = FixSuggestion(
                FIX_CHANGE_DNS,
                f"Cambiar DNS a {best['provider']}",
                f"Pone {best['primary']} y {best['secondary']} como DNS de «{alias}» (solo DNS, la IP no cambia). "
                "Podrás deshacerlo después.",
                {
                    "interface_index": idx,
                    "alias": alias,
                    "servers": [best["primary"], best["secondary"]],
                    "provider": best["provider"],
                },
            )
            return Verdict(
                FAIL,
                "Tus servidores DNS no responden",
                "Hay Internet, pero los DNS que usa esta interfaz no contestan, así que las webs no cargan por nombre. "
                f"Los DNS públicos sí funcionan; {best['provider']} es el más rápido desde aquí.",
                fixes=[change],
            )
        return Verdict(
            FAIL,
            "Las consultas DNS están bloqueadas",
            "Ni tus DNS ni los públicos responden aunque hay Internet. Puede deberse a un cortafuegos, antivirus o VPN.",
            hints=["Desactiva temporalmente la VPN o el cortafuegos de terceros y vuelve a probar."],
            fixes=[reset_stack],
        )

    # e. Resolución del sistema
    if _st(results, CHECK_SYSTEM_RESOLVE) == FAIL:
        flush = FixSuggestion(
            FIX_FLUSH_DNS,
            "Vaciar caché DNS",
            "Borra la caché de nombres de Windows (Clear-DnsClientCache).",
            {},
        )
        return Verdict(
            FAIL,
            "Windows no resuelve nombres",
            "Los DNS responden cuando se les pregunta directamente, pero Windows no consigue resolver nombres.",
            hints=["Si tienes una VPN o un filtro de contenidos, revisa su configuración."],
            fixes=[flush, reset_stack],
        )

    # f. Web
    web = results.get(CHECK_WEB, CheckResult(CHECK_WEB))
    if web.status == WARN and web.data.get("captive"):
        portal = FixSuggestion(
            FIX_OPEN_PORTAL,
            "Abrir página de inicio de sesión",
            "Abre el navegador en la página de la red para aceptar condiciones o iniciar sesión.",
            {"url": CAPTIVE_PORTAL_URL},
        )
        return Verdict(
            WARN,
            "Esta red pide iniciar sesión",
            "Estás en una red con portal cautivo (hotel, cafetería, empresa). Hasta que inicies sesión no hay Internet completo.",
            fixes=[portal],
        )
    if web.status == FAIL:
        return Verdict(
            FAIL,
            "La web no responde",
            "Los nombres se resuelven, pero la conexión web de prueba falla. Puede haber un proxy, cortafuegos o filtro bloqueando el tráfico.",
            hints=["Revisa la configuración de proxy de Windows y del antivirus."],
            fixes=[reset_stack],
        )

    # Todo bien
    hints: list[str] = []
    severity = OK
    title = "Tu conexión funciona correctamente"
    summary = "El adaptador, el router, Internet, el DNS y la web responden con normalidad."
    if dns_status == WARN:
        severity = WARN
        title = "Funciona, pero un servidor DNS falla"
        summary = "Hay Internet y los nombres se resuelven, pero alguno de tus servidores DNS no responde y puede causar esperas."
    return Verdict(severity, title, summary, hints=hints)


# ----------------------------------------------------------------------
# Copia de seguridad de DNS y arreglos (requieren administrador)
# ----------------------------------------------------------------------
def get_dns_backup_path() -> Path:
    appdata = os.environ.get("APPDATA")
    base = Path(appdata) if appdata else (Path.home() / "AppData" / "Roaming")
    return base / "WinNetTools" / "dns_backup.json"


@dataclass
class DnsBackup:
    interface_index: int
    alias: str
    mode: str  # "dhcp" | "static"
    servers: list[str] = field(default_factory=list)
    timestamp: str = ""
    applied: list[str] = field(default_factory=list)


def load_dns_backup() -> Optional[DnsBackup]:
    path = get_dns_backup_path()
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return None
        mode = str(raw.get("mode") or "")
        if mode not in ("dhcp", "static"):
            return None
        idx = int(raw.get("interface_index") or 0)
        if idx <= 0:
            return None
        servers = [str(s) for s in raw.get("servers") or [] if _valid_ipv4(str(s))]
        return DnsBackup(
            interface_index=idx,
            alias=str(raw.get("alias") or ""),
            mode=mode,
            servers=servers,
            timestamp=str(raw.get("timestamp") or ""),
            applied=[str(s) for s in raw.get("applied") or []],
        )
    except Exception:
        return None


def save_dns_backup(backup: DnsBackup) -> None:
    path = get_dns_backup_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=str(path.parent), prefix=".dns_backup_", suffix=".tmp", delete=False
        ) as tmp:
            tmp_path = tmp.name
            tmp.write(json.dumps(asdict(backup), indent=2, ensure_ascii=False))
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def delete_dns_backup() -> None:
    try:
        get_dns_backup_path().unlink()
    except FileNotFoundError:
        pass


def _valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def _check_index(index: int) -> int:
    if isinstance(index, bool):
        raise ValueError("Índice de interfaz no válido.")
    idx = int(index)
    if idx <= 0:
        raise ValueError("Índice de interfaz no válido.")
    return idx


def build_set_dns_cmds(interface_index: int, servers: list[str]) -> list[list[str]]:
    """argv de netsh para fijar DNS estáticos en la interfaz por índice (no toca la IP)."""
    idx = _check_index(interface_index)
    clean = [s for s in servers if _valid_ipv4(s)]
    if not clean:
        raise ValueError("Indica al menos un servidor DNS válido.")
    name_arg = f"name={idx}"
    cmds = [
        [netsh_exe(), "interface", "ipv4", "set", "dnsservers", name_arg, "static", clean[0], "primary", "validate=no"]
    ]
    for pos, server in enumerate(clean[1:], start=2):
        cmds.append([netsh_exe(), "interface", "ipv4", "add", "dnsservers", name_arg, server, f"index={pos}", "validate=no"])
    return cmds


def build_restore_dns_cmds(backup: DnsBackup) -> list[list[str]]:
    """argv de netsh para volver a la configuración DNS guardada (DHCP o lista estática)."""
    idx = _check_index(backup.interface_index)
    if backup.mode == "dhcp" or not backup.servers:
        return [[netsh_exe(), "interface", "ipv4", "set", "dnsservers", f"name={idx}", "source=dhcp"]]
    return build_set_dns_cmds(idx, backup.servers)


def build_flush_dns_cmd() -> list[str]:
    return [
        powershell_exe(),
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        "Clear-DnsClientCache -ErrorAction Stop",
    ]


def build_restart_adapter_cmd(interface_index: int) -> list[str]:
    idx = _check_index(interface_index)
    script = (
        f"$a = Get-NetAdapter -InterfaceIndex {idx} -ErrorAction Stop\n"
        "Disable-NetAdapter -InputObject $a -Confirm:$false -ErrorAction Stop\n"
        "Start-Sleep -Seconds 3\n"
        "Enable-NetAdapter -InputObject $a -Confirm:$false -ErrorAction Stop\n"
    )
    return [
        powershell_exe(),
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]


def build_reset_stack_cmds() -> list[list[str]]:
    return [
        [netsh_exe(), "winsock", "reset"],
        [netsh_exe(), "int", "ip", "reset"],
    ]


def _run(cmd: list[str], timeout: int = 60) -> tuple[int, str]:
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
        out = "\n".join(
            p for p in (decode_console_bytes(proc.stdout or b"").strip(), decode_console_bytes(proc.stderr or b"").strip()) if p
        )
        return proc.returncode, out
    except FileNotFoundError:
        return -1, f"No se encontró '{cmd[0]}'."
    except subprocess.TimeoutExpired:
        return -1, "Tiempo de espera agotado."
    except Exception as exc:
        return -1, str(exc)


# --- Origen de DNS (DHCP o estático) vía registro, independiente del idioma ---
class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]


def _interface_guid_from_index(index: int) -> Optional[str]:
    if sys.platform != "win32":
        return None
    try:
        iph = ctypes.WinDLL(system32_path("iphlpapi.dll"))
        iph.ConvertInterfaceIndexToLuid.argtypes = [ctypes.c_ulong, ctypes.POINTER(ctypes.c_uint64)]
        iph.ConvertInterfaceIndexToLuid.restype = ctypes.c_ulong
        iph.ConvertInterfaceLuidToGuid.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(_GUID)]
        iph.ConvertInterfaceLuidToGuid.restype = ctypes.c_ulong
        luid = ctypes.c_uint64()
        if iph.ConvertInterfaceIndexToLuid(int(index), ctypes.byref(luid)) != 0:
            return None
        guid = _GUID()
        if iph.ConvertInterfaceLuidToGuid(ctypes.byref(luid), ctypes.byref(guid)) != 0:
            return None
        import uuid

        return "{" + str(uuid.UUID(bytes_le=bytes(guid))).upper() + "}"
    except Exception:
        return None


def parse_name_server_value(value: str) -> list[str]:
    """El valor NameServer del registro usa comas o espacios; vacío = DNS por DHCP."""
    parts = [p.strip() for p in (value or "").replace(",", " ").split()]
    return [p for p in parts if _valid_ipv4(p)]


def get_dns_source(interface_index: int) -> tuple[str, list[str]]:
    """Devuelve ("dhcp", []) o ("static", [servidores]) leyendo el registro de TCP/IP."""
    guid = _interface_guid_from_index(interface_index)
    if not guid:
        raise RuntimeError("No se pudo identificar la interfaz en el registro.")
    import winreg

    key_path = rf"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid}"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
        try:
            value, _ = winreg.QueryValueEx(key, "NameServer")
        except FileNotFoundError:
            value = ""
    servers = parse_name_server_value(str(value or ""))
    return ("static", servers) if servers else ("dhcp", [])


def change_dns_with_backup(interface_index: int, alias: str, servers: list[str]) -> tuple[bool, str]:
    """Guarda la configuración DNS actual y aplica ``servers`` solo en esa interfaz."""
    try:
        idx = _check_index(interface_index)
        cmds = build_set_dns_cmds(idx, servers)
    except ValueError as exc:
        return False, str(exc)
    existing = load_dns_backup()
    if existing is None or existing.interface_index != idx:
        try:
            mode, prev = get_dns_source(idx)
        except Exception as exc:
            return False, f"No se pudo leer la configuración DNS actual para guardarla: {exc}"
        save_dns_backup(
            DnsBackup(
                interface_index=idx,
                alias=alias,
                mode=mode,
                servers=prev,
                timestamp=time.strftime("%Y-%m-%d %H:%M:%S"),
                applied=list(servers),
            )
        )
    for cmd in cmds:
        rc, out = _run(cmd)
        if rc != 0:
            return False, f"netsh no pudo cambiar el DNS:\n{out or f'código {rc}'}"
    return True, f"DNS de «{alias}» cambiado a {', '.join(servers)}."


def restore_dns_backup() -> tuple[bool, str]:
    backup = load_dns_backup()
    if backup is None:
        return False, "No hay ningún cambio de DNS que deshacer."
    try:
        cmds = build_restore_dns_cmds(backup)
    except ValueError as exc:
        return False, str(exc)
    for cmd in cmds:
        rc, out = _run(cmd)
        if rc != 0:
            return False, f"netsh no pudo restaurar el DNS:\n{out or f'código {rc}'}"
    delete_dns_backup()
    prev = "automático (DHCP)" if backup.mode == "dhcp" else ", ".join(backup.servers)
    return True, f"DNS de «{backup.alias}» restaurado a {prev}."


def flush_dns_cache() -> tuple[bool, str]:
    rc, out = _run(build_flush_dns_cmd(), timeout=30)
    if rc != 0:
        return False, f"No se pudo vaciar la caché DNS:\n{out or f'código {rc}'}"
    return True, "Caché DNS de Windows vaciada."


def restart_adapter(interface_index: int, alias: str = "") -> tuple[bool, str]:
    try:
        cmd = build_restart_adapter_cmd(interface_index)
    except ValueError as exc:
        return False, str(exc)
    rc, out = _run(cmd, timeout=60)
    if rc != 0:
        return False, f"No se pudo reiniciar el adaptador:\n{out or f'código {rc}'}"
    return True, f"Adaptador «{alias or interface_index}» reiniciado."


def reset_network_stack() -> tuple[bool, str]:
    outputs: list[str] = []
    for cmd in build_reset_stack_cmds():
        rc, out = _run(cmd, timeout=90)
        if rc != 0:
            return False, f"Falló «{' '.join(cmd[1:])}»:\n{out or f'código {rc}'}"
        outputs.append(" ".join(cmd[1:]))
    return True, "Pila de red restablecida. Reinicia Windows para completar el cambio."
