"""Herramientas de diagnóstico de red: ping desde interfaz específica y tracert."""

from __future__ import annotations

import ipaddress
import re
import subprocess
import threading
import unicodedata
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

from networkgui.wifi import decode_console_bytes

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

# Soporta respuestas en inglés, español, francés, alemán, incluido "tiempo<1m" de Windows ES
_REPLY_TIME_RE = re.compile(
    r"(?:time|tiempo|zeit|temps)\s*([=<])\s*(\d+(?:[.,]\d+)?)\s*m(?:s)?\b",
    re.IGNORECASE,
)
_TTL_RE = re.compile(r"\bTTL\s*=\s*(\d+)", re.IGNORECASE)

_LOSS_PHRASES = (
    "request timed out",
    "tiempo de espera agotado",
    "destination host unreachable",
    "host de destino inaccesible",
    "destination net unreachable",
    "red de destino inaccesible",
    "general failure",
    "error general",
    "transmit failed",
    "error en la transmision",
    "delai d'attente de la demande depasse",
    "zeituberschreitung der anforderung",
    "zielhost nicht erreichbar",
)


@dataclass
class PingStats:
    """Estadísticas acumuladas en vivo durante un ping."""

    sent: int = 0
    received: int = 0
    lost: int = 0
    loss_pct: float = 0.0
    min_ms: Optional[float] = None
    avg_ms: Optional[float] = None
    max_ms: Optional[float] = None
    rtts: list[Optional[float]] = field(default_factory=list)
    stopped: bool = False
    error: Optional[str] = None

    def record_reply(self, rtt_ms: float) -> None:
        self.sent += 1
        self.received += 1
        self.rtts.append(rtt_ms)
        self._recompute()

    def record_loss(self) -> None:
        self.sent += 1
        self.lost += 1
        self.rtts.append(None)
        self._recompute()

    def _recompute(self) -> None:
        self.lost = max(0, self.sent - self.received)
        self.loss_pct = (self.lost / self.sent * 100.0) if self.sent > 0 else 0.0
        valid = [r for r in self.rtts if r is not None]
        if valid:
            self.min_ms = min(valid)
            self.max_ms = max(valid)
            self.avg_ms = sum(valid) / len(valid)
        else:
            self.min_ms = None
            self.max_ms = None
            self.avg_ms = None

    def snapshot(self) -> "PingStats":
        return PingStats(
            sent=self.sent,
            received=self.received,
            lost=self.lost,
            loss_pct=self.loss_pct,
            min_ms=self.min_ms,
            avg_ms=self.avg_ms,
            max_ms=self.max_ms,
            rtts=list(self.rtts[-50:]),
            stopped=self.stopped,
            error=self.error,
        )


def _normalize_ascii(text: str) -> str:
    decomposed = unicodedata.normalize("NFD", text)
    return "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn").lower()


def validate_target(target: str) -> tuple[bool, str, str]:
    """
    Valida el destino de ping/tracert: IPv4 válida o nombre de host estricto
    ([A-Za-z0-9.-]{1,253}, sin '-' inicial).
    """
    raw = (target or "").strip()
    if not raw:
        return False, "Indique una dirección IP o nombre de host de destino.", ""
    if raw.startswith("-"):
        return False, "El destino no puede comenzar con '-'.", ""

    # 1. ¿Es IPv4 válida?
    try:
        addr = ipaddress.IPv4Address(raw)
        if addr.is_unspecified or str(addr) == "255.255.255.255":
            return False, f"Destino IPv4 no válido: {addr}.", ""
        return True, "Destino válido.", str(addr)
    except ValueError:
        pass

    # 2. ¿Es un nombre de host válido?
    if not _HOSTNAME_RE.match(raw):
        return (
            False,
            "Destino no válido. Use una IPv4 (ej. 8.8.8.8) o nombre de host (letras, números, puntos y guiones).",
            "",
        )
    if ".." in raw or raw.startswith(".") or raw.endswith("."):
        return False, "Nombre de host no válido (puntos mal ubicados).", ""

    labels = raw.split(".")
    if any(not _LABEL_RE.match(lbl) for lbl in labels):
        return False, "Nombre de host no válido.", ""
    # Evitar cadenas puramente numéricas con puntos que parecían IP inválida (ej. 999.1.2.3)
    if all(lbl.isdigit() for lbl in labels):
        return False, f"Dirección IPv4 no válida: '{raw}'.", ""

    return True, "Destino válido.", raw


def validate_source_ip(
    source_ip: str,
    allowed_ips: Optional[Iterable[str]] = None,
) -> tuple[bool, str, str]:
    """Valida que la IP de origen sea IPv4 válida y pertenezca a la interfaz seleccionada."""
    raw = (source_ip or "").strip()
    if not raw:
        return False, "Debe seleccionar una interfaz con dirección IPv4.", ""
    try:
        norm = str(ipaddress.IPv4Address(raw))
    except ValueError:
        return False, f"IP de origen no válida: '{raw}'.", ""

    if allowed_ips is not None:
        allowed_set = {str(ip).strip() for ip in allowed_ips if str(ip).strip()}
        if norm not in allowed_set:
            return (
                False,
                f"La IP de origen ({norm}) no pertenece a la interfaz seleccionada.",
                "",
            )
    return True, "IP de origen válida.", norm


def parse_ping_line(line: str) -> tuple[Optional[str], Optional[float]]:
    """
    Analiza una línea de salida de ping de forma independiente del idioma.
    Devuelve:
      - ("reply", rtt_ms) si es una respuesta con tiempo y TTL
      - ("loss", None) si indica timeout o destino inaccesible
      - (None, None) para cabeceras, líneas vacías o resumen final
    """
    stripped = (line or "").strip()
    if not stripped:
        return None, None

    m_time = _REPLY_TIME_RE.search(stripped)
    m_ttl = _TTL_RE.search(stripped)
    if m_time and m_ttl:
        op = m_time.group(1)
        val_str = m_time.group(2).replace(",", ".")
        try:
            val = float(val_str)
        except ValueError:
            val = 0.0
        if op == "<" and val <= 1.0:
            # Windows reporta "<1ms" / "<1m" para latencias sub-milisegundo
            val = 0.5
        return "reply", val

    norm = _normalize_ascii(stripped)
    if any(phrase in norm for phrase in _LOSS_PHRASES):
        return "loss", None

    return None, None


def _spawn_stop_watcher(
    proc: subprocess.Popen[bytes],
    stop_event: threading.Event,
    done_event: threading.Event,
) -> threading.Thread:
    """Termina inmediatamente el subproceso cuando se activa stop_event."""

    def _watch() -> None:
        while not done_event.is_set():
            if stop_event.wait(timeout=0.1):
                if proc.poll() is None:
                    try:
                        proc.terminate()
                    except Exception:
                        pass
                    try:
                        proc.wait(timeout=1.5)
                    except Exception:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                break

    t = threading.Thread(target=_watch, daemon=True)
    t.start()
    return t


def ping_stream(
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
    """
    Ejecuta `ping` desde una IP de origen específica transmitiendo la salida línea a línea.
    - Normal: `ping -n <count> -l <size> -w <timeout_ms> -S <source_ip> <target>`
    - Continuo: `ping -t -l <size> -w <timeout_ms> -S <source_ip> <target>`
    """
    stats = PingStats()

    ok_t, msg_t, clean_target = validate_target(target)
    if not ok_t:
        stats.error = msg_t
        return stats

    ok_s, msg_s, clean_src = validate_source_ip(source_ip, allowed_source_ips)
    if not ok_s:
        stats.error = msg_s
        return stats

    if not continuous:
        if not (1 <= int(count) <= 1000):
            stats.error = "El número de paquetes debe estar entre 1 y 1000."
            return stats
    if not (0 <= int(size) <= 65500):
        stats.error = "El tamaño de paquete debe estar entre 0 y 65500 bytes."
        return stats
    if not (100 <= int(timeout_ms) <= 30000):
        stats.error = "El tiempo de espera debe estar entre 100 y 30000 ms."
        return stats

    cmd = ["ping"]
    if continuous:
        cmd.append("-t")
    else:
        cmd.extend(["-n", str(int(count))])
    cmd.extend(
        [
            "-l",
            str(int(size)),
            "-w",
            str(int(timeout_ms)),
            "-S",
            clean_src,
            clean_target,
        ]
    )

    ev = stop_event or threading.Event()
    done_ev = threading.Event()

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            shell=False,
            creationflags=CREATE_NO_WINDOW,
        )
    except FileNotFoundError:
        stats.error = "No se encontró el comando 'ping' en el sistema."
        return stats
    except Exception as exc:
        stats.error = f"Error al iniciar ping: {exc}"
        return stats

    watcher = _spawn_stop_watcher(proc, ev, done_ev)
    try:
        assert proc.stdout is not None
        for raw_line in iter(proc.stdout.readline, b""):
            line = decode_console_bytes(raw_line).rstrip("\r\n")
            if callback_line is not None:
                callback_line(line)

            kind, rtt = parse_ping_line(line)
            if kind == "reply" and rtt is not None:
                stats.record_reply(rtt)
                if callback_stats is not None:
                    callback_stats(stats.snapshot())
            elif kind == "loss":
                stats.record_loss()
                if callback_stats is not None:
                    callback_stats(stats.snapshot())

            if ev.is_set():
                stats.stopped = True
                break
    finally:
        done_ev.set()
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=1.5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        try:
            if proc.stdout is not None:
                proc.stdout.close()
        except Exception:
            pass
        watcher.join(timeout=0.5)

    if ev.is_set():
        stats.stopped = True

    if callback_stats is not None:
        callback_stats(stats.snapshot())
    return stats


def tracert_stream(
    target: str,
    timeout_ms: int = 1000,
    max_hops: int = 30,
    callback_line: Optional[Callable[[str], None]] = None,
    stop_event: Optional[threading.Event] = None,
) -> tuple[bool, str]:
    """
    Ejecuta `tracert -d -h <max_hops> -w <timeout_ms> <target>` (usa la ruta del sistema).
    """
    ok_t, msg_t, clean_target = validate_target(target)
    if not ok_t:
        return False, msg_t
    if not (100 <= int(timeout_ms) <= 30000):
        return False, "El tiempo de espera debe estar entre 100 y 30000 ms."

    cmd = [
        "tracert",
        "-d",
        "-h",
        str(int(max_hops)),
        "-w",
        str(int(timeout_ms)),
        clean_target,
    ]
    ev = stop_event or threading.Event()
    done_ev = threading.Event()

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            shell=False,
            creationflags=CREATE_NO_WINDOW,
        )
    except FileNotFoundError:
        return False, "No se encontró el comando 'tracert' en el sistema."
    except Exception as exc:
        return False, f"Error al iniciar tracert: {exc}"

    watcher = _spawn_stop_watcher(proc, ev, done_ev)
    try:
        assert proc.stdout is not None
        for raw_line in iter(proc.stdout.readline, b""):
            line = decode_console_bytes(raw_line).rstrip("\r\n")
            if callback_line is not None:
                callback_line(line)
            if ev.is_set():
                break
        rc = proc.wait(timeout=2)
    except Exception:
        rc = -1
    finally:
        done_ev.set()
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=1.5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        try:
            if proc.stdout is not None:
                proc.stdout.close()
        except Exception:
            pass
        watcher.join(timeout=0.5)

    if ev.is_set():
        return True, "Tracert detenido por el usuario."
    if rc == 0:
        return True, "Tracert completado."
    return False, f"Tracert finalizó con código {rc}."
