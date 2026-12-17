"""Prueba de velocidad (bajada, subida, ping y jitter) contra los servidores de Cloudflare.

- Latencia: varias peticiones ``GET /__down?bytes=0`` sobre una conexión persistente.
  A cada muestra se le resta el tiempo de proceso que el servidor declara en la cabecera
  ``Server-Timing``; se informa la mediana (ping) y la media de las diferencias absolutas
  entre muestras consecutivas (jitter).
- Bajada: varias conexiones en paralelo descargando bloques cada vez más grandes.
- Subida: varias conexiones en paralelo enviando bloques por ``POST /__up``.

Todas las conexiones se pueden atar a la IPv4 de una interfaz concreta
(``source_address``), de modo que el tráfico sale por esa tarjeta. La velocidad final
descarta el primer tramo de cada fase (arranque lento de TCP).

El historial se guarda de forma atómica en ``%APPDATA%\\WinNetTools\\speedtest_history.json``.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import statistics
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from winnettools import __app_name__, __version__

HOST = "speed.cloudflare.com"
USER_AGENT = f"{__app_name__}/{__version__}"

LATENCY_SAMPLES = 20
DOWNLOAD_CONNECTIONS = 4
UPLOAD_CONNECTIONS = 3
DOWNLOAD_MAX_SECONDS = 10.0
UPLOAD_MAX_SECONDS = 8.0
RAMP_UP_SECONDS = 1.0
# Límites de bytes por fase: la prueba se corta antes si se alcanzan (conexiones muy rápidas).
DOWNLOAD_MAX_BYTES = 200 * 1024 * 1024
UPLOAD_MAX_BYTES = 60 * 1024 * 1024
SOCKET_TIMEOUT = 8.0
READ_CHUNK = 64 * 1024
SAMPLE_INTERVAL = 0.2
HISTORY_LIMIT = 200

# Tamaños de bloque progresivos (bytes por petición)
DOWNLOAD_SIZES = (100_000, 1_000_000, 5_000_000, 10_000_000, 25_000_000)
UPLOAD_SIZES = (100_000, 500_000, 1_000_000, 2_500_000, 5_000_000)

# Ciudades de los centros de datos de Cloudflare más habituales (código IATA del colo)
_COLO_CITIES = {
    "MAD": "Madrid",
    "BCN": "Barcelona",
    "LIS": "Lisboa",
    "OPO": "Oporto",
    "CDG": "París",
    "MRS": "Marsella",
    "FRA": "Fráncfort",
    "AMS": "Ámsterdam",
    "LHR": "Londres",
    "MAN": "Mánchester",
    "DUB": "Dublín",
    "BRU": "Bruselas",
    "ZRH": "Zúrich",
    "MXP": "Milán",
    "FCO": "Roma",
    "VIE": "Viena",
    "MUC": "Múnich",
    "BER": "Berlín",
    "CPH": "Copenhague",
    "ARN": "Estocolmo",
    "WAW": "Varsovia",
    "MIA": "Miami",
    "EWR": "Nueva York",
    "IAD": "Washington",
    "ATL": "Atlanta",
    "DFW": "Dallas",
    "LAX": "Los Ángeles",
    "SJC": "San José",
    "ORD": "Chicago",
    "MEX": "Ciudad de México",
    "QRO": "Querétaro",
    "BOG": "Bogotá",
    "LIM": "Lima",
    "SCL": "Santiago de Chile",
    "EZE": "Buenos Aires",
    "GRU": "São Paulo",
    "GIG": "Río de Janeiro",
    "MVD": "Montevideo",
    "UIO": "Quito",
    "PTY": "Panamá",
    "SJO": "San José (CR)",
    "CCS": "Caracas",
}

PHASE_LATENCY = "latency"
PHASE_DOWNLOAD = "download"
PHASE_UPLOAD = "upload"
PHASE_DONE = "done"

PHASE_LABELS = {
    PHASE_LATENCY: "Midiendo latencia",
    PHASE_DOWNLOAD: "Midiendo bajada",
    PHASE_UPLOAD: "Midiendo subida",
    PHASE_DONE: "Completado",
}


@dataclass
class SpeedtestProgress:
    """Evento de progreso enviado a la interfaz durante la prueba."""

    phase: str
    mbps: Optional[float] = None
    elapsed: float = 0.0
    fraction: float = 0.0  # 0..1 dentro de la fase
    ping_ms: Optional[float] = None
    jitter_ms: Optional[float] = None
    down_mbps: Optional[float] = None
    up_mbps: Optional[float] = None
    server: str = ""


@dataclass
class SpeedtestResult:
    """Resultado de una prueba de velocidad."""

    timestamp: str = ""
    interface_alias: str = ""
    interface_type: str = ""
    source_ip: str = ""
    server: str = ""
    down_mbps: Optional[float] = None
    up_mbps: Optional[float] = None
    ping_ms: Optional[float] = None
    jitter_ms: Optional[float] = None
    bytes_used: int = 0
    cancelled: bool = False
    error: Optional[str] = None
    down_series: list[float] = field(default_factory=list)
    up_series: list[float] = field(default_factory=list)


class SpeedtestCancelled(Exception):
    """La prueba se canceló desde la interfaz."""


# ----------------------------------------------------------------------
# Cálculos puros (probados en tests)
# ----------------------------------------------------------------------
_DUR_RE = re.compile(r"dur=([0-9]+(?:\.[0-9]+)?)")


def parse_server_timing_ms(header: Optional[str]) -> float:
    """Suma los valores ``dur=`` de la cabecera Server-Timing (tiempo de proceso del servidor)."""
    if not header:
        return 0.0
    total = 0.0
    for m in _DUR_RE.finditer(header):
        try:
            total += float(m.group(1))
        except ValueError:
            continue
    return total


def compute_latency_stats(samples: list[float]) -> tuple[Optional[float], Optional[float]]:
    """Devuelve (ping mediano, jitter) en ms. Jitter = media de |s[i] - s[i-1]|."""
    clean = [float(s) for s in samples if s is not None and s >= 0]
    if not clean:
        return None, None
    ping = float(statistics.median(clean))
    if len(clean) < 2:
        return ping, 0.0
    diffs = [abs(clean[i] - clean[i - 1]) for i in range(1, len(clean))]
    return ping, sum(diffs) / len(diffs)


def compute_throughput_mbps(
    samples: list[tuple[float, int]],
    ramp_up_s: float = RAMP_UP_SECONDS,
) -> Optional[float]:
    """
    Calcula Mbps a partir de muestras acumuladas [(segundos, bytes_totales)], ignorando el
    tramo inicial de arranque de TCP. Si la fase fue más corta que el arranque, usa todo.
    """
    pts = sorted((float(t), int(b)) for t, b in samples if t is not None and b is not None)
    if len(pts) < 2:
        return None
    t_end, b_end = pts[-1]
    if t_end <= 0:
        return None
    start = pts[0]
    for t, b in pts:
        if t >= ramp_up_s:
            start = (t, b)
            break
    t0, b0 = start
    if t_end - t0 < 0.5 or b_end <= b0:
        # Fase muy corta: usar el total desde el inicio
        t0, b0 = 0.0, 0
        if t_end <= 0 or b_end <= 0:
            return None
    return (b_end - b0) * 8.0 / (t_end - t0) / 1_000_000.0


def window_mbps(samples: list[tuple[float, int]], window_s: float = 1.0) -> Optional[float]:
    """Velocidad instantánea (ventana deslizante) a partir de muestras acumuladas."""
    if len(samples) < 2:
        return None
    t_end, b_end = samples[-1]
    ref = samples[0]
    for t, b in reversed(samples):
        if t_end - t >= window_s:
            ref = (t, b)
            break
    t0, b0 = ref
    if t_end - t0 <= 0:
        return None
    return max(0.0, (b_end - b0) * 8.0 / (t_end - t0) / 1_000_000.0)


def next_block_size(sizes: tuple[int, ...], last_index: int, last_duration_s: float) -> int:
    """Elige el índice del siguiente bloque: sube de tamaño si el anterior tardó < 1 s."""
    if last_index < 0:
        return 0
    if last_duration_s < 1.0 and last_index + 1 < len(sizes):
        return last_index + 1
    return last_index


def parse_trace(text: str) -> dict[str, str]:
    """Parsea la respuesta clave=valor de /cdn-cgi/trace."""
    out: dict[str, str] = {}
    for line in (text or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def describe_colo(colo: str) -> str:
    """Convierte un código de colo de Cloudflare en texto legible (``Madrid (MAD)``)."""
    code = (colo or "").strip().upper()
    if not code:
        return "Cloudflare"
    city = _COLO_CITIES.get(code)
    return f"Cloudflare · {city} ({code})" if city else f"Cloudflare · {code}"


# ----------------------------------------------------------------------
# Motor de la prueba
# ----------------------------------------------------------------------
class _Runner:
    def __init__(
        self,
        source_ip: Optional[str],
        stop_event: threading.Event,
        progress_cb: Optional[Callable[[SpeedtestProgress], None]],
    ) -> None:
        self.source_ip = source_ip
        self.stop_event = stop_event
        self.progress_cb = progress_cb
        self._lock = threading.Lock()
        self._conns: set[http.client.HTTPSConnection] = set()
        self._ctx = ssl.create_default_context()
        self.bytes_used = 0
        self.server = ""

    # -- conexiones -----------------------------------------------------
    def _new_conn(self) -> http.client.HTTPSConnection:
        src = (self.source_ip, 0) if self.source_ip else None
        conn = http.client.HTTPSConnection(
            HOST,
            443,
            timeout=SOCKET_TIMEOUT,
            context=self._ctx,
            source_address=src,
        )
        with self._lock:
            self._conns.add(conn)
        return conn

    def _drop_conn(self, conn: Optional[http.client.HTTPSConnection]) -> None:
        if conn is None:
            return
        with self._lock:
            self._conns.discard(conn)
        try:
            conn.close()
        except Exception:
            pass

    def close_all(self) -> None:
        """Cierra todas las conexiones abiertas (desbloquea lecturas al cancelar)."""
        with self._lock:
            conns = list(self._conns)
            self._conns.clear()
        for conn in conns:
            try:
                sock = conn.sock
                if sock is not None:
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                conn.close()
            except Exception:
                pass

    def _check_stop(self) -> None:
        if self.stop_event.is_set():
            raise SpeedtestCancelled()

    def _emit(self, ev: SpeedtestProgress) -> None:
        if self.progress_cb is not None:
            try:
                self.progress_cb(ev)
            except Exception:
                pass

    def _add_bytes(self, n: int) -> None:
        with self._lock:
            self.bytes_used += n

    # -- servidor -------------------------------------------------------
    def fetch_server(self) -> str:
        conn = self._new_conn()
        try:
            conn.request("GET", "/cdn-cgi/trace", headers={"User-Agent": USER_AGENT})
            resp = conn.getresponse()
            body = resp.read(4096).decode("ascii", errors="replace")
            info = parse_trace(body)
            self.server = describe_colo(info.get("colo", ""))
        except Exception:
            self.server = "Cloudflare"
        finally:
            self._drop_conn(conn)
        return self.server

    # -- latencia -------------------------------------------------------
    def measure_latency(self) -> tuple[Optional[float], Optional[float]]:
        samples: list[float] = []
        conn = self._new_conn()
        errors = 0
        try:
            # Primera petición: establece TCP + TLS (no cuenta como muestra)
            conn.request("GET", "/__down?bytes=0", headers={"User-Agent": USER_AGENT})
            conn.getresponse().read()
            for i in range(LATENCY_SAMPLES):
                self._check_stop()
                t0 = time.perf_counter()
                try:
                    conn.request("GET", "/__down?bytes=0", headers={"User-Agent": USER_AGENT})
                    resp = conn.getresponse()
                    resp.read()
                except (OSError, http.client.HTTPException):
                    self._check_stop()
                    errors += 1
                    if errors > 3:
                        break
                    self._drop_conn(conn)
                    conn = self._new_conn()
                    continue
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                server_ms = parse_server_timing_ms(resp.getheader("Server-Timing"))
                sample = elapsed_ms - server_ms if server_ms < elapsed_ms else elapsed_ms
                samples.append(max(0.1, sample))
                ping, jitter = compute_latency_stats(samples)
                self._emit(
                    SpeedtestProgress(
                        phase=PHASE_LATENCY,
                        fraction=(i + 1) / LATENCY_SAMPLES,
                        ping_ms=ping,
                        jitter_ms=jitter,
                        server=self.server,
                    )
                )
        finally:
            self._drop_conn(conn)
        return compute_latency_stats(samples)

    # -- transferencia --------------------------------------------------
    def _transfer_phase(
        self,
        phase: str,
        n_conns: int,
        max_seconds: float,
        max_bytes: int,
        worker: Callable[["_PhaseState"], None],
        base: SpeedtestProgress,
    ) -> tuple[Optional[float], list[float]]:
        state = _PhaseState(max_seconds=max_seconds, max_bytes=max_bytes, stop_event=self.stop_event)
        threads = [
            threading.Thread(target=self._worker_wrapper, args=(worker, state), daemon=True)
            for _ in range(n_conns)
        ]
        state.t_start = time.perf_counter()
        for th in threads:
            th.start()

        samples: list[tuple[float, int]] = [(0.0, 0)]
        series: list[float] = []
        while True:
            if self.stop_event.wait(SAMPLE_INTERVAL):
                break
            elapsed = time.perf_counter() - state.t_start
            total = state.total_bytes
            samples.append((elapsed, total))
            inst = window_mbps(samples, 1.0)
            if inst is not None:
                series.append(round(inst, 2))
            self._emit(
                SpeedtestProgress(
                    phase=phase,
                    mbps=inst,
                    elapsed=elapsed,
                    fraction=min(1.0, max(elapsed / max_seconds, total / max_bytes)),
                    ping_ms=base.ping_ms,
                    jitter_ms=base.jitter_ms,
                    down_mbps=base.down_mbps,
                    up_mbps=base.up_mbps,
                    server=self.server,
                )
            )
            alive = any(th.is_alive() for th in threads)
            if elapsed >= max_seconds or total >= max_bytes or not alive:
                state.done.set()
                break

        state.done.set()
        if self.stop_event.is_set():
            self.close_all()
        for th in threads:
            th.join(timeout=2.0)
        self._add_bytes(state.total_bytes)
        self._check_stop()
        if state.total_bytes == 0 and state.errors:
            raise OSError(state.errors[0])
        return compute_throughput_mbps(samples), series

    def _worker_wrapper(self, worker: Callable[["_PhaseState"], None], state: "_PhaseState") -> None:
        try:
            worker(state)
        except Exception as exc:  # errores de red de un hilo: se anotan y se sigue
            with state.lock:
                state.errors.append(str(exc) or exc.__class__.__name__)

    def _download_worker(self, state: "_PhaseState") -> None:
        conn = self._new_conn()
        idx = -1
        last_dur = 0.0
        try:
            while not state.should_stop():
                idx = next_block_size(DOWNLOAD_SIZES, idx, last_dur)
                size = DOWNLOAD_SIZES[idx]
                t0 = time.perf_counter()
                try:
                    conn.request(
                        "GET",
                        f"/__down?bytes={size}",
                        headers={"User-Agent": USER_AGENT},
                    )
                    resp = conn.getresponse()
                    if resp.status != 200:
                        resp.read()
                        raise OSError(f"El servidor respondió {resp.status} {resp.reason}")
                    while True:
                        if state.should_stop():
                            return
                        chunk = resp.read(READ_CHUNK)
                        if not chunk:
                            break
                        state.add(len(chunk))
                except (OSError, http.client.HTTPException):
                    if state.should_stop():
                        return
                    self._drop_conn(conn)
                    conn = self._new_conn()
                    with state.lock:
                        state.retries += 1
                        if state.retries > 6:
                            raise
                    continue
                last_dur = time.perf_counter() - t0
        finally:
            self._drop_conn(conn)

    def _upload_worker(self, state: "_PhaseState") -> None:
        conn = self._new_conn()
        idx = -1
        last_dur = 0.0
        payload = b"0" * READ_CHUNK
        try:
            while not state.should_stop():
                idx = next_block_size(UPLOAD_SIZES, idx, last_dur)
                size = UPLOAD_SIZES[idx]
                t0 = time.perf_counter()
                try:
                    conn.putrequest("POST", "/__up")
                    conn.putheader("User-Agent", USER_AGENT)
                    conn.putheader("Content-Type", "application/octet-stream")
                    conn.putheader("Content-Length", str(size))
                    conn.endheaders()
                    sent = 0
                    while sent < size:
                        if state.should_stop():
                            # Petición a medias: la conexión ya no es reutilizable
                            return
                        n = min(READ_CHUNK, size - sent)
                        conn.send(payload[:n])
                        sent += n
                        state.add(n)
                    resp = conn.getresponse()
                    resp.read()
                except (OSError, http.client.HTTPException):
                    if state.should_stop():
                        return
                    self._drop_conn(conn)
                    conn = self._new_conn()
                    with state.lock:
                        state.retries += 1
                        if state.retries > 6:
                            raise
                    continue
                last_dur = time.perf_counter() - t0
        finally:
            self._drop_conn(conn)


class _PhaseState:
    def __init__(self, *, max_seconds: float, max_bytes: int, stop_event: threading.Event) -> None:
        self.lock = threading.Lock()
        self.total_bytes = 0
        self.max_seconds = max_seconds
        self.max_bytes = max_bytes
        self.stop_event = stop_event
        self.done = threading.Event()
        self.t_start = time.perf_counter()
        self.errors: list[str] = []
        self.retries = 0

    def add(self, n: int) -> None:
        with self.lock:
            self.total_bytes += n

    def should_stop(self) -> bool:
        if self.done.is_set() or self.stop_event.is_set():
            return True
        if time.perf_counter() - self.t_start >= self.max_seconds:
            return True
        return self.total_bytes >= self.max_bytes


def _friendly_error(exc: BaseException) -> str:
    if isinstance(exc, ssl.SSLError):
        return f"Error TLS al conectar con {HOST}: {exc}"
    if isinstance(exc, socket.gaierror):
        return f"No se pudo resolver {HOST}. Comprueba la conexión a Internet y el DNS."
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return f"Tiempo de espera agotado al conectar con {HOST}."
    if isinstance(exc, OSError) and getattr(exc, "winerror", None) == 10049:
        return "La IP de origen ya no pertenece a este equipo (¿cambió la interfaz?)."
    if isinstance(exc, ConnectionRefusedError):
        return f"{HOST} rechazó la conexión."
    msg = str(exc) or exc.__class__.__name__
    return f"Error de red durante la prueba: {msg}"


def run_speedtest(
    source_ip: Optional[str] = None,
    *,
    interface_alias: str = "",
    interface_type: str = "",
    progress_cb: Optional[Callable[[SpeedtestProgress], None]] = None,
    stop_event: Optional[threading.Event] = None,
) -> SpeedtestResult:
    """Ejecuta la prueba completa. ``source_ip=None`` usa la ruta por defecto del sistema."""
    ev = stop_event or threading.Event()
    result = SpeedtestResult(
        timestamp=time.strftime("%Y-%m-%dT%H:%M:%S"),
        interface_alias=interface_alias or "Automática",
        interface_type=interface_type,
        source_ip=source_ip or "",
    )
    if source_ip:
        try:
            ipaddress.IPv4Address(source_ip)
        except ValueError:
            result.error = f"IP de origen no válida: {source_ip}"
            return result

    runner = _Runner(source_ip, ev, progress_cb)
    try:
        runner._emit(SpeedtestProgress(phase=PHASE_LATENCY, fraction=0.0))
        result.server = runner.fetch_server()
        runner._check_stop()
        result.ping_ms, result.jitter_ms = runner.measure_latency()
        if result.ping_ms is None:
            raise OSError(f"No se obtuvo respuesta de {HOST}.")
        base = SpeedtestProgress(phase=PHASE_DOWNLOAD, ping_ms=result.ping_ms, jitter_ms=result.jitter_ms)
        down, down_series = runner._transfer_phase(
            PHASE_DOWNLOAD,
            DOWNLOAD_CONNECTIONS,
            DOWNLOAD_MAX_SECONDS,
            DOWNLOAD_MAX_BYTES,
            runner._download_worker,
            base,
        )
        result.down_mbps = down
        result.down_series = down_series
        base = SpeedtestProgress(
            phase=PHASE_UPLOAD, ping_ms=result.ping_ms, jitter_ms=result.jitter_ms, down_mbps=down
        )
        up, up_series = runner._transfer_phase(
            PHASE_UPLOAD,
            UPLOAD_CONNECTIONS,
            UPLOAD_MAX_SECONDS,
            UPLOAD_MAX_BYTES,
            runner._upload_worker,
            base,
        )
        result.up_mbps = up
        result.up_series = up_series
        runner._emit(
            SpeedtestProgress(
                phase=PHASE_DONE,
                fraction=1.0,
                ping_ms=result.ping_ms,
                jitter_ms=result.jitter_ms,
                down_mbps=down,
                up_mbps=up,
                server=runner.server,
            )
        )
    except SpeedtestCancelled:
        result.cancelled = True
    except Exception as exc:
        if ev.is_set():
            result.cancelled = True
        else:
            result.error = _friendly_error(exc)
    finally:
        runner.close_all()
        result.bytes_used = runner.bytes_used
        result.server = result.server or runner.server
    return result


# ----------------------------------------------------------------------
# Historial (%APPDATA%\WinNetTools\speedtest_history.json)
# ----------------------------------------------------------------------
_HISTORY_KEYS = (
    "timestamp",
    "interface_alias",
    "interface_type",
    "server",
    "down_mbps",
    "up_mbps",
    "ping_ms",
    "jitter_ms",
)


def get_history_path() -> Path:
    appdata = os.environ.get("APPDATA")
    base = Path(appdata) if appdata else (Path.home() / "AppData" / "Roaming")
    return base / "WinNetTools" / "speedtest_history.json"


def _round_or_none(val: Any, nd: int = 2) -> Optional[float]:
    try:
        return None if val is None else round(float(val), nd)
    except (TypeError, ValueError):
        return None


def _normalize_entry(raw: Any) -> Optional[dict[str, Any]]:
    if not isinstance(raw, dict):
        return None
    ts = str(raw.get("timestamp") or "").strip()
    if not ts:
        return None
    return {
        "timestamp": ts,
        "interface_alias": str(raw.get("interface_alias") or ""),
        "interface_type": str(raw.get("interface_type") or ""),
        "server": str(raw.get("server") or ""),
        "down_mbps": _round_or_none(raw.get("down_mbps")),
        "up_mbps": _round_or_none(raw.get("up_mbps")),
        "ping_ms": _round_or_none(raw.get("ping_ms"), 1),
        "jitter_ms": _round_or_none(raw.get("jitter_ms"), 1),
    }


def load_history() -> list[dict[str, Any]]:
    """Carga el historial (más reciente al final). Devuelve [] si no existe o está dañado."""
    path = get_history_path()
    if not path.is_file():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []
    items = raw.get("results") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        return []
    out = [e for e in (_normalize_entry(x) for x in items) if e is not None]
    return out[-HISTORY_LIMIT:]


def _write_history(entries: list[dict[str, Any]]) -> None:
    path = get_history_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({"results": entries[-HISTORY_LIMIT:]}, indent=2, ensure_ascii=False)
    tmp_path: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=".speedtest_",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = tmp_file.name
            tmp_file.write(payload)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def result_to_history_entry(result: SpeedtestResult) -> dict[str, Any]:
    data = asdict(result)
    entry = _normalize_entry({k: data.get(k) for k in _HISTORY_KEYS})
    assert entry is not None
    return entry


def append_history(result: SpeedtestResult) -> list[dict[str, Any]]:
    """Añade un resultado completado al historial y devuelve el historial actualizado."""
    entries = load_history()
    if result.error or result.cancelled or result.down_mbps is None:
        return entries
    entries.append(result_to_history_entry(result))
    entries = entries[-HISTORY_LIMIT:]
    _write_history(entries)
    return entries


def clear_history() -> None:
    """Borra el historial de pruebas."""
    path = get_history_path()
    try:
        if path.is_file():
            path.unlink()
    except OSError:
        _write_history([])
