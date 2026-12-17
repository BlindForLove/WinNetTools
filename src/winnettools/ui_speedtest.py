"""Página «Velocidad»: prueba de velocidad por interfaz con gráfica en vivo e historial."""

from __future__ import annotations

import asyncio
import math
import threading
from datetime import datetime
from typing import Any, Optional

import flet as ft
import flet.canvas as cv

from winnettools.speedtest import (
    PHASE_DONE,
    PHASE_DOWNLOAD,
    PHASE_LABELS,
    PHASE_LATENCY,
    PHASE_UPLOAD,
    SpeedtestProgress,
    SpeedtestResult,
)
from winnettools.ui_common import MONO_FONT, _badge_pill, _outlined_card, _stat_tile

DOWN_COLOR = "#1A73E8"
UP_COLOR = "#9C27B0"
GRID_COLOR = "#3D808080"  # #AARRGGBB
TRACK_COLOR = "#33808080"
AUTO_KEY = "__auto__"


def _fmt_mbps(val: Optional[float]) -> str:
    if val is None:
        return "—"
    if val >= 100:
        return f"{val:.0f}"
    if val >= 10:
        return f"{val:.1f}"
    return f"{val:.2f}"


def _fmt_ms(val: Optional[float]) -> str:
    if val is None:
        return "—"
    return f"{val:.1f} ms" if val < 100 else f"{val:.0f} ms"


def _gauge_max(val: float) -> float:
    for top in (50, 100, 250, 500, 1000, 2500, 5000, 10000):
        if val <= top * 0.95:
            return float(top)
    return 10000.0


def _nice_ceiling(val: float) -> float:
    if val <= 0:
        return 10.0
    exp = 10 ** math.floor(math.log10(val))
    for mult in (1, 2, 2.5, 5, 10):
        if val <= mult * exp:
            return mult * exp
    return 10 * exp


class SpeedtestViewMixin:
    """Mezcla para WinNetToolsApp: estado, vista y tareas de la prueba de velocidad."""

    def _init_speed_state(self) -> None:
        self._speed_running: bool = False
        self._speed_stop_event: threading.Event = threading.Event()
        self._speed_selected_key: str = AUTO_KEY
        self._speed_history: list[dict[str, Any]] = []
        self._speed_history_loaded: bool = False
        self._speed_last: Optional[SpeedtestResult] = None
        self._speed_down_points: list[float] = []
        self._speed_up_points: list[float] = []
        self._speed_chart_w: float = 560.0
        self._speed_gauge_top: float = 100.0

    # ------------------------------------------------------------------
    def _build_speed_view(self) -> ft.Control:
        border = ft.OutlineInputBorder(border_radius=12)
        self._speed_iface_dd = ft.Dropdown(
            label="Interfaz",
            border=border,
            dense=True,
            width=360,
            options=[],
            on_select=self._on_speed_iface_change,
        )
        self._speed_start_btn = ft.FilledButton(
            "Iniciar prueba",
            icon=ft.Icons.PLAY_ARROW,
            on_click=self._on_speed_toggle,
        )
        config_card = _outlined_card(
            ft.Row(
                controls=[
                    self._speed_iface_dd,
                    self._speed_start_btn,
                    ft.Container(expand=True),
                    ft.Icon(ft.Icons.DATA_USAGE, size=18, color=ft.Colors.ON_SURFACE_VARIANT),
                    ft.Text(
                        "Consume datos (~100–300 MB según tu velocidad).\nServidor: Cloudflare (speed.cloudflare.com).",
                        size=12,
                        color=ft.Colors.ON_SURFACE_VARIANT,
                    ),
                ],
                spacing=14,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            ),
            padding=16,
        )

        # Indicador tipo velocímetro
        self._speed_gauge_canvas = cv.Canvas(width=260, height=150, shapes=[])
        self._speed_big_value = ft.Text(
            "—", size=40, weight=ft.FontWeight.W_700, font_family=MONO_FONT, text_align=ft.TextAlign.CENTER
        )
        self._speed_big_unit = ft.Text("Mbps", size=13, color=ft.Colors.ON_SURFACE_VARIANT)
        self._speed_phase_text = ft.Text(
            "Listo para medir", size=13, weight=ft.FontWeight.W_600, color=ft.Colors.PRIMARY
        )
        self._speed_phase_bar = ft.ProgressBar(value=0, width=220, bar_height=4, border_radius=4)
        gauge_card = _outlined_card(
            ft.Column(
                controls=[
                    ft.Stack(
                        controls=[
                            self._speed_gauge_canvas,
                            ft.Container(
                                width=260,
                                height=150,
                                alignment=ft.Alignment(0, 0.75),
                                content=ft.Column(
                                    [self._speed_big_value, self._speed_big_unit],
                                    spacing=0,
                                    tight=True,
                                    horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                                ),
                            ),
                        ],
                        width=260,
                        height=150,
                    ),
                    self._speed_phase_text,
                    self._speed_phase_bar,
                ],
                spacing=8,
                horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            ),
            padding=16,
            width=300,
            height=262,
        )

        # Gráfica en vivo
        self._speed_chart_canvas = cv.Canvas(
            height=190,
            expand=True,
            shapes=[],
            on_resize=self._on_speed_chart_resize,
            resize_interval=100,
        )
        legend = ft.Row(
            controls=[
                ft.Container(width=12, height=4, bgcolor=DOWN_COLOR, border_radius=2),
                ft.Text("Bajada", size=12, color=ft.Colors.ON_SURFACE_VARIANT),
                ft.Container(width=8),
                ft.Container(width=12, height=4, bgcolor=UP_COLOR, border_radius=2),
                ft.Text("Subida", size=12, color=ft.Colors.ON_SURFACE_VARIANT),
            ],
            spacing=6,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
        )
        chart_card = _outlined_card(
            ft.Column(
                controls=[
                    ft.Row(
                        [
                            ft.Text(
                                "Velocidad durante la prueba",
                                size=12,
                                weight=ft.FontWeight.W_600,
                                color=ft.Colors.ON_SURFACE_VARIANT,
                                expand=True,
                            ),
                            legend,
                        ]
                    ),
                    ft.Container(content=self._speed_chart_canvas, height=190),
                ],
                spacing=8,
            ),
            padding=16,
            expand=True,
            height=262,
        )

        # Resultados finales
        self._speed_val_down = ft.Text("—", size=18, weight=ft.FontWeight.W_700, font_family=MONO_FONT)
        self._speed_val_up = ft.Text("—", size=18, weight=ft.FontWeight.W_700, font_family=MONO_FONT)
        self._speed_val_ping = ft.Text("—", size=18, weight=ft.FontWeight.W_700, font_family=MONO_FONT)
        self._speed_val_jitter = ft.Text("—", size=18, weight=ft.FontWeight.W_700, font_family=MONO_FONT)
        self._speed_val_iface = ft.Text(
            "—", size=14, weight=ft.FontWeight.W_600, max_lines=1, overflow=ft.TextOverflow.ELLIPSIS
        )
        self._speed_val_server = ft.Text(
            "—", size=14, weight=ft.FontWeight.W_600, max_lines=1, overflow=ft.TextOverflow.ELLIPSIS
        )
        results_row = ft.Row(
            controls=[
                _stat_tile("Bajada (Mbps)", self._speed_val_down, ft.Icons.DOWNLOAD),
                _stat_tile("Subida (Mbps)", self._speed_val_up, ft.Icons.UPLOAD),
                _stat_tile("Ping", self._speed_val_ping, ft.Icons.TIMER_OUTLINED),
                _stat_tile("Jitter", self._speed_val_jitter, ft.Icons.SHOW_CHART),
                _stat_tile("Interfaz", self._speed_val_iface, ft.Icons.LAN, expand=2),
                _stat_tile("Servidor", self._speed_val_server, ft.Icons.DNS, expand=2),
            ],
            spacing=10,
        )

        # Historial
        self._speed_hist_badge = _badge_pill("0", ft.Colors.SECONDARY_CONTAINER, ft.Colors.ON_SECONDARY_CONTAINER)
        self._speed_clear_btn = ft.TextButton(
            "Borrar historial",
            icon=ft.Icons.DELETE_SWEEP_OUTLINED,
            on_click=self._on_speed_clear_history,
        )
        self._speed_hist_bars = ft.Row(
            spacing=6,
            vertical_alignment=ft.CrossAxisAlignment.END,
            height=96,
            scroll=ft.ScrollMode.AUTO,
        )
        self._speed_hist_table_host = ft.Container()
        history_card = _outlined_card(
            ft.Column(
                controls=[
                    ft.Row(
                        [
                            ft.Text("Historial de pruebas", size=15, weight=ft.FontWeight.W_600),
                            self._speed_hist_badge,
                            ft.Container(expand=True),
                            self._speed_clear_btn,
                        ],
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    self._speed_hist_bars,
                    self._speed_hist_table_host,
                ],
                spacing=10,
            ),
            padding=16,
        )

        self._render_speed_gauge(None)
        self._render_speed_chart()
        return ft.Column(
            controls=[
                config_card,
                ft.Row([gauge_card, chart_card], spacing=12, vertical_alignment=ft.CrossAxisAlignment.START, height=262),
                results_row,
                history_card,
            ],
            spacing=12,
            scroll=ft.ScrollMode.AUTO,
            expand=True,
        )

    # ------------------------------------------------------------------
    def _speed_eligible_interfaces(self) -> list[Any]:
        return [i for i in self._all_interfaces if i.status == "Up" and bool(i.ipv4)]

    def _sync_speed_interfaces(self) -> None:
        eligible = self._speed_eligible_interfaces()
        options = [ft.DropdownOption(key=AUTO_KEY, text="Automática (ruta del sistema)")]
        options += [ft.DropdownOption(key=i.alias, text=f"{i.alias} — {i.ipv4}") for i in eligible]
        self._speed_iface_dd.options = options
        keys = [o.key for o in options]
        if self._speed_selected_key not in keys:
            self._speed_selected_key = AUTO_KEY
        self._speed_iface_dd.value = self._speed_selected_key
        self._update_speed_controls()

    def _on_speed_iface_change(self, e: ft.ControlEvent) -> None:
        self._speed_selected_key = str(e.control.value or AUTO_KEY)

    def _update_speed_controls(self) -> None:
        running = self._speed_running
        self._speed_iface_dd.disabled = running
        self._speed_clear_btn.disabled = running or not self._speed_history
        if running:
            self._speed_start_btn.content = "Cancelar"
            self._speed_start_btn.icon = ft.Icons.STOP
            self._speed_start_btn.style = ft.ButtonStyle(bgcolor=ft.Colors.ERROR, color=ft.Colors.ON_ERROR)
        else:
            self._speed_start_btn.content = "Iniciar prueba"
            self._speed_start_btn.icon = ft.Icons.PLAY_ARROW
            self._speed_start_btn.style = None

    # ------------------------------------------------------------------
    # Dibujo
    # ------------------------------------------------------------------
    def _render_speed_gauge(self, value: Optional[float], color: str = DOWN_COLOR) -> None:
        w, h = 260.0, 150.0
        stroke = 16.0
        r = 108.0
        cx, cy = w / 2, 128.0
        rect_x, rect_y = cx - r, cy - r
        shapes: list[cv.Shape] = [
            cv.Arc(
                rect_x,
                rect_y,
                2 * r,
                2 * r,
                start_angle=math.pi,
                sweep_angle=math.pi,
                paint=ft.Paint(
                    color=TRACK_COLOR,
                    stroke_width=stroke,
                    style=ft.PaintingStyle.STROKE,
                    stroke_cap=ft.StrokeCap.ROUND,
                ),
            )
        ]
        if value is not None and value > 0:
            frac = max(0.0, min(1.0, value / self._speed_gauge_top))
            shapes.append(
                cv.Arc(
                    rect_x,
                    rect_y,
                    2 * r,
                    2 * r,
                    start_angle=math.pi,
                    sweep_angle=max(0.02, math.pi * frac),
                    paint=ft.Paint(
                        color=color,
                        stroke_width=stroke,
                        style=ft.PaintingStyle.STROKE,
                        stroke_cap=ft.StrokeCap.ROUND,
                    ),
                )
            )
        label_style = ft.TextStyle(size=10, color="#8A8A8A")
        shapes.append(cv.Text(cx - r - 4, cy + 6, "0", style=label_style))
        top_lbl = f"{self._speed_gauge_top:.0f}"
        shapes.append(cv.Text(cx + r - 6 * len(top_lbl) + 4, cy + 6, top_lbl, style=label_style))
        self._speed_gauge_canvas.shapes = shapes
        self._speed_big_value.value = _fmt_mbps(value) if value is not None else "—"

    def _on_speed_chart_resize(self, e: Any) -> None:
        try:
            width = float(getattr(e, "width", 0) or 0)
        except (TypeError, ValueError):
            width = 0.0
        if width > 50 and abs(width - self._speed_chart_w) > 2:
            self._speed_chart_w = width
            self._render_speed_chart()
            try:
                self._speed_chart_canvas.update()
            except Exception:
                pass

    def _render_speed_chart(self) -> None:
        w = max(200.0, self._speed_chart_w)
        h = 190.0
        left, right, top, bottom = 44.0, 8.0, 8.0, 20.0
        plot_w = w - left - right
        plot_h = h - top - bottom
        series = [(self._speed_down_points, DOWN_COLOR), (self._speed_up_points, UP_COLOR)]
        peak = max([max(s) for s, _c in series if s] or [0.0])
        y_max = _nice_ceiling(peak * 1.1) if peak > 0 else 100.0
        n_max = max(30, max(len(self._speed_down_points), len(self._speed_up_points)))
        label_style = ft.TextStyle(size=10, color="#8A8A8A")
        grid_paint = ft.Paint(color=GRID_COLOR, stroke_width=1)
        shapes: list[cv.Shape] = []
        for k in range(5):
            y = top + plot_h * k / 4
            shapes.append(cv.Line(left, y, w - right, y, paint=grid_paint))
            val = y_max * (4 - k) / 4
            shapes.append(cv.Text(2, y - 6, f"{val:.0f}", style=label_style))
        shapes.append(cv.Text(left, h - 14, "Mbps a lo largo de la prueba (cada 0,2 s)", style=label_style))
        for points, color in series:
            if len(points) < 2:
                continue
            elements: list[cv.Path.PathElement] = []
            for idx, val in enumerate(points):
                x = left + plot_w * idx / (n_max - 1)
                y = top + plot_h * (1 - min(1.0, val / y_max))
                elements.append(cv.Path.MoveTo(x, y) if idx == 0 else cv.Path.LineTo(x, y))
            shapes.append(
                cv.Path(
                    elements,
                    paint=ft.Paint(
                        color=color,
                        stroke_width=2.5,
                        style=ft.PaintingStyle.STROKE,
                        stroke_join=ft.StrokeJoin.ROUND,
                        stroke_cap=ft.StrokeCap.ROUND,
                    ),
                )
            )
        self._speed_chart_canvas.shapes = shapes

    def _render_speed_results(self, res: Optional[SpeedtestResult]) -> None:
        if res is None:
            for t in (self._speed_val_down, self._speed_val_up, self._speed_val_ping, self._speed_val_jitter):
                t.value = "—"
            self._speed_val_iface.value = "—"
            self._speed_val_server.value = "—"
            return
        self._speed_val_down.value = _fmt_mbps(res.down_mbps)
        self._speed_val_up.value = _fmt_mbps(res.up_mbps)
        self._speed_val_ping.value = _fmt_ms(res.ping_ms)
        self._speed_val_jitter.value = _fmt_ms(res.jitter_ms)
        iface_txt = res.interface_alias
        if res.source_ip:
            iface_txt += f" ({res.source_ip})"
        self._speed_val_iface.value = iface_txt or "—"
        self._speed_val_server.value = res.server or "—"

    def _render_speed_history(self) -> None:
        hist = list(self._speed_history)
        self._speed_hist_badge.content.controls[0].value = str(len(hist))
        self._speed_clear_btn.disabled = self._speed_running or not hist
        if not hist:
            self._speed_hist_bars.controls = []
            self._speed_hist_bars.visible = False
            self._speed_hist_table_host.content = ft.Text(
                "Todavía no hay pruebas guardadas. Los resultados se guardan en "
                "%APPDATA%\\WinNetTools\\speedtest_history.json.",
                size=12,
                color=ft.Colors.ON_SURFACE_VARIANT,
            )
            return
        self._speed_hist_bars.visible = True
        recent = hist[-24:]
        peak = max([max(e.get("down_mbps") or 0, e.get("up_mbps") or 0) for e in recent] or [1.0]) or 1.0
        bars: list[ft.Control] = []
        for e in recent:
            down = float(e.get("down_mbps") or 0)
            up = float(e.get("up_mbps") or 0)
            when = _fmt_when(e.get("timestamp", ""))
            tip = (
                f"{when} · {e.get('interface_alias') or '—'}\n"
                f"Bajada {_fmt_mbps(down)} · Subida {_fmt_mbps(up)} Mbps"
            )
            bars.append(
                ft.Container(
                    tooltip=tip,
                    content=ft.Row(
                        [
                            ft.Container(
                                width=9,
                                height=max(3, 88 * down / peak),
                                bgcolor=DOWN_COLOR,
                                border_radius=ft.BorderRadius.only(top_left=3, top_right=3),
                            ),
                            ft.Container(
                                width=9,
                                height=max(3, 88 * up / peak),
                                bgcolor=UP_COLOR,
                                border_radius=ft.BorderRadius.only(top_left=3, top_right=3),
                            ),
                        ],
                        spacing=2,
                        tight=True,
                        vertical_alignment=ft.CrossAxisAlignment.END,
                    ),
                )
            )
        self._speed_hist_bars.controls = bars

        rows: list[ft.DataRow] = []
        for e in reversed(hist[-10:]):
            rows.append(
                ft.DataRow(
                    cells=[
                        ft.DataCell(ft.Text(_fmt_when(e.get("timestamp", "")), size=13)),
                        ft.DataCell(ft.Text(e.get("interface_alias") or "—", size=13)),
                        ft.DataCell(ft.Text(_fmt_mbps(e.get("down_mbps")), size=13, font_family=MONO_FONT)),
                        ft.DataCell(ft.Text(_fmt_mbps(e.get("up_mbps")), size=13, font_family=MONO_FONT)),
                        ft.DataCell(ft.Text(_fmt_ms(e.get("ping_ms")), size=13, font_family=MONO_FONT)),
                        ft.DataCell(ft.Text(_fmt_ms(e.get("jitter_ms")), size=13, font_family=MONO_FONT)),
                    ]
                )
            )
        self._speed_hist_table_host.content = ft.DataTable(
            heading_row_color=ft.Colors.SURFACE_CONTAINER_LOW,
            heading_row_height=38,
            data_row_min_height=34,
            data_row_max_height=38,
            column_spacing=24,
            horizontal_margin=12,
            divider_thickness=0.6,
            columns=[
                ft.DataColumn(label=ft.Text("Fecha", weight=ft.FontWeight.W_600)),
                ft.DataColumn(label=ft.Text("Interfaz", weight=ft.FontWeight.W_600)),
                ft.DataColumn(label=ft.Text("Bajada (Mbps)", weight=ft.FontWeight.W_600), numeric=True),
                ft.DataColumn(label=ft.Text("Subida (Mbps)", weight=ft.FontWeight.W_600), numeric=True),
                ft.DataColumn(label=ft.Text("Ping", weight=ft.FontWeight.W_600), numeric=True),
                ft.DataColumn(label=ft.Text("Jitter", weight=ft.FontWeight.W_600), numeric=True),
            ],
            rows=rows,
        )

    # ------------------------------------------------------------------
    # Acciones
    # ------------------------------------------------------------------
    async def load_speed_history(self) -> None:
        try:
            hist = await asyncio.to_thread(self._provider.load_speedtest_history)
        except Exception:
            hist = []
        self._speed_history = hist
        self._speed_history_loaded = True
        if not self._closed:
            self._render_speed_history()
            self.page.update()

    def _on_speed_toggle(self, _e: Optional[ft.ControlEvent]) -> None:
        if self._speed_running:
            self._speed_stop_event.set()
            self._speed_phase_text.value = "Cancelando..."
            self.page.update()
            return
        key = self._speed_selected_key
        iface = None
        if key != AUTO_KEY:
            iface = next((i for i in self._speed_eligible_interfaces() if i.alias == key), None)
            if iface is None:
                self._show_snack("La interfaz seleccionada ya no está conectada.")
                self._sync_speed_interfaces()
                self.page.update()
                return
        stop_ev = threading.Event()
        self._speed_stop_event = stop_ev
        self._speed_running = True
        self._update_speed_controls()
        self.page.update()
        self.page.run_task(self._run_speedtest_task, iface, stop_ev)

    async def _run_speedtest_task(self, iface: Any, stop_ev: threading.Event) -> None:
        self._speed_running = True
        self._speed_down_points = []
        self._speed_up_points = []
        self._speed_gauge_top = 100.0
        self._render_speed_chart()
        self._render_speed_gauge(None)
        self._render_speed_results(None)
        self._speed_phase_text.value = PHASE_LABELS[PHASE_LATENCY] + "..."
        self._speed_phase_bar.value = None
        alias = iface.alias if iface is not None else "Automática"
        self._status_text.value = f"Prueba de velocidad en curso ({alias})..."
        self._update_speed_controls()
        self.page.update()
        loop = asyncio.get_running_loop()

        def _on_progress(p: SpeedtestProgress) -> None:
            def _apply() -> None:
                if self._closed or stop_ev.is_set():
                    return
                self._apply_speed_progress(p)
                self.page.update()

            try:
                loop.call_soon_threadsafe(_apply)
            except RuntimeError:
                pass

        result: Optional[SpeedtestResult] = None
        try:
            try:
                result = await asyncio.to_thread(
                    self._provider.run_speedtest,
                    iface.ipv4 if iface is not None else None,
                    interface_alias=alias,
                    interface_type=iface.type if iface is not None else "",
                    progress_cb=_on_progress,
                    stop_event=stop_ev,
                )
            except Exception as exc:
                result = SpeedtestResult(interface_alias=alias, error=str(exc))
            if result is not None and not result.error and not result.cancelled and not self._closed:
                try:
                    self._speed_history = await asyncio.to_thread(self._provider.save_speedtest_result, result)
                except Exception as exc:
                    self._show_snack(f"No se pudo guardar el historial: {exc}")
        finally:
            self._speed_running = False
            if not self._closed:
                self._finish_speed_ui(result)

    def _apply_speed_progress(self, p: SpeedtestProgress) -> None:
        if p.phase == PHASE_LATENCY:
            self._speed_phase_text.value = f"{PHASE_LABELS[PHASE_LATENCY]}..."
            self._speed_phase_bar.value = p.fraction
            self._speed_val_ping.value = _fmt_ms(p.ping_ms)
            self._speed_val_jitter.value = _fmt_ms(p.jitter_ms)
            if p.server:
                self._speed_val_server.value = p.server
            return
        if p.phase in (PHASE_DOWNLOAD, PHASE_UPLOAD):
            is_down = p.phase == PHASE_DOWNLOAD
            self._speed_phase_text.value = f"{PHASE_LABELS[p.phase]}..."
            self._speed_phase_bar.value = p.fraction
            if p.mbps is not None:
                (self._speed_down_points if is_down else self._speed_up_points).append(p.mbps)
                peak = max(self._speed_down_points + self._speed_up_points)
                self._speed_gauge_top = max(self._speed_gauge_top, _gauge_max(peak))
                self._render_speed_gauge(p.mbps, DOWN_COLOR if is_down else UP_COLOR)
                self._render_speed_chart()
                if is_down:
                    self._speed_val_down.value = _fmt_mbps(p.mbps)
                else:
                    self._speed_val_up.value = _fmt_mbps(p.mbps)
            if not is_down and p.down_mbps is not None:
                self._speed_val_down.value = _fmt_mbps(p.down_mbps)
            return
        if p.phase == PHASE_DONE:
            self._speed_phase_bar.value = 1.0

    def _finish_speed_ui(self, result: Optional[SpeedtestResult]) -> None:
        self._speed_last = result
        self._speed_phase_bar.value = 0
        if result is None:
            self._speed_phase_text.value = "Listo para medir"
        elif result.cancelled:
            self._speed_phase_text.value = "Prueba cancelada"
            self._status_text.value = "Prueba de velocidad cancelada."
        elif result.error:
            self._speed_phase_text.value = "Error en la prueba"
            self._status_text.value = result.error
            self._show_error_dialog("Prueba de velocidad", result.error)
        else:
            self._speed_phase_text.value = "Completado · bajada"
            self._speed_phase_bar.value = 1.0
            self._render_speed_results(result)
            self._render_speed_gauge(result.down_mbps, DOWN_COLOR)
            # Series finales (las de la prueba sustituyen a las recibidas en vivo)
            if result.down_series:
                self._speed_down_points = list(result.down_series)
            if result.up_series:
                self._speed_up_points = list(result.up_series)
            self._render_speed_chart()
            self._status_text.value = (
                f"Prueba completada: ↓ {_fmt_mbps(result.down_mbps)} Mbps · "
                f"↑ {_fmt_mbps(result.up_mbps)} Mbps · ping {_fmt_ms(result.ping_ms)}"
            )
        self._render_speed_history()
        self._update_speed_controls()
        self.page.update()

    def _on_speed_clear_history(self, _e: ft.ControlEvent) -> None:
        if self._speed_running or not self._speed_history:
            return
        self._open_confirm_dialog(
            "Borrar historial",
            ft.Text(f"¿Borrar las {len(self._speed_history)} pruebas guardadas? No se puede deshacer."),
            "Borrar",
            lambda: self.page.run_task(self._clear_speed_history_task),
            destructive=True,
        )

    async def _clear_speed_history_task(self) -> None:
        try:
            await asyncio.to_thread(self._provider.clear_speedtest_history)
            self._speed_history = []
            self._show_snack("Historial de velocidad borrado.")
        except Exception as exc:
            self._show_error_dialog("Borrar historial", f"No se pudo borrar el historial: {exc}")
        if not self._closed:
            self._render_speed_history()
            self.page.update()

    def _on_close_speed(self) -> None:
        self._speed_stop_event.set()


def _fmt_when(ts: str) -> str:
    try:
        dt = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S")
        return dt.strftime("%d/%m/%Y %H:%M")
    except (ValueError, TypeError):
        return str(ts or "—")
