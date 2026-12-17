"""Vista «Cercanas» de la página Wi-Fi: escáner de redes y ocupación de canales."""

from __future__ import annotations

import asyncio
import threading
import time
from datetime import datetime
from typing import Any, Optional

import flet as ft

from winnettools.ui_common import MONO_FONT, _badge_pill, _empty_state, _outlined_card
from winnettools.wifi import NearbyNetwork, WifiScanResult, channel_usage, least_congested_24ghz

_SORT_FIELDS = ("ssid", "signal", "channel", "band", "security", "bssid")
CHANNELS_24 = tuple(range(1, 14))


def _signal_color(rssi: int) -> str:
    if rssi >= -60:
        return ft.Colors.GREEN_600
    if rssi >= -70:
        return ft.Colors.LIGHT_GREEN_700
    if rssi >= -80:
        return ft.Colors.AMBER_700
    return ft.Colors.ERROR


class WifiScanViewMixin:
    """Mezcla para WinNetToolsApp: redes Wi-Fi cercanas."""

    def _init_wifi_scan_state(self) -> None:
        self._wifi_segment: str = "saved"
        self._wifi_nearby: list[NearbyNetwork] = []
        self._wifi_scan_in_flight: bool = False
        self._wifi_scan_last: float = 0.0
        self._wifi_scan_error: Optional[str] = None
        self._wifi_scan_loaded_once: bool = False
        self._wifi_band_filter: str = "all"
        self._wifi_sort_col: int = 1
        self._wifi_sort_asc: bool = False
        self._wifi_scan_stop: threading.Event = threading.Event()

    # ------------------------------------------------------------------
    def _wrap_wifi_view(self, saved_view: ft.Control) -> ft.Control:
        """Envuelve la vista de guardadas con el selector «Guardadas | Cercanas»."""
        self._wifi_saved_view = saved_view
        self._wifi_nearby_view = self._build_wifi_nearby_view()
        self._wifi_seg = ft.SegmentedButton(
            selected=["saved"],
            allow_empty_selection=False,
            allow_multiple_selection=False,
            on_change=self._on_wifi_segment_change,
            segments=[
                ft.Segment(value="saved", label=ft.Text("Guardadas"), icon=ft.Icon(ft.Icons.BOOKMARK_BORDER)),
                ft.Segment(value="nearby", label=ft.Text("Cercanas"), icon=ft.Icon(ft.Icons.WIFI_FIND)),
            ],
        )
        self._wifi_body = ft.Container(content=saved_view, expand=True)
        return ft.Column([self._wifi_seg, self._wifi_body], spacing=12, expand=True)

    def _on_wifi_segment_change(self, e: ft.ControlEvent) -> None:
        sel = e.control.selected
        self._set_wifi_segment("nearby" if sel and "nearby" in sel else "saved")

    def _set_wifi_segment(self, seg: str) -> None:
        self._wifi_segment = seg
        self._wifi_seg.selected = [seg]
        self._wifi_body.content = self._wifi_nearby_view if seg == "nearby" else self._wifi_saved_view
        self.page.update()
        if seg == "nearby" and not self._wifi_scan_loaded_once and not self._wifi_scan_in_flight:
            self.page.run_task(self.refresh_wifi_scan)

    def _build_wifi_nearby_view(self) -> ft.Control:
        self._wifi_band_seg = ft.SegmentedButton(
            selected=["all"],
            allow_empty_selection=False,
            allow_multiple_selection=False,
            on_change=self._on_wifi_band_change,
            segments=[
                ft.Segment(value="all", label=ft.Text("Todas")),
                ft.Segment(value="2.4 GHz", label=ft.Text("2.4 GHz")),
                ft.Segment(value="5 GHz", label=ft.Text("5 GHz")),
                ft.Segment(value="6 GHz", label=ft.Text("6 GHz")),
            ],
        )
        self._wifi_scan_btn = ft.FilledTonalButton(
            "Escanear", icon=ft.Icons.WIFI_FIND, on_click=lambda _e: self.page.run_task(self.refresh_wifi_scan)
        )
        self._wifi_scan_ring = ft.ProgressRing(width=18, height=18, stroke_width=2.4, visible=False)
        self._wifi_scan_info = ft.Text("", size=12, color=ft.Colors.ON_SURFACE_VARIANT)
        self._wifi_nearby_badge = _badge_pill("0", ft.Colors.SECONDARY_CONTAINER, ft.Colors.ON_SECONDARY_CONTAINER)
        toolbar = ft.Row(
            [
                ft.Text("Redes cercanas", size=16, weight=ft.FontWeight.W_600),
                self._wifi_nearby_badge,
                ft.Container(width=6),
                self._wifi_band_seg,
                ft.Container(expand=True),
                self._wifi_scan_info,
                self._wifi_scan_ring,
                self._wifi_scan_btn,
            ],
            spacing=10,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
        )
        self._wifi_chart_24 = ft.Row(spacing=4, vertical_alignment=ft.CrossAxisAlignment.END)
        self._wifi_chart_5 = ft.Row(spacing=4, vertical_alignment=ft.CrossAxisAlignment.END, scroll=ft.ScrollMode.AUTO)
        self._wifi_channel_hint = ft.Text("", size=12, weight=ft.FontWeight.W_600, color=ft.Colors.PRIMARY)
        charts = _outlined_card(
            ft.Row(
                [
                    ft.Column(
                        [
                            ft.Row(
                                [
                                    ft.Text("Canales 2.4 GHz", size=12, weight=ft.FontWeight.W_600, color=ft.Colors.ON_SURFACE_VARIANT),
                                    ft.Container(expand=True),
                                    self._wifi_channel_hint,
                                ]
                            ),
                            self._wifi_chart_24,
                        ],
                        spacing=6,
                        expand=13,
                    ),
                    ft.VerticalDivider(width=1, color=ft.Colors.OUTLINE_VARIANT),
                    ft.Column(
                        [
                            ft.Text("Canales 5 GHz", size=12, weight=ft.FontWeight.W_600, color=ft.Colors.ON_SURFACE_VARIANT),
                            self._wifi_chart_5,
                        ],
                        spacing=6,
                        expand=10,
                    ),
                ],
                spacing=14,
                vertical_alignment=ft.CrossAxisAlignment.START,
            ),
            padding=14,
        )
        self._wifi_nearby_table_host = ft.Container(expand=True)
        self._render_wifi_nearby()
        return ft.Column([toolbar, charts, self._wifi_nearby_table_host], spacing=12, expand=True)

    # ------------------------------------------------------------------
    def _on_wifi_band_change(self, e: ft.ControlEvent) -> None:
        sel = e.control.selected
        self._wifi_band_filter = sel[0] if sel else "all"
        self._render_wifi_nearby()
        self.page.update()

    def _on_wifi_nearby_sort(self, e: ft.DataColumnSortEvent) -> None:
        idx = int(getattr(e, "column_index", 0) or 0)
        if idx == self._wifi_sort_col:
            self._wifi_sort_asc = not self._wifi_sort_asc
        else:
            self._wifi_sort_col = idx
            self._wifi_sort_asc = idx != 1  # señal: más fuerte primero
        self._render_wifi_nearby()
        self.page.update()

    def _filtered_sorted_nearby(self) -> list[NearbyNetwork]:
        nets = [n for n in self._wifi_nearby if self._wifi_band_filter == "all" or n.band == self._wifi_band_filter]
        field = _SORT_FIELDS[min(self._wifi_sort_col, len(_SORT_FIELDS) - 1)]

        def _key(n: NearbyNetwork) -> Any:
            if field == "ssid":
                return (n.hidden, n.ssid.lower(), -n.rssi_dbm)
            if field == "signal":
                return (n.rssi_dbm, n.ssid.lower())
            if field == "channel":
                return (n.channel or 0, -n.rssi_dbm)
            if field == "band":
                return (n.band, -n.rssi_dbm)
            if field == "security":
                return (n.security, -n.rssi_dbm)
            return n.bssid

        nets.sort(key=_key, reverse=not self._wifi_sort_asc)
        return nets

    def _render_channel_charts(self) -> None:
        nets = self._wifi_nearby
        connected_channels = {(n.band, n.channel) for n in nets if n.connected}

        def _bar(ch: int, band: str, count: int, best: int, width: int) -> ft.Control:
            is_conn = (band, ch) in connected_channels
            height = 6 + min(count, 6) * 11 if count else 4
            color = _signal_color(best) if count else ft.Colors.SURFACE_CONTAINER_HIGHEST
            tip = (
                f"Canal {ch}: {count} red{'es' if count != 1 else ''}, la más fuerte {best} dBm"
                if count
                else f"Canal {ch}: libre"
            )
            if is_conn:
                tip += " · estás conectado aquí"
            return ft.Container(
                tooltip=tip,
                content=ft.Column(
                    [
                        ft.Text(str(count) if count else "", size=10, color=ft.Colors.ON_SURFACE_VARIANT),
                        ft.Container(
                            width=width,
                            height=height,
                            bgcolor=color,
                            border_radius=ft.BorderRadius.only(top_left=4, top_right=4),
                            border=ft.Border.all(2, ft.Colors.PRIMARY) if is_conn else None,
                        ),
                        ft.Text(
                            str(ch),
                            size=10,
                            weight=ft.FontWeight.W_700 if is_conn else ft.FontWeight.W_400,
                            color=ft.Colors.PRIMARY if is_conn else ft.Colors.ON_SURFACE_VARIANT,
                        ),
                    ],
                    spacing=2,
                    horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                    tight=True,
                ),
            )

        u24 = channel_usage(nets, "2.4 GHz")
        self._wifi_chart_24.controls = [
            _bar(ch, "2.4 GHz", *u24.get(ch, (0, -100)), width=22) for ch in CHANNELS_24
        ]
        u5 = channel_usage(nets, "5 GHz")
        chans5 = sorted(set(u5) | {36, 44, 100, 149})
        self._wifi_chart_5.controls = [_bar(ch, "5 GHz", *u5.get(ch, (0, -100)), width=22) for ch in chans5]
        best = least_congested_24ghz(nets)
        self._wifi_channel_hint.value = f"Canal menos saturado en 2.4 GHz: {best}" if best else ""

    def _render_wifi_nearby(self) -> None:
        self._wifi_scan_btn.disabled = self._wifi_scan_in_flight
        self._wifi_scan_ring.visible = self._wifi_scan_in_flight
        self._render_channel_charts()
        nets = self._filtered_sorted_nearby()
        total = len(self._wifi_nearby)
        self._wifi_nearby_badge.content.controls[0].value = (
            f"{len(nets)} / {total}" if self._wifi_band_filter != "all" and total else str(total)
        )
        if not nets:
            if self._wifi_scan_error:
                title, sub, icon = "No se pudo escanear", self._wifi_scan_error, ft.Icons.WIFI_OFF
            elif self._wifi_scan_in_flight or not self._wifi_scan_loaded_once:
                title, sub, icon = "Buscando redes...", "Windows tarda unos segundos en completar el escaneo.", ft.Icons.WIFI_FIND
            elif total:
                title, sub, icon = "Sin redes en esta banda", "Prueba con otra banda o «Todas».", ft.Icons.WIFI_FIND
            else:
                title, sub, icon = "No se ven redes", "No hay redes Wi-Fi al alcance ahora mismo.", ft.Icons.WIFI_OFF
            self._wifi_nearby_table_host.content = _outlined_card(_empty_state(icon, title, sub), padding=0, expand=True)
            return

        rows: list[ft.DataRow] = []
        for n in nets:
            name_items: list[ft.Control] = [
                ft.Text(
                    n.ssid or "(oculta)",
                    size=13,
                    weight=ft.FontWeight.W_600,
                    italic=n.hidden,
                    color=ft.Colors.ON_SURFACE_VARIANT if n.hidden else None,
                    max_lines=1,
                    overflow=ft.TextOverflow.ELLIPSIS,
                )
            ]
            if n.connected:
                name_items.append(
                    _badge_pill("Conectada", ft.Colors.PRIMARY_CONTAINER, ft.Colors.ON_PRIMARY_CONTAINER, icon=ft.Icons.CHECK)
                )
            elif n.has_profile:
                name_items.append(_badge_pill("Guardada", ft.Colors.SECONDARY_CONTAINER, ft.Colors.ON_SECONDARY_CONTAINER))
            color = _signal_color(n.rssi_dbm)
            signal_cell = ft.Row(
                [
                    ft.Container(
                        width=64,
                        height=8,
                        border_radius=ft.BorderRadius.all(4),
                        bgcolor=ft.Colors.SURFACE_CONTAINER_HIGHEST,
                        content=ft.Container(
                            width=max(4, 64 * n.quality / 100),
                            height=8,
                            border_radius=ft.BorderRadius.all(4),
                            bgcolor=color,
                        ),
                        alignment=ft.Alignment.CENTER_LEFT,
                    ),
                    ft.Text(f"{n.rssi_dbm} dBm", size=12, font_family=MONO_FONT),
                    ft.Text(f"{n.quality}%", size=11, color=ft.Colors.ON_SURFACE_VARIANT),
                ],
                spacing=8,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            )
            band_bg = {
                "2.4 GHz": (ft.Colors.SECONDARY_CONTAINER, ft.Colors.ON_SECONDARY_CONTAINER),
                "5 GHz": (ft.Colors.PRIMARY_CONTAINER, ft.Colors.ON_PRIMARY_CONTAINER),
                "6 GHz": (ft.Colors.TERTIARY_CONTAINER, ft.Colors.ON_TERTIARY_CONTAINER),
            }.get(n.band, (ft.Colors.SURFACE_CONTAINER_HIGHEST, ft.Colors.ON_SURFACE_VARIANT))
            sec_icon = ft.Icons.LOCK_OPEN if n.security == "Abierta" else ft.Icons.LOCK_OUTLINE
            rows.append(
                ft.DataRow(
                    cells=[
                        ft.DataCell(ft.Row(name_items, spacing=6, vertical_alignment=ft.CrossAxisAlignment.CENTER)),
                        ft.DataCell(signal_cell),
                        ft.DataCell(ft.Text(str(n.channel or "?"), size=13, font_family=MONO_FONT)),
                        ft.DataCell(_badge_pill(n.band or "?", band_bg[0], band_bg[1])),
                        ft.DataCell(
                            ft.Row(
                                [
                                    ft.Icon(sec_icon, size=15, color=ft.Colors.ERROR if n.security == "Abierta" else ft.Colors.ON_SURFACE_VARIANT),
                                    ft.Text(n.security, size=12),
                                ],
                                spacing=4,
                            )
                        ),
                        ft.DataCell(ft.Text(n.bssid, size=12, font_family=MONO_FONT, color=ft.Colors.ON_SURFACE_VARIANT)),
                    ]
                )
            )
        cols = [
            ft.DataColumn(label=ft.Text("Red (SSID)", weight=ft.FontWeight.W_600), on_sort=self._on_wifi_nearby_sort),
            ft.DataColumn(label=ft.Text("Señal", weight=ft.FontWeight.W_600), on_sort=self._on_wifi_nearby_sort),
            ft.DataColumn(label=ft.Text("Canal", weight=ft.FontWeight.W_600), numeric=True, on_sort=self._on_wifi_nearby_sort),
            ft.DataColumn(label=ft.Text("Banda", weight=ft.FontWeight.W_600), on_sort=self._on_wifi_nearby_sort),
            ft.DataColumn(label=ft.Text("Seguridad", weight=ft.FontWeight.W_600), on_sort=self._on_wifi_nearby_sort),
            ft.DataColumn(label=ft.Text("BSSID", weight=ft.FontWeight.W_600), on_sort=self._on_wifi_nearby_sort),
        ]
        table = ft.DataTable(
            heading_row_color=ft.Colors.SURFACE_CONTAINER_LOW,
            column_spacing=18,
            horizontal_margin=14,
            data_row_min_height=40,
            data_row_max_height=46,
            divider_thickness=0.6,
            sort_column_index=self._wifi_sort_col,
            sort_ascending=self._wifi_sort_asc,
            columns=cols,
            rows=rows,
        )
        self._wifi_nearby_table_host.content = ft.Card(
            variant=ft.CardVariant.OUTLINED,
            bgcolor=ft.Colors.SURFACE_CONTAINER_LOWEST,
            clip_behavior=ft.ClipBehavior.ANTI_ALIAS,
            shape=ft.RoundedRectangleBorder(radius=16, side=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT)),
            margin=0,
            expand=True,
            content=ft.Container(
                expand=True,
                content=ft.Column([table], scroll=ft.ScrollMode.AUTO, horizontal_alignment=ft.CrossAxisAlignment.STRETCH, expand=True),
            ),
        )

    # ------------------------------------------------------------------
    async def refresh_wifi_scan(self, auto: bool = False) -> None:
        if self._closed or self._wifi_scan_in_flight:
            return
        self._wifi_scan_in_flight = True
        stop_ev = threading.Event()
        self._wifi_scan_stop = stop_ev
        if not auto:
            self._wifi_scan_info.value = "Escaneando..."
        self._render_wifi_nearby()
        self.page.update()
        result: Optional[WifiScanResult] = None
        try:
            try:
                result = await asyncio.to_thread(self._provider.scan_nearby_wifi, 3.5, stop_ev)
            except Exception as exc:
                result = WifiScanResult(networks=[], error=f"No se pudo escanear redes Wi-Fi: {exc}")
        finally:
            self._wifi_scan_in_flight = False
            self._wifi_scan_last = time.monotonic()
            if not self._closed and result is not None:
                self._wifi_scan_loaded_once = True
                if result.error and not result.networks:
                    self._wifi_scan_error = result.error
                    self._wifi_nearby = []
                else:
                    self._wifi_scan_error = None
                    self._wifi_nearby = result.networks
                self._wifi_scan_info.value = f"Último escaneo: {datetime.now().strftime('%H:%M:%S')}"
            if not self._closed:
                self._render_wifi_nearby()
                self.page.update()

    def _wifi_scan_due(self) -> bool:
        return (
            self._current_page_key == "wifi"
            and self._wifi_segment == "nearby"
            and not self._wifi_scan_in_flight
            and time.monotonic() - self._wifi_scan_last >= 10.0
        )

    def _on_close_wifi_scan(self) -> None:
        self._wifi_scan_stop.set()
