"""Página «Dispositivos»: equipos encontrados en la red local de una interfaz."""

from __future__ import annotations

import asyncio
import threading
import time
from datetime import datetime
from typing import Any, Optional

import flet as ft

from winnettools.lanscan import MIN_PREFIX, LanDevice, LanScanResult, plan_scan
from winnettools.ui_common import MONO_FONT, _badge_pill, _empty_state, _outlined_card

_SORT_KEYS = ("ip", "name", "vendor", "mac", "latency")


class LanScanViewMixin:
    """Mezcla para WinNetToolsApp: descubrimiento de dispositivos en la LAN."""

    def _init_lan_state(self) -> None:
        self._lan_running: bool = False
        self._lan_stop_event: threading.Event = threading.Event()
        self._lan_selected_alias: Optional[str] = None
        self._lan_devices: dict[str, LanDevice] = {}
        self._lan_network: str = ""
        self._lan_cache: dict[str, tuple[str, list[LanDevice], str]] = {}
        self._lan_search: str = ""
        self._lan_sort_col: int = 0
        self._lan_sort_asc: bool = True
        self._lan_last_render: float = 0.0
        self._lan_render_scheduled: bool = False
        self._lan_force_24: bool = False

    # ------------------------------------------------------------------
    def _build_lan_view(self) -> ft.Control:
        border = ft.OutlineInputBorder(border_radius=12)
        self._lan_iface_dd = ft.Dropdown(
            label="Interfaz (Up con IPv4)",
            border=border,
            dense=True,
            width=330,
            options=[],
            on_select=self._on_lan_iface_change,
        )
        self._lan_scan_btn = ft.FilledButton("Escanear red", icon=ft.Icons.RADAR, on_click=self._on_lan_scan_toggle)
        self._lan_net_text = ft.Text("", size=13, color=ft.Colors.ON_SURFACE_VARIANT)
        self._lan_progress = ft.ProgressBar(value=0, bar_height=4, border_radius=4, visible=False)
        self._lan_progress_text = ft.Text("", size=12, color=ft.Colors.ON_SURFACE_VARIANT)
        self._lan_warning = ft.Container(visible=False)

        config = _outlined_card(
            ft.Column(
                [
                    ft.Row(
                        [
                            self._lan_iface_dd,
                            self._lan_scan_btn,
                            self._lan_net_text,
                            ft.Container(expand=True),
                            ft.Icon(ft.Icons.SHIELD_OUTLINED, size=17, color=ft.Colors.ON_SURFACE_VARIANT),
                            ft.Text(
                                "Solo se escanea tu red local.",
                                size=12,
                                color=ft.Colors.ON_SURFACE_VARIANT,
                            ),
                        ],
                        spacing=14,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    self._lan_warning,
                    self._lan_progress,
                    self._lan_progress_text,
                ],
                spacing=8,
            ),
            padding=16,
        )

        self._lan_count_badge = _badge_pill("0", ft.Colors.SECONDARY_CONTAINER, ft.Colors.ON_SECONDARY_CONTAINER)
        self._lan_clear_search_btn = ft.IconButton(
            icon=ft.Icons.CLOSE, icon_size=18, visible=False, tooltip="Limpiar búsqueda", on_click=self._on_lan_clear_search
        )
        self._lan_search_field = ft.TextField(
            hint_text="Buscar por IP, nombre, fabricante o MAC...",
            prefix_icon=ft.Icons.SEARCH,
            suffix=self._lan_clear_search_btn,
            border=ft.OutlineInputBorder(border_radius=28),
            dense=True,
            expand=True,
            on_change=self._on_lan_search_change,
        )
        toolbar = ft.Row(
            [
                ft.Text("Dispositivos", size=16, weight=ft.FontWeight.W_600),
                self._lan_count_badge,
                ft.Container(width=8),
                self._lan_search_field,
            ],
            spacing=10,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
        )
        self._lan_table_host = ft.Container(expand=True)
        self._render_lan_table()
        return ft.Column([config, toolbar, self._lan_table_host], spacing=12, expand=True)

    # ------------------------------------------------------------------
    def _lan_eligible(self) -> list[Any]:
        return [i for i in self._all_interfaces if i.status == "Up" and bool(i.ipv4)]

    def _lan_iface(self) -> Optional[Any]:
        return next((i for i in self._lan_eligible() if i.alias == self._lan_selected_alias), None)

    def _sync_lan_interfaces(self) -> None:
        eligible = self._lan_eligible()
        self._lan_iface_dd.options = [
            ft.DropdownOption(key=i.alias, text=f"{i.alias} — {i.ipv4}/{i.prefix if i.prefix is not None else '?'}")
            for i in eligible
        ]
        aliases = [i.alias for i in eligible]
        if self._lan_selected_alias not in aliases:
            preferred = next((i.alias for i in eligible if i.gateway and not i.is_virtual), None)
            self._lan_selected_alias = preferred or (aliases[0] if aliases else None)
            self._load_lan_cache()
        self._lan_iface_dd.value = self._lan_selected_alias
        self._update_lan_plan_text()
        self._update_lan_controls()

    def _on_lan_iface_change(self, e: ft.ControlEvent) -> None:
        self._lan_selected_alias = str(e.control.value or "") or None
        self._lan_force_24 = False
        self._load_lan_cache()
        self._update_lan_plan_text()
        self._render_lan_table()
        self._update_lan_controls()
        self.page.update()

    def _load_lan_cache(self) -> None:
        cached = self._lan_cache.get(self._lan_selected_alias or "")
        if cached is not None:
            net, devices, when = cached
            self._lan_network = net
            self._lan_devices = {d.ip: d for d in devices}
            self._lan_progress_text.value = f"Último escaneo de {net}: {when} · {len(devices)} dispositivos."
        else:
            self._lan_network = ""
            self._lan_devices = {}
            self._lan_progress_text.value = ""

    def _update_lan_plan_text(self) -> None:
        iface = self._lan_iface()
        self._lan_warning.visible = False
        if iface is None:
            self._lan_net_text.value = "No hay ninguna interfaz conectada con IPv4."
            return
        plan = plan_scan(iface.ipv4, iface.prefix, force_24=self._lan_force_24)
        if plan.too_large and plan.suggested is not None:
            self._lan_net_text.value = f"Subred /{iface.prefix}: demasiado grande"
            self._lan_warning.visible = True
            self._lan_warning.content = ft.Container(
                bgcolor=ft.Colors.TERTIARY_CONTAINER,
                border_radius=ft.BorderRadius.all(12),
                padding=ft.Padding.symmetric(horizontal=12, vertical=8),
                content=ft.Row(
                    [
                        ft.Icon(ft.Icons.INFO_OUTLINE, size=18, color=ft.Colors.ON_TERTIARY_CONTAINER),
                        ft.Text(
                            f"La red de esta interfaz es /{iface.prefix} (más de 1024 equipos). "
                            f"Por rapidez solo se escanean redes de /{MIN_PREFIX} o menores.",
                            size=12,
                            color=ft.Colors.ON_TERTIARY_CONTAINER,
                            expand=True,
                        ),
                        ft.FilledTonalButton(
                            f"Escanear {plan.suggested}",
                            on_click=lambda _e: self._on_lan_use_24(),
                        ),
                    ],
                    spacing=10,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                ),
            )
        elif plan.network is not None:
            hosts = max(0, plan.network.num_addresses - 2)
            self._lan_net_text.value = f"Red {plan.network} · {hosts} direcciones"
        else:
            self._lan_net_text.value = plan.error

    def _on_lan_use_24(self) -> None:
        self._lan_force_24 = True
        self._update_lan_plan_text()
        self._update_lan_controls()
        self.page.update()
        self._on_lan_scan_toggle(None)

    def _update_lan_controls(self) -> None:
        running = self._lan_running
        iface = self._lan_iface()
        plan_ok = False
        if iface is not None:
            plan = plan_scan(iface.ipv4, iface.prefix, force_24=self._lan_force_24)
            plan_ok = plan.network is not None and not plan.error
        self._lan_iface_dd.disabled = running or not self._lan_iface_dd.options
        if running:
            self._lan_scan_btn.content = "Cancelar"
            self._lan_scan_btn.icon = ft.Icons.STOP
            self._lan_scan_btn.style = ft.ButtonStyle(bgcolor=ft.Colors.ERROR, color=ft.Colors.ON_ERROR)
            self._lan_scan_btn.disabled = False
        else:
            self._lan_scan_btn.content = "Escanear red"
            self._lan_scan_btn.icon = ft.Icons.RADAR
            self._lan_scan_btn.style = None
            self._lan_scan_btn.disabled = not plan_ok
        self._lan_progress.visible = running

    # ------------------------------------------------------------------
    def _on_lan_search_change(self, e: ft.ControlEvent) -> None:
        self._lan_search = (e.control.value or "").strip()
        self._lan_clear_search_btn.visible = bool(self._lan_search)
        self._render_lan_table()
        self.page.update()

    def _on_lan_clear_search(self, _e: ft.ControlEvent) -> None:
        self._lan_search = ""
        self._lan_search_field.value = ""
        self._lan_clear_search_btn.visible = False
        self._render_lan_table()
        self.page.update()

    def _on_lan_sort(self, e: ft.DataColumnSortEvent) -> None:
        idx = int(getattr(e, "column_index", 0) or 0)
        if idx == self._lan_sort_col:
            self._lan_sort_asc = not self._lan_sort_asc
        else:
            self._lan_sort_col = idx
            self._lan_sort_asc = True
        self._render_lan_table()
        self.page.update()

    def _sorted_lan_devices(self) -> list[LanDevice]:
        q = self._lan_search.lower()
        devices = list(self._lan_devices.values())
        if q:
            devices = [
                d
                for d in devices
                if q in d.ip.lower() or q in d.name.lower() or q in d.vendor.lower() or q in d.mac.lower()
            ]
        key_name = _SORT_KEYS[min(self._lan_sort_col, len(_SORT_KEYS) - 1)]

        def _key(d: LanDevice) -> Any:
            if key_name == "ip":
                return d.ip_key
            if key_name == "name":
                return (d.name == "", d.name.lower(), d.ip_key)
            if key_name == "vendor":
                return (d.vendor == "", d.vendor.lower(), d.ip_key)
            if key_name == "mac":
                return (d.mac == "", d.mac, d.ip_key)
            return (d.latency_ms is None, d.latency_ms or 0.0, d.ip_key)

        devices.sort(key=_key, reverse=not self._lan_sort_asc)
        return devices

    def _render_lan_table(self) -> None:
        devices = self._sorted_lan_devices()
        total = len(self._lan_devices)
        self._lan_count_badge.content.controls[0].value = (
            f"{len(devices)} / {total}" if self._lan_search and total else str(total)
        )
        if not devices:
            if total:
                title, sub = "Sin coincidencias", "Ningún dispositivo coincide con la búsqueda."
            elif self._lan_running:
                title, sub = "Buscando dispositivos...", "Los equipos aparecerán aquí a medida que respondan."
            else:
                title, sub = (
                    "Aún no has escaneado esta red",
                    "Pulsa «Escanear red» para ver qué equipos hay conectados (router, móviles, TV, impresoras...).",
                )
            self._lan_table_host.content = _outlined_card(
                _empty_state(ft.Icons.DEVICES_OTHER, title, sub), padding=0, expand=True
            )
            return

        busy_diag = self._diag_running
        rows: list[ft.DataRow] = []
        for d in devices:
            ip_items: list[ft.Control] = [ft.Text(d.ip, font_family=MONO_FONT, size=13, weight=ft.FontWeight.W_600)]
            if d.is_self:
                ip_items.append(_badge_pill("Este PC", ft.Colors.PRIMARY_CONTAINER, ft.Colors.ON_PRIMARY_CONTAINER))
            if d.is_gateway:
                ip_items.append(
                    _badge_pill("Puerta de enlace", ft.Colors.SECONDARY_CONTAINER, ft.Colors.ON_SECONDARY_CONTAINER, icon=ft.Icons.ROUTER)
                )
            vendor_items: list[ft.Control] = [
                ft.Text(
                    d.vendor or "Desconocido",
                    size=13,
                    color=ft.Colors.ON_SURFACE if d.vendor and not d.is_random_mac else ft.Colors.ON_SURFACE_VARIANT,
                    max_lines=1,
                    overflow=ft.TextOverflow.ELLIPSIS,
                )
            ]
            if d.is_random_mac:
                vendor_items = [
                    _badge_pill(
                        "MAC aleatoria",
                        ft.Colors.TERTIARY_CONTAINER,
                        ft.Colors.ON_TERTIARY_CONTAINER,
                        icon=ft.Icons.SHUFFLE,
                    )
                ]
            latency = (
                ("<1 ms" if d.latency_ms < 1 else f"{d.latency_ms:.0f} ms")
                if d.latency_ms is not None
                else ("—" if d.is_self else "solo ARP")
            )
            actions: list[ft.Control] = [
                ft.IconButton(
                    icon=ft.Icons.CONTENT_COPY,
                    icon_size=17,
                    tooltip=f"Copiar IP ({d.ip})",
                    on_click=lambda _e, v=d.ip: self.page.run_task(self._copy_to_clipboard, v, f"IP copiada: {v}"),
                ),
                ft.IconButton(
                    icon=ft.Icons.MEMORY,
                    icon_size=17,
                    disabled=not d.mac,
                    tooltip=f"Copiar MAC ({d.mac})" if d.mac else "MAC no disponible",
                    on_click=lambda _e, v=d.mac: self.page.run_task(self._copy_to_clipboard, v, f"MAC copiada: {v}"),
                ),
                ft.IconButton(
                    icon=ft.Icons.NETWORK_PING,
                    icon_size=17,
                    disabled=d.is_self or busy_diag,
                    tooltip="Hacer ping desde Diagnóstico" if not d.is_self else "Es este equipo",
                    on_click=lambda _e, v=d.ip: self._on_lan_ping(v),
                ),
            ]
            rows.append(
                ft.DataRow(
                    cells=[
                        ft.DataCell(ft.Row(ip_items, spacing=6, vertical_alignment=ft.CrossAxisAlignment.CENTER)),
                        ft.DataCell(
                            ft.Text(
                                d.name or "—",
                                size=13,
                                max_lines=1,
                                overflow=ft.TextOverflow.ELLIPSIS,
                                color=ft.Colors.ON_SURFACE if d.name else ft.Colors.ON_SURFACE_VARIANT,
                            )
                        ),
                        ft.DataCell(ft.Row(vendor_items, spacing=6)),
                        ft.DataCell(ft.Text(d.mac or "—", font_family=MONO_FONT, size=12)),
                        ft.DataCell(
                            ft.Text(
                                latency,
                                size=12,
                                font_family=MONO_FONT,
                                color=ft.Colors.ON_SURFACE_VARIANT if d.latency_ms is None else None,
                            )
                        ),
                        ft.DataCell(ft.Row(actions, spacing=0, tight=True)),
                    ]
                )
            )
        cols = [
            ft.DataColumn(label=ft.Text("IP", weight=ft.FontWeight.W_600), on_sort=self._on_lan_sort),
            ft.DataColumn(label=ft.Text("Nombre", weight=ft.FontWeight.W_600), on_sort=self._on_lan_sort),
            ft.DataColumn(label=ft.Text("Fabricante", weight=ft.FontWeight.W_600), on_sort=self._on_lan_sort),
            ft.DataColumn(label=ft.Text("MAC", weight=ft.FontWeight.W_600), on_sort=self._on_lan_sort),
            ft.DataColumn(label=ft.Text("Latencia", weight=ft.FontWeight.W_600), on_sort=self._on_lan_sort),
            ft.DataColumn(label=ft.Text("Acciones", weight=ft.FontWeight.W_600)),
        ]
        table = ft.DataTable(
            heading_row_color=ft.Colors.SURFACE_CONTAINER_LOW,
            column_spacing=20,
            horizontal_margin=14,
            data_row_min_height=42,
            data_row_max_height=48,
            divider_thickness=0.6,
            sort_column_index=min(self._lan_sort_col, len(cols) - 2),
            sort_ascending=self._lan_sort_asc,
            columns=cols,
            rows=rows,
        )
        self._lan_table_host.content = ft.Card(
            variant=ft.CardVariant.OUTLINED,
            bgcolor=ft.Colors.SURFACE_CONTAINER_LOWEST,
            clip_behavior=ft.ClipBehavior.ANTI_ALIAS,
            shape=ft.RoundedRectangleBorder(radius=16, side=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT)),
            margin=0,
            expand=True,
            content=ft.Container(
                expand=True,
                content=ft.Column(
                    [table],
                    scroll=ft.ScrollMode.AUTO,
                    horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
                    expand=True,
                ),
            ),
        )

    def _on_lan_ping(self, ip: str) -> None:
        iface = self._lan_iface()
        if iface is None or self._diag_running:
            return
        self._diag_target_field.value = ip
        self._diag_target_field.error = None
        self._open_diag_for_interface(iface.alias)

    # ------------------------------------------------------------------
    def _on_lan_scan_toggle(self, _e: Optional[ft.ControlEvent]) -> None:
        if self._lan_running:
            self._lan_stop_event.set()
            self._lan_progress_text.value = "Cancelando..."
            self.page.update()
            return
        iface = self._lan_iface()
        if iface is None:
            self._show_snack("No hay ninguna interfaz conectada con IPv4.")
            return
        plan = plan_scan(iface.ipv4, iface.prefix, force_24=self._lan_force_24)
        if plan.network is None or plan.error:
            self._update_lan_plan_text()
            self.page.update()
            return
        stop_ev = threading.Event()
        self._lan_stop_event = stop_ev
        self._lan_running = True
        self._update_lan_controls()
        self.page.update()
        self.page.run_task(self._run_lan_scan_task, iface.alias, stop_ev)

    async def _run_lan_scan_task(self, alias: str, stop_ev: threading.Event) -> None:
        iface = next((i for i in self._lan_eligible() if i.alias == alias), None)
        if iface is None:
            self._lan_running = False
            self._update_lan_controls()
            return
        force_24 = self._lan_force_24
        plan = plan_scan(iface.ipv4, iface.prefix, force_24=force_24)
        net_txt = str(plan.network) if plan.network is not None else ""
        self._lan_running = True
        self._lan_devices = {}
        self._lan_network = net_txt
        self._lan_progress.value = 0
        self._lan_progress_text.value = f"Escaneando {net_txt}…"
        self._status_text.value = f"Escaneando la red {net_txt} desde «{alias}»..."
        self._render_lan_table()
        self._update_lan_controls()
        self.page.update()
        loop = asyncio.get_running_loop()

        def _flush() -> None:
            self._lan_render_scheduled = False
            if self._closed or self._lan_stop_event is not stop_ev:
                return
            self._lan_last_render = time.monotonic()
            self._render_lan_table()
            self.page.update()

        def _schedule_render() -> None:
            if self._lan_render_scheduled:
                return
            self._lan_render_scheduled = True
            delay = max(0.0, 0.3 - (time.monotonic() - self._lan_last_render))
            loop.call_later(delay, _flush)

        def _on_device(dev: LanDevice) -> None:
            def _apply() -> None:
                if self._closed or self._lan_stop_event is not stop_ev:
                    return
                self._lan_devices[dev.ip] = dev
                _schedule_render()

            try:
                loop.call_soon_threadsafe(_apply)
            except RuntimeError:
                pass

        def _on_progress(done: int, total: int) -> None:
            def _apply() -> None:
                if self._closed or self._lan_stop_event is not stop_ev:
                    return
                self._lan_progress.value = (done / total) if total else None
                if done >= total:
                    self._lan_progress.value = None
                    self._lan_progress_text.value = (
                        f"Escaneando {net_txt}… {done}/{total} · leyendo tabla ARP y nombres"
                    )
                else:
                    self._lan_progress_text.value = f"Escaneando {net_txt}… {done}/{total}"
                self.page.update()

            try:
                loop.call_soon_threadsafe(_apply)
            except RuntimeError:
                pass

        result: Optional[LanScanResult] = None
        try:
            try:
                result = await asyncio.to_thread(
                    self._provider.scan_lan,
                    iface.ipv4,
                    iface.prefix,
                    iface.interface_index,
                    gateway=iface.gateway,
                    own_mac=iface.mac if iface.mac != "—" else "",
                    force_24=force_24,
                    progress_cb=_on_progress,
                    device_cb=_on_device,
                    stop_event=stop_ev,
                )
            except Exception as exc:
                result = LanScanResult(error=str(exc))
        finally:
            self._lan_running = False
            if not self._closed:
                await asyncio.sleep(0)
                when = datetime.now().strftime("%H:%M:%S")
                if result is not None and result.devices:
                    self._lan_devices = {d.ip: d for d in result.devices}
                if result is not None and result.error:
                    self._lan_progress_text.value = result.error
                    self._status_text.value = result.error
                    self._show_error_dialog("Dispositivos en mi red", result.error)
                elif result is not None and result.cancelled:
                    self._lan_progress_text.value = (
                        f"Escaneo cancelado · {len(self._lan_devices)} dispositivos encontrados hasta ahora."
                    )
                    self._status_text.value = "Escaneo de red cancelado."
                elif result is not None:
                    n = len(self._lan_devices)
                    self._lan_progress_text.value = (
                        f"Último escaneo de {result.network}: {when} · {n} dispositivos "
                        f"({result.duration_s:.0f} s)."
                    )
                    self._status_text.value = f"Escaneo completado: {n} dispositivos en {result.network}."
                    self._lan_cache[alias] = (result.network, list(self._lan_devices.values()), when)
                self._render_lan_table()
                self._update_lan_controls()
                self.page.update()

    def _on_close_lan(self) -> None:
        self._lan_stop_event.set()
