"""Página «Asistente»: diagnóstico guiado de «No tengo Internet» con arreglos sugeridos."""

from __future__ import annotations

import asyncio
import threading
from typing import Any, Optional

import flet as ft

from winnettools import troubleshoot as ts
from winnettools.troubleshoot import (
    CHECK_ORDER,
    CheckResult,
    DiagnosisContext,
    DnsBackup,
    FixSuggestion,
    Verdict,
)
from winnettools.ui_common import _outlined_card

_STATUS_STYLE: dict[str, tuple[Any, str]] = {
    ts.PENDING: (ft.Icons.RADIO_BUTTON_UNCHECKED, ft.Colors.OUTLINE),
    ts.OK: (ft.Icons.CHECK_CIRCLE, ft.Colors.GREEN_600),
    ts.WARN: (ft.Icons.WARNING_AMBER_ROUNDED, ft.Colors.AMBER_700),
    ts.FAIL: (ft.Icons.CANCEL, ft.Colors.ERROR),
    ts.SKIPPED: (ft.Icons.REMOVE_CIRCLE_OUTLINE, ft.Colors.OUTLINE),
}

_FIX_ICONS: dict[str, Any] = {
    ts.FIX_CHANGE_DNS: ft.Icons.DNS,
    ts.FIX_RESTORE_DNS: ft.Icons.UNDO,
    ts.FIX_RENEW_DHCP: ft.Icons.AUTORENEW,
    ts.FIX_FLUSH_DNS: ft.Icons.CLEANING_SERVICES_OUTLINED,
    ts.FIX_RESTART_ADAPTER: ft.Icons.POWER_SETTINGS_NEW,
    ts.FIX_SET_DHCP: ft.Icons.SETTINGS_BACKUP_RESTORE,
    ts.FIX_RESET_STACK: ft.Icons.RESTART_ALT,
    ts.FIX_OPEN_PORTAL: ft.Icons.OPEN_IN_BROWSER,
}


class AssistantViewMixin:
    """Mezcla para WinNetToolsApp: asistente de conexión."""

    def _init_assistant_state(self) -> None:
        self._assist_running: bool = False
        self._assist_stop_event: threading.Event = threading.Event()
        self._assist_selected_alias: Optional[str] = None
        self._assist_user_picked: bool = False
        self._assist_results: dict[str, CheckResult] = {}
        self._assist_ctx: Optional[DiagnosisContext] = None
        self._assist_verdict: Optional[Verdict] = None
        self._assist_row_refs: dict[str, dict[str, ft.Control]] = {}
        self._assist_fix_in_flight: bool = False
        self._dns_backup: Optional[DnsBackup] = None

    # ------------------------------------------------------------------
    def _build_assistant_view(self) -> ft.Control:
        border = ft.OutlineInputBorder(border_radius=12)
        self._assist_iface_dd = ft.Dropdown(
            label="Interfaz a revisar",
            border=border,
            dense=True,
            width=340,
            options=[],
            on_select=self._on_assist_iface_change,
        )
        self._assist_run_btn = ft.FilledButton(
            "Diagnosticar conexión",
            icon=ft.Icons.HEALTH_AND_SAFETY,
            height=48,
            style=ft.ButtonStyle(text_style=ft.TextStyle(size=15, weight=ft.FontWeight.W_600)),
            on_click=self._on_assist_run_clicked,
        )
        self._assist_ring = ft.ProgressRing(width=22, height=22, stroke_width=2.5, visible=False)

        self._assist_undo_text = ft.Text("", size=13, color=ft.Colors.ON_TERTIARY_CONTAINER, expand=True)
        self._assist_undo_btn = ft.FilledTonalButton(
            "Deshacer cambio de DNS",
            icon=ft.Icons.UNDO,
            on_click=lambda _e: self._on_restore_dns_clicked(),
        )
        self._assist_undo_banner = ft.Container(
            visible=False,
            bgcolor=ft.Colors.TERTIARY_CONTAINER,
            border_radius=ft.BorderRadius.all(12),
            padding=ft.Padding.symmetric(horizontal=14, vertical=8),
            content=ft.Row(
                [
                    ft.Icon(ft.Icons.HISTORY, color=ft.Colors.ON_TERTIARY_CONTAINER, size=20),
                    self._assist_undo_text,
                    self._assist_undo_btn,
                ],
                spacing=10,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            ),
        )

        header = _outlined_card(
            ft.Column(
                controls=[
                    ft.Row(
                        controls=[
                            ft.Container(
                                width=52,
                                height=52,
                                border_radius=ft.BorderRadius.all(14),
                                bgcolor=ft.Colors.PRIMARY_CONTAINER,
                                alignment=ft.Alignment.CENTER,
                                content=ft.Icon(
                                    ft.Icons.HEALTH_AND_SAFETY, size=28, color=ft.Colors.ON_PRIMARY_CONTAINER
                                ),
                            ),
                            ft.Column(
                                [
                                    ft.Text("¿No tienes Internet?", size=20, weight=ft.FontWeight.W_600),
                                    ft.Text(
                                        "Revisa paso a paso el adaptador, el router, la salida a Internet, el DNS y la web, "
                                        "y te propone cómo arreglarlo. Las comprobaciones no cambian nada en tu equipo.",
                                        size=13,
                                        color=ft.Colors.ON_SURFACE_VARIANT,
                                    ),
                                ],
                                spacing=2,
                                expand=True,
                            ),
                        ],
                        spacing=14,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    ft.Row(
                        [self._assist_iface_dd, self._assist_run_btn, self._assist_ring],
                        spacing=14,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    self._assist_undo_banner,
                ],
                spacing=14,
            ),
            padding=18,
        )

        self._assist_checks_col = ft.Column(spacing=4)
        checks_card = _outlined_card(
            ft.Column(
                [
                    ft.Text("Comprobaciones", size=15, weight=ft.FontWeight.W_600),
                    self._assist_checks_col,
                ],
                spacing=8,
            ),
            padding=16,
            expand=True,
        )
        self._assist_verdict_host = ft.Container(width=400)
        self._render_assist_checks()
        self._render_assist_verdict()
        return ft.Column(
            controls=[
                header,
                ft.Row(
                    [checks_card, self._assist_verdict_host],
                    spacing=12,
                    vertical_alignment=ft.CrossAxisAlignment.START,
                ),
            ],
            spacing=12,
            scroll=ft.ScrollMode.AUTO,
            expand=True,
        )

    # ------------------------------------------------------------------
    def _assist_eligible(self) -> list[Any]:
        return [i for i in self._all_interfaces if not i.is_virtual or i.status == "Up"]

    def _default_route_alias(self) -> Optional[str]:
        """Interfaz con la ruta por defecto de menor métrica (o la primera Up con puerta de enlace)."""
        ifaces = {i.interface_index: i for i in self._all_interfaces}
        best = None
        for r in self._routes:
            if r.destination != "0.0.0.0/0":
                continue
            iface = ifaces.get(r.interface_index)
            if iface is None or iface.status != "Up":
                continue
            if best is None or r.metric < best[0]:
                best = (r.metric, iface.alias)
        if best:
            return best[1]
        for i in self._all_interfaces:
            if i.status == "Up" and i.ipv4 and i.gateway:
                return i.alias
        up = [i for i in self._all_interfaces if i.status == "Up"]
        return up[0].alias if up else (self._all_interfaces[0].alias if self._all_interfaces else None)

    def _sync_assistant_interfaces(self) -> None:
        eligible = self._assist_eligible()
        opts = []
        for i in eligible:
            detail = i.ipv4 or ("sin IP" if i.status == "Up" else "desconectado")
            opts.append(ft.DropdownOption(key=i.alias, text=f"{i.alias} — {detail}"))
        self._assist_iface_dd.options = opts
        aliases = [i.alias for i in eligible]
        if not self._assist_user_picked or self._assist_selected_alias not in aliases:
            self._assist_selected_alias = self._default_route_alias()
            if self._assist_selected_alias not in aliases:
                self._assist_selected_alias = aliases[0] if aliases else None
        self._assist_iface_dd.value = self._assist_selected_alias
        self._update_assist_controls()
        self._render_assist_undo_banner()

    def _on_assist_iface_change(self, e: ft.ControlEvent) -> None:
        self._assist_selected_alias = str(e.control.value or "") or None
        self._assist_user_picked = True

    def _update_assist_controls(self) -> None:
        busy = self._assist_running or self._assist_fix_in_flight
        self._assist_iface_dd.disabled = busy or not self._assist_iface_dd.options
        self._assist_run_btn.disabled = busy or not self._assist_selected_alias
        self._assist_ring.visible = busy
        self._assist_undo_btn.disabled = busy or not self._is_admin
        self._assist_undo_btn.tooltip = (
            None if self._is_admin else "Se requieren permisos de administrador"
        )

    def _render_assist_undo_banner(self) -> None:
        b = self._dns_backup
        if b is None:
            self._assist_undo_banner.visible = False
            return
        prev = "DNS automático (DHCP)" if b.mode == "dhcp" else ", ".join(b.servers)
        self._assist_undo_text.value = (
            f"Cambiaste el DNS de «{b.alias}» el {b.timestamp}. Antes usaba: {prev}."
        )
        self._assist_undo_banner.visible = True

    # ------------------------------------------------------------------
    def _render_assist_checks(self) -> None:
        self._assist_row_refs = {}
        rows: list[ft.Control] = []
        for key in CHECK_ORDER:
            res = self._assist_results.get(key) or CheckResult(key)
            rows.append(self._build_assist_row(res))
        self._assist_checks_col.controls = rows

    def _build_assist_row(self, res: CheckResult) -> ft.Control:
        icon_host = ft.Container(width=26, height=26, alignment=ft.Alignment.CENTER)
        title = ft.Text(res.title, size=14, weight=ft.FontWeight.W_600)
        status = ft.Text("", size=12, weight=ft.FontWeight.W_600)
        detail = ft.Text("", size=12, color=ft.Colors.ON_SURFACE_VARIANT, selectable=True)
        duration = ft.Text("", size=11, color=ft.Colors.ON_SURFACE_VARIANT)
        row = ft.Container(
            border_radius=ft.BorderRadius.all(12),
            padding=ft.Padding.symmetric(horizontal=10, vertical=8),
            content=ft.Row(
                [
                    icon_host,
                    ft.Column(
                        [ft.Row([title, status], spacing=8), detail],
                        spacing=2,
                        expand=True,
                    ),
                    duration,
                ],
                spacing=12,
                vertical_alignment=ft.CrossAxisAlignment.START,
            ),
        )
        self._assist_row_refs[res.key] = {
            "row": row,
            "icon": icon_host,
            "status": status,
            "detail": detail,
            "duration": duration,
        }
        self._style_assist_row(res)
        return row

    def _style_assist_row(self, res: CheckResult) -> None:
        refs = self._assist_row_refs.get(res.key)
        if refs is None:
            return
        if res.status == ts.RUNNING:
            refs["icon"].content = ft.ProgressRing(width=18, height=18, stroke_width=2.4)
            color = ft.Colors.PRIMARY
        else:
            icon, color = _STATUS_STYLE.get(res.status, _STATUS_STYLE[ts.PENDING])
            refs["icon"].content = ft.Icon(icon, size=22, color=color)
        refs["status"].value = ts.STATUS_LABELS.get(res.status, res.status)
        refs["status"].color = color
        refs["detail"].value = res.detail or ("" if res.status != ts.PENDING else "—")
        refs["duration"].value = (
            f"{res.duration_ms / 1000:.1f} s"
            if res.duration_ms is not None and res.duration_ms >= 1000
            else (f"{res.duration_ms:.0f} ms" if res.duration_ms is not None else "")
        )
        refs["row"].bgcolor = ft.Colors.SURFACE_CONTAINER_LOW if res.status == ts.RUNNING else None

    def _render_assist_verdict(self) -> None:
        v = self._assist_verdict
        if v is None:
            if self._assist_running:
                body: ft.Control = ft.Column(
                    [
                        ft.ProgressRing(width=36, height=36),
                        ft.Text("Analizando tu conexión...", size=14, color=ft.Colors.ON_SURFACE_VARIANT),
                    ],
                    horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                    spacing=14,
                )
            else:
                body = ft.Column(
                    [
                        ft.Icon(ft.Icons.TRAVEL_EXPLORE, size=48, color=ft.Colors.OUTLINE),
                        ft.Text("Sin diagnóstico todavía", size=16, weight=ft.FontWeight.W_600),
                        ft.Text(
                            "Pulsa «Diagnosticar conexión». Tarda entre 5 y 20 segundos.",
                            size=13,
                            color=ft.Colors.ON_SURFACE_VARIANT,
                            text_align=ft.TextAlign.CENTER,
                        ),
                    ],
                    horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                    spacing=8,
                )
            self._assist_verdict_host.content = _outlined_card(
                ft.Container(content=body, alignment=ft.Alignment.CENTER, padding=ft.Padding.symmetric(vertical=30)),
                padding=18,
            )
            return

        if v.severity == ts.OK:
            bg, fg, icon = ft.Colors.PRIMARY_CONTAINER, ft.Colors.ON_PRIMARY_CONTAINER, ft.Icons.VERIFIED
        elif v.severity == ts.WARN:
            bg, fg, icon = ft.Colors.TERTIARY_CONTAINER, ft.Colors.ON_TERTIARY_CONTAINER, ft.Icons.INFO_OUTLINE
        else:
            bg, fg, icon = ft.Colors.ERROR_CONTAINER, ft.Colors.ON_ERROR_CONTAINER, ft.Icons.REPORT_PROBLEM_OUTLINED

        items: list[ft.Control] = [
            ft.Row(
                [ft.Icon(icon, color=fg, size=28), ft.Text(v.title, size=17, weight=ft.FontWeight.W_700, color=fg, expand=True)],
                spacing=10,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            ),
            ft.Text(v.summary, size=13, color=fg),
        ]
        for hint in v.hints:
            items.append(
                ft.Row(
                    [ft.Icon(ft.Icons.CHEVRON_RIGHT, size=16, color=fg), ft.Text(hint, size=13, color=fg, expand=True)],
                    spacing=4,
                    vertical_alignment=ft.CrossAxisAlignment.START,
                )
            )
        verdict_box = ft.Container(
            bgcolor=bg,
            border_radius=ft.BorderRadius.all(14),
            padding=ft.Padding.all(16),
            content=ft.Column(items, spacing=8),
        )

        fix_controls: list[ft.Control] = []
        busy = self._assist_running or self._assist_fix_in_flight or self._busy_ops > 0
        for fix in v.fixes:
            needs_admin = fix.needs_admin and not self._is_admin
            btn_cls = ft.FilledButton if not fix_controls else ft.FilledTonalButton
            btn = btn_cls(
                fix.label,
                icon=_FIX_ICONS.get(fix.kind, ft.Icons.BUILD),
                disabled=busy or needs_admin,
                tooltip=(
                    "Se requieren permisos de administrador" if needs_admin else fix.description
                ),
                on_click=lambda _e, f=fix: self._on_assist_fix_clicked(f),
                style=(
                    ft.ButtonStyle(bgcolor=ft.Colors.ERROR, color=ft.Colors.ON_ERROR)
                    if fix.destructive and not needs_admin and not busy
                    else None
                ),
            )
            fix_controls.append(
                ft.Column(
                    [btn, ft.Text(fix.description, size=11, color=ft.Colors.ON_SURFACE_VARIANT)],
                    spacing=4,
                )
            )

        col: list[ft.Control] = [verdict_box]
        if fix_controls:
            col.append(ft.Text("Arreglos sugeridos", size=14, weight=ft.FontWeight.W_600))
            col.extend(fix_controls)
            if not self._is_admin and any(f.needs_admin for f in v.fixes):
                col.append(
                    ft.Text(
                        "Para aplicar arreglos, reinicia WinNetTools como administrador.",
                        size=12,
                        color=ft.Colors.ERROR,
                    )
                )
        col.append(
            ft.TextButton(
                "Volver a diagnosticar",
                icon=ft.Icons.REFRESH,
                disabled=busy,
                on_click=self._on_assist_run_clicked,
            )
        )
        self._assist_verdict_host.content = _outlined_card(ft.Column(col, spacing=12), padding=16)

    # ------------------------------------------------------------------
    def _assist_iface(self) -> Optional[Any]:
        return next((i for i in self._all_interfaces if i.alias == self._assist_selected_alias), None)

    def _on_assist_run_clicked(self, _e: Optional[ft.ControlEvent] = None) -> None:
        if self._assist_running or self._assist_fix_in_flight:
            return
        iface = self._assist_iface()
        if iface is None:
            self._show_snack("Elige una interfaz para diagnosticar.")
            return
        self._assist_running = True
        self._update_assist_controls()
        self.page.update()
        self.page.run_task(self._run_assistant_task, iface.alias)

    async def _run_assistant_task(self, alias: str) -> None:
        iface = next((i for i in self._all_interfaces if i.alias == alias), None)
        if iface is None:
            self._assist_running = False
            self._update_assist_controls()
            return
        ctx = DiagnosisContext(
            alias=iface.alias,
            interface_index=iface.interface_index,
            iface_type=iface.type,
            dhcp=iface.dhcp,
            ipv4=iface.ipv4,
            gateway=iface.gateway,
            dns=list(iface.dns),
            status=iface.status,
            ssid=iface.ssid,
        )
        stop_ev = threading.Event()
        self._assist_stop_event = stop_ev
        self._assist_running = True
        self._assist_ctx = ctx
        self._assist_results = {}
        self._assist_verdict = None
        self._render_assist_checks()
        self._render_assist_verdict()
        self._update_assist_controls()
        self._status_text.value = f"Diagnosticando la conexión de «{alias}»..."
        self.page.update()

        loop = asyncio.get_running_loop()

        def _on_update(res: CheckResult) -> None:
            snapshot = CheckResult(res.key, res.status, res.detail, res.duration_ms, dict(res.data))

            def _apply() -> None:
                if self._closed:
                    return
                self._assist_results[snapshot.key] = snapshot
                self._style_assist_row(snapshot)
                self.page.update()

            try:
                loop.call_soon_threadsafe(_apply)
            except RuntimeError:
                pass

        results: dict[str, CheckResult] = {}
        try:
            try:
                probes = self._provider.make_troubleshoot_probes()
                results = await asyncio.to_thread(ts.run_diagnosis, ctx, probes, _on_update, stop_ev)
            except Exception as exc:
                self._show_error_dialog("Asistente", f"No se pudo completar el diagnóstico: {exc}")
        finally:
            self._assist_running = False
            if not self._closed:
                await asyncio.sleep(0)  # deja aplicar las últimas actualizaciones en cola
                if results:
                    self._assist_results = results
                    self._assist_verdict = ts.compute_verdict(results, ctx)
                    self._status_text.value = f"Diagnóstico de «{alias}»: {self._assist_verdict.title}."
                    for res in results.values():
                        self._style_assist_row(res)
                self._render_assist_verdict()
                self._update_assist_controls()
                self.page.update()

    # ------------------------------------------------------------------
    # Arreglos
    # ------------------------------------------------------------------
    def _on_assist_fix_clicked(self, fix: FixSuggestion) -> None:
        if self._assist_fix_in_flight or self._assist_running:
            return
        if fix.kind == ts.FIX_OPEN_PORTAL:
            self.page.run_task(self._open_external_url, fix.params.get("url", ts.CAPTIVE_PORTAL_URL))
            return
        if fix.needs_admin and not self._is_admin:
            return
        warn = ""
        if fix.kind == ts.FIX_RESTART_ADAPTER:
            warn = "\n\nLa conexión se cortará unos segundos."
        elif fix.kind == ts.FIX_RESET_STACK:
            warn = (
                "\n\nAtención: después tendrás que reiniciar Windows. Se pierden ajustes de red "
                "personalizados (proxies de Winsock, configuraciones de VPN antiguas, etc.)."
            )
        elif fix.kind == ts.FIX_SET_DHCP:
            warn = "\n\nSe borrará la IP fija actual de la interfaz."
        self._open_confirm_dialog(
            fix.label,
            ft.Text(f"{fix.description}{warn}", size=13),
            "Aplicar",
            lambda: self.page.run_task(self._apply_fix_task, fix),
            destructive=fix.destructive or fix.kind == ts.FIX_RESTART_ADAPTER,
        )

    def _on_restore_dns_clicked(self) -> None:
        b = self._dns_backup
        if b is None or not self._is_admin or self._assist_fix_in_flight:
            return
        prev = "DNS automático (DHCP)" if b.mode == "dhcp" else ", ".join(b.servers)
        fix = FixSuggestion(ts.FIX_RESTORE_DNS, "Deshacer cambio de DNS", f"Vuelve a poner en «{b.alias}»: {prev}.")
        self._open_confirm_dialog(
            fix.label,
            ft.Text(fix.description, size=13),
            "Deshacer",
            lambda: self.page.run_task(self._apply_fix_task, fix),
        )

    async def _apply_fix_task(self, fix: FixSuggestion) -> None:
        if self._assist_fix_in_flight:
            return
        self._assist_fix_in_flight = True
        self._update_assist_controls()
        self._render_assist_verdict()
        self._set_busy(True, f"Aplicando: {fix.label}...")
        p = fix.params
        ok, msg = False, ""
        try:
            if fix.kind == ts.FIX_CHANGE_DNS:
                ok, msg = await asyncio.to_thread(
                    self._provider.change_dns, int(p["interface_index"]), str(p["alias"]), list(p["servers"])
                )
            elif fix.kind == ts.FIX_RESTORE_DNS:
                ok, msg = await asyncio.to_thread(self._provider.restore_dns)
            elif fix.kind == ts.FIX_RENEW_DHCP:
                ok, msg = await asyncio.to_thread(self._provider.renew_dhcp, str(p["alias"]), int(p["interface_index"]))
            elif fix.kind == ts.FIX_SET_DHCP:
                ok, msg = await asyncio.to_thread(self._provider.set_dhcp, str(p["alias"]), int(p["interface_index"]))
            elif fix.kind == ts.FIX_FLUSH_DNS:
                ok, msg = await asyncio.to_thread(self._provider.flush_dns_cache)
            elif fix.kind == ts.FIX_RESTART_ADAPTER:
                ok, msg = await asyncio.to_thread(
                    self._provider.restart_adapter, int(p["interface_index"]), str(p["alias"])
                )
            elif fix.kind == ts.FIX_RESET_STACK:
                ok, msg = await asyncio.to_thread(self._provider.reset_network_stack)
            else:
                ok, msg = False, f"Arreglo desconocido: {fix.kind}"
        except Exception as exc:
            ok, msg = False, str(exc)
        finally:
            self._assist_fix_in_flight = False
            self._set_busy(False)

        if self._closed:
            return
        try:
            self._dns_backup = await asyncio.to_thread(self._provider.load_dns_backup)
        except Exception:
            self._dns_backup = None
        if ok:
            self._show_snack(msg)
        else:
            self._show_error_dialog(fix.label, msg or "La operación no se completó.")
        if fix.kind in (ts.FIX_RENEW_DHCP, ts.FIX_RESTART_ADAPTER, ts.FIX_SET_DHCP):
            await asyncio.sleep(2.0)  # dar tiempo a que la interfaz vuelva a tener IP
        await self.refresh_interfaces(prefill_form=not self._form_dirty)
        self._render_assist_undo_banner()
        self._update_assist_controls()
        self._render_assist_verdict()
        self.page.update()
        # Volver a diagnosticar automáticamente (salvo el reset de pila, que exige reiniciar)
        if ok and fix.kind != ts.FIX_RESET_STACK and self._current_page_key == "assistant":
            self._on_assist_run_clicked(None)

    def _on_close_assistant(self) -> None:
        self._assist_stop_event.set()
