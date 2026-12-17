"""Interfaz gráfica principal de WinNetTools con Flet (Material Design 3)."""

from __future__ import annotations

import asyncio
import ctypes
import ipaddress
import os
import sys
import threading
import webbrowser
from datetime import datetime
from typing import Any, Callable, Iterable, Optional

import flet as ft

from winnettools import __app_name__, __version__
from winnettools.demo import DataProvider, get_data_provider, is_demo_mode
from winnettools.diag import (
    PingStats,
    validate_target as validate_diag_target,
)
from winnettools.netconfig import (
    parse_mask_or_prefix,
    validate_static_config,
)
from winnettools.netinfo import NetInterface
from winnettools.ports import (
    PortEntry,
    build_port_url,
    format_host_port,
    get_own_protected_pids,
    is_dev_entry,
    is_dev_port,
    is_entry_protected,
    is_system_port,
)
from winnettools.profiles import NetworkProfile
from winnettools.routes import (
    Route,
    classify_route_delete_warning,
    is_multicast_or_broadcast_route,
    validate_route_input,
)
from winnettools import updater
from winnettools.appdata import migrate_legacy_data
from winnettools.ui_assistant import AssistantViewMixin
from winnettools.ui_common import MONO_FONT, _badge_pill, _empty_state
from winnettools.ui_lanscan import LanScanViewMixin
from winnettools.ui_speedtest import SpeedtestViewMixin
from winnettools.ui_wifiscan import WifiScanViewMixin
from winnettools.wifi import WifiProfileDetails

SEED_COLOR = "#1A73E8"
APP_USER_MODEL_ID = "BlindForLove.WinNetTools"


def _set_windows_app_user_model_id() -> None:
    """Fija el AppUserModelID en Windows para que la barra de tareas use el icono propio."""
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_USER_MODEL_ID)
    except Exception:
        pass


def _resource_path(relative_path: str) -> str:
    """Devuelve la ruta absoluta de un recurso en desarrollo o empaquetado con PyInstaller."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return os.path.join(getattr(sys, "_MEIPASS"), relative_path)
    here = os.path.dirname(os.path.abspath(__file__))
    repo_root = os.path.abspath(os.path.join(here, "..", ".."))
    return os.path.join(repo_root, relative_path)


def _format_bytes(num_bytes: Optional[int]) -> str:
    if num_bytes is None:
        return "—"
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return "—"


def _iface_icon(iface_type: str) -> ft.IconData:
    if iface_type == "Ethernet":
        return ft.Icons.LAN
    if iface_type == "Wi-Fi":
        return ft.Icons.WIFI
    return ft.Icons.SETTINGS_ETHERNET


class WinNetToolsApp(SpeedtestViewMixin, AssistantViewMixin, LanScanViewMixin, WifiScanViewMixin):
    """Controlador principal de la aplicación Material Design 3 en Flet."""

    def __init__(self, page: ft.Page) -> None:
        self.page = page
        self.clipboard = ft.Clipboard()

        # Proveedor de datos (real o modo demostración)
        self._demo_mode: bool = is_demo_mode()
        self._provider: DataProvider = get_data_provider(self._demo_mode)

        # Estado general
        self._is_admin: bool = self._provider.is_admin()
        self._closed: bool = False
        self._busy_ops: int = 0
        self._elevating: bool = False
        self._refresh_in_flight: bool = False
        self._refresh_pending: bool = False
        self._refresh_pending_prefill: bool = False
        self._auto_refresh_enabled: bool = False
        self._auto_refresh_task: Optional[Any] = None
        self._auto_refresh_stop_event: Optional[asyncio.Event] = None
        self._auto_refresh_gen: int = 0
        self._show_virtual: bool = self._demo_mode and (
            os.environ.get("WINNETTOOLS_DEMO_VIRTUAL", "").strip().lower()
            in ("1", "true", "yes", "on")
        )

        # Navegación ("interfaces" | "assistant" | "wifi" | "profiles" | "routes" | "ports" | "diag"
        # | "speed" | "devices")
        self._has_wifi: bool = False
        self._current_page_key: str = "interfaces"
        self._nav_keys: list[str] = ["interfaces", "profiles", "routes", "ports", "diag"]

        # Estado de interfaces
        self._all_interfaces: list[NetInterface] = []
        self._interfaces: list[NetInterface] = []
        self._selected_alias: Optional[str] = None
        self._form_dirty: bool = False
        self._suppress_form_dirty: bool = False
        self._validation_touched: bool = False
        self._loaded_profile_name: Optional[str] = None

        # Estado de Wi-Fi
        self._wifi_profiles: list[str] = []
        self._wifi_connected_ssids: set[str] = set()
        self._wifi_details_cache: dict[str, WifiProfileDetails] = {}
        self._selected_wifi_name: Optional[str] = None
        self._wifi_card_refs: dict[str, dict[str, ft.Control]] = {}
        self._wifi_connect_btn: Optional[ft.Control] = None
        self._wifi_delete_btn: Optional[ft.Control] = None
        self._wifi_selected_is_gpo: bool = False
        self._selected_wifi_details: Optional[WifiProfileDetails] = None
        self._wifi_loaded_once: bool = False
        self._wifi_refresh_in_flight: bool = False
        self._wifi_refresh_pending: bool = False
        self._wifi_refresh_pending_auto: bool = True
        self._wifi_search_query: str = ""
        self._wifi_prefetch_task: Optional[Any] = None

        # Estado de perfiles IP
        self._ip_profiles: dict[str, NetworkProfile] = self._provider.load_ip_profiles()

        # Estado de rutas IPv4
        self._routes: list[Route] = []
        self._routes_loaded_once: bool = False
        self._routes_refresh_in_flight: bool = False
        self._routes_refresh_pending: bool = False
        self._routes_refresh_pending_silent: bool = True
        self._routes_filter_iface: str = "all"  # "all" o str(interface_index)
        self._routes_search_query: str = ""
        self._routes_hide_mcast_bcast: bool = True

        # Estado de puertos abiertos / conexiones activas
        self._ports_mode: str = "listening"  # "listening" | "established"
        self._ports_listening: list[PortEntry] = []
        self._ports_established: list[PortEntry] = []
        self._ports_loaded_once: bool = False
        self._ports_established_loaded_once: bool = False
        self._ports_refresh_in_flight: bool = False
        self._ports_refresh_pending: bool = False
        self._ports_refresh_pending_silent: bool = True
        self._ports_search_query: str = ""
        self._ports_filter_tcp: bool = True
        self._ports_filter_udp: bool = True
        self._ports_filter_localhost: bool = False
        self._ports_filter_dev: bool = False
        self._ports_hide_system: bool = True
        self._ports_sort_col: int = 0
        self._ports_sort_asc: bool = True

        # Estado de diagnóstico (ping / tracert)
        self._diag_selected_alias: Optional[str] = None
        self._diag_running: bool = False
        self._diag_mode: Optional[str] = None  # "ping" | "tracert" | None
        self._diag_stop_event: threading.Event = threading.Event()
        self._diag_active_events: set[threading.Event] = set()
        self._diag_stats: PingStats = PingStats()
        self._diag_max_console_lines: int = 500

        # v1.1.0: velocidad, asistente, dispositivos y Wi-Fi cercanas
        self._init_speed_state()
        self._init_assistant_state()
        self._init_lan_state()
        self._init_wifi_scan_state()
        try:
            self._dns_backup = self._provider.load_dns_backup()
        except Exception:
            self._dns_backup = None

        self._configure_page()
        self._build_ui()

    # ------------------------------------------------------------------
    # Configuración de ventana y tema Material 3
    # ------------------------------------------------------------------
    def _configure_page(self) -> None:
        self.page.title = __app_name__
        self.page.padding = 0
        self.page.theme = ft.Theme(color_scheme_seed=SEED_COLOR, use_material3=True)
        self.page.dark_theme = ft.Theme(color_scheme_seed=SEED_COLOR, use_material3=True)
        theme_override = os.environ.get("WINNETTOOLS_THEME", "").strip().lower()
        if theme_override == "dark":
            self.page.theme_mode = ft.ThemeMode.DARK
        elif theme_override == "light":
            self.page.theme_mode = ft.ThemeMode.LIGHT
        else:
            self.page.theme_mode = ft.ThemeMode.SYSTEM

        win_w, win_h = 1180, 760
        size_override = os.environ.get("WINNETTOOLS_WINDOW_SIZE", "").strip().lower()
        if "x" in size_override:
            parts = size_override.split("x", 1)
            try:
                cand_w, cand_h = int(parts[0]), int(parts[1])
                if cand_w >= 900 and cand_h >= 600:
                    win_w, win_h = cand_w, cand_h
            except ValueError:
                pass
        self.page.window.width = win_w
        self.page.window.height = win_h
        self.page.window.min_width = 900
        self.page.window.min_height = 600

        icon_path = os.path.abspath(_resource_path(os.path.join("assets", "icon.ico")))
        if os.path.isfile(icon_path):
            self.page.window.icon = icon_path

        self.page.on_close = self._on_page_close
        self.page.on_disconnect = self._on_page_close
        self.page.on_platform_brightness_change = self._on_platform_brightness_change

    def _is_dark_effective(self) -> bool:
        if self.page.theme_mode == ft.ThemeMode.DARK:
            return True
        if self.page.theme_mode == ft.ThemeMode.LIGHT:
            return False
        return self.page.platform_brightness == ft.Brightness.DARK

    def _update_theme_toggle_icon(self) -> None:
        if self._is_dark_effective():
            self._theme_btn.icon = ft.Icons.LIGHT_MODE
            self._theme_btn.tooltip = "Cambiar a tema claro"
        else:
            self._theme_btn.icon = ft.Icons.DARK_MODE
            self._theme_btn.tooltip = "Cambiar a tema oscuro"

    def _on_platform_brightness_change(self, _e: ft.ControlEvent) -> None:
        self._update_theme_toggle_icon()
        if self._current_page_key == "ports":
            self._render_ports_view()
        self.page.update()

    def _on_toggle_theme(self, _e: ft.ControlEvent) -> None:
        if self._is_dark_effective():
            self.page.theme_mode = ft.ThemeMode.LIGHT
        else:
            self.page.theme_mode = ft.ThemeMode.DARK
        self._update_theme_toggle_icon()
        if self._current_page_key == "ports":
            self._render_ports_view()
        self.page.update()

    def _on_page_close(self, _e: Optional[ft.ControlEvent] = None) -> None:
        self._closed = True
        self._auto_refresh_enabled = False
        self._diag_stop_event.set()
        for ev in list(self._diag_active_events):
            ev.set()
        if self._auto_refresh_stop_event is not None:
            self._auto_refresh_stop_event.set()
        self._auto_refresh_task = None
        if self._wifi_prefetch_task is not None:
            self._wifi_prefetch_task.cancel()
            self._wifi_prefetch_task = None
        self._on_close_speed()
        self._on_close_assistant()
        self._on_close_lan()
        self._on_close_wifi_scan()

    # ------------------------------------------------------------------
    # Construcción de la estructura principal
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        # AppBar superior Material 3
        if self._is_admin:
            admin_chip = ft.Chip(
                label=ft.Text(
                    "Administrador",
                    size=12,
                    weight=ft.FontWeight.W_600,
                    color=ft.Colors.ON_PRIMARY_CONTAINER,
                ),
                leading=ft.Icon(ft.Icons.SHIELD, size=17, color=ft.Colors.ON_PRIMARY_CONTAINER),
                bgcolor=ft.Colors.PRIMARY_CONTAINER,
                disabled_color=ft.Colors.PRIMARY_CONTAINER,
                border_side=ft.BorderSide(0, ft.Colors.TRANSPARENT),
                on_click=lambda _e: self._show_snack("Ejecutando con privilegios de administrador."),
            )
        else:
            admin_chip = ft.Chip(
                label=ft.Text(
                    "Solo lectura",
                    size=12,
                    weight=ft.FontWeight.W_600,
                    color=ft.Colors.ON_ERROR_CONTAINER,
                ),
                leading=ft.Icon(
                    ft.Icons.WARNING_AMBER,
                    size=17,
                    color=ft.Colors.ON_ERROR_CONTAINER,
                ),
                bgcolor=ft.Colors.ERROR_CONTAINER,
                disabled_color=ft.Colors.ERROR_CONTAINER,
                border_side=ft.BorderSide(0, ft.Colors.TRANSPARENT),
                tooltip="Haz clic para reiniciar como administrador",
                on_click=self._on_restart_as_admin,
            )

        self._virtual_switch = ft.Switch(
            value=self._show_virtual,
            on_change=self._on_toggle_virtual,
            scale=0.85,
        )
        self._auto_switch = ft.Switch(
            value=False,
            on_change=self._on_toggle_auto_refresh,
            scale=0.85,
        )
        self._refresh_btn = ft.IconButton(
            icon=ft.Icons.REFRESH,
            tooltip="Actualizar ahora",
            on_click=self._on_manual_refresh,
        )
        self._theme_btn = ft.IconButton(
            icon=ft.Icons.DARK_MODE,
            tooltip="Cambiar tema claro/oscuro",
            on_click=self._on_toggle_theme,
        )
        self._update_theme_toggle_icon()

        icon_png_path = _resource_path(os.path.join("assets", "icon.png"))
        leading_control: ft.Control = (
            ft.Image(src="icon.png", width=28, height=28, fit=ft.BoxFit.CONTAIN)
            if os.path.isfile(icon_png_path)
            else ft.Icon(ft.Icons.HUB, color=ft.Colors.PRIMARY, size=24)
        )

        self.page.appbar = ft.AppBar(
            leading=ft.Container(
                content=leading_control,
                alignment=ft.Alignment.CENTER,
            ),
            leading_width=52,
            title=ft.Text(__app_name__, size=20, weight=ft.FontWeight.W_600),
            center_title=False,
            bgcolor=ft.Colors.SURFACE_CONTAINER_LOW,
            elevation=0,
            actions_padding=ft.Padding.only(right=12),
            actions=[
                admin_chip,
                ft.Container(width=8),
                ft.Row(
                    [
                        ft.Text("Mostrar virtuales", size=13, color=ft.Colors.ON_SURFACE_VARIANT),
                        self._virtual_switch,
                    ],
                    spacing=2,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                ),
                ft.Container(width=8),
                ft.Container(
                    tooltip="Auto-actualizar cada 5 segundos",
                    content=ft.Row(
                        [
                            ft.Text("Auto", size=13, color=ft.Colors.ON_SURFACE_VARIANT),
                            self._auto_switch,
                        ],
                        spacing=2,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                ),
                ft.Container(width=4),
                self._refresh_btn,
                self._theme_btn,
                ft.IconButton(
                    icon=ft.Icons.INFO_OUTLINE,
                    tooltip="Acerca de y actualizaciones",
                    on_click=self._on_open_about_dialog,
                ),
            ],
        )

        # FABs extendidos según la página activa
        self._save_profile_fab = ft.FloatingActionButton(
            icon=ft.Icons.ADD,
            content="Guardar perfil actual",
            on_click=self._on_open_save_profile_dialog,
        )
        self._add_route_fab = ft.FloatingActionButton(
            icon=ft.Icons.ADD,
            content="Añadir ruta",
            disabled=not self._is_admin,
            tooltip=(
                "Añadir ruta IPv4"
                if self._is_admin
                else "Se requieren permisos de administrador para añadir rutas"
            ),
            on_click=self._on_open_add_route_dialog,
        )
        self.page.floating_action_button = None

        # Barra de progreso lineal indeterminada global
        self._global_progress = ft.ProgressBar(
            height=3,
            visible=False,
            bgcolor=ft.Colors.TRANSPARENT,
        )

        # Banner superior estilo MaterialBanner si no hay privilegios de administrador
        self._admin_banner = ft.Container(
            visible=not self._is_admin,
            bgcolor=ft.Colors.ERROR_CONTAINER,
            padding=ft.Padding.symmetric(horizontal=20, vertical=10),
            border=ft.Border.only(bottom=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT)),
            content=ft.Row(
                controls=[
                    ft.Icon(
                        ft.Icons.ADMIN_PANEL_SETTINGS,
                        color=ft.Colors.ON_ERROR_CONTAINER,
                        size=22,
                    ),
                    ft.Text(
                        "Modo solo lectura — se necesitan permisos de administrador para aplicar cambios",
                        color=ft.Colors.ON_ERROR_CONTAINER,
                        size=13,
                        weight=ft.FontWeight.W_500,
                        expand=True,
                    ),
                    ft.TextButton(
                        "Reiniciar como administrador",
                        icon=ft.Icons.SHIELD,
                        on_click=self._on_restart_as_admin,
                        style=ft.ButtonStyle(color=ft.Colors.ON_ERROR_CONTAINER),
                    ),
                ],
                spacing=12,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            ),
        )

        # Banner de actualización disponible (oculto hasta que se detecte una)
        self._update_info: Optional[updater.UpdateInfo] = None
        self._update_in_progress = False
        self._update_text = ft.Text(
            "",
            color=ft.Colors.ON_PRIMARY_CONTAINER,
            size=13,
            weight=ft.FontWeight.W_500,
            expand=True,
        )
        self._update_progress = ft.ProgressBar(width=160, value=0, visible=False)
        self._update_btn = ft.FilledButton(
            "Actualizar ahora",
            icon=ft.Icons.SYSTEM_UPDATE_ALT,
            on_click=self._on_update_now,
        )
        self._update_banner = ft.Container(
            visible=False,
            bgcolor=ft.Colors.PRIMARY_CONTAINER,
            padding=ft.Padding.symmetric(horizontal=20, vertical=8),
            border=ft.Border.only(bottom=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT)),
            content=ft.Row(
                controls=[
                    ft.Icon(ft.Icons.NEW_RELEASES, color=ft.Colors.ON_PRIMARY_CONTAINER, size=22),
                    self._update_text,
                    self._update_progress,
                    ft.TextButton(
                        "Novedades",
                        on_click=self._on_open_release_notes,
                        style=ft.ButtonStyle(color=ft.Colors.ON_PRIMARY_CONTAINER),
                    ),
                    self._update_btn,
                    ft.IconButton(
                        icon=ft.Icons.CLOSE,
                        tooltip="Ocultar",
                        icon_color=ft.Colors.ON_PRIMARY_CONTAINER,
                        on_click=self._on_dismiss_update_banner,
                    ),
                ],
                spacing=12,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            ),
        )

        # NavigationRail izquierdo
        self._nav_rail = ft.NavigationRail(
            selected_index=0,
            label_type=ft.NavigationRailLabelType.ALL,
            min_width=88,
            group_alignment=-0.95,
            bgcolor=ft.Colors.SURFACE_CONTAINER_LOW,
            destinations=self._build_nav_destinations(),
            on_change=self._on_nav_change,
        )

        # Construir las páginas
        self._interfaces_view = self._build_interfaces_view()
        self._wifi_view = self._wrap_wifi_view(self._build_wifi_view())
        self._profiles_view = self._build_profiles_view()
        self._routes_view = self._build_routes_view()
        self._ports_view = self._build_ports_view()
        self._diag_view = self._build_diag_view()
        self._assistant_view = self._build_assistant_view()
        self._speed_view = self._build_speed_view()
        self._lan_view = self._build_lan_view()

        self._page_host = ft.Container(
            content=self._interfaces_view,
            expand=True,
            padding=ft.Padding.all(20),
        )

        # Barra de estado discreta inferior
        self._status_text = ft.Text(
            "Listo",
            size=12,
            color=ft.Colors.ON_SURFACE_VARIANT,
            expand=True,
        )
        self._timestamp_text = ft.Text(
            f"v{__version__}",
            size=12,
            color=ft.Colors.ON_SURFACE_VARIANT,
        )
        status_bar = ft.Container(
            bgcolor=ft.Colors.SURFACE_CONTAINER_LOW,
            border=ft.Border.only(top=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT)),
            padding=ft.Padding.symmetric(horizontal=20, vertical=6),
            content=ft.Row(
                [self._status_text, self._timestamp_text],
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            ),
        )

        body = ft.Row(
            controls=[
                self._nav_rail,
                ft.VerticalDivider(width=1, thickness=1, color=ft.Colors.OUTLINE_VARIANT),
                ft.Column(
                    controls=[
                        self._admin_banner,
                        self._update_banner,
                        self._global_progress,
                        self._page_host,
                        status_bar,
                    ],
                    spacing=0,
                    expand=True,
                ),
            ],
            spacing=0,
            expand=True,
        )

        # Capturas para la documentación (solo en modo demo): se envuelve todo, incluida la
        # barra superior, en un control Screenshot que se guarda como PNG al terminar.
        self._screenshot_ctrl: Optional[ft.Screenshot] = None
        if self._demo_mode and os.environ.get("WINNETTOOLS_DEMO_SCREENSHOT", "").strip():
            appbar = self.page.appbar
            self.page.appbar = None
            self._screenshot_ctrl = ft.Screenshot(
                content=ft.Container(
                    bgcolor=ft.Colors.SURFACE,
                    content=ft.Column(
                        [ft.Container(content=appbar, height=56), body],
                        spacing=0,
                        expand=True,
                    ),
                )
            )
            self.page.add(ft.Container(content=self._screenshot_ctrl, expand=True))
        else:
            self.page.add(body)

    def _build_nav_destinations(self) -> list[ft.NavigationRailDestination]:
        dests = [
            ft.NavigationRailDestination(
                icon=ft.Icons.LAN_OUTLINED,
                selected_icon=ft.Icons.LAN,
                label="Interfaces",
            ),
        ]
        self._nav_keys = ["interfaces"]
        dests.append(
            ft.NavigationRailDestination(
                icon=ft.Icons.HEALTH_AND_SAFETY_OUTLINED,
                selected_icon=ft.Icons.HEALTH_AND_SAFETY,
                label="Asistente",
            )
        )
        self._nav_keys.append("assistant")
        if self._has_wifi:
            dests.append(
                ft.NavigationRailDestination(
                    icon=ft.Icons.WIFI_OUTLINED,
                    selected_icon=ft.Icons.WIFI,
                    label="Wi-Fi",
                )
            )
            self._nav_keys.append("wifi")
        dests.append(
            ft.NavigationRailDestination(
                icon=ft.Icons.BOOKMARK_BORDER,
                selected_icon=ft.Icons.BOOKMARK,
                label="Perfiles",
            )
        )
        self._nav_keys.append("profiles")
        dests.append(
            ft.NavigationRailDestination(
                icon=ft.Icons.ALT_ROUTE,
                selected_icon=ft.Icons.ALT_ROUTE,
                label="Rutas",
            )
        )
        self._nav_keys.append("routes")
        dests.append(
            ft.NavigationRailDestination(
                icon=ft.Icons.SETTINGS_INPUT_COMPONENT_OUTLINED,
                selected_icon=ft.Icons.SETTINGS_INPUT_COMPONENT,
                label="Puertos",
            )
        )
        self._nav_keys.append("ports")
        dests.append(
            ft.NavigationRailDestination(
                icon=ft.Icons.NETWORK_PING,
                selected_icon=ft.Icons.NETWORK_PING,
                label="Diagnóstico",
            )
        )
        self._nav_keys.append("diag")
        dests.append(
            ft.NavigationRailDestination(
                icon=ft.Icons.SPEED_OUTLINED,
                selected_icon=ft.Icons.SPEED,
                label="Velocidad",
            )
        )
        self._nav_keys.append("speed")
        dests.append(
            ft.NavigationRailDestination(
                icon=ft.Icons.DEVICES_OUTLINED,
                selected_icon=ft.Icons.DEVICES,
                label="Dispositivos",
            )
        )
        self._nav_keys.append("devices")
        return dests

    def _sync_navigation_rail(self) -> None:
        self._nav_rail.destinations = self._build_nav_destinations()
        if self._current_page_key not in self._nav_keys:
            self._current_page_key = "interfaces"
        self._nav_rail.selected_index = self._nav_keys.index(self._current_page_key)
        self._apply_current_page()

    def _apply_current_page(self) -> None:
        if self._current_page_key == "wifi" and self._has_wifi:
            self._page_host.content = self._wifi_view
            self.page.floating_action_button = None
        elif self._current_page_key == "profiles":
            self._render_profiles_page()
            self._page_host.content = self._profiles_view
            self.page.floating_action_button = self._save_profile_fab
        elif self._current_page_key == "routes":
            self._render_routes_view()
            self._page_host.content = self._routes_view
            self._add_route_fab.disabled = (not self._is_admin) or (self._busy_ops > 0)
            self.page.floating_action_button = self._add_route_fab
        elif self._current_page_key == "ports":
            self._render_ports_view()
            self._page_host.content = self._ports_view
            self.page.floating_action_button = None
        elif self._current_page_key == "diag":
            self._sync_diag_interfaces()
            self._page_host.content = self._diag_view
            self.page.floating_action_button = None
        elif self._current_page_key == "assistant":
            self._sync_assistant_interfaces()
            self._render_assist_verdict()
            self._page_host.content = self._assistant_view
            self.page.floating_action_button = None
        elif self._current_page_key == "speed":
            self._sync_speed_interfaces()
            self._page_host.content = self._speed_view
            self.page.floating_action_button = None
        elif self._current_page_key == "devices":
            self._sync_lan_interfaces()
            self._render_lan_table()
            self._page_host.content = self._lan_view
            self.page.floating_action_button = None
        else:
            self._page_host.content = self._interfaces_view
            self.page.floating_action_button = None

    def _switch_to_page(self, key: str) -> None:
        if key not in self._nav_keys:
            return
        self._current_page_key = key
        self._nav_rail.selected_index = self._nav_keys.index(key)
        self._apply_current_page()
        self.page.update()
        if key == "wifi" and self._wifi_segment == "nearby" and not self._wifi_scan_loaded_once:
            self.page.run_task(self.refresh_wifi_scan)
        elif key == "wifi" and not self._wifi_loaded_once:
            self.page.run_task(self.refresh_wifi_profiles)
        elif key == "speed" and not self._speed_history_loaded:
            self.page.run_task(self.load_speed_history)
        elif key == "assistant" and not self._routes_loaded_once:
            self.page.run_task(self.refresh_routes, True)
        elif key == "routes" and not self._routes_loaded_once:
            self.page.run_task(self.refresh_routes)
        elif key == "ports":
            if self._ports_mode == "listening" and not self._ports_loaded_once:
                self.page.run_task(self.refresh_ports)
            elif self._ports_mode == "established" and not self._ports_established_loaded_once:
                self.page.run_task(self.refresh_ports)

    def _on_nav_change(self, e: ft.ControlEvent) -> None:
        idx = e.control.selected_index
        if idx is not None and 0 <= idx < len(self._nav_keys):
            self._switch_to_page(self._nav_keys[idx])

    # ------------------------------------------------------------------
    # Vista 1: Interfaces de red (Master-Detail)
    # ------------------------------------------------------------------
    def _build_interfaces_view(self) -> ft.Control:
        # Columna izquierda: lista de tarjetas
        self._iface_count_badge = _badge_pill(
            "0", ft.Colors.SECONDARY_CONTAINER, ft.Colors.ON_SECONDARY_CONTAINER
        )
        self._iface_list_col = ft.Column(
            spacing=10,
            scroll=ft.ScrollMode.AUTO,
            expand=True,
        )

        left_column = ft.Container(
            width=345,
            content=ft.Column(
                controls=[
                    ft.Row(
                        controls=[
                            ft.Text(
                                "Interfaces de red",
                                size=16,
                                weight=ft.FontWeight.W_600,
                                expand=True,
                            ),
                            self._iface_count_badge,
                        ],
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    ft.Container(height=4),
                    self._iface_list_col,
                ],
                spacing=8,
                expand=True,
            ),
        )

        # Columna derecha: Detalle + Formulario IPv4
        self._iface_detail_host = ft.Container()
        self._config_card = self._build_ipv4_config_card()

        self._iface_right_col = ft.Column(
            controls=[
                self._iface_detail_host,
                self._config_card,
            ],
            spacing=16,
            scroll=ft.ScrollMode.AUTO,
            expand=True,
        )

        return ft.Row(
            controls=[
                left_column,
                ft.Container(width=12),
                self._iface_right_col,
            ],
            spacing=0,
            expand=True,
            vertical_alignment=ft.CrossAxisAlignment.STRETCH,
        )

    def _build_ipv4_config_card(self) -> ft.Control:
        self._loaded_profile_badge = ft.Container(visible=False)

        self._mode_seg = ft.SegmentedButton(
            selected=["dhcp"],
            allow_empty_selection=False,
            allow_multiple_selection=False,
            on_change=self._on_mode_changed,
            segments=[
                ft.Segment(
                    value="dhcp",
                    label=ft.Text("DHCP"),
                    icon=ft.Icon(ft.Icons.AUTO_MODE),
                ),
                ft.Segment(
                    value="static",
                    label=ft.Text("Manual"),
                    icon=ft.Icon(ft.Icons.TUNE),
                ),
            ],
        )

        field_border = ft.OutlineInputBorder(border_radius=12)

        self._ip_field = ft.TextField(
            label="Dirección IP",
            hint_text="Ej. 192.168.1.50",
            border=field_border,
            text_style=ft.TextStyle(font_family=MONO_FONT),
            on_change=self._on_form_field_change,
            expand=True,
        )
        self._mask_field = ft.TextField(
            label="Máscara o /prefijo",
            hint_text="Ej. 255.255.255.0 o /24",
            border=field_border,
            text_style=ft.TextStyle(font_family=MONO_FONT),
            on_change=self._on_form_field_change,
            expand=True,
        )
        self._gw_field = ft.TextField(
            label="Puerta de enlace (opcional)",
            hint_text="Ej. 192.168.1.1",
            border=field_border,
            text_style=ft.TextStyle(font_family=MONO_FONT),
            on_change=self._on_form_field_change,
            expand=True,
        )
        self._dns1_field = ft.TextField(
            label="DNS primario (opcional)",
            hint_text="Ej. 1.1.1.1",
            border=field_border,
            text_style=ft.TextStyle(font_family=MONO_FONT),
            on_change=self._on_form_field_change,
            expand=True,
        )
        self._dns2_field = ft.TextField(
            label="DNS secundario (opcional)",
            hint_text="Ej. 8.8.8.8",
            border=field_border,
            text_style=ft.TextStyle(font_family=MONO_FONT),
            on_change=self._on_form_field_change,
            expand=True,
        )

        self._manual_fields = [
            self._ip_field,
            self._mask_field,
            self._gw_field,
            self._dns1_field,
            self._dns2_field,
        ]

        self._form_error_banner = ft.Text(
            "",
            size=12,
            color=ft.Colors.ERROR,
            visible=False,
        )

        self._apply_btn = ft.FilledButton(
            "Aplicar",
            icon=ft.Icons.CHECK,
            on_click=self._on_apply_clicked,
        )
        self._renew_btn = ft.OutlinedButton(
            "Renovar IP",
            icon=ft.Icons.SYNC,
            on_click=self._on_renew_clicked,
        )
        self._release_btn = ft.TextButton(
            "Liberar IP",
            icon=ft.Icons.LINK_OFF,
            on_click=self._on_release_clicked,
            style=ft.ButtonStyle(color=ft.Colors.ERROR),
        )
        self._action_ring = ft.ProgressRing(
            width=20,
            height=20,
            stroke_width=2.5,
            visible=False,
        )

        return ft.Card(
            variant=ft.CardVariant.OUTLINED,
            bgcolor=ft.Colors.SURFACE_CONTAINER_LOWEST,
            shape=ft.RoundedRectangleBorder(
                radius=16,
                side=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT),
            ),
            margin=0,
            content=ft.Container(
                padding=ft.Padding.all(20),
                content=ft.Column(
                    controls=[
                        ft.Row(
                            controls=[
                                ft.Icon(ft.Icons.TUNE, color=ft.Colors.PRIMARY, size=22),
                                ft.Text(
                                    "Configuración IPv4",
                                    size=16,
                                    weight=ft.FontWeight.W_600,
                                    expand=True,
                                ),
                                self._loaded_profile_badge,
                                self._mode_seg,
                            ],
                            spacing=10,
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        ),
                        ft.Divider(height=1, color=ft.Colors.OUTLINE_VARIANT),
                        ft.Row(
                            controls=[self._ip_field, self._mask_field],
                            spacing=14,
                            vertical_alignment=ft.CrossAxisAlignment.START,
                        ),
                        ft.Row(
                            controls=[self._gw_field, self._dns1_field],
                            spacing=14,
                            vertical_alignment=ft.CrossAxisAlignment.START,
                        ),
                        ft.Row(
                            controls=[self._dns2_field, ft.Container(expand=True)],
                            spacing=14,
                            vertical_alignment=ft.CrossAxisAlignment.START,
                        ),
                        self._form_error_banner,
                        ft.Row(
                            controls=[
                                self._apply_btn,
                                self._renew_btn,
                                self._release_btn,
                                self._action_ring,
                            ],
                            spacing=12,
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        ),
                    ],
                    spacing=12,
                ),
            ),
        )

    def _build_interface_card(self, iface: NetInterface) -> ft.Control:
        is_selected = iface.alias == self._selected_alias
        base_bg = (
            ft.Colors.PRIMARY_CONTAINER
            if is_selected
            else ft.Colors.SURFACE_CONTAINER_LOW
        )
        border_color = ft.Colors.PRIMARY if is_selected else ft.Colors.OUTLINE_VARIANT
        border_width = 1.5 if is_selected else 1.0
        title_color = ft.Colors.ON_PRIMARY_CONTAINER if is_selected else ft.Colors.ON_SURFACE
        sub_color = (
            ft.Colors.ON_PRIMARY_CONTAINER
            if is_selected
            else ft.Colors.ON_SURFACE_VARIANT
        )

        dot_color = ft.Colors.GREEN_600 if iface.status == "Up" else ft.Colors.OUTLINE
        ip_text = (
            f"{iface.ipv4}/{iface.prefix}"
            if iface.ipv4 and iface.prefix is not None
            else (iface.ipv4 or "Sin IP")
        )
        mode_chip = _badge_pill(
            "DHCP" if iface.dhcp else "Estática",
            ft.Colors.SECONDARY_CONTAINER if iface.dhcp else ft.Colors.TERTIARY_CONTAINER,
            ft.Colors.ON_SECONDARY_CONTAINER if iface.dhcp else ft.Colors.ON_TERTIARY_CONTAINER,
        )

        title_str = iface.alias
        if iface.type == "Wi-Fi" and iface.ssid:
            title_str = f"{iface.alias} · {iface.ssid}"

        card_container = ft.Container(
            bgcolor=base_bg,
            border=ft.Border.all(border_width, border_color),
            border_radius=ft.BorderRadius.all(16),
            padding=ft.Padding.symmetric(horizontal=16, vertical=14),
            ink=True,
            animate=ft.Animation(140, ft.AnimationCurve.EASE_OUT),
            on_click=lambda _e, alias=iface.alias: self._on_select_interface(alias),
            content=ft.Row(
                controls=[
                    ft.Container(
                        width=40,
                        height=40,
                        border_radius=ft.BorderRadius.all(12),
                        bgcolor=(
                            ft.Colors.PRIMARY
                            if is_selected
                            else ft.Colors.SURFACE_CONTAINER_HIGH
                        ),
                        alignment=ft.Alignment.CENTER,
                        content=ft.Icon(
                            _iface_icon(iface.type),
                            size=20,
                            color=(
                                ft.Colors.ON_PRIMARY
                                if is_selected
                                else ft.Colors.ON_SURFACE_VARIANT
                            ),
                        ),
                    ),
                    ft.Column(
                        controls=[
                            ft.Row(
                                controls=[
                                    ft.Text(
                                        title_str,
                                        size=14,
                                        weight=ft.FontWeight.W_600,
                                        color=title_color,
                                        max_lines=1,
                                        overflow=ft.TextOverflow.ELLIPSIS,
                                        expand=True,
                                    ),
                                    mode_chip,
                                ],
                                spacing=8,
                                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                            ),
                            ft.Text(
                                iface.description or "Sin descripción",
                                size=12,
                                color=sub_color,
                                max_lines=1,
                                overflow=ft.TextOverflow.ELLIPSIS,
                            ),
                            ft.Row(
                                controls=[
                                    ft.Container(
                                        width=8,
                                        height=8,
                                        border_radius=ft.BorderRadius.all(4),
                                        bgcolor=dot_color,
                                    ),
                                    ft.Text(
                                        ip_text,
                                        size=12,
                                        font_family=MONO_FONT,
                                        color=title_color,
                                        max_lines=1,
                                        overflow=ft.TextOverflow.ELLIPSIS,
                                        expand=True,
                                    ),
                                ],
                                spacing=6,
                                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                            ),
                        ],
                        spacing=4,
                        expand=True,
                    ),
                ],
                spacing=12,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            ),
        )

        if not is_selected:
            def _on_hover(e: ft.ControlEvent, container: ft.Container = card_container) -> None:
                container.bgcolor = (
                    ft.Colors.SURFACE_CONTAINER_HIGH
                    if e.data == "true" or e.data is True
                    else ft.Colors.SURFACE_CONTAINER_LOW
                )
                container.update()

            card_container.on_hover = _on_hover

        return card_container

    def _build_detail_tile(
        self,
        icon: ft.IconData,
        label: str,
        value: str,
        *,
        monospace: bool = False,
        copy_value: Optional[str] = None,
    ) -> ft.Control:
        trailing: Optional[ft.Control] = None
        if copy_value:
            trailing = ft.IconButton(
                icon=ft.Icons.CONTENT_COPY,
                icon_size=18,
                tooltip=f"Copiar {label.lower()}",
                on_click=lambda _e, v=copy_value, lbl=label: self.page.run_task(
                    self._copy_to_clipboard, v, f"{lbl} copiado al portapapeles"
                ),
            )
        return ft.ListTile(
            leading=ft.Icon(icon, size=20, color=ft.Colors.ON_SURFACE_VARIANT),
            title=ft.Text(label, size=12, color=ft.Colors.ON_SURFACE_VARIANT),
            subtitle=ft.Text(
                value or "—",
                size=14,
                weight=ft.FontWeight.W_500,
                color=ft.Colors.ON_SURFACE,
                font_family=MONO_FONT if monospace else None,
                selectable=True,
            ),
            trailing=trailing,
            dense=True,
            min_vertical_padding=2,
            content_padding=ft.Padding.symmetric(horizontal=6, vertical=0),
        )

    def _build_interface_detail_card(self, iface: Optional[NetInterface]) -> ft.Control:
        if iface is None:
            return ft.Card(
                variant=ft.CardVariant.OUTLINED,
                bgcolor=ft.Colors.SURFACE_CONTAINER_LOWEST,
                shape=ft.RoundedRectangleBorder(
                    radius=16,
                    side=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT),
                ),
                margin=0,
                content=_empty_state(
                    ft.Icons.LAN_OUTLINED,
                    "Ninguna interfaz seleccionada",
                    "Selecciona un adaptador de red a la izquierda para consultar su estado y editar su configuración IPv4.",
                ),
            )

        status_text = "Conectado" if iface.status == "Up" else "Desconectado"
        if iface.raw_status and iface.raw_status.lower() not in ("up", "disconnected"):
            status_detail = f"{status_text} ({iface.raw_status})"
        else:
            status_detail = status_text

        status_chip = _badge_pill(
            status_text,
            ft.Colors.PRIMARY_CONTAINER if iface.status == "Up" else ft.Colors.SURFACE_CONTAINER_HIGHEST,
            ft.Colors.ON_PRIMARY_CONTAINER if iface.status == "Up" else ft.Colors.ON_SURFACE_VARIANT,
            icon=ft.Icons.CHECK_CIRCLE_OUTLINE if iface.status == "Up" else ft.Icons.ERROR_OUTLINE,
        )
        mode_chip = _badge_pill(
            "DHCP" if iface.dhcp else "Estática",
            ft.Colors.SECONDARY_CONTAINER if iface.dhcp else ft.Colors.TERTIARY_CONTAINER,
            ft.Colors.ON_SECONDARY_CONTAINER if iface.dhcp else ft.Colors.ON_TERTIARY_CONTAINER,
        )

        header_badges: list[ft.Control] = [status_chip, mode_chip]
        if iface.is_virtual:
            header_badges.append(
                _badge_pill(
                    "Virtual",
                    ft.Colors.SURFACE_CONTAINER_HIGHEST,
                    ft.Colors.ON_SURFACE_VARIANT,
                )
            )

        mask_str = (
            f"{iface.mask} (/{iface.prefix})"
            if iface.mask and iface.prefix is not None
            else (iface.mask or "—")
        )
        dns_str = ", ".join(iface.dns) if iface.dns else "—"
        traffic_str = (
            f"↑ {_format_bytes(iface.bytes_sent)}  ·  ↓ {_format_bytes(iface.bytes_recv)}"
            if iface.bytes_sent is not None
            else "—"
        )
        mac_copy = iface.mac if iface.mac and iface.mac != "—" else None
        ip_copy = iface.ipv4 if iface.ipv4 else None

        left_tiles: list[ft.Control] = [
            self._build_detail_tile(ft.Icons.NETWORK_CHECK, "Estado", status_detail),
            self._build_detail_tile(
                ft.Icons.PUBLIC,
                "Dirección IPv4",
                iface.ipv4 or "Sin asignar",
                monospace=bool(iface.ipv4),
                copy_value=ip_copy,
            ),
            self._build_detail_tile(
                ft.Icons.ROUTER,
                "Puerta de enlace",
                iface.gateway or "—",
                monospace=bool(iface.gateway),
            ),
            self._build_detail_tile(
                ft.Icons.MEMORY,
                "Dirección MAC",
                iface.mac or "—",
                monospace=bool(mac_copy),
                copy_value=mac_copy,
            ),
        ]

        right_tiles: list[ft.Control] = [
            self._build_detail_tile(ft.Icons.SPEED, "Velocidad de enlace", iface.speed or "—"),
            self._build_detail_tile(
                ft.Icons.TUNE,
                "Máscara / Prefijo",
                mask_str,
                monospace=bool(iface.mask),
            ),
            self._build_detail_tile(
                ft.Icons.DNS,
                "Servidores DNS",
                dns_str,
                monospace=bool(iface.dns),
            ),
            self._build_detail_tile(
                ft.Icons.SWAP_VERT,
                "Tráfico enviado / recibido",
                traffic_str,
            ),
        ]

        extra_rows: list[ft.Control] = []
        if iface.secondary_ipv4s:
            sec_text = ", ".join(
                f"{ip}/{pref}" if pref is not None else ip
                for ip, pref in iface.secondary_ipv4s
            )
            extra_rows.append(
                self._build_detail_tile(
                    ft.Icons.LAYERS_OUTLINED,
                    "Direcciones IPv4 secundarias",
                    sec_text,
                    monospace=True,
                    copy_value=sec_text,
                )
            )
        if iface.type == "Wi-Fi":
            ssid_val = iface.ssid if iface.ssid else "No conectado"
            extra_rows.append(
                self._build_detail_tile(ft.Icons.WIFI, "Red Wi-Fi (SSID)", ssid_val)
            )

        # Accesos rápidos a Rutas de esta interfaz y Diagnóstico (Ping desde aquí)
        iface_routes_count = sum(
            1
            for r in self._routes
            if r.interface_index == iface.interface_index
            and not is_multicast_or_broadcast_route(r)
        )
        routes_label = (
            f"Rutas de esta interfaz ({iface_routes_count})"
            if self._routes_loaded_once
            else "Rutas de esta interfaz"
        )
        can_ping_here = iface.status == "Up" and bool(iface.ipv4)
        undo_dns_controls: list[ft.Control] = []
        backup = self._dns_backup
        if backup is not None and backup.interface_index == iface.interface_index:
            undo_dns_controls.append(
                ft.OutlinedButton(
                    "Deshacer cambio de DNS",
                    icon=ft.Icons.UNDO,
                    disabled=(not self._is_admin) or self._busy_ops > 0,
                    tooltip=(
                        "Vuelve a la configuración DNS anterior al cambio del asistente"
                        if self._is_admin
                        else "Se requieren permisos de administrador"
                    ),
                    on_click=lambda _e: self._on_restore_dns_clicked(),
                )
            )
        quick_actions_row = ft.Row(
            controls=[
                *undo_dns_controls,
                ft.TextButton(
                    routes_label,
                    icon=ft.Icons.ALT_ROUTE,
                    on_click=lambda _e, idx=iface.interface_index: self._open_routes_for_interface(idx),
                ),
                ft.FilledTonalButton(
                    "Ping desde aquí",
                    icon=ft.Icons.NETWORK_PING,
                    disabled=not can_ping_here,
                    tooltip=(
                        f"Abrir diagnóstico usando {iface.alias} ({iface.ipv4})"
                        if can_ping_here
                        else "La interfaz debe estar conectada y tener dirección IPv4"
                    ),
                    on_click=lambda _e, alias=iface.alias: self._open_diag_for_interface(alias),
                ),
            ],
            spacing=10,
            alignment=ft.MainAxisAlignment.END,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
        )

        return ft.Card(
            variant=ft.CardVariant.OUTLINED,
            bgcolor=ft.Colors.SURFACE_CONTAINER_LOWEST,
            shape=ft.RoundedRectangleBorder(
                radius=16,
                side=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT),
            ),
            margin=0,
            content=ft.Container(
                padding=ft.Padding.all(20),
                content=ft.Column(
                    controls=[
                        ft.Row(
                            controls=[
                                ft.Container(
                                    width=42,
                                    height=42,
                                    border_radius=ft.BorderRadius.all(12),
                                    bgcolor=ft.Colors.PRIMARY_CONTAINER,
                                    alignment=ft.Alignment.CENTER,
                                    content=ft.Icon(
                                        _iface_icon(iface.type),
                                        size=22,
                                        color=ft.Colors.ON_PRIMARY_CONTAINER,
                                    ),
                                ),
                                ft.Column(
                                    controls=[
                                        ft.Text(
                                            iface.alias,
                                            size=18,
                                            weight=ft.FontWeight.W_600,
                                        ),
                                        ft.Text(
                                            iface.description or "Sin descripción",
                                            size=13,
                                            color=ft.Colors.ON_SURFACE_VARIANT,
                                            max_lines=2,
                                            overflow=ft.TextOverflow.ELLIPSIS,
                                        ),
                                    ],
                                    spacing=2,
                                    expand=True,
                                ),
                                ft.Row(header_badges, spacing=6),
                            ],
                            spacing=14,
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        ),
                        ft.Divider(height=1, color=ft.Colors.OUTLINE_VARIANT),
                        ft.Row(
                            controls=[
                                ft.Column(left_tiles, spacing=0, expand=True),
                                ft.Column(right_tiles, spacing=0, expand=True),
                            ],
                            spacing=12,
                            vertical_alignment=ft.CrossAxisAlignment.START,
                        ),
                        *extra_rows,
                        ft.Divider(height=1, color=ft.Colors.OUTLINE_VARIANT),
                        quick_actions_row,
                    ],
                    spacing=10,
                ),
            ),
        )

    def _get_selected_interface(self) -> Optional[NetInterface]:
        if not self._selected_alias:
            return None
        for iface in self._interfaces:
            if iface.alias == self._selected_alias:
                return iface
        return None

    def _render_interfaces_view(self, prefill_form: bool) -> None:
        self._iface_count_badge.content.controls[0].value = str(len(self._interfaces))

        if not self._interfaces:
            self._iface_list_col.controls = [
                _empty_state(
                    ft.Icons.LAN_OUTLINED,
                    "Sin interfaces visibles",
                    "No se encontraron adaptadores de red. Prueba activar 'Mostrar virtuales' en la barra superior.",
                )
            ]
        else:
            self._iface_list_col.controls = [
                self._build_interface_card(iface) for iface in self._interfaces
            ]

        selected = self._get_selected_interface()
        self._iface_detail_host.content = self._build_interface_detail_card(selected)
        self._config_card.visible = selected is not None

        if selected is not None and prefill_form:
            self._prefill_form_from_interface(selected)
        else:
            self._update_form_state()

    def _on_select_interface(self, alias: str) -> None:
        if alias == self._selected_alias:
            return
        self._selected_alias = alias
        self._render_interfaces_view(prefill_form=True)
        self.page.update()

    def _prefill_form_from_interface(self, iface: NetInterface) -> None:
        self._suppress_form_dirty = True
        try:
            self._mode_seg.selected = ["dhcp" if iface.dhcp else "static"]
            self._ip_field.value = iface.ipv4 or ""
            self._mask_field.value = (
                iface.mask or (f"/{iface.prefix}" if iface.prefix is not None else "")
            )
            self._gw_field.value = iface.gateway or ""
            self._dns1_field.value = iface.dns[0] if len(iface.dns) >= 1 else ""
            self._dns2_field.value = iface.dns[1] if len(iface.dns) >= 2 else ""
            self._form_dirty = False
            self._validation_touched = False
            self._loaded_profile_name = None
            self._loaded_profile_badge.visible = False
        finally:
            self._suppress_form_dirty = False
        self._update_form_state()

    def _current_mode(self) -> str:
        sel = self._mode_seg.selected
        if sel and "static" in sel:
            return "static"
        return "dhcp"

    def _on_mode_changed(self, _e: ft.ControlEvent) -> None:
        if not self._suppress_form_dirty:
            self._form_dirty = True
        self._update_form_state()
        self.page.update()

    def _on_form_field_change(self, _e: ft.ControlEvent) -> None:
        if not self._suppress_form_dirty:
            self._form_dirty = True
            self._validation_touched = True
        self._update_form_state()
        self.page.update()

    def _clear_field_errors(self) -> None:
        for fld in self._manual_fields:
            fld.error = None
        self._mask_field.helper = None
        self._form_error_banner.value = ""
        self._form_error_banner.visible = False

    def _validate_manual_form(self, show_errors: bool) -> tuple[bool, str]:
        """Valida los campos manuales usando netconfig.validate_static_config."""
        self._clear_field_errors()

        mask_raw = (self._mask_field.value or "").strip()
        if mask_raw:
            try:
                norm_mask, norm_prefix = parse_mask_or_prefix(mask_raw)
                self._mask_field.helper = f"Equivalente: {norm_mask} (/{norm_prefix})"
            except ValueError:
                pass

        ok, msg, cfg = validate_static_config(
            self._ip_field.value or "",
            self._mask_field.value or "",
            self._gw_field.value or "",
            self._dns1_field.value or "",
            self._dns2_field.value or "",
        )
        if ok and cfg is not None:
            self._mask_field.helper = f"Equivalente: {cfg.mask} (/{cfg.prefix})"
            return True, msg

        if show_errors:
            low = msg.lower()
            if "puerta de enlace" in low:
                self._gw_field.error = msg
            elif "dns secundario" in low:
                self._dns2_field.error = msg
            elif "dns primario" in low:
                self._dns1_field.error = msg
            elif "máscara" in low or "mascara" in low or "prefijo" in low:
                self._mask_field.error = msg
            elif (
                "dirección ip" in low
                or "direccion ip" in low
                or "dirección de red" in low
                or "broadcast" in low
            ):
                self._ip_field.error = msg
            else:
                self._form_error_banner.value = msg
                self._form_error_banner.visible = True

        return False, msg

    def _update_form_state(self) -> None:
        selected = self._get_selected_interface()
        has_iface = selected is not None
        is_static = self._current_mode() == "static"
        busy = self._busy_ops > 0

        for fld in self._manual_fields:
            fld.disabled = not (has_iface and is_static and not busy)

        self._mode_seg.disabled = not (has_iface and not busy)

        form_valid = True
        if is_static and has_iface:
            any_filled = any((f.value or "").strip() for f in self._manual_fields)
            form_valid, _ = self._validate_manual_form(
                show_errors=(self._validation_touched or any_filled)
            )
        else:
            self._clear_field_errors()

        can_write = has_iface and self._is_admin and not busy
        can_dhcp_lease = (
            can_write
            and selected is not None
            and selected.dhcp
            and selected.status == "Up"
        )
        dhcp_disabled_tip: Optional[str] = None
        if selected is not None and not can_dhcp_lease:
            if not self._is_admin:
                dhcp_disabled_tip = "Se requieren permisos de administrador"
            elif not selected.dhcp:
                dhcp_disabled_tip = "Solo disponible en interfaces configuradas por DHCP"
            elif selected.status != "Up":
                dhcp_disabled_tip = "La interfaz está desconectada"

        self._apply_btn.disabled = not (can_write and (form_valid if is_static else True))
        self._renew_btn.disabled = not can_dhcp_lease
        self._renew_btn.tooltip = dhcp_disabled_tip
        self._release_btn.disabled = not can_dhcp_lease
        self._release_btn.tooltip = dhcp_disabled_tip
        self._action_ring.visible = busy

    def _build_secondary_ips_warning(self, iface: NetInterface) -> Optional[ft.Control]:
        if not iface.secondary_ipv4s:
            return None
        sec_list = ", ".join(
            f"{ip}/{p}" if p is not None else ip for ip, p in iface.secondary_ipv4s
        )
        return ft.Container(
            bgcolor=ft.Colors.ERROR_CONTAINER,
            border_radius=ft.BorderRadius.all(12),
            padding=ft.Padding.all(12),
            content=ft.Row(
                controls=[
                    ft.Icon(ft.Icons.WARNING_AMBER, color=ft.Colors.ERROR, size=22),
                    ft.Text(
                        f"Aviso: esta interfaz tiene direcciones IPv4 secundarias ({sec_list}). "
                        "Al aplicar una configuración estática se eliminarán todas las IP secundarias.",
                        size=12,
                        weight=ft.FontWeight.W_600,
                        color=ft.Colors.ON_ERROR_CONTAINER,
                        expand=True,
                    ),
                ],
                spacing=10,
                vertical_alignment=ft.CrossAxisAlignment.START,
            ),
        )

    # ------------------------------------------------------------------
    # Acciones IPv4 (Aplicar, Renovar, Liberar)
    # ------------------------------------------------------------------
    def _on_apply_clicked(self, _e: ft.ControlEvent) -> None:
        iface = self._get_selected_interface()
        if iface is None or not self._is_admin or self._busy_ops > 0:
            return

        alias = iface.alias
        iface_index = iface.interface_index
        is_dhcp = self._current_mode() == "dhcp"

        if is_dhcp:
            summary = ft.Column(
                controls=[
                    ft.Text(f'Se configurará la interfaz "{alias}" para obtener IP y DNS automáticamente mediante DHCP.'),
                ],
                tight=True,
                spacing=8,
            )
            self._open_confirm_dialog(
                title="Confirmar cambio a DHCP",
                content=summary,
                confirm_label="Aplicar DHCP",
                on_confirm=lambda: self.page.run_task(
                    self._apply_dhcp_task, alias, iface_index
                ),
            )
            return

        self._validation_touched = True
        ok, msg, cfg = validate_static_config(
            self._ip_field.value or "",
            self._mask_field.value or "",
            self._gw_field.value or "",
            self._dns1_field.value or "",
            self._dns2_field.value or "",
        )
        if not ok or cfg is None:
            self._validate_manual_form(show_errors=True)
            self.page.update()
            return

        summary_controls: list[ft.Control] = []
        sec_warn = self._build_secondary_ips_warning(iface)
        if sec_warn is not None:
            summary_controls.append(sec_warn)
        summary_controls.extend(
            [
                ft.Text(f'¿Aplicar la siguiente configuración estática en "{alias}"?'),
                ft.Container(
                    bgcolor=ft.Colors.SURFACE_CONTAINER_HIGH,
                    border_radius=ft.BorderRadius.all(12),
                    padding=ft.Padding.all(14),
                    content=ft.Column(
                        controls=[
                            self._summary_row("Dirección IP", cfg.ip, mono=True),
                            self._summary_row("Máscara", f"{cfg.mask} (/{cfg.prefix})", mono=True),
                            self._summary_row("Puerta de enlace", cfg.gateway or "(ninguna)", mono=bool(cfg.gateway)),
                            self._summary_row("DNS primario", cfg.dns1 or "(ninguno)", mono=bool(cfg.dns1)),
                            self._summary_row("DNS secundario", cfg.dns2 or "(ninguno)", mono=bool(cfg.dns2)),
                        ],
                        spacing=6,
                        tight=True,
                    ),
                ),
            ]
        )
        summary = ft.Column(
            controls=summary_controls,
            tight=True,
            spacing=12,
        )

        self._open_confirm_dialog(
            title="Confirmar configuración estática",
            content=summary,
            confirm_label="Aplicar cambios",
            on_confirm=lambda: self.page.run_task(
                self._apply_static_task,
                alias,
                iface_index,
                cfg.ip,
                cfg.mask,
                cfg.gateway,
                cfg.dns1,
                cfg.dns2,
            ),
        )

    def _summary_row(self, label: str, value: str, *, mono: bool = False) -> ft.Row:
        return ft.Row(
            controls=[
                ft.Text(f"{label}:", size=13, color=ft.Colors.ON_SURFACE_VARIANT, width=135),
                ft.Text(
                    value,
                    size=13,
                    weight=ft.FontWeight.W_600,
                    font_family=MONO_FONT if mono else None,
                ),
            ],
            spacing=8,
        )

    async def _apply_dhcp_task(self, alias: str, iface_index: int) -> None:
        self._set_busy(True, f'Aplicando DHCP en "{alias}"...')
        try:
            ok, msg = await asyncio.to_thread(self._provider.set_dhcp, alias, iface_index)
        except Exception as exc:
            ok, msg = False, str(exc)
        finally:
            self._set_busy(False)

        if ok:
            self._form_dirty = False
            self._show_snack(msg)
            await self.refresh_interfaces(prefill_form=True)
        else:
            self._show_error_dialog("Error al aplicar DHCP", msg)
            await self.refresh_interfaces(prefill_form=False)

    async def _apply_static_task(
        self,
        alias: str,
        iface_index: int,
        ip: str,
        mask: str,
        gateway: str,
        dns1: str,
        dns2: str,
    ) -> None:
        self._set_busy(True, f'Aplicando IP estática en "{alias}"...')
        try:
            ok, msg = await asyncio.to_thread(
                self._provider.set_static,
                alias,
                ip,
                mask,
                gateway,
                dns1,
                dns2,
                index=iface_index,
            )
        except Exception as exc:
            ok, msg = False, str(exc)
        finally:
            self._set_busy(False)

        if ok:
            self._form_dirty = False
            self._show_snack(msg)
            await self.refresh_interfaces(prefill_form=True)
        else:
            self._show_error_dialog("Error al aplicar configuración estática", msg)
            await self.refresh_interfaces(prefill_form=False)

    def _on_renew_clicked(self, _e: ft.ControlEvent) -> None:
        iface = self._get_selected_interface()
        if (
            iface is None
            or not self._is_admin
            or self._busy_ops > 0
            or (not iface.dhcp)
            or iface.status != "Up"
        ):
            return
        alias = iface.alias
        iface_index = iface.interface_index
        self._open_confirm_dialog(
            title="Renovar IP (DHCP)",
            content=ft.Text(f'¿Renovar la concesión DHCP de la interfaz "{alias}"?'),
            confirm_label="Renovar IP",
            on_confirm=lambda: self.page.run_task(
                self._renew_dhcp_task, alias, iface_index
            ),
        )

    async def _renew_dhcp_task(self, alias: str, iface_index: int) -> None:
        self._set_busy(True, f'Renovando IP en "{alias}"...')
        try:
            ok, msg = await asyncio.to_thread(
                self._provider.renew_dhcp, alias, iface_index
            )
        except Exception as exc:
            ok, msg = False, str(exc)
        finally:
            self._set_busy(False)

        if ok:
            self._show_snack(msg)
        else:
            self._show_error_dialog("Error al renovar DHCP", msg)
        await self.refresh_interfaces(prefill_form=not self._form_dirty)

    def _on_release_clicked(self, _e: ft.ControlEvent) -> None:
        iface = self._get_selected_interface()
        if (
            iface is None
            or not self._is_admin
            or self._busy_ops > 0
            or (not iface.dhcp)
            or iface.status != "Up"
        ):
            return
        alias = iface.alias
        iface_index = iface.interface_index
        self._open_confirm_dialog(
            title="Liberar IP (DHCP)",
            content=ft.Text(
                f'¿Liberar la dirección IP actual de "{alias}"? Esto desconectará temporalmente la red.'
            ),
            confirm_label="Liberar IP",
            destructive=True,
            on_confirm=lambda: self.page.run_task(
                self._release_dhcp_task, alias, iface_index
            ),
        )

    async def _release_dhcp_task(self, alias: str, iface_index: int) -> None:
        self._set_busy(True, f'Liberando IP en "{alias}"...')
        try:
            ok, msg = await asyncio.to_thread(
                self._provider.release_dhcp, alias, iface_index
            )
        except Exception as exc:
            ok, msg = False, str(exc)
        finally:
            self._set_busy(False)

        if ok:
            self._show_snack(msg)
        else:
            self._show_error_dialog("Error al liberar IP", msg)
        await self.refresh_interfaces(prefill_form=not self._form_dirty)

    # ------------------------------------------------------------------
    # Vista 2: Redes Wi-Fi guardadas
    # ------------------------------------------------------------------
    def _build_wifi_view(self) -> ft.Control:
        self._wifi_count_badge = _badge_pill(
            "0", ft.Colors.SECONDARY_CONTAINER, ft.Colors.ON_SECONDARY_CONTAINER
        )
        self._wifi_clear_btn = ft.IconButton(
            icon=ft.Icons.CLOSE,
            icon_size=18,
            visible=False,
            tooltip="Limpiar búsqueda",
            on_click=self._on_clear_wifi_search,
        )
        self._wifi_search_field = ft.TextField(
            hint_text="Buscar red Wi-Fi...",
            prefix_icon=ft.Icons.SEARCH,
            suffix=self._wifi_clear_btn,
            border=ft.OutlineInputBorder(border_radius=28),
            dense=True,
            on_change=self._on_wifi_search_change,
        )
        self._wifi_list_col = ft.Column(
            spacing=10,
            scroll=ft.ScrollMode.AUTO,
            expand=True,
        )

        left = ft.Container(
            width=345,
            content=ft.Column(
                controls=[
                    ft.Row(
                        controls=[
                            ft.Text(
                                "Redes Wi-Fi guardadas",
                                size=16,
                                weight=ft.FontWeight.W_600,
                                expand=True,
                            ),
                            self._wifi_count_badge,
                        ],
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    self._wifi_search_field,
                    self._wifi_list_col,
                ],
                spacing=12,
                expand=True,
            ),
        )

        self._wifi_detail_host = ft.Column(
            controls=[
                ft.Card(
                    variant=ft.CardVariant.OUTLINED,
                    bgcolor=ft.Colors.SURFACE_CONTAINER_LOWEST,
                    shape=ft.RoundedRectangleBorder(
                        radius=16,
                        side=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT),
                    ),
                    margin=0,
                    content=_empty_state(
                        ft.Icons.WIFI_OUTLINED,
                        "Selecciona una red Wi-Fi",
                        "Haz clic en un perfil guardado para consultar sus detalles, contraseña y opciones de conexión.",
                    ),
                )
            ],
            scroll=ft.ScrollMode.AUTO,
            expand=True,
        )

        return ft.Row(
            controls=[
                left,
                ft.Container(width=12),
                self._wifi_detail_host,
            ],
            spacing=0,
            expand=True,
            vertical_alignment=ft.CrossAxisAlignment.STRETCH,
        )

    def _on_wifi_search_change(self, e: ft.ControlEvent) -> None:
        self._wifi_search_query = (e.control.value or "").strip()
        self._wifi_clear_btn.visible = bool(self._wifi_search_query)
        self._render_wifi_list()
        self.page.update()

    def _on_clear_wifi_search(self, _e: ft.ControlEvent) -> None:
        self._wifi_search_field.value = ""
        self._wifi_search_query = ""
        self._wifi_clear_btn.visible = False
        self._render_wifi_list()
        self.page.update()

    def _is_wifi_profile_connected(self, name: str) -> bool:
        if name in self._wifi_connected_ssids:
            return True
        cached = self._wifi_details_cache.get(name)
        if cached is not None and cached.ssid and cached.ssid in self._wifi_connected_ssids:
            return True
        return False

    def _build_wifi_card(self, name: str) -> ft.Control:
        is_selected = name == self._selected_wifi_name
        is_connected = self._is_wifi_profile_connected(name)
        cached = self._wifi_details_cache.get(name)

        base_bg = (
            ft.Colors.PRIMARY_CONTAINER
            if is_selected
            else ft.Colors.SURFACE_CONTAINER_LOW
        )
        border_color = ft.Colors.PRIMARY if is_selected else ft.Colors.OUTLINE_VARIANT
        border_width = 1.5 if is_selected else 1.0
        title_color = ft.Colors.ON_PRIMARY_CONTAINER if is_selected else ft.Colors.ON_SURFACE
        sub_color = (
            ft.Colors.ON_PRIMARY_CONTAINER
            if is_selected
            else ft.Colors.ON_SURFACE_VARIANT
        )

        if cached is not None:
            if cached.cipher and cached.cipher.lower() not in ("desconocido", "ninguno", "none"):
                subtitle = f"{cached.authentication} · {cached.cipher}"
            else:
                subtitle = cached.authentication or "Perfil guardado"
        else:
            subtitle = "Red conectada actualmente" if is_connected else "Perfil Wi-Fi guardado"

        connected_badge = _badge_pill(
            "Conectada",
            ft.Colors.SECONDARY_CONTAINER,
            ft.Colors.ON_SECONDARY_CONTAINER,
            icon=ft.Icons.CHECK,
        )
        connected_badge.visible = is_connected

        card = ft.Container(
            bgcolor=base_bg,
            border=ft.Border.all(border_width, border_color),
            border_radius=ft.BorderRadius.all(16),
            padding=ft.Padding.symmetric(horizontal=16, vertical=12),
            ink=True,
            animate=ft.Animation(140, ft.AnimationCurve.EASE_OUT),
            on_click=lambda _e, n=name: self._on_select_wifi(n),
            content=ft.Row(
                controls=[
                    ft.Container(
                        width=38,
                        height=38,
                        border_radius=ft.BorderRadius.all(12),
                        bgcolor=(
                            ft.Colors.PRIMARY
                            if is_selected
                            else ft.Colors.SURFACE_CONTAINER_HIGH
                        ),
                        alignment=ft.Alignment.CENTER,
                        content=ft.Icon(
                            ft.Icons.WIFI,
                            size=20,
                            color=(
                                ft.Colors.ON_PRIMARY
                                if is_selected
                                else ft.Colors.ON_SURFACE_VARIANT
                            ),
                        ),
                    ),
                    ft.Column(
                        controls=[
                            ft.Row(
                                controls=[
                                    ft.Text(
                                        name,
                                        size=14,
                                        weight=ft.FontWeight.W_600,
                                        color=title_color,
                                        max_lines=1,
                                        overflow=ft.TextOverflow.ELLIPSIS,
                                        expand=True,
                                    ),
                                    connected_badge,
                                ],
                                spacing=8,
                                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                            ),
                            ft.Text(
                                subtitle,
                                size=12,
                                color=sub_color,
                                max_lines=1,
                                overflow=ft.TextOverflow.ELLIPSIS,
                            ),
                        ],
                        spacing=3,
                        expand=True,
                    ),
                ],
                spacing=12,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            ),
        )

        def _on_hover(e: ft.ControlEvent, container: ft.Container = card, n: str = name) -> None:
            if n == self._selected_wifi_name:
                return
            container.bgcolor = (
                ft.Colors.SURFACE_CONTAINER_HIGH
                if e.data == "true" or e.data is True
                else ft.Colors.SURFACE_CONTAINER_LOW
            )
            container.update()

        card.on_hover = _on_hover
        # Referencias para actualizar la tarjeta en sitio (sin reconstruir la lista,
        # lo que reiniciaba el scroll y dejaba la selección fuera de la vista).
        row = card.content
        icon_box = row.controls[0]
        text_col = row.controls[1]
        self._wifi_card_refs[name] = {
            "card": card,
            "icon_box": icon_box,
            "icon": icon_box.content,
            "title": text_col.controls[0].controls[0],
            "connected_badge": connected_badge,
            "subtitle": text_col.controls[1],
        }
        return card

    def _wifi_subtitle_for(self, name: str) -> str:
        cached = self._wifi_details_cache.get(name)
        if cached is not None:
            if cached.cipher and cached.cipher.lower() not in ("desconocido", "ninguno", "none"):
                return f"{cached.authentication} · {cached.cipher}"
            return cached.authentication or "Perfil guardado"
        is_connected = self._is_wifi_profile_connected(name)
        return "Red conectada actualmente" if is_connected else "Perfil Wi-Fi guardado"

    def _style_wifi_card(self, name: str) -> bool:
        """Actualiza en sitio estilo, insignia conectada y subtítulo de una tarjeta."""
        refs = self._wifi_card_refs.get(name)
        if refs is None:
            return False
        sel = name == self._selected_wifi_name
        refs["card"].bgcolor = ft.Colors.PRIMARY_CONTAINER if sel else ft.Colors.SURFACE_CONTAINER_LOW
        refs["card"].border = ft.Border.all(
            1.5 if sel else 1.0, ft.Colors.PRIMARY if sel else ft.Colors.OUTLINE_VARIANT
        )
        refs["icon_box"].bgcolor = ft.Colors.PRIMARY if sel else ft.Colors.SURFACE_CONTAINER_HIGH
        refs["icon"].color = ft.Colors.ON_PRIMARY if sel else ft.Colors.ON_SURFACE_VARIANT
        refs["title"].color = ft.Colors.ON_PRIMARY_CONTAINER if sel else ft.Colors.ON_SURFACE
        refs["subtitle"].color = ft.Colors.ON_PRIMARY_CONTAINER if sel else ft.Colors.ON_SURFACE_VARIANT
        refs["subtitle"].value = self._wifi_subtitle_for(name)
        refs["connected_badge"].visible = self._is_wifi_profile_connected(name)
        return True

    def _get_filtered_sorted_wifi_names(self) -> list[str]:
        q = self._wifi_search_query.lower()
        filtered = (
            [p for p in self._wifi_profiles if q in p.lower()]
            if q
            else list(self._wifi_profiles)
        )
        filtered.sort(
            key=lambda p: (0 if self._is_wifi_profile_connected(p) else 1, p.lower())
        )
        return filtered

    def _render_wifi_list(self) -> None:
        q = self._wifi_search_query.lower()
        filtered = self._get_filtered_sorted_wifi_names()
        self._wifi_count_badge.content.controls[0].value = str(len(filtered))

        if not filtered:
            self._wifi_card_refs = {}
            self._wifi_list_col.controls = [
                _empty_state(
                    ft.Icons.WIFI_OFF,
                    "Sin coincidencias" if q else "Sin redes guardadas",
                    (
                        "No hay perfiles Wi-Fi que coincidan con la búsqueda."
                        if q
                        else "Windows no tiene perfiles Wi-Fi almacenados en este equipo."
                    ),
                )
            ]
            return

        self._wifi_card_refs = {}
        self._wifi_list_col.controls = [self._build_wifi_card(name) for name in filtered]

    def _update_wifi_action_buttons(self) -> None:
        busy = self._busy_ops > 0
        if self._wifi_connect_btn is not None:
            self._wifi_connect_btn.disabled = busy
        if self._wifi_delete_btn is not None:
            self._wifi_delete_btn.disabled = busy or self._wifi_selected_is_gpo

    def _render_wifi_detail(self, details: Optional[WifiProfileDetails]) -> None:
        if details is None:
            self._wifi_connect_btn = None
            self._wifi_delete_btn = None
            self._wifi_selected_is_gpo = False
            self._wifi_detail_host.controls = [
                ft.Card(
                    variant=ft.CardVariant.OUTLINED,
                    bgcolor=ft.Colors.SURFACE_CONTAINER_LOWEST,
                    shape=ft.RoundedRectangleBorder(
                        radius=16,
                        side=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT),
                    ),
                    margin=0,
                    content=_empty_state(
                        ft.Icons.WIFI_OUTLINED,
                        "Selecciona una red Wi-Fi",
                        "Elige un perfil guardado de la lista para ver su seguridad, contraseña y acciones.",
                    ),
                )
            ]
            return

        header_badges: list[ft.Control] = []
        if details.connected:
            header_badges.append(
                _badge_pill(
                    "Conectada",
                    ft.Colors.PRIMARY_CONTAINER,
                    ft.Colors.ON_PRIMARY_CONTAINER,
                    icon=ft.Icons.CHECK_CIRCLE_OUTLINE,
                )
            )
        if details.is_group_policy:
            header_badges.append(
                _badge_pill(
                    "Solo lectura (GPO)",
                    ft.Colors.SURFACE_CONTAINER_HIGHEST,
                    ft.Colors.ON_SURFACE_VARIANT,
                    icon=ft.Icons.POLICY,
                )
            )

        has_pwd = details.password is not None
        is_open = (
            "abierta" in (details.authentication or "").lower()
            or "open" in (details.authentication or "").lower()
        )

        if has_pwd:
            reveal_demo_pwd = (
                self._demo_mode
                and details.connected
                and os.environ.get("WINNETTOOLS_DEMO_REVEAL_WIFI", "").strip().lower()
                in ("1", "true", "yes", "on")
            )
            pwd_field = ft.TextField(
                label="Contraseña",
                value=details.password,
                password=not reveal_demo_pwd,
                can_reveal_password=not reveal_demo_pwd,
                read_only=True,
                border=ft.OutlineInputBorder(border_radius=12),
                text_style=ft.TextStyle(font_family=MONO_FONT),
                suffix_icon=ft.Icons.VISIBILITY_OFF if reveal_demo_pwd else None,
                expand=True,
            )
            copy_pwd_btn = ft.IconButton(
                icon=ft.Icons.CONTENT_COPY,
                tooltip="Copiar contraseña",
                on_click=lambda _e, pwd=details.password: self.page.run_task(
                    self._copy_to_clipboard,
                    pwd,
                    "Contraseña copiada al portapapeles",
                ),
            )
            pwd_section: ft.Control = ft.Row(
                controls=[pwd_field, copy_pwd_btn],
                spacing=8,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            )
            pwd_note: Optional[ft.Control] = None
        else:
            if details.raw_error:
                note_msg = details.raw_error
            elif not self._is_admin and not is_open:
                note_msg = (
                    "Contraseña no disponible: se requieren permisos de administrador "
                    "para leer las claves Wi-Fi guardadas."
                )
            else:
                note_msg = "Esta red no tiene contraseña almacenada (red abierta o autenticación empresarial)."
            pwd_field = ft.TextField(
                label="Contraseña",
                value="No disponible" if (details.raw_error or (not self._is_admin and not is_open)) else "Sin contraseña",
                read_only=True,
                disabled=True,
                border=ft.OutlineInputBorder(border_radius=12),
                expand=True,
            )
            copy_pwd_btn = ft.IconButton(
                icon=ft.Icons.CONTENT_COPY,
                tooltip="Copiar contraseña",
                disabled=True,
            )
            pwd_section = ft.Row(
                controls=[pwd_field, copy_pwd_btn],
                spacing=8,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            )
            pwd_note = ft.Container(
                bgcolor=ft.Colors.SURFACE_CONTAINER_HIGH,
                border_radius=ft.BorderRadius.all(12),
                padding=ft.Padding.symmetric(horizontal=14, vertical=10),
                content=ft.Row(
                    controls=[
                        ft.Icon(
                            ft.Icons.INFO_OUTLINE,
                            size=18,
                            color=ft.Colors.ON_SURFACE_VARIANT,
                        ),
                        ft.Text(
                            note_msg,
                            size=12,
                            color=ft.Colors.ON_SURFACE_VARIANT,
                            expand=True,
                        ),
                    ],
                    spacing=10,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                ),
            )

        busy = self._busy_ops > 0
        is_gpo = bool(details.is_group_policy)
        iface_guid = details.interface_guid
        connect_btn = ft.FilledTonalButton(
            "Conectar",
            icon=ft.Icons.WIFI,
            disabled=busy,
            on_click=lambda _e, n=details.name, g=iface_guid: self._on_connect_wifi_clicked(
                n, g
            ),
        )
        delete_btn = ft.OutlinedButton(
            "Eliminar",
            icon=ft.Icons.DELETE_OUTLINE,
            disabled=busy or is_gpo,
            tooltip=(
                "Perfil administrado por Directiva de Grupo (solo lectura)"
                if is_gpo
                else None
            ),
            style=ft.ButtonStyle(
                color=ft.Colors.OUTLINE if is_gpo else ft.Colors.ERROR,
                side=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT if is_gpo else ft.Colors.ERROR),
            ),
            on_click=lambda _e, n=details.name, g=iface_guid, gpo=is_gpo: self._on_delete_wifi_clicked(
                n, g, gpo
            ),
        )
        self._wifi_connect_btn = connect_btn
        self._wifi_delete_btn = delete_btn
        self._wifi_selected_is_gpo = is_gpo

        card_controls: list[ft.Control] = [
            ft.Row(
                controls=[
                    ft.Container(
                        width=44,
                        height=44,
                        border_radius=ft.BorderRadius.all(12),
                        bgcolor=ft.Colors.PRIMARY_CONTAINER,
                        alignment=ft.Alignment.CENTER,
                        content=ft.Icon(
                            ft.Icons.WIFI,
                            size=22,
                            color=ft.Colors.ON_PRIMARY_CONTAINER,
                        ),
                    ),
                    ft.Column(
                        controls=[
                            ft.Text(details.ssid, size=18, weight=ft.FontWeight.W_600),
                            ft.Text(
                                f"Perfil: {details.name}"
                                + (f" · {details.interface_name}" if details.interface_name else ""),
                                size=13,
                                color=ft.Colors.ON_SURFACE_VARIANT,
                            ),
                        ],
                        spacing=2,
                        expand=True,
                    ),
                    *header_badges,
                ],
                spacing=14,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            ),
            ft.Divider(height=1, color=ft.Colors.OUTLINE_VARIANT),
            ft.Row(
                controls=[
                    ft.Column(
                        controls=[
                            self._build_detail_tile(ft.Icons.WIFI, "SSID", details.ssid),
                            self._build_detail_tile(
                                ft.Icons.LOCK,
                                "Autenticación",
                                details.authentication or "—",
                            ),
                        ],
                        spacing=2,
                        expand=True,
                    ),
                    ft.Column(
                        controls=[
                            self._build_detail_tile(
                                ft.Icons.SECURITY,
                                "Cifrado",
                                details.cipher or "—",
                            ),
                            self._build_detail_tile(
                                ft.Icons.SYNC,
                                "Modo de conexión",
                                details.connection_mode or "—",
                            ),
                        ],
                        spacing=2,
                        expand=True,
                    ),
                ],
                spacing=12,
                vertical_alignment=ft.CrossAxisAlignment.START,
            ),
            ft.Divider(height=1, color=ft.Colors.OUTLINE_VARIANT),
            pwd_section,
        ]
        if pwd_note is not None:
            card_controls.append(pwd_note)
        card_controls.append(
            ft.Row(
                controls=[connect_btn, delete_btn],
                spacing=12,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            )
        )

        self._wifi_detail_host.controls = [
            ft.Card(
                variant=ft.CardVariant.OUTLINED,
                bgcolor=ft.Colors.SURFACE_CONTAINER_LOWEST,
                shape=ft.RoundedRectangleBorder(
                    radius=16,
                    side=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT),
                ),
                margin=0,
                content=ft.Container(
                    padding=ft.Padding.all(22),
                    content=ft.Column(card_controls, spacing=14),
                ),
            )
        ]

    @staticmethod
    def _strip_wifi_password(details: WifiProfileDetails) -> WifiProfileDetails:
        """Devuelve copia de metadatos sin clave en texto claro para la caché de subtítulos."""
        return WifiProfileDetails(
            name=details.name,
            ssid=details.ssid,
            authentication=details.authentication,
            cipher=details.cipher,
            connection_mode=details.connection_mode,
            password=None,
            connected=details.connected,
            raw_error=details.raw_error,
            interface_guid=details.interface_guid,
            interface_name=details.interface_name,
            is_group_policy=details.is_group_policy,
        )

    def _on_select_wifi(self, name: str) -> None:
        previous = self._selected_wifi_name
        self._selected_wifi_name = name
        if previous and previous != name:
            self._selected_wifi_details = None
            self._style_wifi_card(previous)
        if not self._style_wifi_card(name):
            self._render_wifi_list()
        self.page.update()
        self.page.run_task(self._load_wifi_details_task, name)

    async def _load_wifi_details_task(
        self,
        name: str,
        *,
        preserve_if_unchanged: bool = False,
        silent: bool = False,
    ) -> None:
        connected_copy = set(self._wifi_connected_ssids)
        cached_prev = self._wifi_details_cache.get(name)
        iface_guid = cached_prev.interface_guid if cached_prev is not None else None
        if not silent:
            self._set_busy(True, f'Leyendo perfil Wi-Fi "{name}"...')
        err_msg = ""
        details: Optional[WifiProfileDetails] = None
        try:
            details = await asyncio.to_thread(
                self._provider.get_wifi_profile_details,
                name,
                connected_copy,
                include_key=True,
                interface_guid=iface_guid,
            )
        except Exception as exc:
            err_msg = f"Error al leer perfil Wi-Fi: {exc}"
        finally:
            if not silent:
                self._set_busy(False, err_msg)

        if details is None or self._closed:
            return

        self._wifi_details_cache[name] = self._strip_wifi_password(details)
        if name == self._selected_wifi_name:
            if preserve_if_unchanged and self._selected_wifi_details == details:
                # No reconstruir el detalle si no hubo cambios (conserva contraseña revelada)
                self._style_wifi_card(name)
                self.page.update()
                return
            self._selected_wifi_details = details
            self._render_wifi_detail(details)
        self._style_wifi_card(name)
        self.page.update()

    async def _prefetch_wifi_security_subtitles(self, names: list[str]) -> None:
        """Carga en segundo plano el tipo de seguridad sin solicitar contraseñas en claro."""
        connected_copy = set(self._wifi_connected_ssids)
        for name in names:
            if self._closed or self._current_page_key != "wifi":
                return
            if name in self._wifi_details_cache:
                continue
            try:
                details = await asyncio.to_thread(
                    self._provider.get_wifi_profile_details,
                    name,
                    connected_copy,
                    include_key=False,
                )
            except Exception:
                continue
            self._wifi_details_cache[name] = self._strip_wifi_password(details)
            if not self._closed and self._current_page_key == "wifi":
                # Con la vista «Cercanas» visible las tarjetas no están montadas: se
                # actualizan los datos y se pintarán al volver a «Guardadas».
                if self._style_wifi_card(name) and self._wifi_segment == "saved":
                    try:
                        self._wifi_card_refs[name]["card"].update()
                    except RuntimeError:
                        pass

    def _on_connect_wifi_clicked(
        self, name: str, interface_guid: Optional[str] = None
    ) -> None:
        if self._busy_ops > 0:
            return
        self.page.run_task(self._connect_wifi_task, name, interface_guid)

    async def _connect_wifi_task(
        self, name: str, interface_guid: Optional[str] = None
    ) -> None:
        self._set_busy(True, f'Conectando a "{name}"...')
        try:
            ok, msg = await asyncio.to_thread(
                self._provider.connect_wifi_profile, name, interface_guid
            )
        except Exception as exc:
            ok, msg = False, str(exc)
        finally:
            self._set_busy(False)

        if ok:
            self._show_snack(msg)
            await asyncio.sleep(1.5)
            if not self._closed:
                await self.refresh_wifi_profiles()
        else:
            self._show_error_dialog("Error al conectar a la red Wi-Fi", msg)

    def _on_delete_wifi_clicked(
        self,
        name: str,
        interface_guid: Optional[str] = None,
        is_group_policy: bool = False,
    ) -> None:
        if self._busy_ops > 0 or is_group_policy:
            return
        self._open_confirm_dialog(
            title="Eliminar perfil Wi-Fi",
            content=ft.Text(
                f'¿Seguro que deseas olvidar y eliminar la red Wi-Fi "{name}" de Windows?'
            ),
            confirm_label="Eliminar",
            destructive=True,
            on_confirm=lambda: self.page.run_task(
                self._delete_wifi_task, name, interface_guid
            ),
        )

    async def _delete_wifi_task(
        self, name: str, interface_guid: Optional[str] = None
    ) -> None:
        self._set_busy(True, f'Eliminando perfil Wi-Fi "{name}"...')
        try:
            ok, msg = await asyncio.to_thread(
                self._provider.delete_wifi_profile, name, interface_guid
            )
        except Exception as exc:
            ok, msg = False, str(exc)
        finally:
            self._set_busy(False)

        if ok:
            self._wifi_details_cache.pop(name, None)
            if self._selected_wifi_name == name:
                self._selected_wifi_name = None
                self._selected_wifi_details = None
            self._show_snack(msg)
            await self.refresh_wifi_profiles()
        else:
            self._show_error_dialog("Error al eliminar perfil Wi-Fi", msg)

    # ------------------------------------------------------------------
    # Vista 3: Perfiles IP guardados
    # ------------------------------------------------------------------
    def _build_profiles_view(self) -> ft.Control:
        self._profiles_target_text = ft.Text(
            "Sin interfaz seleccionada",
            size=13,
            color=ft.Colors.ON_SURFACE_VARIANT,
        )
        self._profiles_list_col = ft.Column(
            spacing=12,
            scroll=ft.ScrollMode.AUTO,
            expand=True,
        )

        return ft.Column(
            controls=[
                ft.Row(
                    controls=[
                        ft.Column(
                            controls=[
                                ft.Text(
                                    "Perfiles IP guardados",
                                    size=20,
                                    weight=ft.FontWeight.W_600,
                                ),
                                self._profiles_target_text,
                            ],
                            spacing=2,
                            expand=True,
                        ),
                    ],
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                ),
                ft.Container(height=4),
                self._profiles_list_col,
            ],
            spacing=10,
            expand=True,
        )

    def _render_profiles_page(self) -> None:
        self._ip_profiles = self._provider.load_ip_profiles()
        selected_iface = self._get_selected_interface()
        if selected_iface is not None:
            self._profiles_target_text.value = (
                f'Interfaz de destino actual: "{selected_iface.alias}" '
                f'({selected_iface.ipv4 or "Sin IP"})'
            )
        else:
            self._profiles_target_text.value = (
                "Selecciona una interfaz en la pestaña Interfaces para aplicar perfiles directamente."
            )

        if not self._ip_profiles:
            self._profiles_list_col.controls = [
                _empty_state(
                    ft.Icons.BOOKMARK_BORDER,
                    "No hay perfiles IP guardados",
                    'Pulsa "Guardar perfil actual" para guardar la configuración del formulario IPv4 y reutilizarla con un clic.',
                )
            ]
            return

        sorted_profiles = sorted(self._ip_profiles.values(), key=lambda p: p.name.lower())
        cards: list[ft.Control] = []
        busy = self._busy_ops > 0
        can_apply = selected_iface is not None and self._is_admin and not busy

        for prof in sorted_profiles:
            is_dhcp = prof.mode == "dhcp"
            mode_chip = _badge_pill(
                "DHCP" if is_dhcp else "Estática",
                ft.Colors.SECONDARY_CONTAINER if is_dhcp else ft.Colors.TERTIARY_CONTAINER,
                ft.Colors.ON_SECONDARY_CONTAINER if is_dhcp else ft.Colors.ON_TERTIARY_CONTAINER,
            )

            if is_dhcp:
                details_lines = ["IP y servidores DNS automáticos (DHCP)"]
            else:
                details_lines = [f"IP: {prof.ip or '—'}   Máscara: {prof.mask or '—'}"]
                if prof.gateway:
                    details_lines.append(f"Puerta de enlace: {prof.gateway}")
                dns_parts = [d for d in (prof.dns1, prof.dns2) if d]
                if dns_parts:
                    details_lines.append(f"DNS: {', '.join(dns_parts)}")

            card = ft.Card(
                variant=ft.CardVariant.OUTLINED,
                bgcolor=ft.Colors.SURFACE_CONTAINER_LOWEST,
                shape=ft.RoundedRectangleBorder(
                    radius=16,
                    side=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT),
                ),
                margin=0,
                content=ft.Container(
                    padding=ft.Padding.all(20),
                    content=ft.Row(
                        controls=[
                            ft.Container(
                                width=44,
                                height=44,
                                border_radius=ft.BorderRadius.all(12),
                                bgcolor=ft.Colors.PRIMARY_CONTAINER,
                                alignment=ft.Alignment.CENTER,
                                content=ft.Icon(
                                    ft.Icons.BOOKMARK,
                                    size=22,
                                    color=ft.Colors.ON_PRIMARY_CONTAINER,
                                ),
                            ),
                            ft.Column(
                                controls=[
                                    ft.Row(
                                        controls=[
                                            ft.Text(
                                                prof.name,
                                                size=16,
                                                weight=ft.FontWeight.W_600,
                                            ),
                                            mode_chip,
                                        ],
                                        spacing=10,
                                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                    ),
                                    *[
                                        ft.Text(
                                            line,
                                            size=13,
                                            font_family=None if is_dhcp else MONO_FONT,
                                            color=ft.Colors.ON_SURFACE_VARIANT,
                                        )
                                        for line in details_lines
                                    ],
                                ],
                                spacing=4,
                                expand=True,
                            ),
                            ft.Row(
                                controls=[
                                    ft.FilledButton(
                                        "Aplicar",
                                        icon=ft.Icons.PLAY_ARROW,
                                        disabled=not can_apply,
                                        tooltip=(
                                            f'Aplicar en "{selected_iface.alias}"'
                                            if selected_iface
                                            else "Selecciona una interfaz primero"
                                        ),
                                        on_click=lambda _e, p=prof: self._on_apply_saved_profile(p),
                                    ),
                                    ft.OutlinedButton(
                                        "Cargar en formulario",
                                        icon=ft.Icons.EDIT,
                                        on_click=lambda _e, p=prof: self._on_load_profile_into_form(p),
                                    ),
                                    ft.IconButton(
                                        icon=ft.Icons.DELETE_OUTLINE,
                                        icon_color=ft.Colors.ERROR,
                                        tooltip="Eliminar perfil",
                                        on_click=lambda _e, name=prof.name: self._on_delete_saved_profile(name),
                                    ),
                                ],
                                spacing=8,
                                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                            ),
                        ],
                        spacing=16,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                ),
            )
            cards.append(card)

        # Espacio inferior para que el FAB extendido no tape la última tarjeta
        cards.append(ft.Container(height=72))
        self._profiles_list_col.controls = cards

    def _on_load_profile_into_form(self, prof: NetworkProfile) -> None:
        self._suppress_form_dirty = True
        try:
            self._mode_seg.selected = ["dhcp" if prof.mode == "dhcp" else "static"]
            self._ip_field.value = prof.ip
            self._mask_field.value = prof.mask
            self._gw_field.value = prof.gateway
            self._dns1_field.value = prof.dns1
            self._dns2_field.value = prof.dns2
            self._loaded_profile_name = prof.name
            self._loaded_profile_badge.content = _badge_pill(
                f"Perfil: {prof.name}",
                ft.Colors.PRIMARY_CONTAINER,
                ft.Colors.ON_PRIMARY_CONTAINER,
                icon=ft.Icons.BOOKMARK,
            )
            self._loaded_profile_badge.visible = True
            self._validation_touched = True
        finally:
            self._suppress_form_dirty = False

        self._form_dirty = True
        self._update_form_state()
        self._switch_to_page("interfaces")
        self._show_snack(f'Perfil "{prof.name}" cargado en el formulario IPv4.')

    def _on_apply_saved_profile(self, prof: NetworkProfile) -> None:
        iface = self._get_selected_interface()
        if iface is None or not self._is_admin or self._busy_ops > 0:
            return
        alias = iface.alias
        iface_index = iface.interface_index

        if prof.mode == "dhcp":
            self._open_confirm_dialog(
                title=f'Aplicar perfil "{prof.name}"',
                content=ft.Text(
                    f'¿Configurar la interfaz "{alias}" en modo DHCP (IP y DNS automáticos)?'
                ),
                confirm_label="Aplicar perfil",
                on_confirm=lambda: self.page.run_task(
                    self._apply_dhcp_task, alias, iface_index
                ),
            )
            return

        ok, msg, cfg = validate_static_config(
            prof.ip, prof.mask, prof.gateway, prof.dns1, prof.dns2
        )
        if not ok or cfg is None:
            self._show_error_dialog(f'Perfil "{prof.name}" no válido', msg)
            return

        summary_controls: list[ft.Control] = []
        sec_warn = self._build_secondary_ips_warning(iface)
        if sec_warn is not None:
            summary_controls.append(sec_warn)
        summary_controls.extend(
            [
                ft.Text(f'¿Aplicar el perfil "{prof.name}" en la interfaz "{alias}"?'),
                ft.Container(
                    bgcolor=ft.Colors.SURFACE_CONTAINER_HIGH,
                    border_radius=ft.BorderRadius.all(12),
                    padding=ft.Padding.all(14),
                    content=ft.Column(
                        controls=[
                            self._summary_row("Dirección IP", cfg.ip, mono=True),
                            self._summary_row("Máscara", f"{cfg.mask} (/{cfg.prefix})", mono=True),
                            self._summary_row("Puerta de enlace", cfg.gateway or "(ninguna)", mono=bool(cfg.gateway)),
                            self._summary_row("DNS primario", cfg.dns1 or "(ninguno)", mono=bool(cfg.dns1)),
                            self._summary_row("DNS secundario", cfg.dns2 or "(ninguno)", mono=bool(cfg.dns2)),
                        ],
                        spacing=6,
                        tight=True,
                    ),
                ),
            ]
        )
        summary = ft.Column(
            controls=summary_controls,
            tight=True,
            spacing=12,
        )
        self._open_confirm_dialog(
            title=f'Aplicar perfil "{prof.name}"',
            content=summary,
            confirm_label="Aplicar perfil",
            on_confirm=lambda: self.page.run_task(
                self._apply_static_task,
                alias,
                iface_index,
                cfg.ip,
                cfg.mask,
                cfg.gateway,
                cfg.dns1,
                cfg.dns2,
            ),
        )

    def _on_delete_saved_profile(self, name: str) -> None:
        if self._busy_ops > 0:
            return

        def _do_delete() -> None:
            try:
                self._provider.delete_ip_profile(name)
            except Exception as exc:
                self._show_error_dialog("Error al eliminar perfil", str(exc))
                return
            if self._loaded_profile_name == name:
                self._loaded_profile_name = None
                self._loaded_profile_badge.visible = False
            self._render_profiles_page()
            self.page.update()
            suffix = " (demo)" if self._demo_mode else ""
            self._show_snack(f'Perfil "{name}" eliminado{suffix}.')

        self._open_confirm_dialog(
            title="Eliminar perfil IP",
            content=ft.Text(f'¿Seguro que deseas eliminar el perfil guardado "{name}"?'),
            confirm_label="Eliminar",
            destructive=True,
            on_confirm=_do_delete,
        )

    def _on_open_save_profile_dialog(self, _e: ft.ControlEvent) -> None:
        if self._busy_ops > 0:
            return
        mode = self._current_mode()
        ip_val = (self._ip_field.value or "").strip()
        mask_val = (self._mask_field.value or "").strip()
        gw_val = (self._gw_field.value or "").strip()
        dns1_val = (self._dns1_field.value or "").strip()
        dns2_val = (self._dns2_field.value or "").strip()

        if mode == "static":
            ok, msg, _ = validate_static_config(ip_val, mask_val, gw_val, dns1_val, dns2_val)
            if not ok:
                self._show_error_dialog(
                    "Formulario IPv4 incompleto o no válido",
                    f"Corrige los campos del formulario en la pestaña Interfaces antes de guardar:\n\n{msg}",
                )
                return

        name_field = ft.TextField(
            label="Nombre del perfil",
            hint_text="Ej. Oficina fija, Laboratorio, Casa DHCP...",
            autofocus=True,
            border=ft.OutlineInputBorder(border_radius=12),
        )

        preview_lines = (
            [self._summary_row("Modo", "DHCP (Automático)")]
            if mode == "dhcp"
            else [
                self._summary_row("Modo", "Manual (Estática)"),
                self._summary_row("Dirección IP", ip_val, mono=True),
                self._summary_row("Máscara", mask_val, mono=True),
                self._summary_row("Puerta de enlace", gw_val or "(ninguna)", mono=bool(gw_val)),
                self._summary_row("DNS primario", dns1_val or "(ninguno)", mono=bool(dns1_val)),
                self._summary_row("DNS secundario", dns2_val or "(ninguno)", mono=bool(dns2_val)),
            ]
        )

        submitted = False
        save_btn = ft.FilledButton("Guardar", icon=ft.Icons.SAVE)

        def _commit_save(prof: NetworkProfile) -> None:
            nonlocal submitted
            if submitted:
                return
            submitted = True
            save_btn.disabled = True
            try:
                self._provider.save_ip_profile(prof)
            except Exception as exc:
                self._close_dialog(dlg)
                self._show_error_dialog("Error al guardar perfil", str(exc))
                return

            self._close_dialog(dlg)
            self._render_profiles_page()
            self.page.update()
            suffix = " (demo)" if self._demo_mode else ""
            self._show_snack(f'Perfil "{prof.name}" guardado correctamente{suffix}.')

        def _on_save(_ev: ft.ControlEvent) -> None:
            if submitted:
                return
            prof_name = (name_field.value or "").strip()
            if not prof_name:
                name_field.error = "Introduce un nombre para el perfil."
                name_field.update()
                return
            name_field.error = None

            prof = NetworkProfile(
                name=prof_name,
                mode=mode,
                ip=ip_val if mode == "static" else "",
                mask=mask_val if mode == "static" else "",
                gateway=gw_val if mode == "static" else "",
                dns1=dns1_val if mode == "static" else "",
                dns2=dns2_val if mode == "static" else "",
            )
            existing = self._provider.load_ip_profiles()
            if prof_name in existing:
                self._open_confirm_dialog(
                    title="Sobrescribir perfil existente",
                    content=ft.Text(
                        f'Ya existe un perfil llamado "{prof_name}". ¿Deseas sobrescribirlo con la nueva configuración?'
                    ),
                    confirm_label="Sobrescribir",
                    destructive=True,
                    on_confirm=lambda: _commit_save(prof),
                )
                return

            _commit_save(prof)

        save_btn.on_click = _on_save

        dlg = ft.AlertDialog(
            modal=True,
            title=ft.Text("Guardar perfil actual"),
            content=ft.Container(
                width=420,
                content=ft.Column(
                    controls=[
                        name_field,
                        ft.Container(
                            bgcolor=ft.Colors.SURFACE_CONTAINER_HIGH,
                            border_radius=ft.BorderRadius.all(12),
                            padding=ft.Padding.all(12),
                            content=ft.Column(preview_lines, spacing=4, tight=True),
                        ),
                    ],
                    spacing=14,
                    tight=True,
                ),
            ),
            actions=[
                ft.TextButton("Cancelar", on_click=lambda _ev: self._close_dialog(dlg)),
                save_btn,
            ],
            actions_alignment=ft.MainAxisAlignment.END,
        )
        self.page.show_dialog(dlg)

    # ------------------------------------------------------------------
    # Vista 4: Tabla de rutas IPv4
    # ------------------------------------------------------------------
    def _build_routes_view(self) -> ft.Control:
        self._routes_count_badge = _badge_pill(
            "0", ft.Colors.SECONDARY_CONTAINER, ft.Colors.ON_SECONDARY_CONTAINER
        )
        self._routes_iface_dropdown = ft.Dropdown(
            label="Interfaz",
            value="all",
            width=260,
            dense=True,
            border=ft.OutlineInputBorder(border_radius=12),
            options=[ft.DropdownOption(key="all", text="Todas las interfaces")],
            on_select=self._on_routes_iface_filter_change,
        )
        self._routes_clear_search_btn = ft.IconButton(
            icon=ft.Icons.CLOSE,
            icon_size=18,
            visible=False,
            tooltip="Limpiar búsqueda",
            on_click=self._on_clear_routes_search,
        )
        self._routes_search_field = ft.TextField(
            hint_text="Buscar destino, puerta de enlace, interfaz o protocolo...",
            prefix_icon=ft.Icons.SEARCH,
            suffix=self._routes_clear_search_btn,
            border=ft.OutlineInputBorder(border_radius=28),
            dense=True,
            expand=True,
            on_change=self._on_routes_search_change,
        )
        self._routes_hide_switch = ft.Switch(
            value=True,
            scale=0.85,
            on_change=self._on_routes_hide_mcast_toggle,
        )

        self._routes_table_host = ft.Container(expand=True)

        return ft.Column(
            controls=[
                ft.Row(
                    controls=[
                        ft.Column(
                            controls=[
                                ft.Row(
                                    controls=[
                                        ft.Text(
                                            "Tabla de rutas IPv4",
                                            size=20,
                                            weight=ft.FontWeight.W_600,
                                        ),
                                        self._routes_count_badge,
                                    ],
                                    spacing=10,
                                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                ),
                                ft.Text(
                                    "Consulta, filtra y gestiona las rutas activas y persistentes del sistema.",
                                    size=13,
                                    color=ft.Colors.ON_SURFACE_VARIANT,
                                ),
                            ],
                            spacing=2,
                            expand=True,
                        ),
                    ],
                ),
                ft.Card(
                    variant=ft.CardVariant.OUTLINED,
                    bgcolor=ft.Colors.SURFACE_CONTAINER_LOWEST,
                    shape=ft.RoundedRectangleBorder(
                        radius=16,
                        side=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT),
                    ),
                    margin=0,
                    content=ft.Container(
                        padding=ft.Padding.symmetric(horizontal=16, vertical=12),
                        content=ft.Row(
                            controls=[
                                self._routes_iface_dropdown,
                                self._routes_search_field,
                                ft.Row(
                                    controls=[
                                        ft.Text(
                                            "Ocultar multicast/broadcast",
                                            size=13,
                                            color=ft.Colors.ON_SURFACE_VARIANT,
                                        ),
                                        self._routes_hide_switch,
                                    ],
                                    spacing=4,
                                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                ),
                            ],
                            spacing=14,
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        ),
                    ),
                ),
                self._routes_table_host,
            ],
            spacing=14,
            expand=True,
        )

    def _open_routes_for_interface(self, interface_index: int) -> None:
        self._routes_filter_iface = str(interface_index)
        self._routes_iface_dropdown.value = self._routes_filter_iface
        self._switch_to_page("routes")

    def _on_routes_iface_filter_change(self, e: ft.ControlEvent) -> None:
        self._routes_filter_iface = str(e.control.value or "all")
        self._render_routes_view()
        self.page.update()

    def _on_routes_search_change(self, e: ft.ControlEvent) -> None:
        self._routes_search_query = (e.control.value or "").strip()
        self._routes_clear_search_btn.visible = bool(self._routes_search_query)
        self._render_routes_view()
        self.page.update()

    def _on_clear_routes_search(self, _e: ft.ControlEvent) -> None:
        self._routes_search_field.value = ""
        self._routes_search_query = ""
        self._routes_clear_search_btn.visible = False
        self._render_routes_view()
        self.page.update()

    def _on_routes_hide_mcast_toggle(self, e: ft.ControlEvent) -> None:
        self._routes_hide_mcast_bcast = bool(e.control.value)
        self._render_routes_view()
        self.page.update()

    def _sync_routes_iface_dropdown(self) -> None:
        iface_map: dict[int, str] = {}
        for iface in self._all_interfaces:
            iface_map[iface.interface_index] = iface.alias
        for route in self._routes:
            if route.interface_index not in iface_map:
                iface_map[route.interface_index] = route.interface_alias

        options = [ft.DropdownOption(key="all", text="Todas las interfaces")]
        for idx, alias in sorted(iface_map.items(), key=lambda kv: kv[1].lower()):
            options.append(ft.DropdownOption(key=str(idx), text=f"{alias} (#{idx})"))
        self._routes_iface_dropdown.options = options

        valid_keys = {opt.key for opt in options}
        if self._routes_filter_iface not in valid_keys:
            self._routes_filter_iface = "all"
        self._routes_iface_dropdown.value = self._routes_filter_iface

    def _render_routes_view(self) -> None:
        self._sync_routes_iface_dropdown()

        filtered: list[Route] = []
        q = self._routes_search_query.lower()
        for r in self._routes:
            if self._routes_hide_mcast_bcast and is_multicast_or_broadcast_route(r):
                continue
            if self._routes_filter_iface != "all" and str(r.interface_index) != self._routes_filter_iface:
                continue
            if q:
                haystack = (
                    f"{r.destination} {r.next_hop} {r.interface_alias} "
                    f"{r.protocol} {'persistente' if r.persistent else 'activa'}"
                ).lower()
                if q not in haystack:
                    continue
            filtered.append(r)

        total = len(self._routes)
        self._routes_count_badge.content.controls[0].value = (
            f"{len(filtered)} / {total}" if total else "0"
        )

        if not filtered:
            self._routes_table_host.content = ft.Card(
                variant=ft.CardVariant.OUTLINED,
                bgcolor=ft.Colors.SURFACE_CONTAINER_LOWEST,
                shape=ft.RoundedRectangleBorder(
                    radius=16,
                    side=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT),
                ),
                margin=0,
                content=_empty_state(
                    ft.Icons.ALT_ROUTE,
                    "Sin rutas para mostrar",
                    (
                        "Prueba desactivar 'Ocultar multicast/broadcast' o ajustar los filtros."
                        if self._routes
                        else "No se han cargado rutas IPv4 todavía."
                    ),
                ),
            )
            return

        can_write = self._is_admin and (self._busy_ops == 0)
        rows: list[ft.DataRow] = []
        for r in filtered:
            is_def = r.is_default
            dest_controls: list[ft.Control] = [
                ft.Text(
                    r.destination,
                    font_family=MONO_FONT,
                    size=13,
                    weight=ft.FontWeight.W_700 if is_def else ft.FontWeight.W_500,
                    color=ft.Colors.PRIMARY if is_def else ft.Colors.ON_SURFACE,
                )
            ]
            if is_def:
                dest_controls.append(
                    _badge_pill(
                        "Por defecto",
                        ft.Colors.PRIMARY_CONTAINER,
                        ft.Colors.ON_PRIMARY_CONTAINER,
                    )
                )

            nh_text = "En enlace (0.0.0.0)" if r.next_hop == "0.0.0.0" else r.next_hop
            type_chip = _badge_pill(
                "Persistente" if r.persistent else "Activa",
                ft.Colors.TERTIARY_CONTAINER if r.persistent else ft.Colors.SECONDARY_CONTAINER,
                ft.Colors.ON_TERTIARY_CONTAINER if r.persistent else ft.Colors.ON_SECONDARY_CONTAINER,
            )

            del_btn = ft.IconButton(
                icon=ft.Icons.DELETE_OUTLINE,
                icon_size=19,
                icon_color=ft.Colors.ERROR if can_write else ft.Colors.OUTLINE,
                disabled=not can_write,
                tooltip=(
                    "Eliminar ruta"
                    if self._is_admin
                    else "Requiere permisos de administrador"
                ),
                on_click=lambda _e, route=r: self._on_delete_route_clicked(route),
            )

            rows.append(
                ft.DataRow(
                    color=(
                        ft.Colors.with_opacity(0.28, ft.Colors.PRIMARY_CONTAINER)
                        if is_def
                        else None
                    ),
                    cells=[
                        ft.DataCell(
                            ft.Row(
                                dest_controls,
                                spacing=8,
                                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                            )
                        ),
                        ft.DataCell(
                            ft.Text(
                                nh_text,
                                font_family=MONO_FONT if r.next_hop != "0.0.0.0" else None,
                                size=13,
                                color=(
                                    ft.Colors.ON_SURFACE_VARIANT
                                    if r.next_hop == "0.0.0.0"
                                    else ft.Colors.ON_SURFACE
                                ),
                            )
                        ),
                        ft.DataCell(
                            ft.Text(
                                f"{r.interface_alias} (#{r.interface_index})",
                                size=13,
                                max_lines=1,
                                overflow=ft.TextOverflow.ELLIPSIS,
                            )
                        ),
                        ft.DataCell(
                            ft.Container(
                                tooltip=f"Métrica ruta: {r.route_metric} + interfaz: {r.interface_metric}",
                                content=ft.Text(
                                    str(r.metric),
                                    font_family=MONO_FONT,
                                    size=13,
                                    weight=ft.FontWeight.W_600,
                                ),
                            )
                        ),
                        ft.DataCell(ft.Text(r.protocol, size=13)),
                        ft.DataCell(type_chip),
                        ft.DataCell(del_btn),
                    ],
                )
            )

        table = ft.DataTable(
            heading_row_color=ft.Colors.SURFACE_CONTAINER_LOW,
            column_spacing=22,
            horizontal_margin=16,
            data_row_min_height=46,
            data_row_max_height=54,
            divider_thickness=0.6,
            columns=[
                ft.DataColumn(label=ft.Text("Destino", weight=ft.FontWeight.W_600)),
                ft.DataColumn(label=ft.Text("Puerta de enlace", weight=ft.FontWeight.W_600)),
                ft.DataColumn(label=ft.Text("Interfaz", weight=ft.FontWeight.W_600)),
                ft.DataColumn(label=ft.Text("Métrica", weight=ft.FontWeight.W_600), numeric=True),
                ft.DataColumn(label=ft.Text("Protocolo", weight=ft.FontWeight.W_600)),
                ft.DataColumn(label=ft.Text("Tipo", weight=ft.FontWeight.W_600)),
                ft.DataColumn(label=ft.Text("", weight=ft.FontWeight.W_600)),
            ],
            rows=rows,
        )

        self._routes_table_host.content = ft.Card(
            variant=ft.CardVariant.OUTLINED,
            bgcolor=ft.Colors.SURFACE_CONTAINER_LOWEST,
            clip_behavior=ft.ClipBehavior.ANTI_ALIAS,
            shape=ft.RoundedRectangleBorder(
                radius=16,
                side=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT),
            ),
            margin=0,
            content=ft.Container(
                expand=True,
                padding=ft.Padding.only(bottom=72),
                content=ft.Column(
                    scroll=ft.ScrollMode.AUTO,
                    horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
                    expand=True,
                    controls=[table],
                ),
            ),
        )

    def _on_open_add_route_dialog(self, _e: ft.ControlEvent) -> None:
        if not self._is_admin:
            self._show_snack("Se requieren permisos de administrador para añadir rutas.")
            return
        if self._busy_ops > 0:
            return

        iface_options: list[ft.DropdownOption] = []
        seen_idx: set[int] = set()
        for iface in self._all_interfaces:
            seen_idx.add(iface.interface_index)
            label = f"{iface.alias} (#{iface.interface_index})"
            if iface.ipv4:
                label += f" — {iface.ipv4}"
            iface_options.append(ft.DropdownOption(key=str(iface.interface_index), text=label))
        for r in self._routes:
            if r.interface_index not in seen_idx and r.interface_index > 0:
                seen_idx.add(r.interface_index)
                iface_options.append(
                    ft.DropdownOption(
                        key=str(r.interface_index),
                        text=f"{r.interface_alias} (#{r.interface_index})",
                    )
                )

        default_iface_key: Optional[str] = None
        if self._routes_filter_iface != "all" and any(
            o.key == self._routes_filter_iface for o in iface_options
        ):
            default_iface_key = self._routes_filter_iface
        else:
            sel = self._get_selected_interface()
            if sel is not None and any(o.key == str(sel.interface_index) for o in iface_options):
                default_iface_key = str(sel.interface_index)
            elif iface_options:
                default_iface_key = iface_options[0].key

        border = ft.OutlineInputBorder(border_radius=12)
        dest_field = ft.TextField(
            label="Destino (CIDR o IP + máscara)",
            hint_text="Ej. 10.0.0.0/8 o 10.0.0.0 255.0.0.0",
            border=border,
            text_style=ft.TextStyle(font_family=MONO_FONT),
            autofocus=True,
        )
        nh_field = ft.TextField(
            label="Puerta de enlace (next hop)",
            hint_text="Ej. 192.168.1.1 (o 0.0.0.0 si es en enlace)",
            border=border,
            text_style=ft.TextStyle(font_family=MONO_FONT),
        )
        iface_dd = ft.Dropdown(
            label="Interfaz",
            value=default_iface_key,
            options=iface_options,
            border=border,
            expand=True,
        )
        metric_field = ft.TextField(
            label="Métrica (1 - 9999)",
            value="10",
            hint_text="10",
            border=border,
            text_style=ft.TextStyle(font_family=MONO_FONT),
        )
        persistent_cb = ft.Checkbox(
            label="Ruta persistente (conservar tras reiniciar)",
            value=True,
        )
        summary_hint = ft.Text("", size=12, color=ft.Colors.ON_SURFACE_VARIANT)
        subnet_warn = ft.Text("", size=12, color=ft.Colors.AMBER_800, visible=False)
        add_btn = ft.FilledButton("Añadir ruta", icon=ft.Icons.ADD, disabled=True)
        submitted = False

        def _check_nexthop_subnet_warning(iface_idx: int, nh: str) -> str:
            if not nh or nh == "0.0.0.0":
                return ""
            target_iface = next(
                (i for i in self._all_interfaces if i.interface_index == iface_idx),
                None,
            )
            if target_iface is None or not target_iface.ipv4_addresses:
                return ""
            nets: list[ipaddress.IPv4Network] = []
            for ip_s, pref in target_iface.ipv4_addresses:
                if ip_s and pref is not None:
                    try:
                        nets.append(ipaddress.IPv4Network(f"{ip_s}/{pref}", strict=False))
                    except ValueError:
                        continue
            if not nets:
                return ""
            try:
                nh_addr = ipaddress.IPv4Address(nh)
            except ValueError:
                return ""
            if any(nh_addr in net for net in nets):
                return ""
            nets_str = ", ".join(str(n) for n in nets)
            return (
                f"Aviso: la puerta de enlace {nh} está fuera de la subred de "
                f'"{target_iface.alias}" ({nets_str}).'
            )

        def _validate(_ev: Optional[ft.ControlEvent] = None) -> None:
            dest_field.error = None
            nh_field.error = None
            metric_field.error = None
            iface_dd.error_text = None
            summary_hint.value = ""
            subnet_warn.value = ""
            subnet_warn.visible = False

            ok, msg, val = validate_route_input(
                dest_field.value or "",
                nh_field.value or "",
                iface_dd.value or 0,
                metric_field.value or "",
                bool(persistent_cb.value),
            )
            add_btn.disabled = (not ok) or submitted
            if ok and val is not None:
                via = "en enlace (0.0.0.0)" if val.next_hop == "0.0.0.0" else f"vía {val.next_hop}"
                summary_hint.value = (
                    f"Normalizada: {val.destination} {via} · métrica {val.metric}"
                )
                warn = _check_nexthop_subnet_warning(val.interface_index, val.next_hop)
                if warn:
                    subnet_warn.value = warn
                    subnet_warn.visible = True
            else:
                low = msg.lower()
                if (dest_field.value or "").strip():
                    if (
                        "destino" in low
                        or "red de destino" in low
                        or "bits de host" in low
                        or "máscara" in low
                        or "mascara" in low
                        or "prefijo" in low
                    ):
                        dest_field.error = msg
                if (nh_field.value or "").strip() and "puerta de enlace" in low:
                    nh_field.error = msg
                if (metric_field.value or "").strip() and "métrica" in low:
                    metric_field.error = msg
                if "interfaz" in low:
                    iface_dd.error_text = msg
            self.page.update()

        dest_field.on_change = _validate
        nh_field.on_change = _validate
        iface_dd.on_select = _validate
        metric_field.on_change = _validate
        persistent_cb.on_change = _validate

        def _on_submit(_ev: ft.ControlEvent) -> None:
            nonlocal submitted
            if submitted or self._busy_ops > 0:
                return
            ok, _msg, val = validate_route_input(
                dest_field.value or "",
                nh_field.value or "",
                iface_dd.value or 0,
                metric_field.value or "",
                bool(persistent_cb.value),
            )
            if not ok or val is None:
                _validate()
                return
            submitted = True
            add_btn.disabled = True
            self._close_dialog(dlg)
            self.page.run_task(
                self._add_route_task,
                val.destination,
                val.next_hop,
                val.interface_index,
                val.metric,
                val.persistent,
            )

        add_btn.on_click = _on_submit

        dlg = ft.AlertDialog(
            modal=True,
            title=ft.Text("Añadir ruta IPv4"),
            content=ft.Container(
                width=460,
                content=ft.Column(
                    controls=[
                        dest_field,
                        nh_field,
                        iface_dd,
                        metric_field,
                        persistent_cb,
                        summary_hint,
                        subnet_warn,
                    ],
                    spacing=12,
                    tight=True,
                ),
            ),
            actions=[
                ft.TextButton("Cancelar", on_click=lambda _ev: self._close_dialog(dlg)),
                add_btn,
            ],
            actions_alignment=ft.MainAxisAlignment.END,
        )
        self.page.show_dialog(dlg)

    async def _add_route_task(
        self,
        destination: str,
        next_hop: str,
        interface_index: int,
        metric: int,
        persistent: bool,
    ) -> None:
        self._set_busy(True, f"Añadiendo ruta {destination}...")
        try:
            ok, msg = await asyncio.to_thread(
                self._provider.add_route, destination, next_hop, interface_index, metric, persistent
            )
        except Exception as exc:
            ok, msg = False, str(exc)
        finally:
            self._set_busy(False)

        if ok:
            self._show_snack(msg)
            await self.refresh_routes()
        else:
            self._show_error_dialog("Error al añadir ruta", msg)

    def _on_delete_route_clicked(self, route: Route) -> None:
        if not self._is_admin or self._busy_ops > 0:
            return

        warn_text, dlg_title = classify_route_delete_warning(route)
        body_controls: list[ft.Control] = []
        if warn_text:
            body_controls.append(
                ft.Container(
                    bgcolor=ft.Colors.ERROR_CONTAINER,
                    border_radius=ft.BorderRadius.all(12),
                    padding=ft.Padding.all(12),
                    content=ft.Row(
                        controls=[
                            ft.Icon(
                                ft.Icons.WARNING_AMBER,
                                color=ft.Colors.ERROR,
                                size=24,
                            ),
                            ft.Text(
                                warn_text,
                                size=13,
                                weight=ft.FontWeight.W_600,
                                color=ft.Colors.ERROR,
                                expand=True,
                            ),
                        ],
                        spacing=10,
                        vertical_alignment=ft.CrossAxisAlignment.START,
                    ),
                )
            )

        body_controls.append(
            ft.Text("¿Deseas eliminar la siguiente ruta IPv4 de la tabla de enrutamiento?")
        )
        body_controls.append(
            ft.Container(
                bgcolor=ft.Colors.SURFACE_CONTAINER_HIGH,
                border_radius=ft.BorderRadius.all(12),
                padding=ft.Padding.all(14),
                content=ft.Column(
                    controls=[
                        self._summary_row("Destino", route.destination, mono=True),
                        self._summary_row(
                            "Puerta de enlace",
                            "En enlace (0.0.0.0)" if route.next_hop == "0.0.0.0" else route.next_hop,
                            mono=route.next_hop != "0.0.0.0",
                        ),
                        self._summary_row(
                            "Interfaz", f"{route.interface_alias} (#{route.interface_index})"
                        ),
                        self._summary_row("Métrica", str(route.metric), mono=True),
                    ],
                    spacing=6,
                    tight=True,
                ),
            )
        )

        self._open_confirm_dialog(
            title=dlg_title,
            content=ft.Column(body_controls, spacing=12, tight=True),
            confirm_label="Eliminar ruta",
            destructive=True,
            on_confirm=lambda: self.page.run_task(
                self._delete_route_task,
                route.destination,
                route.interface_index,
                route.next_hop,
            ),
        )

    async def _delete_route_task(
        self, destination: str, interface_index: int, next_hop: str
    ) -> None:
        self._set_busy(True, f"Eliminando ruta {destination}...")
        try:
            ok, msg = await asyncio.to_thread(
                self._provider.delete_route, destination, interface_index, next_hop
            )
        except Exception as exc:
            ok, msg = False, str(exc)
        finally:
            self._set_busy(False)

        if ok:
            self._show_snack(msg)
            await self.refresh_routes()
        else:
            self._show_error_dialog("Error al eliminar ruta", msg)

    async def refresh_routes(self, silent: bool = False) -> None:
        if self._closed:
            return
        if self._routes_refresh_in_flight:
            self._routes_refresh_pending = True
            self._routes_refresh_pending_silent = self._routes_refresh_pending_silent and silent
            return

        self._routes_refresh_in_flight = True
        cur_silent = silent
        try:
            while not self._closed:
                self._routes_refresh_pending = False
                self._routes_refresh_pending_silent = True
                if not cur_silent:
                    self._set_busy(True, "Consultando tabla de rutas IPv4...")
                err_msg = ""
                try:
                    routes = await asyncio.to_thread(self._provider.list_routes)
                    if not self._closed:
                        self._routes = routes
                        self._routes_loaded_once = True
                        if not cur_silent:
                            self._timestamp_text.value = (
                                f"Última actualización: {datetime.now().strftime('%H:%M:%S')}"
                            )
                        if self._current_page_key == "routes":
                            self._render_routes_view()
                        elif self._current_page_key == "interfaces":
                            self._iface_detail_host.content = self._build_interface_detail_card(
                                self._get_selected_interface()
                            )
                except Exception as exc:
                    err_msg = f"Error al consultar rutas: {exc}"
                finally:
                    if not cur_silent:
                        self._set_busy(False, err_msg)
                    elif not self._closed:
                        self.page.update()

                if self._closed or not self._routes_refresh_pending:
                    break
                cur_silent = self._routes_refresh_pending_silent
        finally:
            self._routes_refresh_in_flight = False
            self._routes_refresh_pending = False
            self._routes_refresh_pending_silent = True

    # ------------------------------------------------------------------
    # Vista 5: Puertos abiertos y conexiones activas
    # ------------------------------------------------------------------
    def _build_ports_view(self) -> ft.Control:
        self._ports_count_badge = _badge_pill(
            "0", ft.Colors.SECONDARY_CONTAINER, ft.Colors.ON_SECONDARY_CONTAINER
        )
        self._ports_mode_seg = ft.SegmentedButton(
            selected=["listening"],
            allow_empty_selection=False,
            allow_multiple_selection=False,
            on_change=self._on_ports_mode_change,
            segments=[
                ft.Segment(
                    value="listening",
                    label=ft.Text("Escuchando"),
                    icon=ft.Icon(ft.Icons.SENSORS),
                ),
                ft.Segment(
                    value="established",
                    label=ft.Text("Conexiones activas"),
                    icon=ft.Icon(ft.Icons.SWAP_HORIZ),
                ),
            ],
        )

        self._ports_clear_search_btn = ft.IconButton(
            icon=ft.Icons.CLOSE,
            icon_size=18,
            visible=False,
            tooltip="Limpiar búsqueda",
            on_click=self._on_clear_ports_search,
        )
        self._ports_search_field = ft.TextField(
            hint_text="Buscar puerto, proceso o dirección...",
            prefix_icon=ft.Icons.SEARCH,
            suffix=self._ports_clear_search_btn,
            border=ft.OutlineInputBorder(border_radius=28),
            dense=True,
            expand=True,
            on_change=self._on_ports_search_change,
        )
        self._ports_refresh_btn = ft.IconButton(
            icon=ft.Icons.REFRESH,
            tooltip="Actualizar puertos",
            on_click=lambda _e: self.page.run_task(self.refresh_ports),
        )

        self._ports_chip_tcp = ft.Chip(
            label=ft.Text("TCP", size=12),
            selected=True,
            show_checkmark=True,
            on_select=self._on_ports_filter_chip_change,
        )
        self._ports_chip_udp = ft.Chip(
            label=ft.Text("UDP", size=12),
            selected=True,
            show_checkmark=True,
            on_select=self._on_ports_filter_chip_change,
        )
        self._ports_chip_localhost = ft.Chip(
            label=ft.Text("Solo localhost", size=12),
            selected=False,
            show_checkmark=True,
            on_select=self._on_ports_filter_chip_change,
        )
        self._ports_chip_dev = ft.Chip(
            label=ft.Text("Desarrollo", size=12),
            selected=False,
            show_checkmark=True,
            tooltip="Puertos frecuentes de desarrollo (3000-3010, 4200, 5000, 5173, 5432, 6379, 8000, 8080, ...)",
            on_select=self._on_ports_filter_chip_change,
        )
        self._ports_hide_system_switch = ft.Switch(
            value=True,
            scale=0.85,
            on_change=self._on_ports_hide_system_toggle,
        )

        self._ports_table_host = ft.Container(expand=True)

        return ft.Column(
            controls=[
                ft.Row(
                    controls=[
                        ft.Column(
                            controls=[
                                ft.Row(
                                    controls=[
                                        ft.Text(
                                            "Puertos abiertos",
                                            size=20,
                                            weight=ft.FontWeight.W_600,
                                        ),
                                        self._ports_count_badge,
                                    ],
                                    spacing=10,
                                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                ),
                                ft.Text(
                                    "Inspecciona los puertos locales en escucha y las conexiones TCP activas por proceso.",
                                    size=13,
                                    color=ft.Colors.ON_SURFACE_VARIANT,
                                ),
                            ],
                            spacing=2,
                            expand=True,
                        ),
                    ],
                ),
                ft.Card(
                    variant=ft.CardVariant.OUTLINED,
                    bgcolor=ft.Colors.SURFACE_CONTAINER_LOWEST,
                    shape=ft.RoundedRectangleBorder(
                        radius=16,
                        side=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT),
                    ),
                    margin=0,
                    content=ft.Container(
                        padding=ft.Padding.symmetric(horizontal=16, vertical=12),
                        content=ft.Column(
                            controls=[
                                ft.Row(
                                    controls=[
                                        self._ports_mode_seg,
                                        self._ports_search_field,
                                        self._ports_refresh_btn,
                                    ],
                                    spacing=12,
                                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                ),
                                ft.Row(
                                    controls=[
                                        ft.Row(
                                            controls=[
                                                self._ports_chip_tcp,
                                                self._ports_chip_udp,
                                                self._ports_chip_localhost,
                                                self._ports_chip_dev,
                                            ],
                                            spacing=8,
                                            wrap=True,
                                            expand=True,
                                        ),
                                        ft.Container(
                                            tooltip="Ocultar procesos del sistema (PID 0/4, svchost, System, lsass, wininit, services)",
                                            content=ft.Row(
                                                controls=[
                                                    ft.Text(
                                                        "Ocultar sistema",
                                                        size=13,
                                                        color=ft.Colors.ON_SURFACE_VARIANT,
                                                    ),
                                                    self._ports_hide_system_switch,
                                                ],
                                                spacing=4,
                                                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                            ),
                                        ),
                                    ],
                                    spacing=12,
                                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                ),
                            ],
                            spacing=10,
                        ),
                    ),
                ),
                self._ports_table_host,
            ],
            spacing=14,
            expand=True,
        )

    def _on_ports_mode_change(self, e: ft.ControlEvent) -> None:
        sel = e.control.selected
        new_mode = "established" if (sel and "established" in sel) else "listening"
        if new_mode == self._ports_mode:
            return
        self._ports_mode = new_mode
        self._ports_sort_col = 0
        self._ports_sort_asc = True
        self._ports_chip_udp.disabled = new_mode == "established"
        self._render_ports_view()
        self.page.update()
        if new_mode == "listening" and not self._ports_loaded_once:
            self.page.run_task(self.refresh_ports)
        elif new_mode == "established" and not self._ports_established_loaded_once:
            self.page.run_task(self.refresh_ports)

    def _on_ports_search_change(self, e: ft.ControlEvent) -> None:
        self._ports_search_query = (e.control.value or "").strip()
        self._ports_clear_search_btn.visible = bool(self._ports_search_query)
        self._render_ports_view()
        self.page.update()

    def _on_clear_ports_search(self, _e: ft.ControlEvent) -> None:
        self._ports_search_field.value = ""
        self._ports_search_query = ""
        self._ports_clear_search_btn.visible = False
        self._render_ports_view()
        self.page.update()

    def _on_ports_filter_chip_change(self, _e: ft.ControlEvent) -> None:
        self._ports_filter_tcp = bool(self._ports_chip_tcp.selected)
        self._ports_filter_udp = bool(self._ports_chip_udp.selected)
        self._ports_filter_localhost = bool(self._ports_chip_localhost.selected)
        self._ports_filter_dev = bool(self._ports_chip_dev.selected)
        self._render_ports_view()
        self.page.update()

    def _on_ports_hide_system_toggle(self, e: ft.ControlEvent) -> None:
        self._ports_hide_system = bool(e.control.value)
        self._render_ports_view()
        self.page.update()

    def _on_ports_sort(self, e: ft.DataColumnSortEvent) -> None:
        col_idx = int(e.column_index)
        if col_idx == self._ports_sort_col:
            self._ports_sort_asc = not self._ports_sort_asc
        else:
            self._ports_sort_col = col_idx
            self._ports_sort_asc = True
        self._render_ports_view()
        self.page.update()

    def _build_port_scope_chip(self, scope: str) -> ft.Control:
        dark = self._is_dark_effective()
        if scope == "Solo local":
            bg = ft.Colors.with_opacity(0.24, ft.Colors.GREEN_700) if dark else ft.Colors.GREEN_100
            fg = ft.Colors.GREEN_200 if dark else ft.Colors.GREEN_900
            return _badge_pill("Solo local", bg, fg, icon=ft.Icons.LOCK_OUTLINE)
        if scope == "Todas las interfaces":
            bg = ft.Colors.with_opacity(0.26, ft.Colors.AMBER_700) if dark else ft.Colors.AMBER_100
            fg = ft.Colors.AMBER_200 if dark else ft.Colors.AMBER_900
            return ft.Container(
                tooltip="Accesible desde otros equipos de la red si el firewall lo permite",
                content=_badge_pill("Todas las interfaces", bg, fg, icon=ft.Icons.PUBLIC),
            )
        return _badge_pill(
            "Interfaz específica",
            ft.Colors.SURFACE_CONTAINER_HIGH,
            ft.Colors.ON_SURFACE_VARIANT,
            icon=ft.Icons.LAN_OUTLINED,
        )

    async def _open_port_in_browser(self, url: str) -> None:
        try:
            await asyncio.to_thread(webbrowser.open, url)
            self._show_snack(f"Abriendo {url} en el navegador...")
        except Exception as exc:
            self._show_error_dialog("Abrir en navegador", f"No se pudo abrir {url}: {exc}")

    def _on_kill_port_process_clicked(self, entry: PortEntry) -> None:
        if self._busy_ops > 0:
            return
        protected, _tip = is_entry_protected(entry)
        if protected:
            return

        rows: list[ft.Control] = [
            self._summary_row("Proceso", entry.process_name),
            self._summary_row("PID", str(entry.pid), mono=True),
            self._summary_row("Puerto", f"{entry.protocol} :{entry.port}", mono=True),
        ]
        if entry.process_path:
            rows.append(
                ft.Row(
                    controls=[
                        ft.Text("Ruta:", size=13, color=ft.Colors.ON_SURFACE_VARIANT, width=135),
                        ft.Text(
                            entry.process_path,
                            size=12,
                            font_family=MONO_FONT,
                            expand=True,
                            selectable=True,
                        ),
                    ],
                    spacing=8,
                    vertical_alignment=ft.CrossAxisAlignment.START,
                )
            )

        body = ft.Column(
            controls=[
                ft.Text(
                    "¿Seguro que deseas terminar este proceso? Se cerrarán las conexiones y "
                    "el puerto quedará libre."
                ),
                ft.Container(
                    bgcolor=ft.Colors.SURFACE_CONTAINER_HIGH,
                    border_radius=ft.BorderRadius.all(12),
                    padding=ft.Padding.all(14),
                    content=ft.Column(rows, spacing=6, tight=True),
                ),
            ],
            spacing=12,
            tight=True,
        )

        self._open_confirm_dialog(
            title="Terminar proceso",
            content=body,
            confirm_label="Terminar proceso",
            destructive=True,
            on_confirm=lambda: self.page.run_task(
                self._kill_port_process_task,
                entry.pid,
                entry.process_name,
                entry.create_time,
            ),
        )

    async def _kill_port_process_task(
        self, pid: int, process_name: str, create_time: Optional[float] = None
    ) -> None:
        self._set_busy(True, f"Terminando proceso {process_name} (PID {pid})...")
        try:
            ok, msg = await asyncio.to_thread(
                self._provider.kill_port_process, pid, process_name, create_time
            )
        except Exception as exc:
            ok, msg = False, str(exc)
        finally:
            self._set_busy(False)

        if ok:
            self._show_snack(msg)
            await self.refresh_ports()
        else:
            self._show_error_dialog("No se pudo terminar el proceso", msg)

    def _get_filtered_sorted_ports(self) -> tuple[list[PortEntry], int]:
        is_established = self._ports_mode == "established"
        source = (
            self._ports_listening
            if not is_established
            else self._ports_established
        )
        q = self._ports_search_query.lower()
        filtered: list[PortEntry] = []

        for entry in source:
            if self._ports_hide_system and is_system_port(entry):
                continue
            if not is_established:
                if entry.protocol == "TCP" and not self._ports_filter_tcp:
                    continue
                if entry.protocol == "UDP" and not self._ports_filter_udp:
                    continue
            else:
                if not self._ports_filter_tcp:
                    continue
            if self._ports_filter_localhost and entry.scope != "Solo local":
                continue
            if self._ports_filter_dev and not is_dev_entry(entry, established=is_established):
                continue
            if q:
                remote_part = (
                    format_host_port(entry.remote_address, entry.remote_port)
                    if entry.remote_address
                    else ""
                )
                haystack = (
                    f"{entry.port} {entry.protocol} {entry.local_address} "
                    f"{entry.scope} {entry.process_name} {entry.pid} "
                    f"{entry.process_path} {remote_part}"
                ).lower()
                if q not in haystack:
                    continue
            filtered.append(entry)

        col = self._ports_sort_col
        if self._ports_mode == "listening":
            def _key(e: PortEntry) -> Any:
                if col == 1:
                    return (e.protocol, e.port, e.local_address)
                if col == 2:
                    return (e.local_address.lower(), e.port)
                if col == 3:
                    return (e.scope.lower(), e.port)
                if col == 4:
                    return (e.process_name.lower(), e.pid, e.port)
                return (e.port, e.protocol, e.local_address)
        else:
            def _key(e: PortEntry) -> Any:
                if col == 1:
                    return (e.local_address.lower(), e.port)
                if col == 2:
                    return (e.remote_address.lower(), e.remote_port or 0, e.port)
                if col == 3:
                    return (e.process_name.lower(), e.pid, e.port)
                return (e.port, e.remote_address.lower(), e.remote_port or 0)

        filtered.sort(key=_key, reverse=not self._ports_sort_asc)
        return filtered, len(source)

    def _render_ports_view(self) -> None:
        is_listening = self._ports_mode == "listening"
        self._ports_chip_udp.disabled = not is_listening
        self._ports_refresh_btn.disabled = self._ports_refresh_in_flight

        filtered, total = self._get_filtered_sorted_ports()
        self._ports_count_badge.content.controls[0].value = (
            f"{len(filtered)} / {total}" if total else "0"
        )

        loaded = (
            self._ports_loaded_once
            if is_listening
            else self._ports_established_loaded_once
        )

        if not filtered:
            empty_title = (
                "Sin puertos que coincidan"
                if total > 0
                else (
                    "Sin puertos en escucha"
                    if (loaded and is_listening)
                    else (
                        "Sin conexiones activas"
                        if loaded
                        else "Cargando puertos..."
                    )
                )
            )
            empty_sub = (
                "Prueba desactivar «Ocultar sistema» o ajustar los filtros y la búsqueda."
                if total > 0
                else (
                    "No se encontraron entradas abiertas en este momento."
                    if loaded
                    else "Consultando puertos y procesos del sistema..."
                )
            )
            self._ports_table_host.content = ft.Card(
                variant=ft.CardVariant.OUTLINED,
                bgcolor=ft.Colors.SURFACE_CONTAINER_LOWEST,
                shape=ft.RoundedRectangleBorder(
                    radius=16,
                    side=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT),
                ),
                margin=0,
                content=_empty_state(
                    ft.Icons.SETTINGS_INPUT_COMPONENT_OUTLINED,
                    empty_title,
                    empty_sub,
                ),
            )
            return

        own_pids = get_own_protected_pids()
        busy = self._busy_ops > 0
        rows: list[ft.DataRow] = []

        for entry in filtered:
            entry_is_dev = is_dev_entry(entry, established=not is_listening)
            port_controls: list[ft.Control] = [
                ft.Text(
                    str(entry.port),
                    font_family=MONO_FONT,
                    size=13,
                    weight=ft.FontWeight.W_700,
                    color=ft.Colors.PRIMARY if entry_is_dev else ft.Colors.ON_SURFACE,
                )
            ]
            if entry_is_dev:
                port_controls.append(
                    _badge_pill(
                        "Dev",
                        ft.Colors.TERTIARY_CONTAINER,
                        ft.Colors.ON_TERTIARY_CONTAINER,
                    )
                )

            proc_tooltip = (
                entry.process_path
                if entry.process_path
                else f"{entry.process_name} (PID {entry.pid}) — ruta no disponible"
            )
            proc_cell = ft.Container(
                tooltip=proc_tooltip,
                content=ft.Row(
                    controls=[
                        ft.Text(
                            entry.process_name,
                            size=13,
                            weight=ft.FontWeight.W_500,
                            max_lines=1,
                            overflow=ft.TextOverflow.ELLIPSIS,
                        ),
                        ft.Text(
                            f"PID {entry.pid}",
                            size=11,
                            font_family=MONO_FONT,
                            color=ft.Colors.ON_SURFACE_VARIANT,
                        ),
                    ],
                    spacing=8,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                ),
            )

            is_protected, protected_tip = is_entry_protected(entry, own_pids=own_pids)
            can_kill = (not is_protected) and (not busy)
            kill_tooltip = (
                protected_tip
                if is_protected
                else f"Terminar proceso {entry.process_name} (PID {entry.pid})"
            )
            kill_btn = ft.IconButton(
                icon=ft.Icons.STOP_CIRCLE_OUTLINED,
                icon_size=19,
                icon_color=ft.Colors.ERROR if can_kill else ft.Colors.OUTLINE,
                disabled=not can_kill,
                tooltip=kill_tooltip,
                on_click=lambda _e, item=entry: self._on_kill_port_process_clicked(item),
            )

            if is_listening:
                proto_chip = _badge_pill(
                    entry.protocol,
                    (
                        ft.Colors.PRIMARY_CONTAINER
                        if entry.protocol == "TCP"
                        else ft.Colors.SECONDARY_CONTAINER
                    ),
                    (
                        ft.Colors.ON_PRIMARY_CONTAINER
                        if entry.protocol == "TCP"
                        else ft.Colors.ON_SECONDARY_CONTAINER
                    ),
                )
                addr_cell = ft.Container(
                    tooltip=f"IPv{entry.ip_version}: {format_host_port(entry.local_address, entry.port)}",
                    content=ft.Text(
                        entry.local_address,
                        font_family=MONO_FONT,
                        size=13,
                    ),
                )
                action_controls: list[ft.Control] = []
                if entry.protocol == "TCP":
                    url = build_port_url(entry)
                    action_controls.append(
                        ft.IconButton(
                            icon=ft.Icons.OPEN_IN_NEW,
                            icon_size=18,
                            tooltip=f"Abrir en navegador ({url})",
                            on_click=lambda _e, u=url: self.page.run_task(
                                self._open_port_in_browser, u
                            ),
                        )
                    )
                    action_controls.append(
                        ft.IconButton(
                            icon=ft.Icons.CONTENT_COPY,
                            icon_size=18,
                            tooltip=f"Copiar URL ({url})",
                            on_click=lambda _e, u=url: self.page.run_task(
                                self._copy_to_clipboard,
                                u,
                                f"URL copiada: {u}",
                            ),
                        )
                    )
                action_controls.append(kill_btn)

                rows.append(
                    ft.DataRow(
                        cells=[
                            ft.DataCell(
                                ft.Row(
                                    port_controls,
                                    spacing=6,
                                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                )
                            ),
                            ft.DataCell(proto_chip),
                            ft.DataCell(addr_cell),
                            ft.DataCell(self._build_port_scope_chip(entry.scope)),
                            ft.DataCell(proc_cell),
                            ft.DataCell(
                                ft.Row(
                                    action_controls,
                                    spacing=0,
                                    tight=True,
                                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                )
                            ),
                        ]
                    )
                )
            else:
                remote_str = format_host_port(entry.remote_address, entry.remote_port)
                action_controls = [
                    ft.IconButton(
                        icon=ft.Icons.CONTENT_COPY,
                        icon_size=18,
                        tooltip=f"Copiar destino ({remote_str})",
                        on_click=lambda _e, r=remote_str: self.page.run_task(
                            self._copy_to_clipboard,
                            r,
                            f"Destino copiado: {r}",
                        ),
                    ),
                    kill_btn,
                ]
                rows.append(
                    ft.DataRow(
                        cells=[
                            ft.DataCell(
                                ft.Row(
                                    port_controls,
                                    spacing=6,
                                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                )
                            ),
                            ft.DataCell(
                                ft.Text(
                                    entry.local_address,
                                    font_family=MONO_FONT,
                                    size=13,
                                )
                            ),
                            ft.DataCell(
                                ft.Text(
                                    remote_str,
                                    font_family=MONO_FONT,
                                    size=13,
                                )
                            ),
                            ft.DataCell(proc_cell),
                            ft.DataCell(
                                ft.Row(
                                    action_controls,
                                    spacing=0,
                                    tight=True,
                                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                )
                            ),
                        ]
                    )
                )

        if is_listening:
            columns = [
                ft.DataColumn(
                    label=ft.Text("Puerto", weight=ft.FontWeight.W_600),
                    on_sort=self._on_ports_sort,
                ),
                ft.DataColumn(
                    label=ft.Text("Protocolo", weight=ft.FontWeight.W_600),
                    on_sort=self._on_ports_sort,
                ),
                ft.DataColumn(
                    label=ft.Text("Dirección", weight=ft.FontWeight.W_600),
                    on_sort=self._on_ports_sort,
                ),
                ft.DataColumn(
                    label=ft.Text("Alcance", weight=ft.FontWeight.W_600),
                    on_sort=self._on_ports_sort,
                ),
                ft.DataColumn(
                    label=ft.Text("Proceso", weight=ft.FontWeight.W_600),
                    on_sort=self._on_ports_sort,
                ),
                ft.DataColumn(label=ft.Text("Acciones", weight=ft.FontWeight.W_600)),
            ]
        else:
            columns = [
                ft.DataColumn(
                    label=ft.Text("Puerto", weight=ft.FontWeight.W_600),
                    on_sort=self._on_ports_sort,
                ),
                ft.DataColumn(
                    label=ft.Text("Dirección local", weight=ft.FontWeight.W_600),
                    on_sort=self._on_ports_sort,
                ),
                ft.DataColumn(
                    label=ft.Text("Remoto", weight=ft.FontWeight.W_600),
                    on_sort=self._on_ports_sort,
                ),
                ft.DataColumn(
                    label=ft.Text("Proceso", weight=ft.FontWeight.W_600),
                    on_sort=self._on_ports_sort,
                ),
                ft.DataColumn(label=ft.Text("Acciones", weight=ft.FontWeight.W_600)),
            ]

        max_sort_col = len(columns) - 2
        sort_idx = min(self._ports_sort_col, max_sort_col)

        table = ft.DataTable(
            heading_row_color=ft.Colors.SURFACE_CONTAINER_LOW,
            column_spacing=18,
            horizontal_margin=16,
            data_row_min_height=46,
            data_row_max_height=54,
            divider_thickness=0.6,
            sort_column_index=sort_idx,
            sort_ascending=self._ports_sort_asc,
            columns=columns,
            rows=rows,
        )

        self._ports_table_host.content = ft.Card(
            variant=ft.CardVariant.OUTLINED,
            bgcolor=ft.Colors.SURFACE_CONTAINER_LOWEST,
            clip_behavior=ft.ClipBehavior.ANTI_ALIAS,
            shape=ft.RoundedRectangleBorder(
                radius=16,
                side=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT),
            ),
            margin=0,
            content=ft.Container(
                expand=True,
                content=ft.Column(
                    scroll=ft.ScrollMode.AUTO,
                    horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
                    expand=True,
                    controls=[table],
                ),
            ),
        )

    async def refresh_ports(self, silent: bool = False) -> None:
        if self._closed:
            return
        if self._ports_refresh_in_flight:
            self._ports_refresh_pending = True
            self._ports_refresh_pending_silent = self._ports_refresh_pending_silent and silent
            return

        self._ports_refresh_in_flight = True
        cur_silent = silent
        try:
            while not self._closed:
                self._ports_refresh_pending = False
                self._ports_refresh_pending_silent = True
                mode = self._ports_mode
                if not cur_silent:
                    label = (
                        "Consultando puertos en escucha..."
                        if mode == "listening"
                        else "Consultando conexiones TCP activas..."
                    )
                    self._set_busy(True, label)
                err_msg = ""
                try:
                    if mode == "listening":
                        entries = await asyncio.to_thread(
                            self._provider.list_listening_ports, True
                        )
                    else:
                        entries = await asyncio.to_thread(
                            self._provider.list_established_connections
                        )
                    if not self._closed:
                        if mode == "listening":
                            self._ports_listening = entries
                            self._ports_loaded_once = True
                        else:
                            self._ports_established = entries
                            self._ports_established_loaded_once = True
                        self._timestamp_text.value = (
                            f"Última actualización: {datetime.now().strftime('%H:%M:%S')}"
                        )
                except Exception as exc:
                    err_msg = f"Error al consultar puertos: {exc}"
                finally:
                    if not cur_silent:
                        self._set_busy(False, err_msg)

                if self._closed:
                    break
                if self._current_page_key == "ports":
                    self._render_ports_view()
                    self.page.update()

                if not self._ports_refresh_pending:
                    break
                cur_silent = self._ports_refresh_pending_silent
        finally:
            self._ports_refresh_in_flight = False
            self._ports_refresh_pending = False
            self._ports_refresh_pending_silent = True
            if not self._closed and self._current_page_key == "ports":
                self._ports_refresh_btn.disabled = False
                self.page.update()

    # ------------------------------------------------------------------
    # Vista 6: Diagnóstico (Ping desde interfaz + Tracert)
    # ------------------------------------------------------------------
    def _build_diag_view(self) -> ft.Control:
        border = ft.OutlineInputBorder(border_radius=12)

        self._diag_iface_dd = ft.Dropdown(
            label="Interfaz de origen (Up con IPv4)",
            border=border,
            dense=True,
            expand=True,
            options=[],
            on_select=self._on_diag_iface_change,
        )
        self._diag_target_field = ft.TextField(
            label="Destino (IPv4 o nombre de host)",
            hint_text="Ej. 8.8.8.8, 1.1.1.1 o dominio.com",
            border=border,
            dense=True,
            text_style=ft.TextStyle(font_family=MONO_FONT),
            expand=True,
            on_change=self._on_diag_target_change,
            on_submit=lambda _e: self._on_diag_ping_toggle(None),
        )
        self._diag_quick_chips_row = ft.Row(
            spacing=8,
            wrap=True,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
        )

        self._diag_count_field = ft.TextField(
            label="Paquetes",
            value="4",
            width=105,
            dense=True,
            border=border,
            text_style=ft.TextStyle(font_family=MONO_FONT),
        )
        self._diag_continuous_switch = ft.Switch(
            value=False,
            scale=0.85,
            on_change=self._on_diag_continuous_toggle,
        )
        self._diag_size_field = ft.TextField(
            label="Tamaño (B)",
            value="32",
            width=115,
            dense=True,
            border=border,
            text_style=ft.TextStyle(font_family=MONO_FONT),
        )
        self._diag_timeout_field = ft.TextField(
            label="Timeout (ms)",
            value="1000",
            width=125,
            dense=True,
            border=border,
            text_style=ft.TextStyle(font_family=MONO_FONT),
        )

        self._diag_ping_btn = ft.FilledButton(
            "Iniciar ping",
            icon=ft.Icons.PLAY_ARROW,
            on_click=self._on_diag_ping_toggle,
        )
        self._diag_tracert_btn = ft.OutlinedButton(
            "Tracert",
            icon=ft.Icons.TIMELINE,
            tooltip="Ejecuta tracert -d (usa la tabla de rutas del sistema)",
            on_click=self._on_diag_tracert_clicked,
        )
        self._diag_clear_btn = ft.TextButton(
            "Limpiar",
            icon=ft.Icons.CLEAR_ALL,
            on_click=self._on_diag_clear,
        )
        self._diag_ring = ft.ProgressRing(
            width=20,
            height=20,
            stroke_width=2.5,
            visible=False,
        )

        config_card = ft.Card(
            variant=ft.CardVariant.OUTLINED,
            bgcolor=ft.Colors.SURFACE_CONTAINER_LOWEST,
            shape=ft.RoundedRectangleBorder(
                radius=16,
                side=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT),
            ),
            margin=0,
            content=ft.Container(
                padding=ft.Padding.all(18),
                content=ft.Column(
                    controls=[
                        ft.Row(
                            controls=[self._diag_iface_dd, self._diag_target_field],
                            spacing=14,
                            vertical_alignment=ft.CrossAxisAlignment.START,
                        ),
                        self._diag_quick_chips_row,
                        ft.Row(
                            controls=[
                                self._diag_count_field,
                                ft.Row(
                                    controls=[
                                        ft.Text(
                                            "Continuo (-t)",
                                            size=13,
                                            color=ft.Colors.ON_SURFACE_VARIANT,
                                        ),
                                        self._diag_continuous_switch,
                                    ],
                                    spacing=4,
                                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                ),
                                self._diag_size_field,
                                self._diag_timeout_field,
                            ],
                            spacing=14,
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        ),
                        ft.Row(
                            controls=[
                                self._diag_ping_btn,
                                self._diag_tracert_btn,
                                self._diag_clear_btn,
                                self._diag_ring,
                                ft.Container(expand=True),
                                ft.Text(
                                    "Tracert usa la ruta del sistema",
                                    size=11,
                                    color=ft.Colors.ON_SURFACE_VARIANT,
                                ),
                            ],
                            spacing=10,
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        ),
                    ],
                    spacing=10,
                ),
            ),
        )

        # Fila de tarjetas de estadísticas
        self._stat_sent_val = ft.Text("0", size=18, weight=ft.FontWeight.W_700, font_family=MONO_FONT)
        self._stat_recv_val = ft.Text("0", size=18, weight=ft.FontWeight.W_700, font_family=MONO_FONT)
        self._stat_loss_val = ft.Text("0%", size=18, weight=ft.FontWeight.W_700, font_family=MONO_FONT)
        self._stat_rtt_val = ft.Text("—", size=16, weight=ft.FontWeight.W_700, font_family=MONO_FONT)

        def _stat_tile(label: str, value_ctrl: ft.Text, icon: ft.IconData) -> ft.Container:
            return ft.Container(
                expand=True,
                bgcolor=ft.Colors.SURFACE_CONTAINER_LOW,
                border=ft.Border.all(1, ft.Colors.OUTLINE_VARIANT),
                border_radius=ft.BorderRadius.all(14),
                padding=ft.Padding.symmetric(horizontal=14, vertical=10),
                content=ft.Row(
                    controls=[
                        ft.Icon(icon, size=20, color=ft.Colors.PRIMARY),
                        ft.Column(
                            controls=[
                                ft.Text(label, size=11, color=ft.Colors.ON_SURFACE_VARIANT),
                                value_ctrl,
                            ],
                            spacing=2,
                            expand=True,
                        ),
                    ],
                    spacing=10,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                ),
            )

        stats_row = ft.Row(
            controls=[
                _stat_tile("Enviados", self._stat_sent_val, ft.Icons.NETWORK_PING),
                _stat_tile("Recibidos", self._stat_recv_val, ft.Icons.CHECK_CIRCLE_OUTLINE),
                _stat_tile("Perdidos", self._stat_loss_val, ft.Icons.ERROR_OUTLINE),
                _stat_tile("Mín / Media / Máx", self._stat_rtt_val, ft.Icons.SPEED),
            ],
            spacing=10,
        )

        # Sparkline de latencia en vivo (últimos 50 RTTs)
        self._sparkline_scale_text = ft.Text(
            "Sin muestras", size=11, color=ft.Colors.ON_SURFACE_VARIANT
        )
        self._sparkline_bars_row = ft.Row(
            spacing=3,
            alignment=ft.MainAxisAlignment.START,
            vertical_alignment=ft.CrossAxisAlignment.END,
            height=46,
        )
        sparkline_card = ft.Card(
            variant=ft.CardVariant.OUTLINED,
            bgcolor=ft.Colors.SURFACE_CONTAINER_LOWEST,
            shape=ft.RoundedRectangleBorder(
                radius=16,
                side=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT),
            ),
            margin=0,
            content=ft.Container(
                padding=ft.Padding.symmetric(horizontal=16, vertical=10),
                content=ft.Column(
                    controls=[
                        ft.Row(
                            controls=[
                                ft.Text(
                                    "Latencia en vivo (últimos 50 paquetes)",
                                    size=12,
                                    weight=ft.FontWeight.W_600,
                                    color=ft.Colors.ON_SURFACE_VARIANT,
                                    expand=True,
                                ),
                                self._sparkline_scale_text,
                            ],
                        ),
                        self._sparkline_bars_row,
                    ],
                    spacing=6,
                ),
            ),
        )

        # Consola monospace desplazable con auto-scroll
        self._diag_console_list = ft.ListView(
            expand=True,
            spacing=2,
            auto_scroll=True,
            padding=ft.Padding.all(14),
            controls=[
                ft.Text(
                    "Listo. Selecciona una interfaz y un destino, y pulsa «Iniciar ping».",
                    font_family=MONO_FONT,
                    size=12,
                    color=ft.Colors.ON_SURFACE_VARIANT,
                )
            ],
        )
        console_card = ft.Card(
            variant=ft.CardVariant.OUTLINED,
            bgcolor=ft.Colors.SURFACE_CONTAINER_HIGHEST,
            shape=ft.RoundedRectangleBorder(
                radius=16,
                side=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT),
            ),
            margin=0,
            expand=True,
            content=ft.Container(
                expand=True,
                content=self._diag_console_list,
            ),
        )

        return ft.Column(
            controls=[
                config_card,
                stats_row,
                sparkline_card,
                console_card,
            ],
            spacing=12,
            expand=True,
        )

    def _get_diag_eligible_interfaces(self) -> list[NetInterface]:
        return [i for i in self._all_interfaces if i.status == "Up" and bool(i.ipv4)]

    def _get_diag_selected_interface(self) -> Optional[NetInterface]:
        eligible = self._get_diag_eligible_interfaces()
        if not eligible:
            return None
        for iface in eligible:
            if iface.alias == self._diag_selected_alias:
                return iface
        return eligible[0]

    def _sync_diag_interfaces(self) -> None:
        eligible = self._get_diag_eligible_interfaces()
        options = [
            ft.DropdownOption(key=i.alias, text=f"{i.alias} — {i.ipv4}")
            for i in eligible
        ]
        self._diag_iface_dd.options = options

        if eligible:
            aliases = [i.alias for i in eligible]
            if self._diag_selected_alias not in aliases:
                self._diag_selected_alias = aliases[0]
            self._diag_iface_dd.value = self._diag_selected_alias
            self._diag_iface_dd.disabled = self._diag_running
        else:
            self._diag_selected_alias = None
            self._diag_iface_dd.value = None
            self._diag_iface_dd.disabled = True

        self._render_diag_quick_chips()
        self._update_diag_controls_state()

    def _render_diag_quick_chips(self) -> None:
        iface = self._get_diag_selected_interface()
        chips: list[ft.Control] = [
            ft.Text("Accesos rápidos:", size=12, color=ft.Colors.ON_SURFACE_VARIANT)
        ]

        def _make_chip(label: str, target_val: str) -> ft.Chip:
            return ft.Chip(
                label=ft.Text(label, size=12),
                disabled=self._diag_running,
                on_click=lambda _e, t=target_val: self._set_diag_target(t),
            )

        if iface is not None and iface.gateway:
            chips.append(_make_chip(f"Puerta de enlace ({iface.gateway})", iface.gateway))
        chips.append(_make_chip("8.8.8.8", "8.8.8.8"))
        chips.append(_make_chip("1.1.1.1", "1.1.1.1"))
        self._diag_quick_chips_row.controls = chips

    def _set_diag_target(self, target: str) -> None:
        self._diag_target_field.value = target
        self._diag_target_field.error = None
        self.page.update()

    def _open_diag_for_interface(self, alias: str) -> None:
        self._diag_selected_alias = alias
        self._sync_diag_interfaces()
        iface = self._get_diag_selected_interface()
        if iface is not None and iface.gateway and not (self._diag_target_field.value or "").strip():
            self._diag_target_field.value = iface.gateway
            self._diag_target_field.error = None
        self._switch_to_page("diag")

    def _on_diag_iface_change(self, e: ft.ControlEvent) -> None:
        self._diag_selected_alias = str(e.control.value or "") or None
        self._render_diag_quick_chips()
        self.page.update()

    def _on_diag_target_change(self, _e: ft.ControlEvent) -> None:
        raw = (self._diag_target_field.value or "").strip()
        if not raw:
            self._diag_target_field.error = None
        else:
            ok, msg, _ = validate_diag_target(raw)
            self._diag_target_field.error = None if ok else msg
        self.page.update()

    def _on_diag_continuous_toggle(self, _e: ft.ControlEvent) -> None:
        self._update_diag_controls_state()
        self.page.update()

    def _update_diag_controls_state(self) -> None:
        running = self._diag_running
        has_iface = self._get_diag_selected_interface() is not None
        continuous = bool(self._diag_continuous_switch.value)

        self._diag_iface_dd.disabled = running or (not has_iface)
        self._diag_target_field.disabled = running
        self._diag_count_field.disabled = running or continuous
        self._diag_continuous_switch.disabled = running
        self._diag_size_field.disabled = running
        self._diag_timeout_field.disabled = running
        self._diag_tracert_btn.disabled = running
        self._diag_clear_btn.disabled = running
        self._diag_ring.visible = running

        if running:
            self._diag_ping_btn.content = "Detener"
            self._diag_ping_btn.icon = ft.Icons.STOP
            self._diag_ping_btn.style = ft.ButtonStyle(
                bgcolor=ft.Colors.ERROR,
                color=ft.Colors.ON_ERROR,
            )
            self._diag_ping_btn.disabled = False
        else:
            self._diag_ping_btn.content = "Iniciar ping"
            self._diag_ping_btn.icon = ft.Icons.PLAY_ARROW
            self._diag_ping_btn.style = None
            self._diag_ping_btn.disabled = not has_iface

    def _format_ms(self, val: Optional[float]) -> str:
        if val is None:
            return "—"
        if val < 1.0:
            return "<1"
        if abs(val - round(val)) < 0.05:
            return f"{int(round(val))}"
        return f"{val:.1f}"

    def _render_diag_stats(self, stats: PingStats) -> None:
        self._diag_stats = stats
        self._stat_sent_val.value = str(stats.sent)
        self._stat_recv_val.value = str(stats.received)
        self._stat_loss_val.value = f"{stats.lost} ({stats.loss_pct:.0f}%)"
        self._stat_loss_val.color = (
            ft.Colors.ERROR if stats.lost > 0 else ft.Colors.ON_SURFACE
        )
        if stats.min_ms is not None and stats.avg_ms is not None and stats.max_ms is not None:
            self._stat_rtt_val.value = (
                f"{self._format_ms(stats.min_ms)} / "
                f"{self._format_ms(stats.avg_ms)} / "
                f"{self._format_ms(stats.max_ms)} ms"
            )
        else:
            self._stat_rtt_val.value = "—"

        self._render_diag_sparkline(stats.rtts)

    def _render_diag_sparkline(self, rtts: Iterable[Optional[float]]) -> None:
        samples = list(rtts)[-50:]
        if not samples:
            self._sparkline_scale_text.value = "Sin muestras"
            self._sparkline_bars_row.controls = []
            return

        valid = [r for r in samples if r is not None]
        max_rtt = max(valid) if valid else 1.0
        scale_top = max(max_rtt, 10.0)
        self._sparkline_scale_text.value = (
            f"Máx: {self._format_ms(max_rtt)} ms · {len(samples)} muestras"
            if valid
            else f"{len(samples)} sin respuesta"
        )

        bars: list[ft.Control] = []
        for idx, rtt in enumerate(samples, start=1):
            if rtt is None:
                bars.append(
                    ft.Container(
                        width=8,
                        height=10,
                        bgcolor=ft.Colors.ERROR,
                        border_radius=ft.BorderRadius.all(3),
                        tooltip=f"#{idx}: Tiempo agotado / perdido",
                    )
                )
            else:
                ratio = min(1.0, max(0.12, rtt / scale_top))
                bar_h = max(6, int(round(ratio * 42)))
                if rtt <= 50:
                    color = ft.Colors.PRIMARY
                elif rtt <= 150:
                    color = ft.Colors.AMBER_700
                else:
                    color = ft.Colors.ERROR
                bars.append(
                    ft.Container(
                        width=8,
                        height=bar_h,
                        bgcolor=color,
                        border_radius=ft.BorderRadius.all(3),
                        tooltip=f"#{idx}: {self._format_ms(rtt)} ms",
                    )
                )
        self._sparkline_bars_row.controls = bars

    def _append_diag_line(self, line: str, *, muted: bool = False, is_error: bool = False) -> None:
        if self._closed:
            return
        color = (
            ft.Colors.ERROR
            if is_error
            else (ft.Colors.ON_SURFACE_VARIANT if muted else ft.Colors.ON_SURFACE)
        )
        self._diag_console_list.controls.append(
            ft.Text(
                line,
                font_family=MONO_FONT,
                size=12,
                color=color,
                selectable=True,
            )
        )
        if len(self._diag_console_list.controls) > self._diag_max_console_lines:
            del self._diag_console_list.controls[:50]

    def _on_diag_clear(self, _e: ft.ControlEvent) -> None:
        if self._diag_running:
            return
        self._diag_console_list.controls = [
            ft.Text(
                "Consola limpiada.",
                font_family=MONO_FONT,
                size=12,
                color=ft.Colors.ON_SURFACE_VARIANT,
            )
        ]
        self._render_diag_stats(PingStats())
        self.page.update()

    @staticmethod
    def _parse_diag_int_field(raw_val: Optional[str], default_str: str, min_v: int, max_v: int) -> int:
        raw = (raw_val if raw_val is not None else default_str).strip()
        if not raw:
            raw = default_str
        if not (raw.isascii() and raw.isdigit()):
            raise ValueError(f"{min_v}-{max_v}")
        num = int(raw)
        if not (min_v <= num <= max_v):
            raise ValueError(f"{min_v}-{max_v}")
        return num

    def _on_diag_ping_toggle(self, _e: Optional[ft.ControlEvent]) -> None:
        if self._diag_running:
            self._diag_stop_event.set()
            for ev in list(self._diag_active_events):
                ev.set()
            self._status_text.value = "Deteniendo diagnóstico..."
            self.page.update()
            return

        iface = self._get_diag_selected_interface()
        if iface is None or not iface.ipv4:
            self._show_snack("No hay ninguna interfaz conectada con dirección IPv4.")
            return

        target = (self._diag_target_field.value or "").strip()
        ok_t, msg_t, clean_target = validate_diag_target(target)
        if not ok_t:
            self._diag_target_field.error = msg_t
            self.page.update()
            return
        self._diag_target_field.error = None

        continuous = bool(self._diag_continuous_switch.value)
        self._diag_count_field.error = None
        self._diag_size_field.error = None
        self._diag_timeout_field.error = None

        try:
            count = (
                4
                if continuous
                else self._parse_diag_int_field(self._diag_count_field.value, "4", 1, 1000)
            )
        except ValueError:
            self._diag_count_field.error = "Entero 1-1000"
            self.page.update()
            return

        try:
            size = self._parse_diag_int_field(self._diag_size_field.value, "32", 0, 65500)
        except ValueError:
            self._diag_size_field.error = "Entero 0-65500"
            self.page.update()
            return

        try:
            timeout_ms = self._parse_diag_int_field(
                self._diag_timeout_field.value, "1000", 100, 30000
            )
        except ValueError:
            self._diag_timeout_field.error = "Entero 100-30000"
            self.page.update()
            return

        # Marcar ejecución y deshabilitar controles de forma síncrona antes de lanzar la tarea
        stop_ev = threading.Event()
        self._diag_running = True
        self._diag_mode = "ping"
        self._diag_stop_event = stop_ev
        self._diag_active_events.add(stop_ev)
        self._render_diag_quick_chips()
        self._update_diag_controls_state()
        self.page.update()

        self.page.run_task(
            self._run_ping_task,
            clean_target,
            iface.alias,
            iface.ipv4,
            count,
            size,
            timeout_ms,
            continuous,
            stop_ev,
        )

    async def _run_ping_task(
        self,
        target: str,
        iface_alias: str,
        source_ip: str,
        count: int,
        size: int,
        timeout_ms: int,
        continuous: bool,
        stop_ev: Optional[threading.Event] = None,
    ) -> None:
        if stop_ev is None:
            stop_ev = threading.Event()
            self._diag_running = True
            self._diag_mode = "ping"
            self._diag_stop_event = stop_ev
            self._diag_active_events.add(stop_ev)

        self._diag_console_list.controls = []
        self._render_diag_stats(PingStats())
        mode_desc = "-t (continuo)" if continuous else f"-n {count}"
        self._append_diag_line(
            f"> ping {mode_desc} -l {size} -w {timeout_ms} -S {source_ip} ({iface_alias}) {target}",
            muted=True,
        )
        self._render_diag_quick_chips()
        self._update_diag_controls_state()
        self._status_text.value = f"Ejecutando ping a {target} desde {iface_alias} ({source_ip})..."
        self.page.update()

        loop = asyncio.get_running_loop()

        def _on_line(line: str) -> None:
            def _apply() -> None:
                if self._closed:
                    return
                self._append_diag_line(line)
                self.page.update()

            try:
                loop.call_soon_threadsafe(_apply)
            except RuntimeError:
                pass

        def _on_stats(snapshot: PingStats) -> None:
            def _apply() -> None:
                if self._closed:
                    return
                self._render_diag_stats(snapshot)
                self.page.update()

            try:
                loop.call_soon_threadsafe(_apply)
            except RuntimeError:
                pass

        final_stats: Optional[PingStats] = None
        try:
            try:
                final_stats = await asyncio.to_thread(
                    self._provider.ping_stream,
                    target,
                    source_ip,
                    count,
                    size,
                    timeout_ms,
                    _on_line,
                    stop_ev,
                    continuous=continuous,
                    allowed_source_ips=[source_ip],
                    callback_stats=_on_stats,
                )
            except Exception as exc:
                final_stats = PingStats(error=str(exc))
        finally:
            self._diag_active_events.discard(stop_ev)
            self._diag_running = False
            self._diag_mode = None
            if not self._closed:
                if final_stats is not None:
                    self._render_diag_stats(final_stats)
                    if final_stats.error:
                        self._append_diag_line(f"Error: {final_stats.error}", is_error=True)
                        self._status_text.value = f"Error en ping: {final_stats.error}"
                    elif final_stats.stopped:
                        self._append_diag_line("— Ping detenido por el usuario —", muted=True)
                        self._status_text.value = "Ping detenido."
                    else:
                        self._status_text.value = (
                            f"Ping completado: {final_stats.received}/{final_stats.sent} recibidos "
                            f"({final_stats.loss_pct:.0f}% perdidos)."
                        )
                self._render_diag_quick_chips()
                self._update_diag_controls_state()
                self.page.update()

    def _on_diag_tracert_clicked(self, _e: ft.ControlEvent) -> None:
        if self._diag_running:
            return
        target = (self._diag_target_field.value or "").strip()
        ok_t, msg_t, clean_target = validate_diag_target(target)
        if not ok_t:
            self._diag_target_field.error = msg_t
            self.page.update()
            return
        self._diag_target_field.error = None
        self._diag_timeout_field.error = None

        try:
            timeout_ms = self._parse_diag_int_field(
                self._diag_timeout_field.value, "1000", 100, 30000
            )
        except ValueError:
            self._diag_timeout_field.error = "Entero 100-30000"
            self.page.update()
            return

        # Marcar ejecución y deshabilitar controles de forma síncrona antes de lanzar la tarea
        stop_ev = threading.Event()
        self._diag_running = True
        self._diag_mode = "tracert"
        self._diag_stop_event = stop_ev
        self._diag_active_events.add(stop_ev)
        self._render_diag_quick_chips()
        self._update_diag_controls_state()
        self.page.update()

        self.page.run_task(self._run_tracert_task, clean_target, timeout_ms, stop_ev)

    async def _run_tracert_task(
        self,
        target: str,
        timeout_ms: int,
        stop_ev: Optional[threading.Event] = None,
    ) -> None:
        if stop_ev is None:
            stop_ev = threading.Event()
            self._diag_running = True
            self._diag_mode = "tracert"
            self._diag_stop_event = stop_ev
            self._diag_active_events.add(stop_ev)

        self._diag_console_list.controls = []
        self._append_diag_line(
            f"> tracert -d -w {timeout_ms} {target}  (usa la ruta del sistema)",
            muted=True,
        )
        self._render_diag_quick_chips()
        self._update_diag_controls_state()
        self._status_text.value = f"Ejecutando tracert hacia {target}..."
        self.page.update()

        loop = asyncio.get_running_loop()

        def _on_line(line: str) -> None:
            def _apply() -> None:
                if self._closed:
                    return
                self._append_diag_line(line)
                self.page.update()

            try:
                loop.call_soon_threadsafe(_apply)
            except RuntimeError:
                pass

        ok = False
        msg = ""
        try:
            try:
                ok, msg = await asyncio.to_thread(
                    self._provider.tracert_stream,
                    target,
                    timeout_ms,
                    30,
                    _on_line,
                    stop_ev,
                )
            except Exception as exc:
                ok, msg = False, str(exc)
        finally:
            self._diag_active_events.discard(stop_ev)
            self._diag_running = False
            self._diag_mode = None
            if not self._closed:
                if msg:
                    self._append_diag_line(f"— {msg} —", muted=ok, is_error=not ok)
                    self._status_text.value = msg
                self._render_diag_quick_chips()
                self._update_diag_controls_state()
                self.page.update()

    # ------------------------------------------------------------------
    # Carga asíncrona de interfaces y Wi-Fi
    # ------------------------------------------------------------------
    async def refresh_interfaces(self, prefill_form: bool = False) -> None:
        if self._closed:
            return
        if self._refresh_in_flight:
            self._refresh_pending = True
            self._refresh_pending_prefill = self._refresh_pending_prefill or prefill_form
            return

        self._refresh_in_flight = True
        next_prefill = prefill_form
        try:
            while not self._closed:
                self._refresh_pending = False
                self._refresh_pending_prefill = False
                include_virtual = self._show_virtual
                self._set_busy(True, "Consultando interfaces de red...")
                err_msg = ""
                try:
                    def _fetch() -> tuple[list[NetInterface], list[NetInterface], bool]:
                        all_ifaces = self._provider.list_interfaces(include_virtual=True)
                        has_wifi = any(i.type == "Wi-Fi" for i in all_ifaces)
                        visible = (
                            all_ifaces
                            if include_virtual
                            else [i for i in all_ifaces if not i.is_virtual]
                        )
                        return all_ifaces, visible, has_wifi

                    all_ifaces, ifaces, has_wifi = await asyncio.to_thread(_fetch)
                    if not self._closed:
                        # Aplicar el último valor de _show_virtual por si cambió durante la consulta
                        if self._show_virtual != include_virtual:
                            ifaces = (
                                all_ifaces
                                if self._show_virtual
                                else [i for i in all_ifaces if not i.is_virtual]
                            )
                        self._all_interfaces = all_ifaces
                        self._interfaces = ifaces
                        wifi_changed = has_wifi != self._has_wifi
                        self._has_wifi = has_wifi
                        if wifi_changed:
                            self._sync_navigation_rail()

                        aliases = [i.alias for i in ifaces]
                        selection_changed = False
                        if self._selected_alias not in aliases:
                            self._selected_alias = aliases[0] if aliases else None
                            selection_changed = True

                        self._timestamp_text.value = (
                            f"Última actualización: {datetime.now().strftime('%H:%M:%S')}"
                        )
                        self._render_interfaces_view(
                            prefill_form=(next_prefill or selection_changed)
                        )
                        if self._current_page_key == "profiles":
                            self._render_profiles_page()
                        elif self._current_page_key == "routes":
                            self._render_routes_view()
                        elif self._current_page_key == "ports":
                            self._render_ports_view()
                        elif self._current_page_key == "diag":
                            self._sync_diag_interfaces()
                        elif self._current_page_key == "assistant":
                            self._sync_assistant_interfaces()
                        elif self._current_page_key == "speed":
                            self._sync_speed_interfaces()
                        elif self._current_page_key == "devices":
                            self._sync_lan_interfaces()
                except Exception as exc:
                    err_msg = f"Error al actualizar interfaces: {exc}"
                finally:
                    self._set_busy(False, err_msg)

                if self._closed or not self._refresh_pending:
                    break
                next_prefill = self._refresh_pending_prefill
        finally:
            self._refresh_in_flight = False
            self._refresh_pending = False
            self._refresh_pending_prefill = False

    async def refresh_wifi_profiles(self, auto_refresh: bool = False) -> None:
        if self._closed:
            return
        if self._wifi_refresh_in_flight:
            self._wifi_refresh_pending = True
            self._wifi_refresh_pending_auto = self._wifi_refresh_pending_auto and auto_refresh
            return

        self._wifi_refresh_in_flight = True
        cur_auto = auto_refresh
        try:
            while not self._closed:
                self._wifi_refresh_pending = False
                self._wifi_refresh_pending_auto = True
                if not cur_auto:
                    self._set_busy(True, "Cargando redes Wi-Fi guardadas...")
                err_msg = ""
                fetched_ok = False
                profiles: list[str] = []
                connected: set[str] = set()
                try:
                    def _fetch() -> tuple[list[str], set[str]]:
                        profs = self._provider.list_wifi_profiles()
                        conn = set(self._provider.get_connected_ssids().values())
                        return profs, conn

                    profiles, connected = await asyncio.to_thread(_fetch)
                    fetched_ok = True
                    if not self._closed:
                        prev_order = self._get_filtered_sorted_wifi_names()
                        self._wifi_profiles = profiles
                        self._wifi_connected_ssids = connected
                        self._wifi_loaded_once = True
                        self._timestamp_text.value = (
                            f"Última actualización: {datetime.now().strftime('%H:%M:%S')}"
                        )

                        if self._selected_wifi_name not in profiles:
                            self._selected_wifi_name = profiles[0] if profiles else None
                            self._selected_wifi_details = None

                        new_order = self._get_filtered_sorted_wifi_names()
                        if cur_auto and new_order == prev_order and self._wifi_card_refs:
                            for name in new_order:
                                self._style_wifi_card(name)
                        else:
                            self._render_wifi_list()

                        if self._selected_wifi_name is None:
                            self._render_wifi_detail(None)
                except Exception as exc:
                    err_msg = f"Error al cargar redes Wi-Fi: {exc}"
                finally:
                    if not cur_auto:
                        self._set_busy(False, err_msg)
                    elif not self._closed:
                        self.page.update()

                if fetched_ok and not self._closed:
                    if self._selected_wifi_name:
                        await self._load_wifi_details_task(
                            self._selected_wifi_name,
                            preserve_if_unchanged=cur_auto,
                            silent=cur_auto,
                        )

                    # Prefetch suave del tipo de seguridad (sin claves en texto claro)
                    if self._wifi_prefetch_task is not None and not self._wifi_prefetch_task.done():
                        self._wifi_prefetch_task.cancel()
                    remaining = [p for p in profiles if p not in self._wifi_details_cache][:25]
                    if remaining and not self._closed:
                        self._wifi_prefetch_task = self.page.run_task(
                            self._prefetch_wifi_security_subtitles, remaining
                        )

                if self._closed or not self._wifi_refresh_pending:
                    break
                cur_auto = self._wifi_refresh_pending_auto
        finally:
            self._wifi_refresh_in_flight = False
            self._wifi_refresh_pending = False
            self._wifi_refresh_pending_auto = True

    # ------------------------------------------------------------------
    # Controles del AppBar y auto-actualización
    # ------------------------------------------------------------------
    def _on_toggle_virtual(self, e: ft.ControlEvent) -> None:
        self._show_virtual = bool(e.control.value)
        self.page.run_task(self.refresh_interfaces, False)

    def _on_toggle_auto_refresh(self, e: ft.ControlEvent) -> None:
        self._auto_refresh_enabled = bool(e.control.value)
        self._auto_refresh_gen += 1
        if self._auto_refresh_stop_event is not None:
            self._auto_refresh_stop_event.set()
            self._auto_refresh_stop_event = None
        if self._auto_refresh_enabled:
            stop_ev = asyncio.Event()
            self._auto_refresh_stop_event = stop_ev
            self._auto_refresh_task = self.page.run_task(
                self._auto_refresh_loop, self._auto_refresh_gen, stop_ev
            )

    async def _auto_refresh_loop(self, gen: int, stop_ev: asyncio.Event) -> None:
        try:
            while (
                self._auto_refresh_enabled
                and not self._closed
                and gen == self._auto_refresh_gen
                and not stop_ev.is_set()
            ):
                try:
                    await asyncio.wait_for(stop_ev.wait(), timeout=5.0)
                    break
                except asyncio.TimeoutError:
                    pass
                if (
                    not self._auto_refresh_enabled
                    or self._closed
                    or gen != self._auto_refresh_gen
                    or stop_ev.is_set()
                ):
                    break
                if self._current_page_key == "wifi" and self._has_wifi:
                    if self._wifi_segment == "nearby":
                        # Re-escaneo cada 10 s como mucho mientras la vista está visible
                        if self._wifi_scan_due():
                            await self.refresh_wifi_scan(auto=True)
                    elif not self._wifi_refresh_in_flight:
                        await self.refresh_wifi_profiles(auto_refresh=True)
                elif self._current_page_key in ("speed", "assistant", "devices"):
                    busy_here = (
                        self._speed_running
                        or self._assist_running
                        or self._assist_fix_in_flight
                        or self._lan_running
                    )
                    if not busy_here and not self._refresh_in_flight:
                        await self.refresh_interfaces(prefill_form=False)
                elif self._current_page_key == "routes":
                    if not self._routes_refresh_in_flight:
                        await self.refresh_routes(silent=True)
                elif self._current_page_key == "ports":
                    if not self._ports_refresh_in_flight:
                        await self.refresh_ports(silent=True)
                elif self._current_page_key == "diag":
                    if not self._diag_running and not self._refresh_in_flight:
                        await self.refresh_interfaces(prefill_form=False)
                elif not self._refresh_in_flight:
                    await self.refresh_interfaces(prefill_form=False)
        except asyncio.CancelledError:
            return

    def _on_manual_refresh(self, _e: ft.ControlEvent) -> None:
        if self._current_page_key == "wifi" and self._has_wifi and self._wifi_segment == "nearby":
            self.page.run_task(self.refresh_wifi_scan)
        elif self._current_page_key == "wifi" and self._has_wifi:
            self.page.run_task(self.refresh_wifi_profiles, False)
        elif self._current_page_key == "routes":
            self.page.run_task(self.refresh_routes, False)
        elif self._current_page_key == "ports":
            self.page.run_task(self.refresh_ports, False)
        else:
            self.page.run_task(self.refresh_interfaces, not self._form_dirty)

    async def _on_restart_as_admin(self, _e: ft.ControlEvent) -> None:
        if self._elevating or self._closed:
            return
        self._elevating = True
        try:
            ok, msg = await asyncio.to_thread(self._provider.restart_as_admin)
            if ok:
                if self._demo_mode:
                    self._show_snack(msg)
                    return
                self._on_page_close()
                await self.page.window.close()
            else:
                self._show_error_dialog("Elevación de permisos (UAC)", msg)
        finally:
            self._elevating = False

    # ------------------------------------------------------------------
    # Utilidades de UI: ocupado, portapapeles, SnackBar y AlertDialog
    # ------------------------------------------------------------------
    def _set_busy(self, busy: bool, message: str = "") -> None:
        if busy:
            self._busy_ops += 1
            self._global_progress.visible = True
            if message:
                self._status_text.value = message
        else:
            self._busy_ops = max(0, self._busy_ops - 1)
            if self._busy_ops == 0:
                self._global_progress.visible = False
                self._status_text.value = message or "Listo"
            elif message:
                self._status_text.value = message

        self._update_form_state()
        self._update_wifi_action_buttons()
        if self._current_page_key == "assistant":
            self._update_assist_controls()
        self._add_route_fab.disabled = (not self._is_admin) or (self._busy_ops > 0)
        if self._current_page_key == "profiles":
            self._render_profiles_page()
        elif self._current_page_key == "routes":
            self._render_routes_view()
        elif self._current_page_key == "ports":
            self._render_ports_view()
        if not self._closed:
            self.page.update()

    # ------------------------------------------------------------------
    # Actualizaciones
    # ------------------------------------------------------------------
    async def check_for_updates(self, manual: bool = False) -> None:
        if self._demo_mode:
            if manual:
                self._show_snack("Modo demo: la búsqueda de actualizaciones está desactivada.")
            return
        try:
            info = await asyncio.to_thread(updater.check_for_update)
        except Exception as exc:
            if manual and not self._closed:
                self._show_error_dialog(
                    "Actualizaciones",
                    f"No se pudo consultar GitHub para buscar actualizaciones.\n\n{exc}",
                )
            return
        if self._closed:
            return
        if info is None:
            if manual:
                self._show_snack(f"Ya tienes la última versión (v{__version__}).")
            return
        self._update_info = info
        self._update_text.value = (
            f"Nueva versión disponible: v{info.version} (tienes v{__version__})"
        )
        self._update_btn.content = "Actualizar ahora" if updater.is_frozen() else "Descargar"
        self._update_banner.visible = True
        self.page.update()

    async def _open_external_url(self, url: str) -> None:
        try:
            await asyncio.to_thread(webbrowser.open, url)
        except Exception as exc:
            self._show_error_dialog("Navegador", f"No se pudo abrir {url}: {exc}")

    def _on_dismiss_update_banner(self, _e: ft.ControlEvent) -> None:
        if self._update_in_progress:
            return
        self._update_banner.visible = False
        self.page.update()

    def _on_open_release_notes(self, _e: ft.ControlEvent) -> None:
        url = self._update_info.notes_url if self._update_info else updater.RELEASES_PAGE_URL
        self.page.run_task(self._open_external_url, url)

    def _on_update_now(self, _e: ft.ControlEvent) -> None:
        info = self._update_info
        if info is None or self._update_in_progress:
            return
        if not updater.is_frozen():
            # Ejecutando desde el código fuente: solo abrir la página de la release.
            self.page.run_task(self._open_external_url, info.notes_url)
            return
        self._open_confirm_dialog(
            f"Actualizar a v{info.version}",
            ft.Text(
                "Se descargará la nueva versión desde GitHub, se verificará su firma "
                "SHA-256 y WinNetTools se reiniciará automáticamente.\n\n"
                "Si algo falla, se mantiene la versión actual.",
                size=13,
            ),
            "Actualizar",
            lambda: self.page.run_task(self._run_update_task, info),
        )

    async def _run_update_task(self, info: updater.UpdateInfo) -> None:
        if self._update_in_progress:
            return
        self._update_in_progress = True
        self._update_btn.disabled = True
        self._update_progress.visible = True
        self._update_progress.value = None
        self._update_text.value = f"Descargando v{info.version}..."
        self.page.update()
        loop = asyncio.get_running_loop()
        last_pct = -1

        def _progress(done: int, total: int) -> None:
            nonlocal last_pct
            if total <= 0:
                return
            pct = int(done * 100 / total)
            if pct == last_pct:
                return
            last_pct = pct

            def _apply() -> None:
                if self._closed:
                    return
                self._update_progress.value = pct / 100
                self._update_text.value = f"Descargando v{info.version}... {pct}%"
                self.page.update()

            try:
                loop.call_soon_threadsafe(_apply)
            except RuntimeError:
                pass

        try:
            new_exe = await asyncio.to_thread(updater.download_and_install, info, _progress)
        except Exception as exc:
            self._update_in_progress = False
            self._update_btn.disabled = False
            self._update_progress.visible = False
            self._update_text.value = (
                f"Nueva versión disponible: v{info.version} (tienes v{__version__})"
            )
            self.page.update()
            self._show_error_dialog(
                "No se pudo actualizar",
                f"{exc}\n\nLa versión actual sigue instalada. También puedes descargar "
                f"la nueva manualmente desde:\n{info.notes_url}",
            )
            return
        self._update_text.value = f"v{info.version} instalada. Reiniciando..."
        self.page.update()
        self._on_page_close()
        await asyncio.sleep(0.4)
        updater.launch_and_exit(new_exe)

    def _on_open_about_dialog(self, _e: ft.ControlEvent) -> None:
        if self._closed:
            return
        auto_switch = ft.Switch(
            label="Buscar actualizaciones al iniciar",
            value=updater.is_auto_check_enabled(),
            disabled=self._demo_mode,
        )

        def _on_auto_change(ev: ft.ControlEvent) -> None:
            try:
                updater.set_auto_check_enabled(bool(ev.control.value))
            except Exception as exc:
                self._show_error_dialog("Ajustes", f"No se pudo guardar el ajuste: {exc}")

        auto_switch.on_change = _on_auto_change

        def _check_now(_ev: ft.ControlEvent) -> None:
            self._close_dialog(dlg)
            self.page.run_task(self.check_for_updates, True)

        dlg = ft.AlertDialog(
            modal=True,
            title=ft.Text(f"{__app_name__} v{__version__}"),
            content=ft.Container(
                width=420,
                content=ft.Column(
                    controls=[
                        ft.Text(
                            "Panel de red para Windows: IP estática/DHCP, Wi-Fi guardadas y cercanas, "
                            "rutas, puertos abiertos, diagnóstico, asistente de conexión, prueba de "
                            "velocidad y dispositivos de la red local.",
                            size=13,
                        ),
                        ft.Text(
                            "La búsqueda de actualizaciones solo consulta la última versión "
                            "publicada en GitHub; no envía datos de tu equipo.",
                            size=12,
                            color=ft.Colors.ON_SURFACE_VARIANT,
                        ),
                        auto_switch,
                    ],
                    tight=True,
                    spacing=12,
                ),
            ),
            actions=[],
            actions_alignment=ft.MainAxisAlignment.END,
        )
        dlg.actions = [
            ft.TextButton(
                "Ver en GitHub",
                on_click=lambda _ev: self.page.run_task(
                    self._open_external_url, f"https://github.com/{updater.REPO}"
                ),
            ),
            ft.OutlinedButton("Buscar actualizaciones", on_click=_check_now),
            ft.FilledButton("Cerrar", on_click=lambda _ev: self._close_dialog(dlg)),
        ]
        self.page.show_dialog(dlg)

    def _close_dialog(self, dlg: ft.DialogControl) -> None:
        """Cierra explícitamente un diálogo concreto sin afectar SnackBars en la pila."""
        if self._closed:
            return
        if getattr(dlg, "open", False):
            dlg.open = False
            try:
                dlg.update()
            except Exception:
                self.page.update()

    async def _copy_to_clipboard(self, value: str, feedback: str) -> None:
        try:
            await self.clipboard.set(value)
            self._show_snack(feedback)
        except Exception as exc:
            self._show_error_dialog("Portapapeles", f"No se pudo copiar al portapapeles: {exc}")

    def _show_snack(self, message: str) -> None:
        if self._closed:
            return
        snack = ft.SnackBar(
            content=ft.Text(message),
            behavior=ft.SnackBarBehavior.FLOATING,
            duration=3500,
        )
        self.page.show_dialog(snack)

    def _show_error_dialog(self, title: str, details: str) -> None:
        if self._closed:
            return
        dlg = ft.AlertDialog(
            modal=True,
            icon=ft.Icon(ft.Icons.ERROR_OUTLINE, color=ft.Colors.ERROR, size=28),
            title=ft.Text(title),
            content=ft.Container(
                width=460,
                content=ft.Column(
                    controls=[
                        ft.Text(details, selectable=True, size=13),
                    ],
                    scroll=ft.ScrollMode.AUTO,
                    tight=True,
                ),
            ),
            actions=[],
            actions_alignment=ft.MainAxisAlignment.END,
        )
        dlg.actions = [
            ft.FilledButton("Aceptar", on_click=lambda _e: self._close_dialog(dlg)),
        ]
        self.page.show_dialog(dlg)

    def _open_confirm_dialog(
        self,
        title: str,
        content: ft.Control,
        confirm_label: str,
        on_confirm: Callable[[], None],
        *,
        destructive: bool = False,
    ) -> None:
        if self._closed:
            return

        submitted = False

        def _confirm(_e: ft.ControlEvent) -> None:
            nonlocal submitted
            if submitted:
                return
            submitted = True
            confirm_btn.disabled = True
            self._close_dialog(dlg)
            on_confirm()

        confirm_btn = ft.FilledButton(
            confirm_label,
            on_click=_confirm,
            style=(
                ft.ButtonStyle(
                    bgcolor=ft.Colors.ERROR,
                    color=ft.Colors.ON_ERROR,
                )
                if destructive
                else None
            ),
        )
        dlg = ft.AlertDialog(
            modal=True,
            title=ft.Text(title),
            content=ft.Container(width=440, content=content),
            actions=[],
            actions_alignment=ft.MainAxisAlignment.END,
        )
        dlg.actions = [
            ft.TextButton("Cancelar", on_click=lambda _e: self._close_dialog(dlg)),
            confirm_btn,
        ]
        self.page.show_dialog(dlg)


async def _apply_demo_startup_state(app: WinNetToolsApp) -> None:
    """Navegación inicial opcional en modo demo (útil para demostraciones y capturas)."""
    page_key = os.environ.get("WINNETTOOLS_DEMO_PAGE", "").strip().lower()
    aliases = {
        "interfaces": "interfaces",
        "wifi": "wifi",
        "wi-fi": "wifi",
        "profiles": "profiles",
        "perfiles": "profiles",
        "routes": "routes",
        "rutas": "routes",
        "ports": "ports",
        "puertos": "ports",
        "diag": "diag",
        "diagnostico": "diag",
        "asistente": "assistant",
        "assistant": "assistant",
        "velocidad": "speed",
        "speed": "speed",
        "wifi-cercanas": "wifi",
        "dispositivos": "devices",
        "devices": "devices",
    }
    target_key = aliases.get(page_key, "")
    if target_key and target_key in app._nav_keys:
        app._switch_to_page(target_key)
        if target_key == "wifi" and page_key == "wifi-cercanas":
            app._set_wifi_segment("nearby")
            await asyncio.sleep(0.1)
            while app._wifi_scan_in_flight:
                await asyncio.sleep(0.1)
            if not app._wifi_scan_loaded_once:
                await app.refresh_wifi_scan()
        elif target_key == "wifi":
            await app.refresh_wifi_profiles()
        elif target_key == "assistant":
            demo_iface = os.environ.get("WINNETTOOLS_DEMO_IFACE", "Wi-Fi")
            if any(i.alias == demo_iface for i in app._all_interfaces):
                app._assist_selected_alias = demo_iface
                app._assist_user_picked = True
                app._sync_assistant_interfaces()
                app.page.update()
            await app._run_assistant_task(app._assist_selected_alias or "")
        elif target_key == "speed":
            await app.load_speed_history()
            demo_iface = os.environ.get("WINNETTOOLS_DEMO_IFACE", "Ethernet")
            iface = next((i for i in app._all_interfaces if i.alias == demo_iface and i.ipv4), None)
            if iface is not None:
                app._speed_selected_key = iface.alias
                app._sync_speed_interfaces()
                app._speed_running = True
                await app._run_speedtest_task(iface, threading.Event())
        elif target_key == "devices":
            demo_iface = os.environ.get("WINNETTOOLS_DEMO_IFACE", "Wi-Fi")
            if any(i.alias == demo_iface for i in app._all_interfaces):
                app._lan_selected_alias = demo_iface
                app._sync_lan_interfaces()
            app._lan_running = True
            await app._run_lan_scan_task(app._lan_selected_alias or "", app._lan_stop_event)
        elif target_key == "routes":
            await app.refresh_routes()
        elif target_key == "ports":
            if os.environ.get("WINNETTOOLS_DEMO_PORTS_DEV", "").strip().lower() in (
                "1",
                "true",
                "yes",
                "on",
            ):
                app._ports_filter_dev = True
                app._ports_chip_dev.selected = True
            await app.refresh_ports()
        elif target_key == "diag":
            if os.environ.get("WINNETTOOLS_DEMO_PING", "").strip().lower() in (
                "1",
                "true",
                "yes",
                "on",
            ):
                app._diag_target_field.value = "1.1.1.1"
                app._diag_count_field.value = "12"
                app.page.update()
                iface = next((i for i in app._all_interfaces if i.status == "Up" and i.ipv4), None)
                if iface is not None:
                    await app._run_ping_task(
                        "1.1.1.1", iface.alias, iface.ipv4, 12, 32, 1000, False
                    )


async def _save_demo_screenshot(app: WinNetToolsApp) -> None:
    """Guarda la captura de WINNETTOOLS_DEMO_SCREENSHOT (modo demo) y cierra la ventana."""
    target = os.environ.get("WINNETTOOLS_DEMO_SCREENSHOT", "").strip()
    if not target or app._screenshot_ctrl is None:
        return
    try:
        delay = float(os.environ.get("WINNETTOOLS_DEMO_SCREENSHOT_DELAY", "1.5"))
    except ValueError:
        delay = 1.5
    await asyncio.sleep(max(0.2, delay))
    data = await app._screenshot_ctrl.capture(pixel_ratio=1.0)
    with open(target, "wb") as fh:
        fh.write(data)
    app._on_page_close()
    await app.page.window.close()


async def _flet_main(page: ft.Page) -> None:
    app = WinNetToolsApp(page)
    await app.refresh_interfaces(prefill_form=True)
    if app._demo_mode:
        await app.refresh_routes(silent=True)
        await _apply_demo_startup_state(app)
        await _save_demo_screenshot(app)
    else:
        # Precarga silenciosa de rutas para mostrar el contador en la ficha de interfaz
        page.run_task(app.refresh_routes, True)
        if updater.is_auto_check_enabled():
            page.run_task(app.check_for_updates, False)


def main() -> None:
    updater.cleanup_old_executable()
    migrate_legacy_data()
    _set_windows_app_user_model_id()
    ft.run(_flet_main, name=__app_name__, assets_dir=_resource_path("assets"))


if __name__ == "__main__":
    main()
