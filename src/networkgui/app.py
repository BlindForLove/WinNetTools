"""Interfaz gráfica principal de NetworkGUI con CustomTkinter."""

from __future__ import annotations

import os
import sys
import threading
from datetime import datetime
from tkinter import messagebox
from typing import Callable, Optional

import customtkinter as ctk

from networkgui import __app_name__, __version__
from networkgui.netconfig import (
    is_admin,
    parse_mask_or_prefix,
    release_dhcp,
    renew_dhcp,
    restart_as_admin,
    set_dhcp,
    set_static,
    validate_static_config,
)
from networkgui.netinfo import NetInterface, list_interfaces
from networkgui.profiles import (
    NetworkProfile,
    delete_profile as delete_ip_profile,
    load_profiles as load_ip_profiles,
    save_profile as save_ip_profile,
)
from networkgui.wifi import (
    WifiProfileDetails,
    connect_profile as connect_wifi_profile,
    delete_profile as delete_wifi_profile,
    get_connected_ssids,
    get_profile_details as get_wifi_profile_details,
    list_saved_profiles as list_wifi_profiles,
)

# Paleta moderna compatible con modo claro y oscuro (light, dark)
COLOR_BG = ("#f3f4f6", "#111827")
COLOR_CARD = ("#ffffff", "#1f2937")
COLOR_CARD_ALT = ("#f9fafb", "#18212f")
COLOR_CARD_HOVER = ("#f3e8ff", "#29203a")
COLOR_BORDER = ("#e5e7eb", "#374151")
COLOR_ACCENT = "#9333ea"
COLOR_ACCENT_HOVER = "#7e22ce"
COLOR_TEXT = ("#111827", "#f9fafb")
COLOR_MUTED = ("#6b7280", "#9ca3af")
COLOR_GREEN = "#16a34a"
COLOR_GREEN_BG = ("#dcfce7", "#14532d")
COLOR_GREEN_TEXT = ("#166534", "#86efac")
COLOR_AMBER_BG = ("#fef3c7", "#451a03")
COLOR_AMBER_BORDER = ("#f59e0b", "#b45309")
COLOR_AMBER_TEXT = ("#92400e", "#fcd34d")
COLOR_BLUE_BG = ("#dbeafe", "#1e3a5f")
COLOR_BLUE_TEXT = ("#1d4ed8", "#93c5fd")
COLOR_PURPLE_BG = ("#f3e8ff", "#3b0764")
COLOR_PURPLE_TEXT = ("#7e22ce", "#d8b4fe")
COLOR_DANGER = "#dc2626"
COLOR_DANGER_HOVER = "#b91c1c"
COLOR_GREY_DOT = "#94a3b8"

MODE_DHCP_LABEL = "DHCP (Automático)"
MODE_STATIC_LABEL = "Manual (Estática)"
TAB_INTERFACES = "Interfaces de red"
TAB_WIFI = "Redes Wi-Fi guardadas"
NO_PROFILE_LABEL = "— Seleccionar perfil —"


def _resource_path(relative_path: str) -> str:
    """Devuelve la ruta absoluta de un recurso tanto en desarrollo como empaquetado con PyInstaller."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return os.path.join(getattr(sys, "_MEIPASS"), relative_path)
    # Desde src/networkgui/app.py -> raíz del repo está dos niveles arriba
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


def _iface_icon(iface_type: str) -> str:
    if iface_type == "Ethernet":
        return "🖧"
    if iface_type == "Wi-Fi":
        return "📶"
    return "🔌"


class NetworkGUIApp(ctk.CTk):
    """Ventana principal de NetworkGUI."""

    def __init__(self) -> None:
        super().__init__()

        ctk.set_appearance_mode("System")
        ctk.set_default_color_theme("blue")

        self.title(f"{__app_name__} — Gestor de Red")
        self.geometry("1080x720")
        self.minsize(920, 620)
        self.configure(fg_color=COLOR_BG)

        self._apply_window_icon()

        # Estado de la aplicación
        self._is_admin: bool = is_admin()
        self._interfaces: list[NetInterface] = []
        self._selected_alias: Optional[str] = None
        self._busy_ops: int = 0
        self._refresh_in_flight: bool = False
        self._auto_refresh_job: Optional[str] = None
        self._form_dirty: bool = False
        self._suppress_form_dirty: bool = False
        self._ip_profiles: dict[str, NetworkProfile] = load_ip_profiles()

        # Estado de Wi-Fi guardado
        self._has_wifi: bool = False
        self._wifi_profiles: list[str] = []
        self._wifi_connected_ssids: set[str] = set()
        self._selected_wifi_name: Optional[str] = None
        self._selected_wifi_details: Optional[WifiProfileDetails] = None
        self._wifi_password_visible: bool = False
        self._wifi_loaded_once: bool = False
        self._wifi_copy_reset_job: Optional[str] = None

        # Variables de control
        self._show_virtual_var = ctk.BooleanVar(value=False)
        self._auto_refresh_var = ctk.BooleanVar(value=False)
        self._wifi_search_var = ctk.StringVar(value="")
        self._wifi_search_var.trace_add("write", lambda *_: self._render_wifi_list())

        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        # Carga inicial en segundo plano
        self.after(50, lambda: self.refresh_interfaces(prefill_form=True))

    def _apply_window_icon(self) -> None:
        icon_path = _resource_path(os.path.join("assets", "icon.ico"))
        if os.path.isfile(icon_path):
            try:
                self.iconbitmap(icon_path)
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Construcción de la interfaz
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        self._build_header()
        self._build_admin_banner()

        # Contenedor principal donde alternan la vista de Interfaces y la de Wi-Fi guardado
        self._content_host = ctk.CTkFrame(self, fg_color="transparent")
        self._content_host.grid(row=2, column=0, sticky="nsew", padx=16, pady=(8, 8))
        self._content_host.grid_columnconfigure(0, weight=1)
        self._content_host.grid_rowconfigure(0, weight=1)

        self._interfaces_view = ctk.CTkFrame(self._content_host, fg_color="transparent")
        self._wifi_view = ctk.CTkFrame(self._content_host, fg_color="transparent")

        self._build_interfaces_view()
        self._build_wifi_view()

        # Mostrar vista de interfaces por defecto
        self._interfaces_view.grid(row=0, column=0, sticky="nsew")

        self._build_footer()

    def _build_header(self) -> None:
        header = ctk.CTkFrame(
            self,
            fg_color=COLOR_CARD,
            corner_radius=0,
            border_width=0,
            height=64,
        )
        header.grid(row=0, column=0, sticky="ew")
        header.grid_columnconfigure(2, weight=1)

        # Logo + Título
        brand_frame = ctk.CTkFrame(header, fg_color="transparent")
        brand_frame.grid(row=0, column=0, padx=(16, 12), pady=12, sticky="w")

        badge_icon = ctk.CTkLabel(
            brand_frame,
            text="N",
            width=36,
            height=36,
            corner_radius=9,
            fg_color=COLOR_ACCENT,
            text_color="#ffffff",
            font=ctk.CTkFont(size=18, weight="bold"),
        )
        badge_icon.pack(side="left", padx=(0, 10))

        title_col = ctk.CTkFrame(brand_frame, fg_color="transparent")
        title_col.pack(side="left")
        ctk.CTkLabel(
            title_col,
            text=__app_name__,
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=COLOR_TEXT,
        ).pack(anchor="w")
        ctk.CTkLabel(
            title_col,
            text="Panel de interfaces de red",
            font=ctk.CTkFont(size=11),
            text_color=COLOR_MUTED,
        ).pack(anchor="w")

        # Selector de pestañas (oculto hasta detectar adaptador Wi-Fi)
        self._view_switcher = ctk.CTkSegmentedButton(
            header,
            values=[TAB_INTERFACES, TAB_WIFI],
            command=self._on_switch_view,
            selected_color=COLOR_ACCENT,
            selected_hover_color=COLOR_ACCENT_HOVER,
            font=ctk.CTkFont(size=12, weight="bold"),
        )
        self._view_switcher.set(TAB_INTERFACES)
        # Se colocará con grid() en col 1 cuando _has_wifi sea True

        # Controles derechos
        controls = ctk.CTkFrame(header, fg_color="transparent")
        controls.grid(row=0, column=3, padx=16, pady=12, sticky="e")

        # Insignia de estado de administrador
        admin_bg = COLOR_GREEN_BG if self._is_admin else COLOR_AMBER_BG
        admin_fg = COLOR_GREEN_TEXT if self._is_admin else COLOR_AMBER_TEXT
        admin_txt = "● Administrador" if self._is_admin else "● Solo lectura"
        self._admin_badge = ctk.CTkLabel(
            controls,
            text=admin_txt,
            fg_color=admin_bg,
            text_color=admin_fg,
            corner_radius=12,
            padx=10,
            pady=4,
            font=ctk.CTkFont(size=12, weight="bold"),
        )
        self._admin_badge.pack(side="left", padx=(0, 12))

        self._virtual_switch = ctk.CTkSwitch(
            controls,
            text="Mostrar virtuales",
            variable=self._show_virtual_var,
            command=self._on_toggle_virtual,
            progress_color=COLOR_ACCENT,
            font=ctk.CTkFont(size=12),
        )
        self._virtual_switch.pack(side="left", padx=(0, 12))

        self._auto_refresh_switch = ctk.CTkSwitch(
            controls,
            text="Auto 5s",
            variable=self._auto_refresh_var,
            command=self._on_toggle_auto_refresh,
            progress_color=COLOR_ACCENT,
            font=ctk.CTkFont(size=12),
        )
        self._auto_refresh_switch.pack(side="left", padx=(0, 12))

        self._refresh_btn = ctk.CTkButton(
            controls,
            text="↻ Actualizar",
            width=110,
            height=32,
            fg_color=COLOR_ACCENT,
            hover_color=COLOR_ACCENT_HOVER,
            font=ctk.CTkFont(size=12, weight="bold"),
            command=self._on_manual_refresh,
        )
        self._refresh_btn.pack(side="left")

    def _build_admin_banner(self) -> None:
        if self._is_admin:
            return
        banner = ctk.CTkFrame(
            self,
            fg_color=COLOR_AMBER_BG,
            border_color=COLOR_AMBER_BORDER,
            border_width=1,
            corner_radius=8,
        )
        banner.grid(row=1, column=0, sticky="ew", padx=16, pady=(10, 0))
        banner.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            banner,
            text=(
                "Modo solo lectura: ejecute como administrador para cambiar la "
                "configuración IP, renovar DHCP o ver contraseñas Wi-Fi guardadas."
            ),
            text_color=COLOR_AMBER_TEXT,
            font=ctk.CTkFont(size=12, weight="bold"),
            anchor="w",
            justify="left",
        ).grid(row=0, column=0, padx=14, pady=9, sticky="ew")

        ctk.CTkButton(
            banner,
            text="🛡 Reiniciar como administrador",
            height=30,
            fg_color="#d97706",
            hover_color="#b45309",
            text_color="#ffffff",
            font=ctk.CTkFont(size=12, weight="bold"),
            command=self._on_restart_as_admin,
        ).grid(row=0, column=1, padx=(8, 12), pady=7, sticky="e")

    # ------------------------------------------------------------------
    # Vista 1: Interfaces de red
    # ------------------------------------------------------------------
    def _build_interfaces_view(self) -> None:
        self._interfaces_view.grid_columnconfigure(0, weight=0, minsize=315)
        self._interfaces_view.grid_columnconfigure(1, weight=1)
        self._interfaces_view.grid_rowconfigure(0, weight=1)

        # Panel izquierdo: listado de tarjetas
        left_panel = ctk.CTkFrame(
            self._interfaces_view,
            fg_color=COLOR_CARD,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=12,
        )
        left_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
        left_panel.grid_columnconfigure(0, weight=1)
        left_panel.grid_rowconfigure(1, weight=1)

        left_header = ctk.CTkFrame(left_panel, fg_color="transparent")
        left_header.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 6))
        left_header.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            left_header,
            text="Interfaces detectadas",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=COLOR_TEXT,
        ).grid(row=0, column=0, sticky="w")

        self._iface_count_label = ctk.CTkLabel(
            left_header,
            text="0",
            fg_color=COLOR_PURPLE_BG,
            text_color=COLOR_PURPLE_TEXT,
            corner_radius=10,
            padx=8,
            pady=2,
            font=ctk.CTkFont(size=11, weight="bold"),
        )
        self._iface_count_label.grid(row=0, column=1, sticky="e")

        self._cards_scroll = ctk.CTkScrollableFrame(
            left_panel,
            fg_color="transparent",
            corner_radius=8,
        )
        self._cards_scroll.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 10))
        self._cards_scroll.grid_columnconfigure(0, weight=1)

        # Panel derecho: detalle + formulario
        self._detail_scroll = ctk.CTkScrollableFrame(
            self._interfaces_view,
            fg_color="transparent",
            corner_radius=0,
        )
        self._detail_scroll.grid(row=0, column=1, sticky="nsew")
        self._detail_scroll.grid_columnconfigure(0, weight=1)

        self._build_interface_detail_card()
        self._build_interface_config_card()

    def _build_interface_detail_card(self) -> None:
        card = ctk.CTkFrame(
            self._detail_scroll,
            fg_color=COLOR_CARD,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=12,
        )
        card.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        card.grid_columnconfigure(0, weight=1)

        top = ctk.CTkFrame(card, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", padx=16, pady=(14, 8))
        top.grid_columnconfigure(0, weight=1)

        title_wrap = ctk.CTkFrame(top, fg_color="transparent")
        title_wrap.grid(row=0, column=0, sticky="w")

        self._det_title = ctk.CTkLabel(
            title_wrap,
            text="Seleccione una interfaz",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=COLOR_TEXT,
        )
        self._det_title.pack(anchor="w")

        self._det_desc = ctk.CTkLabel(
            title_wrap,
            text="Haga clic en un adaptador a la izquierda para ver y editar su configuración.",
            font=ctk.CTkFont(size=12),
            text_color=COLOR_MUTED,
        )
        self._det_desc.pack(anchor="w")

        badges = ctk.CTkFrame(top, fg_color="transparent")
        badges.grid(row=0, column=1, sticky="e")

        self._det_status_badge = ctk.CTkLabel(
            badges,
            text="—",
            fg_color=COLOR_CARD_ALT,
            text_color=COLOR_MUTED,
            corner_radius=10,
            padx=10,
            pady=4,
            font=ctk.CTkFont(size=12, weight="bold"),
        )
        self._det_status_badge.pack(side="left", padx=(0, 6))

        self._det_mode_badge = ctk.CTkLabel(
            badges,
            text="—",
            fg_color=COLOR_CARD_ALT,
            text_color=COLOR_MUTED,
            corner_radius=10,
            padx=10,
            pady=4,
            font=ctk.CTkFont(size=12, weight="bold"),
        )
        self._det_mode_badge.pack(side="left")

        # Cuadrícula de campos informativos
        grid_frame = ctk.CTkFrame(card, fg_color=COLOR_CARD_ALT, corner_radius=10)
        grid_frame.grid(row=1, column=0, sticky="ew", padx=16, pady=(4, 16))
        grid_frame.grid_columnconfigure((0, 1), weight=1)

        info_fields = [
            ("tipo", "Tipo de interfaz"),
            ("ssid", "Red Wi-Fi (SSID)"),
            ("ipv4", "Dirección IPv4"),
            ("mask", "Máscara / Prefijo"),
            ("gateway", "Puerta de enlace"),
            ("dns", "Servidores DNS"),
            ("mac", "Dirección MAC"),
            ("speed", "Velocidad de enlace"),
            ("traffic", "Tráfico (Env. / Rec.)"),
            ("raw_status", "Estado del adaptador"),
        ]
        self._det_values: dict[str, ctk.CTkLabel] = {}
        for idx, (key, label_text) in enumerate(info_fields):
            r = idx // 2
            c = idx % 2
            cell = ctk.CTkFrame(grid_frame, fg_color="transparent")
            cell.grid(row=r, column=c, sticky="ew", padx=12, pady=6)
            ctk.CTkLabel(
                cell,
                text=label_text,
                font=ctk.CTkFont(size=11),
                text_color=COLOR_MUTED,
            ).pack(anchor="w")
            val_lbl = ctk.CTkLabel(
                cell,
                text="—",
                font=ctk.CTkFont(size=13, weight="bold"),
                text_color=COLOR_TEXT,
                anchor="w",
                justify="left",
            )
            val_lbl.pack(anchor="w")
            self._det_values[key] = val_lbl

    def _build_interface_config_card(self) -> None:
        card = ctk.CTkFrame(
            self._detail_scroll,
            fg_color=COLOR_CARD,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=12,
        )
        card.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        card.grid_columnconfigure(0, weight=1)

        # Cabecera + Perfiles guardados
        top_row = ctk.CTkFrame(card, fg_color="transparent")
        top_row.grid(row=0, column=0, sticky="ew", padx=16, pady=(14, 10))
        top_row.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            top_row,
            text="Configuración IPv4",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color=COLOR_TEXT,
        ).grid(row=0, column=0, sticky="w")

        prof_bar = ctk.CTkFrame(top_row, fg_color="transparent")
        prof_bar.grid(row=0, column=1, sticky="e")

        self._profile_menu_var = ctk.StringVar(value=NO_PROFILE_LABEL)
        self._profile_menu = ctk.CTkOptionMenu(
            prof_bar,
            variable=self._profile_menu_var,
            values=[NO_PROFILE_LABEL],
            width=175,
            height=28,
            fg_color=COLOR_CARD_ALT,
            button_color=COLOR_ACCENT,
            button_hover_color=COLOR_ACCENT_HOVER,
            text_color=COLOR_TEXT,
            font=ctk.CTkFont(size=12),
            command=self._on_select_ip_profile,
        )
        self._profile_menu.pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            prof_bar,
            text="Guardar perfil",
            width=105,
            height=28,
            fg_color=COLOR_CARD_ALT,
            hover_color=COLOR_CARD_HOVER,
            text_color=COLOR_TEXT,
            border_width=1,
            border_color=COLOR_BORDER,
            font=ctk.CTkFont(size=12),
            command=self._on_save_ip_profile,
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            prof_bar,
            text="Eliminar",
            width=72,
            height=28,
            fg_color="transparent",
            hover_color=COLOR_CARD_HOVER,
            text_color=COLOR_DANGER,
            border_width=1,
            border_color=COLOR_BORDER,
            font=ctk.CTkFont(size=12),
            command=self._on_delete_ip_profile,
        ).pack(side="left")

        self._refresh_ip_profiles_menu()

        # Selector DHCP / Manual
        self._mode_seg = ctk.CTkSegmentedButton(
            card,
            values=[MODE_DHCP_LABEL, MODE_STATIC_LABEL],
            command=self._on_mode_changed,
            selected_color=COLOR_ACCENT,
            selected_hover_color=COLOR_ACCENT_HOVER,
            font=ctk.CTkFont(size=13, weight="bold"),
        )
        self._mode_seg.set(MODE_DHCP_LABEL)
        self._mode_seg.grid(row=1, column=0, sticky="ew", padx=16, pady=(0, 12))

        # Campos manuales en 2 columnas
        form_grid = ctk.CTkFrame(card, fg_color="transparent")
        form_grid.grid(row=2, column=0, sticky="ew", padx=16, pady=(0, 6))
        form_grid.grid_columnconfigure((0, 1), weight=1)

        self._ip_var = ctk.StringVar()
        self._mask_var = ctk.StringVar()
        self._gw_var = ctk.StringVar()
        self._dns1_var = ctk.StringVar()
        self._dns2_var = ctk.StringVar()

        for v in (self._ip_var, self._mask_var, self._gw_var, self._dns1_var, self._dns2_var):
            v.trace_add("write", self._on_form_field_edited)

        self._ip_entry = self._add_form_field(
            form_grid, 0, 0, "Dirección IP", "Ej. 192.168.1.50", self._ip_var
        )
        self._mask_entry = self._add_form_field(
            form_grid, 0, 1, "Máscara de subred o /prefijo", "Ej. 255.255.255.0 o /24", self._mask_var
        )
        self._mask_hint_label = ctk.CTkLabel(
            form_grid,
            text="",
            font=ctk.CTkFont(size=11),
            text_color=COLOR_MUTED,
            anchor="w",
        )
        self._mask_hint_label.grid(row=1, column=1, sticky="w", padx=6, pady=(0, 4))

        self._gw_entry = self._add_form_field(
            form_grid, 2, 0, "Puerta de enlace (opcional)", "Ej. 192.168.1.1", self._gw_var
        )
        self._dns1_entry = self._add_form_field(
            form_grid, 2, 1, "DNS primario (opcional)", "Ej. 1.1.1.1", self._dns1_var
        )
        self._dns2_entry = self._add_form_field(
            form_grid, 4, 0, "DNS secundario (opcional)", "Ej. 8.8.8.8", self._dns2_var
        )

        self._manual_entries = [
            self._ip_entry,
            self._mask_entry,
            self._gw_entry,
            self._dns1_entry,
            self._dns2_entry,
        ]

        # Mensaje de validación en línea
        self._validation_label = ctk.CTkLabel(
            card,
            text="",
            font=ctk.CTkFont(size=12),
            text_color=COLOR_DANGER,
            anchor="w",
            justify="left",
        )
        self._validation_label.grid(row=3, column=0, sticky="ew", padx=18, pady=(2, 6))

        # Botones de acción
        actions = ctk.CTkFrame(card, fg_color="transparent")
        actions.grid(row=4, column=0, sticky="ew", padx=16, pady=(4, 16))

        self._apply_btn = ctk.CTkButton(
            actions,
            text="Aplicar cambios",
            height=36,
            width=155,
            fg_color=COLOR_ACCENT,
            hover_color=COLOR_ACCENT_HOVER,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._on_apply_config,
        )
        self._apply_btn.pack(side="left", padx=(0, 10))

        self._renew_btn = ctk.CTkButton(
            actions,
            text="Renovar IP",
            height=36,
            width=120,
            fg_color=COLOR_CARD_ALT,
            hover_color=COLOR_CARD_HOVER,
            text_color=COLOR_TEXT,
            border_width=1,
            border_color=COLOR_BORDER,
            font=ctk.CTkFont(size=12, weight="bold"),
            command=self._on_renew_dhcp,
        )
        self._renew_btn.pack(side="left", padx=(0, 8))

        self._release_btn = ctk.CTkButton(
            actions,
            text="Liberar IP",
            height=36,
            width=110,
            fg_color="transparent",
            hover_color=COLOR_CARD_HOVER,
            text_color=COLOR_DANGER,
            border_width=1,
            border_color=COLOR_BORDER,
            font=ctk.CTkFont(size=12, weight="bold"),
            command=self._on_release_dhcp,
        )
        self._release_btn.pack(side="left")

        self._update_form_enabled_state()

    def _add_form_field(
        self,
        parent: ctk.CTkFrame,
        row: int,
        col: int,
        label: str,
        placeholder: str,
        variable: ctk.StringVar,
    ) -> ctk.CTkEntry:
        wrap = ctk.CTkFrame(parent, fg_color="transparent")
        wrap.grid(row=row, column=col, sticky="ew", padx=6, pady=(4, 2))
        wrap.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            wrap,
            text=label,
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=COLOR_TEXT,
        ).grid(row=0, column=0, sticky="w", pady=(0, 3))

        entry = ctk.CTkEntry(
            wrap,
            textvariable=variable,
            placeholder_text=placeholder,
            height=34,
            font=ctk.CTkFont(size=13),
        )
        entry.grid(row=1, column=0, sticky="ew")
        return entry

    # ------------------------------------------------------------------
    # Vista 2: Redes Wi-Fi guardadas
    # ------------------------------------------------------------------
    def _build_wifi_view(self) -> None:
        self._wifi_view.grid_columnconfigure(0, weight=0, minsize=315)
        self._wifi_view.grid_columnconfigure(1, weight=1)
        self._wifi_view.grid_rowconfigure(0, weight=1)

        # Panel izquierdo: buscador + lista de redes
        left = ctk.CTkFrame(
            self._wifi_view,
            fg_color=COLOR_CARD,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=12,
        )
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
        left.grid_columnconfigure(0, weight=1)
        left.grid_rowconfigure(2, weight=1)

        top = ctk.CTkFrame(left, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 6))
        top.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            top,
            text="Redes guardadas",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=COLOR_TEXT,
        ).grid(row=0, column=0, sticky="w")

        self._wifi_count_label = ctk.CTkLabel(
            top,
            text="0",
            fg_color=COLOR_PURPLE_BG,
            text_color=COLOR_PURPLE_TEXT,
            corner_radius=10,
            padx=8,
            pady=2,
            font=ctk.CTkFont(size=11, weight="bold"),
        )
        self._wifi_count_label.grid(row=0, column=1, sticky="e")

        search_entry = ctk.CTkEntry(
            left,
            textvariable=self._wifi_search_var,
            placeholder_text="Buscar red Wi-Fi...",
            height=32,
            font=ctk.CTkFont(size=12),
        )
        search_entry.grid(row=1, column=0, sticky="ew", padx=12, pady=(2, 8))

        self._wifi_list_scroll = ctk.CTkScrollableFrame(
            left,
            fg_color="transparent",
            corner_radius=8,
        )
        self._wifi_list_scroll.grid(row=2, column=0, sticky="nsew", padx=8, pady=(0, 10))
        self._wifi_list_scroll.grid_columnconfigure(0, weight=1)

        # Panel derecho: detalle del perfil Wi-Fi seleccionado
        right = ctk.CTkFrame(
            self._wifi_view,
            fg_color=COLOR_CARD,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=12,
        )
        right.grid(row=0, column=1, sticky="nsew")
        right.grid_columnconfigure(0, weight=1)

        header = ctk.CTkFrame(right, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=18, pady=(16, 10))
        header.grid_columnconfigure(0, weight=1)

        self._wifi_det_title = ctk.CTkLabel(
            header,
            text="Seleccione una red Wi-Fi",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=COLOR_TEXT,
        )
        self._wifi_det_title.grid(row=0, column=0, sticky="w")

        self._wifi_det_connected_badge = ctk.CTkLabel(
            header,
            text="Conectada",
            fg_color=COLOR_GREEN_BG,
            text_color=COLOR_GREEN_TEXT,
            corner_radius=10,
            padx=10,
            pady=4,
            font=ctk.CTkFont(size=12, weight="bold"),
        )
        # Se muestra solo si la red seleccionada está conectada

        if not self._is_admin:
            note = ctk.CTkFrame(
                right,
                fg_color=COLOR_AMBER_BG,
                border_color=COLOR_AMBER_BORDER,
                border_width=1,
                corner_radius=8,
            )
            note.grid(row=1, column=0, sticky="ew", padx=18, pady=(0, 10))
            ctk.CTkLabel(
                note,
                text="Nota: para ver las contraseñas Wi-Fi guardadas se requieren permisos de administrador.",
                text_color=COLOR_AMBER_TEXT,
                font=ctk.CTkFont(size=12),
                anchor="w",
                justify="left",
            ).pack(fill="x", padx=12, pady=8)

        info_box = ctk.CTkFrame(right, fg_color=COLOR_CARD_ALT, corner_radius=10)
        info_box.grid(row=2, column=0, sticky="ew", padx=18, pady=(0, 14))
        info_box.grid_columnconfigure((0, 1), weight=1)

        wifi_fields = [
            ("name", "Nombre del perfil"),
            ("ssid", "SSID"),
            ("auth", "Autenticación"),
            ("cipher", "Cifrado"),
            ("conn_mode", "Modo de conexión"),
        ]
        self._wifi_det_values: dict[str, ctk.CTkLabel] = {}
        for idx, (key, lbl) in enumerate(wifi_fields):
            r = idx // 2
            c = idx % 2
            cell = ctk.CTkFrame(info_box, fg_color="transparent")
            cell.grid(row=r, column=c, sticky="ew", padx=14, pady=8)
            ctk.CTkLabel(
                cell, text=lbl, font=ctk.CTkFont(size=11), text_color=COLOR_MUTED
            ).pack(anchor="w")
            v = ctk.CTkLabel(
                cell,
                text="—",
                font=ctk.CTkFont(size=13, weight="bold"),
                text_color=COLOR_TEXT,
            )
            v.pack(anchor="w")
            self._wifi_det_values[key] = v

        # Sección contraseña
        pwd_card = ctk.CTkFrame(right, fg_color=COLOR_CARD_ALT, corner_radius=10)
        pwd_card.grid(row=3, column=0, sticky="ew", padx=18, pady=(0, 16))
        pwd_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            pwd_card,
            text="Contraseña de red",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=COLOR_MUTED,
        ).grid(row=0, column=0, sticky="w", padx=14, pady=(10, 4))

        pwd_row = ctk.CTkFrame(pwd_card, fg_color="transparent")
        pwd_row.grid(row=1, column=0, sticky="ew", padx=14, pady=(0, 12))
        pwd_row.grid_columnconfigure(0, weight=1)

        self._wifi_pwd_label = ctk.CTkLabel(
            pwd_row,
            text="—",
            font=ctk.CTkFont(family="Consolas", size=15, weight="bold"),
            text_color=COLOR_TEXT,
            anchor="w",
        )
        self._wifi_pwd_label.grid(row=0, column=0, sticky="ew", padx=(0, 10))

        self._wifi_toggle_pwd_btn = ctk.CTkButton(
            pwd_row,
            text="👁 Mostrar",
            width=105,
            height=32,
            fg_color=COLOR_CARD,
            hover_color=COLOR_CARD_HOVER,
            text_color=COLOR_TEXT,
            border_width=1,
            border_color=COLOR_BORDER,
            font=ctk.CTkFont(size=12, weight="bold"),
            state="disabled",
            command=self._on_toggle_wifi_password,
        )
        self._wifi_toggle_pwd_btn.grid(row=0, column=1, padx=(0, 6))

        self._wifi_copy_pwd_btn = ctk.CTkButton(
            pwd_row,
            text="📋 Copiar",
            width=96,
            height=32,
            fg_color=COLOR_ACCENT,
            hover_color=COLOR_ACCENT_HOVER,
            font=ctk.CTkFont(size=12, weight="bold"),
            state="disabled",
            command=self._on_copy_wifi_password,
        )
        self._wifi_copy_pwd_btn.grid(row=0, column=2)

        # Acciones del perfil Wi-Fi
        wifi_actions = ctk.CTkFrame(right, fg_color="transparent")
        wifi_actions.grid(row=4, column=0, sticky="ew", padx=18, pady=(0, 16))

        self._wifi_connect_btn = ctk.CTkButton(
            wifi_actions,
            text="Conectar",
            width=125,
            height=36,
            fg_color=COLOR_ACCENT,
            hover_color=COLOR_ACCENT_HOVER,
            font=ctk.CTkFont(size=13, weight="bold"),
            state="disabled",
            command=self._on_connect_wifi,
        )
        self._wifi_connect_btn.pack(side="left", padx=(0, 10))

        self._wifi_delete_btn = ctk.CTkButton(
            wifi_actions,
            text="Eliminar perfil",
            width=130,
            height=36,
            fg_color=COLOR_DANGER,
            hover_color=COLOR_DANGER_HOVER,
            font=ctk.CTkFont(size=12, weight="bold"),
            state="disabled",
            command=self._on_delete_wifi,
        )
        self._wifi_delete_btn.pack(side="left")

    # ------------------------------------------------------------------
    # Pie de página / barra de estado
    # ------------------------------------------------------------------
    def _build_footer(self) -> None:
        footer = ctk.CTkFrame(self, fg_color=COLOR_CARD, corner_radius=0, height=34)
        footer.grid(row=3, column=0, sticky="ew")
        footer.grid_columnconfigure(1, weight=1)

        self._progress_bar = ctk.CTkProgressBar(
            footer,
            width=110,
            height=8,
            mode="indeterminate",
            progress_color=COLOR_ACCENT,
        )
        # Se muestra solo cuando hay una tarea en segundo plano

        self._status_label = ctk.CTkLabel(
            footer,
            text="Listo",
            font=ctk.CTkFont(size=11),
            text_color=COLOR_MUTED,
            anchor="w",
        )
        self._status_label.grid(row=0, column=1, sticky="w", padx=16, pady=6)

        self._timestamp_label = ctk.CTkLabel(
            footer,
            text=f"v{__version__}",
            font=ctk.CTkFont(size=11),
            text_color=COLOR_MUTED,
            anchor="e",
        )
        self._timestamp_label.grid(row=0, column=2, sticky="e", padx=16, pady=6)

    # ------------------------------------------------------------------
    # Gestión de estado ocupado y tareas en segundo plano
    # ------------------------------------------------------------------
    def _set_busy(self, busy: bool, message: str = "") -> None:
        if busy:
            self._busy_ops += 1
            if self._busy_ops == 1:
                self._progress_bar.grid(row=0, column=0, padx=(16, 0), pady=6, sticky="w")
                self._progress_bar.start()
            if message:
                self._status_label.configure(text=message)
        else:
            self._busy_ops = max(0, self._busy_ops - 1)
            if self._busy_ops == 0:
                self._progress_bar.stop()
                self._progress_bar.grid_remove()
                self._status_label.configure(text=message or "Listo")
            elif message:
                self._status_label.configure(text=message)

        self._update_form_enabled_state()

    def _run_async(
        self,
        worker: Callable[[], object],
        on_done: Callable[[object, Optional[Exception]], None],
        status_message: str,
    ) -> None:
        self._set_busy(True, status_message)

        def _target() -> None:
            result: object = None
            err: Optional[Exception] = None
            try:
                result = worker()
            except Exception as exc:
                err = exc
            try:
                self.after(0, lambda: self._finish_async(result, err, on_done))
            except Exception:
                pass

        threading.Thread(target=_target, daemon=True).start()

    def _finish_async(
        self,
        result: object,
        err: Optional[Exception],
        on_done: Callable[[object, Optional[Exception]], None],
    ) -> None:
        self._set_busy(False)
        on_done(result, err)

    # ------------------------------------------------------------------
    # Navegación y controles del header
    # ------------------------------------------------------------------
    def _on_switch_view(self, tab_name: str) -> None:
        if tab_name == TAB_WIFI:
            self._interfaces_view.grid_forget()
            self._wifi_view.grid(row=0, column=0, sticky="nsew")
            if not self._wifi_loaded_once:
                self.refresh_wifi_profiles()
        else:
            self._wifi_view.grid_forget()
            self._interfaces_view.grid(row=0, column=0, sticky="nsew")

    def _update_wifi_tab_visibility(self, has_wifi: bool) -> None:
        self._has_wifi = has_wifi
        if has_wifi:
            self._view_switcher.grid(row=0, column=1, padx=12, pady=12, sticky="w")
        else:
            self._view_switcher.grid_forget()
            if self._view_switcher.get() == TAB_WIFI:
                self._view_switcher.set(TAB_INTERFACES)
                self._on_switch_view(TAB_INTERFACES)

    def _on_toggle_virtual(self) -> None:
        self.refresh_interfaces(prefill_form=False)

    def _on_toggle_auto_refresh(self) -> None:
        if self._auto_refresh_var.get():
            self._schedule_auto_refresh()
        else:
            self._cancel_auto_refresh()

    def _schedule_auto_refresh(self) -> None:
        self._cancel_auto_refresh()
        if self._auto_refresh_var.get():
            self._auto_refresh_job = self.after(5000, self._auto_refresh_tick)

    def _cancel_auto_refresh(self) -> None:
        if self._auto_refresh_job is not None:
            try:
                self.after_cancel(self._auto_refresh_job)
            except Exception:
                pass
            self._auto_refresh_job = None

    def _auto_refresh_tick(self) -> None:
        self._auto_refresh_job = None
        if not self._auto_refresh_var.get():
            return
        if not self._refresh_in_flight:
            if self._view_switcher.get() == TAB_WIFI and self._has_wifi:
                self.refresh_wifi_profiles()
            else:
                self.refresh_interfaces(prefill_form=False)
        self._schedule_auto_refresh()

    def _on_manual_refresh(self) -> None:
        if self._view_switcher.get() == TAB_WIFI and self._has_wifi:
            self.refresh_wifi_profiles()
        else:
            self.refresh_interfaces(prefill_form=not self._form_dirty)

    def _on_restart_as_admin(self) -> None:
        ok, msg = restart_as_admin()
        if ok:
            self._on_close()
        else:
            messagebox.showerror("Elevación UAC", msg, parent=self)

    # ------------------------------------------------------------------
    # Carga y renderizado de interfaces
    # ------------------------------------------------------------------
    def refresh_interfaces(self, prefill_form: bool = False) -> None:
        if self._refresh_in_flight:
            return
        self._refresh_in_flight = True
        include_virtual = bool(self._show_virtual_var.get())

        def _work() -> tuple[list[NetInterface], bool]:
            all_ifaces = list_interfaces(include_virtual=True)
            has_wifi = any(i.type == "Wi-Fi" for i in all_ifaces)
            visible = all_ifaces if include_virtual else [i for i in all_ifaces if not i.is_virtual]
            return visible, has_wifi

        def _done(result: object, err: Optional[Exception]) -> None:
            self._refresh_in_flight = False
            if err is not None:
                self._status_label.configure(text=f"Error al actualizar: {err}")
                return
            assert isinstance(result, tuple)
            ifaces, has_wifi = result
            self._interfaces = ifaces
            self._update_wifi_tab_visibility(has_wifi)
            self._timestamp_label.configure(
                text=f"Última actualización: {datetime.now().strftime('%H:%M:%S')}"
            )

            # Mantener selección actual o elegir la primera disponible
            aliases = [i.alias for i in ifaces]
            selection_changed = False
            if self._selected_alias not in aliases:
                self._selected_alias = aliases[0] if aliases else None
                selection_changed = True

            self._render_interface_cards()
            self._render_selected_interface(prefill_form=(prefill_form or selection_changed))

        self._run_async(_work, _done, "Consultando interfaces de red...")

    def _get_selected_interface(self) -> Optional[NetInterface]:
        if not self._selected_alias:
            return None
        for iface in self._interfaces:
            if iface.alias == self._selected_alias:
                return iface
        return None

    def _render_interface_cards(self) -> None:
        for child in self._cards_scroll.winfo_children():
            child.destroy()

        self._iface_count_label.configure(text=str(len(self._interfaces)))

        if not self._interfaces:
            ctk.CTkLabel(
                self._cards_scroll,
                text="No se encontraron interfaces de red.\nPruebe activar 'Mostrar virtuales'.",
                font=ctk.CTkFont(size=12),
                text_color=COLOR_MUTED,
                justify="center",
            ).grid(row=0, column=0, pady=30, padx=10)
            return

        for row_idx, iface in enumerate(self._interfaces):
            is_selected = iface.alias == self._selected_alias
            card = ctk.CTkFrame(
                self._cards_scroll,
                fg_color=COLOR_CARD_HOVER if is_selected else COLOR_CARD_ALT,
                border_color=COLOR_ACCENT if is_selected else COLOR_BORDER,
                border_width=2 if is_selected else 1,
                corner_radius=10,
                cursor="hand2",
            )
            card.grid(row=row_idx, column=0, sticky="ew", pady=(0, 8))
            card.grid_columnconfigure(1, weight=1)

            # Fila 1: icono + nombre + insignia DHCP/Estática
            icon_lbl = ctk.CTkLabel(
                card,
                text=_iface_icon(iface.type),
                font=ctk.CTkFont(size=20),
                width=30,
            )
            icon_lbl.grid(row=0, column=0, rowspan=2, padx=(10, 8), pady=10, sticky="n")

            title_text = iface.alias
            if iface.type == "Wi-Fi" and iface.ssid:
                title_text = f"{iface.alias} ({iface.ssid})"
            name_lbl = ctk.CTkLabel(
                card,
                text=title_text,
                font=ctk.CTkFont(size=13, weight="bold"),
                text_color=COLOR_TEXT,
                anchor="w",
            )
            name_lbl.grid(row=0, column=1, sticky="ew", padx=(0, 6), pady=(9, 0))

            mode_badge = ctk.CTkLabel(
                card,
                text="DHCP" if iface.dhcp else "Estática",
                fg_color=COLOR_BLUE_BG if iface.dhcp else COLOR_PURPLE_BG,
                text_color=COLOR_BLUE_TEXT if iface.dhcp else COLOR_PURPLE_TEXT,
                corner_radius=8,
                padx=7,
                pady=1,
                font=ctk.CTkFont(size=10, weight="bold"),
            )
            mode_badge.grid(row=0, column=2, sticky="e", padx=(0, 10), pady=(9, 0))

            # Fila 2: punto de estado + IP
            meta_row = ctk.CTkFrame(card, fg_color="transparent")
            meta_row.grid(row=1, column=1, columnspan=2, sticky="ew", padx=(0, 10), pady=(2, 9))

            dot_color = COLOR_GREEN if iface.status == "Up" else COLOR_GREY_DOT
            dot_lbl = ctk.CTkLabel(
                meta_row,
                text="●",
                text_color=dot_color,
                font=ctk.CTkFont(size=11),
            )
            dot_lbl.pack(side="left", padx=(0, 5))

            ip_display = (
                f"{iface.ipv4}/{iface.prefix}"
                if iface.ipv4 and iface.prefix is not None
                else (iface.ipv4 or "Sin IP")
            )
            status_word = "Conectado" if iface.status == "Up" else "Desconectado"
            meta_lbl = ctk.CTkLabel(
                meta_row,
                text=f"{status_word} · {ip_display}",
                font=ctk.CTkFont(size=11),
                text_color=COLOR_MUTED,
                anchor="w",
            )
            meta_lbl.pack(side="left", fill="x", expand=True)

            # Enlazar clic a toda la tarjeta y sus hijos
            alias_copy = iface.alias
            for widget in (card, icon_lbl, name_lbl, mode_badge, meta_row, dot_lbl, meta_lbl):
                widget.bind("<Button-1>", lambda _e, a=alias_copy: self._on_select_interface(a))

    def _on_select_interface(self, alias: str) -> None:
        if alias == self._selected_alias:
            return
        self._selected_alias = alias
        self._render_interface_cards()
        self._render_selected_interface(prefill_form=True)

    def _render_selected_interface(self, prefill_form: bool) -> None:
        iface = self._get_selected_interface()
        if iface is None:
            self._det_title.configure(text="Ninguna interfaz seleccionada")
            self._det_desc.configure(text="No hay adaptadores disponibles para mostrar.")
            self._det_status_badge.configure(text="—", fg_color=COLOR_CARD_ALT, text_color=COLOR_MUTED)
            self._det_mode_badge.configure(text="—", fg_color=COLOR_CARD_ALT, text_color=COLOR_MUTED)
            for lbl in self._det_values.values():
                lbl.configure(text="—")
            self._update_form_enabled_state()
            return

        self._det_title.configure(text=f"{_iface_icon(iface.type)}  {iface.alias}")
        self._det_desc.configure(text=iface.description or "Sin descripción")

        if iface.status == "Up":
            self._det_status_badge.configure(
                text="● Conectado", fg_color=COLOR_GREEN_BG, text_color=COLOR_GREEN_TEXT
            )
        else:
            self._det_status_badge.configure(
                text="● Desconectado", fg_color=COLOR_CARD_ALT, text_color=COLOR_MUTED
            )

        if iface.dhcp:
            self._det_mode_badge.configure(
                text="DHCP", fg_color=COLOR_BLUE_BG, text_color=COLOR_BLUE_TEXT
            )
        else:
            self._det_mode_badge.configure(
                text="Estática", fg_color=COLOR_PURPLE_BG, text_color=COLOR_PURPLE_TEXT
            )

        tipo_str = f"{iface.type} (Virtual)" if iface.is_virtual else iface.type
        ssid_str = iface.ssid if iface.type == "Wi-Fi" and iface.ssid else (
            "No conectado" if iface.type == "Wi-Fi" else "No aplica"
        )
        mask_str = (
            f"{iface.mask} (/{iface.prefix})"
            if iface.mask and iface.prefix is not None
            else (iface.mask or "—")
        )
        dns_str = ", ".join(iface.dns) if iface.dns else "—"
        traffic_str = (
            f"↑ {_format_bytes(iface.bytes_sent)}  /  ↓ {_format_bytes(iface.bytes_recv)}"
            if iface.bytes_sent is not None
            else "—"
        )

        self._det_values["tipo"].configure(text=tipo_str)
        self._det_values["ssid"].configure(text=ssid_str)
        self._det_values["ipv4"].configure(text=iface.ipv4 or "—")
        self._det_values["mask"].configure(text=mask_str)
        self._det_values["gateway"].configure(text=iface.gateway or "—")
        self._det_values["dns"].configure(text=dns_str)
        self._det_values["mac"].configure(text=iface.mac or "—")
        self._det_values["speed"].configure(text=iface.speed or "—")
        self._det_values["traffic"].configure(text=traffic_str)
        self._det_values["raw_status"].configure(text=iface.raw_status or iface.status)

        if prefill_form:
            self._prefill_form_from_interface(iface)
        self._update_form_enabled_state()

    def _prefill_form_from_interface(self, iface: NetInterface) -> None:
        self._suppress_form_dirty = True
        try:
            self._mode_seg.set(MODE_DHCP_LABEL if iface.dhcp else MODE_STATIC_LABEL)
            self._ip_var.set(iface.ipv4 or "")
            self._mask_var.set(iface.mask or (f"/{iface.prefix}" if iface.prefix is not None else ""))
            self._gw_var.set(iface.gateway or "")
            self._dns1_var.set(iface.dns[0] if len(iface.dns) >= 1 else "")
            self._dns2_var.set(iface.dns[1] if len(iface.dns) >= 2 else "")
            self._profile_menu_var.set(NO_PROFILE_LABEL)
            self._validation_label.configure(text="")
            self._form_dirty = False
            self._update_mask_hint()
        finally:
            self._suppress_form_dirty = False
        self._update_form_enabled_state()

    # ------------------------------------------------------------------
    # Formulario IPv4 y perfiles predefinidos
    # ------------------------------------------------------------------
    def _on_mode_changed(self, _value: str) -> None:
        if not self._suppress_form_dirty:
            self._form_dirty = True
        self._validation_label.configure(text="")
        self._update_form_enabled_state()

    def _on_form_field_edited(self, *_args: object) -> None:
        if not self._suppress_form_dirty:
            self._form_dirty = True
        self._update_mask_hint()
        if self._validation_label.cget("text"):
            self._validation_label.configure(text="")

    def _update_mask_hint(self) -> None:
        raw = self._mask_var.get().strip()
        if not raw:
            self._mask_hint_label.configure(text="", text_color=COLOR_MUTED)
            return
        try:
            mask_str, prefix = parse_mask_or_prefix(raw)
            self._mask_hint_label.configure(
                text=f"Equivalente: {mask_str} (/{prefix})",
                text_color=COLOR_MUTED,
            )
        except ValueError:
            self._mask_hint_label.configure(
                text="Formato esperado: 255.255.255.0 o /24",
                text_color=COLOR_DANGER,
            )

    def _update_form_enabled_state(self) -> None:
        has_iface = self._get_selected_interface() is not None
        is_manual = self._mode_seg.get() == MODE_STATIC_LABEL
        busy = self._busy_ops > 0

        entry_state = "normal" if (has_iface and is_manual and not busy) else "disabled"
        for entry in self._manual_entries:
            entry.configure(state=entry_state)

        can_write = has_iface and self._is_admin and not busy
        btn_state = "normal" if can_write else "disabled"
        self._apply_btn.configure(state=btn_state)
        self._renew_btn.configure(state=btn_state)
        self._release_btn.configure(state=btn_state)

    def _refresh_ip_profiles_menu(self) -> None:
        self._ip_profiles = load_ip_profiles()
        names = [NO_PROFILE_LABEL, *sorted(self._ip_profiles.keys(), key=str.lower)]
        self._profile_menu.configure(values=names)
        if self._profile_menu_var.get() not in names:
            self._profile_menu_var.set(NO_PROFILE_LABEL)

    def _on_select_ip_profile(self, choice: str) -> None:
        if choice == NO_PROFILE_LABEL:
            return
        prof = self._ip_profiles.get(choice)
        if not prof:
            return
        self._suppress_form_dirty = True
        try:
            self._mode_seg.set(MODE_DHCP_LABEL if prof.mode == "dhcp" else MODE_STATIC_LABEL)
            self._ip_var.set(prof.ip)
            self._mask_var.set(prof.mask)
            self._gw_var.set(prof.gateway)
            self._dns1_var.set(prof.dns1)
            self._dns2_var.set(prof.dns2)
            self._validation_label.configure(text="")
            self._update_mask_hint()
        finally:
            self._suppress_form_dirty = False
        self._form_dirty = True
        self._update_form_enabled_state()

    def _on_save_ip_profile(self) -> None:
        mode = "dhcp" if self._mode_seg.get() == MODE_DHCP_LABEL else "static"
        if mode == "static":
            ok, msg, _ = validate_static_config(
                self._ip_var.get(),
                self._mask_var.get(),
                self._gw_var.get(),
                self._dns1_var.get(),
                self._dns2_var.get(),
            )
            if not ok:
                self._validation_label.configure(text=msg)
                messagebox.showwarning("Perfil no válido", msg, parent=self)
                return

        dialog = ctk.CTkInputDialog(
            text="Nombre para el perfil de red:",
            title="Guardar perfil",
        )
        name = (dialog.get_input() or "").strip()
        if not name:
            return

        prof = NetworkProfile(
            name=name,
            mode=mode,
            ip=self._ip_var.get().strip(),
            mask=self._mask_var.get().strip(),
            gateway=self._gw_var.get().strip(),
            dns1=self._dns1_var.get().strip(),
            dns2=self._dns2_var.get().strip(),
        )
        try:
            save_ip_profile(prof)
            self._refresh_ip_profiles_menu()
            self._profile_menu_var.set(name)
            self._status_label.configure(text=f'Perfil "{name}" guardado.')
        except Exception as exc:
            messagebox.showerror("Error al guardar perfil", str(exc), parent=self)

    def _on_delete_ip_profile(self) -> None:
        selected = self._profile_menu_var.get()
        if not selected or selected == NO_PROFILE_LABEL:
            messagebox.showinfo(
                "Eliminar perfil",
                "Seleccione primero un perfil guardado en el desplegable.",
                parent=self,
            )
            return
        if not messagebox.askyesno(
            "Confirmar eliminación",
            f'¿Desea eliminar el perfil guardado "{selected}"?',
            parent=self,
        ):
            return
        delete_ip_profile(selected)
        self._refresh_ip_profiles_menu()
        self._status_label.configure(text=f'Perfil "{selected}" eliminado.')

    def _on_apply_config(self) -> None:
        iface = self._get_selected_interface()
        if iface is None:
            return
        if not self._is_admin:
            messagebox.showwarning(
                "Permisos insuficientes",
                "Debe ejecutar NetworkGUI como administrador para aplicar cambios.",
                parent=self,
            )
            return

        alias = iface.alias
        is_dhcp = self._mode_seg.get() == MODE_DHCP_LABEL

        if is_dhcp:
            confirmed = messagebox.askyesno(
                "Confirmar cambio a DHCP",
                f'¿Configurar la interfaz "{alias}" en modo DHCP (IP y DNS automáticos)?',
                parent=self,
            )
            if not confirmed:
                return

            def _work() -> tuple[bool, str]:
                return set_dhcp(alias, iface.interface_index)

            status_msg = f'Aplicando DHCP en "{alias}"...'
        else:
            ok, msg, cfg = validate_static_config(
                self._ip_var.get(),
                self._mask_var.get(),
                self._gw_var.get(),
                self._dns1_var.get(),
                self._dns2_var.get(),
            )
            if not ok or cfg is None:
                self._validation_label.configure(text=msg)
                return

            self._validation_label.configure(text="")
            details_lines = [
                f'Interfaz: {alias}',
                f'IP: {cfg.ip}',
                f'Máscara: {cfg.mask} (/{cfg.prefix})',
                f'Puerta de enlace: {cfg.gateway or "(ninguna)"}',
                f'DNS primario: {cfg.dns1 or "(ninguno)"}',
                f'DNS secundario: {cfg.dns2 or "(ninguno)"}',
            ]
            confirmed = messagebox.askyesno(
                "Confirmar configuración estática",
                "¿Aplicar los siguientes parámetros?\n\n" + "\n".join(details_lines),
                parent=self,
            )
            if not confirmed:
                return

            def _work() -> tuple[bool, str]:
                return set_static(
                    alias,
                    cfg.ip,
                    cfg.mask,
                    cfg.gateway,
                    cfg.dns1,
                    cfg.dns2,
                    index=iface.interface_index,
                )

            status_msg = f'Aplicando IP estática en "{alias}"...'

        def _done(result: object, err: Optional[Exception]) -> None:
            if err is not None:
                messagebox.showerror("Error inesperado", str(err), parent=self)
                return
            assert isinstance(result, tuple)
            ok_res, msg_res = result
            if ok_res:
                messagebox.showinfo("Configuración aplicada", msg_res, parent=self)
                self._form_dirty = False
                self.refresh_interfaces(prefill_form=True)
            else:
                messagebox.showerror("Error al aplicar configuración", msg_res, parent=self)
                self.refresh_interfaces(prefill_form=False)

        self._run_async(_work, _done, status_msg)

    def _on_renew_dhcp(self) -> None:
        iface = self._get_selected_interface()
        if iface is None or not self._is_admin:
            return
        alias = iface.alias
        if not messagebox.askyesno(
            "Renovar IP (DHCP)",
            f'¿Ejecutar ipconfig /renew en "{alias}"?',
            parent=self,
        ):
            return

        def _done(result: object, err: Optional[Exception]) -> None:
            if err is not None:
                messagebox.showerror("Error", str(err), parent=self)
                return
            assert isinstance(result, tuple)
            ok_res, msg_res = result
            if ok_res:
                messagebox.showinfo("Renovación DHCP", msg_res, parent=self)
            else:
                messagebox.showerror("Error al renovar DHCP", msg_res, parent=self)
            self.refresh_interfaces(prefill_form=not self._form_dirty)

        self._run_async(lambda: renew_dhcp(alias), _done, f'Renovando IP en "{alias}"...')

    def _on_release_dhcp(self) -> None:
        iface = self._get_selected_interface()
        if iface is None or not self._is_admin:
            return
        alias = iface.alias
        if not messagebox.askyesno(
            "Liberar IP (DHCP)",
            f'¿Liberar la dirección IP actual de "{alias}"? Esto desconectará temporalmente la red.',
            parent=self,
        ):
            return

        def _done(result: object, err: Optional[Exception]) -> None:
            if err is not None:
                messagebox.showerror("Error", str(err), parent=self)
                return
            assert isinstance(result, tuple)
            ok_res, msg_res = result
            if ok_res:
                messagebox.showinfo("IP liberada", msg_res, parent=self)
            else:
                messagebox.showerror("Error al liberar IP", msg_res, parent=self)
            self.refresh_interfaces(prefill_form=not self._form_dirty)

        self._run_async(lambda: release_dhcp(alias), _done, f'Liberando IP en "{alias}"...')

    # ------------------------------------------------------------------
    # Redes Wi-Fi guardadas
    # ------------------------------------------------------------------
    def refresh_wifi_profiles(self) -> None:
        def _work() -> tuple[list[str], set[str]]:
            profiles = list_wifi_profiles()
            connected = set(get_connected_ssids().values())
            return profiles, connected

        def _done(result: object, err: Optional[Exception]) -> None:
            if err is not None:
                self._status_label.configure(text=f"Error al cargar perfiles Wi-Fi: {err}")
                return
            assert isinstance(result, tuple)
            profiles, connected = result
            self._wifi_profiles = profiles
            self._wifi_connected_ssids = connected
            self._wifi_loaded_once = True
            self._timestamp_label.configure(
                text=f"Última actualización: {datetime.now().strftime('%H:%M:%S')}"
            )

            if self._selected_wifi_name not in profiles:
                self._selected_wifi_name = profiles[0] if profiles else None
                self._selected_wifi_details = None

            self._render_wifi_list()
            if self._selected_wifi_name:
                self._load_wifi_profile_details(self._selected_wifi_name)
            else:
                self._render_wifi_details(None)

        self._run_async(_work, _done, "Cargando redes Wi-Fi guardadas...")

    def _render_wifi_list(self) -> None:
        for child in self._wifi_list_scroll.winfo_children():
            child.destroy()

        query = self._wifi_search_var.get().strip().lower()
        filtered = [p for p in self._wifi_profiles if query in p.lower()] if query else list(self._wifi_profiles)
        self._wifi_count_label.configure(text=str(len(filtered)))

        if not filtered:
            msg = (
                "No hay redes que coincidan con la búsqueda."
                if query
                else "No hay perfiles Wi-Fi guardados en este equipo."
            )
            ctk.CTkLabel(
                self._wifi_list_scroll,
                text=msg,
                font=ctk.CTkFont(size=12),
                text_color=COLOR_MUTED,
                justify="center",
            ).grid(row=0, column=0, pady=24, padx=10)
            return

        # Ordenar conectadas primero
        filtered.sort(key=lambda p: (0 if p in self._wifi_connected_ssids else 1, p.lower()))

        for idx, name in enumerate(filtered):
            is_sel = name == self._selected_wifi_name
            is_conn = name in self._wifi_connected_ssids

            card = ctk.CTkFrame(
                self._wifi_list_scroll,
                fg_color=COLOR_CARD_HOVER if is_sel else COLOR_CARD_ALT,
                border_color=COLOR_ACCENT if is_sel else COLOR_BORDER,
                border_width=2 if is_sel else 1,
                corner_radius=10,
                cursor="hand2",
            )
            card.grid(row=idx, column=0, sticky="ew", pady=(0, 6))
            card.grid_columnconfigure(1, weight=1)

            icon = ctk.CTkLabel(card, text="📶", font=ctk.CTkFont(size=16), width=28)
            icon.grid(row=0, column=0, padx=(10, 6), pady=10)

            lbl = ctk.CTkLabel(
                card,
                text=name,
                font=ctk.CTkFont(size=13, weight="bold"),
                text_color=COLOR_TEXT,
                anchor="w",
            )
            lbl.grid(row=0, column=1, sticky="ew", padx=(0, 6), pady=10)

            widgets = [card, icon, lbl]
            if is_conn:
                badge = ctk.CTkLabel(
                    card,
                    text="Conectada",
                    fg_color=COLOR_GREEN_BG,
                    text_color=COLOR_GREEN_TEXT,
                    corner_radius=8,
                    padx=7,
                    pady=2,
                    font=ctk.CTkFont(size=10, weight="bold"),
                )
                badge.grid(row=0, column=2, padx=(0, 10), pady=10)
                widgets.append(badge)

            for w in widgets:
                w.bind("<Button-1>", lambda _e, n=name: self._on_select_wifi_profile(n))

    def _on_select_wifi_profile(self, name: str) -> None:
        self._selected_wifi_name = name
        self._wifi_password_visible = False
        self._render_wifi_list()
        self._load_wifi_profile_details(name)

    def _load_wifi_profile_details(self, name: str) -> None:
        connected_copy = set(self._wifi_connected_ssids)

        def _done(result: object, err: Optional[Exception]) -> None:
            if name != self._selected_wifi_name:
                return
            if err is not None:
                self._status_label.configure(text=f"Error al leer perfil Wi-Fi: {err}")
                return
            assert isinstance(result, WifiProfileDetails)
            self._selected_wifi_details = result
            self._wifi_password_visible = False
            self._render_wifi_details(result)

        self._run_async(
            lambda: get_wifi_profile_details(name, connected_ssids=connected_copy),
            _done,
            f'Leyendo perfil Wi-Fi "{name}"...',
        )

    def _render_wifi_details(self, details: Optional[WifiProfileDetails]) -> None:
        if details is None:
            self._wifi_det_title.configure(text="Seleccione una red Wi-Fi")
            self._wifi_det_connected_badge.grid_forget()
            for lbl in self._wifi_det_values.values():
                lbl.configure(text="—")
            self._wifi_pwd_label.configure(text="—", text_color=COLOR_MUTED)
            self._wifi_toggle_pwd_btn.configure(text="👁 Mostrar", state="disabled")
            self._wifi_copy_pwd_btn.configure(text="📋 Copiar", state="disabled")
            self._wifi_connect_btn.configure(state="disabled")
            self._wifi_delete_btn.configure(state="disabled")
            return

        self._wifi_det_title.configure(text=f"📶  {details.ssid}")
        if details.connected:
            self._wifi_det_connected_badge.grid(row=0, column=1, sticky="e")
        else:
            self._wifi_det_connected_badge.grid_forget()

        self._wifi_det_values["name"].configure(text=details.name)
        self._wifi_det_values["ssid"].configure(text=details.ssid)
        self._wifi_det_values["auth"].configure(text=details.authentication or "—")
        self._wifi_det_values["cipher"].configure(text=details.cipher or "—")
        self._wifi_det_values["conn_mode"].configure(text=details.connection_mode or "—")

        self._update_wifi_password_display()
        self._wifi_connect_btn.configure(state="normal")
        self._wifi_delete_btn.configure(state="normal")

    def _update_wifi_password_display(self) -> None:
        details = self._selected_wifi_details
        if details is None or details.password is None:
            if details and not self._is_admin and "abierta" not in details.authentication.lower() and "open" not in details.authentication.lower():
                text = "No disponible (requiere administrador)"
            else:
                text = "Sin contraseña / Red abierta"
            self._wifi_pwd_label.configure(text=text, text_color=COLOR_MUTED)
            self._wifi_toggle_pwd_btn.configure(text="👁 Mostrar", state="disabled")
            self._wifi_copy_pwd_btn.configure(text="📋 Copiar", state="disabled")
            return

        if self._wifi_password_visible:
            self._wifi_pwd_label.configure(text=details.password, text_color=COLOR_TEXT)
            self._wifi_toggle_pwd_btn.configure(text="Ocultar", state="normal")
        else:
            self._wifi_pwd_label.configure(text="••••••••••••", text_color=COLOR_TEXT)
            self._wifi_toggle_pwd_btn.configure(text="👁 Mostrar", state="normal")
        self._wifi_copy_pwd_btn.configure(state="normal")

    def _on_toggle_wifi_password(self) -> None:
        if self._selected_wifi_details is None or self._selected_wifi_details.password is None:
            return
        self._wifi_password_visible = not self._wifi_password_visible
        self._update_wifi_password_display()

    def _on_copy_wifi_password(self) -> None:
        if self._selected_wifi_details is None or self._selected_wifi_details.password is None:
            return
        try:
            self.clipboard_clear()
            self.clipboard_append(self._selected_wifi_details.password)
            self.update()
        except Exception as exc:
            messagebox.showerror("Portapapeles", f"No se pudo copiar la contraseña: {exc}", parent=self)
            return

        self._wifi_copy_pwd_btn.configure(text="✓ Copiada")
        if self._wifi_copy_reset_job is not None:
            try:
                self.after_cancel(self._wifi_copy_reset_job)
            except Exception:
                pass
        self._wifi_copy_reset_job = self.after(
            1800, lambda: self._wifi_copy_pwd_btn.configure(text="📋 Copiar")
        )

    def _on_connect_wifi(self) -> None:
        if not self._selected_wifi_name:
            return
        name = self._selected_wifi_name

        def _done(result: object, err: Optional[Exception]) -> None:
            if err is not None:
                messagebox.showerror("Error", str(err), parent=self)
                return
            assert isinstance(result, tuple)
            ok, msg = result
            if ok:
                messagebox.showinfo("Conexión Wi-Fi", msg, parent=self)
                self.after(1500, self.refresh_wifi_profiles)
            else:
                messagebox.showerror("Error al conectar", msg, parent=self)

        self._run_async(lambda: connect_wifi_profile(name), _done, f'Conectando a "{name}"...')

    def _on_delete_wifi(self) -> None:
        if not self._selected_wifi_name:
            return
        name = self._selected_wifi_name
        if not messagebox.askyesno(
            "Eliminar perfil Wi-Fi",
            f'¿Está seguro de que desea olvidar/eliminar la red Wi-Fi "{name}" de Windows?',
            parent=self,
        ):
            return

        def _done(result: object, err: Optional[Exception]) -> None:
            if err is not None:
                messagebox.showerror("Error", str(err), parent=self)
                return
            assert isinstance(result, tuple)
            ok, msg = result
            if ok:
                messagebox.showinfo("Perfil eliminado", msg, parent=self)
                self._selected_wifi_name = None
                self._selected_wifi_details = None
                self.refresh_wifi_profiles()
            else:
                messagebox.showerror("Error al eliminar perfil", msg, parent=self)

        self._run_async(lambda: delete_wifi_profile(name), _done, f'Eliminando perfil "{name}"...')

    # ------------------------------------------------------------------
    # Cierre limpio
    # ------------------------------------------------------------------
    def _on_close(self) -> None:
        self._cancel_auto_refresh()
        self.destroy()


def main() -> None:
    app = NetworkGUIApp()
    app.mainloop()


if __name__ == "__main__":
    main()
