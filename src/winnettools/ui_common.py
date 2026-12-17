"""Piezas de interfaz compartidas por todas las páginas (Material 3 con Flet)."""

from __future__ import annotations

from typing import Optional

import flet as ft

MONO_FONT = "Consolas"


def _badge_pill(
    text: str,
    bgcolor: str,
    color: str,
    icon: Optional[ft.IconData] = None,
) -> ft.Container:
    """Pequeña píldora Material 3 para etiquetas de estado o modo."""
    items: list[ft.Control] = []
    if icon is not None:
        items.append(ft.Icon(icon, size=13, color=color))
    items.append(
        ft.Text(
            text,
            size=11,
            weight=ft.FontWeight.W_600,
            color=color,
            no_wrap=True,
        )
    )
    return ft.Container(
        content=ft.Row(items, spacing=4, tight=True, vertical_alignment=ft.CrossAxisAlignment.CENTER),
        bgcolor=bgcolor,
        border_radius=ft.BorderRadius.all(8),
        padding=ft.Padding.symmetric(horizontal=8, vertical=3),
    )


def _empty_state(icon: ft.IconData, title: str, subtitle: str = "") -> ft.Container:
    """Vista de estado vacío con icono grande y texto centrado."""
    controls: list[ft.Control] = [
        ft.Icon(icon, size=56, color=ft.Colors.OUTLINE),
        ft.Text(
            title,
            size=16,
            weight=ft.FontWeight.W_600,
            color=ft.Colors.ON_SURFACE,
            text_align=ft.TextAlign.CENTER,
        ),
    ]
    if subtitle:
        controls.append(
            ft.Text(
                subtitle,
                size=13,
                color=ft.Colors.ON_SURFACE_VARIANT,
                text_align=ft.TextAlign.CENTER,
            )
        )
    return ft.Container(
        content=ft.Column(
            controls,
            horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            alignment=ft.MainAxisAlignment.CENTER,
            spacing=8,
        ),
        alignment=ft.Alignment.CENTER,
        padding=ft.Padding.all(32),
        expand=True,
    )


def _outlined_card(
    content: ft.Control,
    *,
    padding: int = 18,
    expand: bool | int | None = None,
    width: Optional[float] = None,
    height: Optional[float] = None,
    bgcolor: str = ft.Colors.SURFACE_CONTAINER_LOWEST,
) -> ft.Card:
    """Tarjeta con borde suave, igual que el resto de páginas."""
    return ft.Card(
        variant=ft.CardVariant.OUTLINED,
        bgcolor=bgcolor,
        shape=ft.RoundedRectangleBorder(
            radius=16,
            side=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT),
        ),
        margin=0,
        expand=expand,
        width=width,
        height=height,
        content=ft.Container(padding=ft.Padding.all(padding), content=content, expand=expand is not None and expand is not False),
    )


def _stat_tile(label: str, value_ctrl: ft.Control, icon: ft.IconData, *, expand: bool | int = True) -> ft.Container:
    """Mosaico pequeño con icono, etiqueta y valor (mismo estilo que Diagnóstico)."""
    return ft.Container(
        expand=expand,
        bgcolor=ft.Colors.SURFACE_CONTAINER_LOW,
        border=ft.Border.all(1, ft.Colors.OUTLINE_VARIANT),
        border_radius=ft.BorderRadius.all(14),
        padding=ft.Padding.symmetric(horizontal=14, vertical=10),
        content=ft.Row(
            controls=[
                ft.Icon(icon, size=20, color=ft.Colors.PRIMARY),
                ft.Column(
                    controls=[
                        ft.Text(label, size=11, color=ft.Colors.ON_SURFACE_VARIANT, no_wrap=True),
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
