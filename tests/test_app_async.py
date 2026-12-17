"""Pruebas asíncronas de concurrencia y estado UI en app.py (H2, H3, H6, L3)."""

from __future__ import annotations

import asyncio
import dataclasses
import os
import threading
import unittest
from unittest import mock

import _bootstrap  # noqa: F401
from winnettools.app import WinNetToolsApp
from winnettools.demo import get_data_provider
from winnettools.wifi import WifiProfileDetails


class _FakeWindow:
    width = 1180
    height = 760
    min_width = 900
    min_height = 600
    icon = ""

    async def close(self) -> None:
        return None


class _FakePage:
    def __init__(self) -> None:
        self.window = _FakeWindow()
        self.title = ""
        self.padding = 0
        self.theme = None
        self.dark_theme = None
        self.theme_mode = None
        self.platform_brightness = None
        self.appbar = None
        self.floating_action_button = None
        self.on_close = None
        self.on_disconnect = None
        self.on_platform_brightness_change = None
        self.controls: list = []
        self.dialogs: list = []
        self.tasks: list[asyncio.Task] = []

    def add(self, *controls) -> None:
        self.controls.extend(controls)

    def update(self) -> None:
        return None

    def show_dialog(self, dlg) -> None:
        dlg.open = True
        self.dialogs.append(dlg)

    def run_task(self, coro_fn, *args, **kwargs):
        task = asyncio.create_task(coro_fn(*args, **kwargs))
        self.tasks.append(task)
        return task


class TestAppAsyncBehavior(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.page = _FakePage()
        with mock.patch.dict(os.environ, {"WINNETTOOLS_DEMO": "1"}):
            self.app = WinNetToolsApp(self.page)  # type: ignore[arg-type]

    def _make_app(self) -> tuple[WinNetToolsApp, _FakePage]:
        return self.app, self.page

    async def test_refresh_cancel_resets_inflight_and_busy(self) -> None:
        app, _page = self._make_app()
        started = threading.Event()
        release = threading.Event()

        def slow_list_interfaces(include_virtual: bool = False):
            started.set()
            release.wait(timeout=2.0)
            return []

        app._provider = dataclasses.replace(
            app._provider, list_interfaces=slow_list_interfaces
        )
        task = asyncio.create_task(app.refresh_interfaces(prefill_form=False))
        await asyncio.to_thread(started.wait, 2.0)
        self.assertTrue(app._refresh_in_flight)
        self.assertEqual(app._busy_ops, 1)

        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        release.set()

        self.assertFalse(app._refresh_in_flight)
        self.assertEqual(app._busy_ops, 0)

    async def test_ports_pending_refresh_runs_after_mode_switch(self) -> None:
        app, _page = self._make_app()
        started = threading.Event()
        release = threading.Event()
        base_provider = get_data_provider(demo=True)

        def slow_listening(include_udp: bool = True):
            started.set()
            release.wait(timeout=2.0)
            return base_provider.list_listening_ports(include_udp)

        app._provider = dataclasses.replace(
            app._provider, list_listening_ports=slow_listening
        )
        t1 = asyncio.create_task(app.refresh_ports())
        await asyncio.to_thread(started.wait, 2.0)

        # Cambiar a conexiones activas mientras "listening" está en vuelo
        app._ports_mode = "established"
        await app.refresh_ports()
        self.assertTrue(app._ports_refresh_pending)

        release.set()
        await t1

        self.assertFalse(app._ports_refresh_in_flight)
        self.assertTrue(app._ports_loaded_once)
        self.assertTrue(app._ports_established_loaded_once)
        self.assertEqual(app._busy_ops, 0)

    async def test_wifi_prefetch_never_requests_plaintext_key_and_error_preserves_busy_zero(self) -> None:
        app, _page = self._make_app()
        app._current_page_key = "wifi"
        seen_include_keys: list[tuple[str, bool]] = []
        base_provider = get_data_provider(demo=True)

        def spy_details(name, connected_ssids=None, *, include_key=True, interface_guid=None):
            seen_include_keys.append((name, include_key))
            return base_provider.get_wifi_profile_details(
                name, connected_ssids, include_key=include_key, interface_guid=interface_guid
            )

        app._provider = dataclasses.replace(
            app._provider, get_wifi_profile_details=spy_details
        )
        await app._prefetch_wifi_security_subtitles(["Casa_5G", "Oficina-Invitados"])
        self.assertEqual(
            seen_include_keys,
            [("Casa_5G", False), ("Oficina-Invitados", False)],
        )
        # Ninguna clave en texto claro en la caché de subtítulos
        for d in app._wifi_details_cache.values():
            self.assertIsNone(d.password)

        # Verificar que un error en _load_wifi_details_task mantiene _busy_ops == 0 y conserva mensaje
        def failing_details(*_a, **_kw):
            raise RuntimeError("Fallo simulado Wi-Fi")

        app._provider = dataclasses.replace(
            app._provider, get_wifi_profile_details=failing_details
        )
        await app._load_wifi_details_task("Casa_5G")
        self.assertEqual(app._busy_ops, 0)
        self.assertIn("Fallo simulado Wi-Fi", app._status_text.value or "")

    async def test_wifi_auto_refresh_does_not_rebuild_unchanged_detail_card(self) -> None:
        app, page = self._make_app()
        app._has_wifi = True
        app._current_page_key = "wifi"
        await app.refresh_wifi_profiles(auto_refresh=False)
        for t in list(page.tasks):
            t.cancel()
        page.tasks.clear()

        self.assertIsNotNone(app._selected_wifi_name)
        detail_card_before = app._wifi_detail_host.controls[0]

        # Auto-refresh sin cambios: la tarjeta de detalle (y su campo de contraseña) no debe reconstruirse
        await app.refresh_wifi_profiles(auto_refresh=True)
        for t in list(page.tasks):
            t.cancel()
        page.tasks.clear()

        detail_card_after = app._wifi_detail_host.controls[0]
        self.assertIs(detail_card_before, detail_card_after)

    async def test_wifi_connected_badge_and_sort_match_cached_ssid(self) -> None:
        app, _page = self._make_app()
        app._wifi_profiles = ["Alfa", "Perfil_Distinto"]
        app._wifi_connected_ssids = {"MiSSIDReal"}
        app._wifi_details_cache["Perfil_Distinto"] = WifiProfileDetails(
            name="Perfil_Distinto",
            ssid="MiSSIDReal",
            authentication="WPA2-Personal",
            cipher="AES",
        )
        self.assertTrue(app._is_wifi_profile_connected("Perfil_Distinto"))
        ordered = app._get_filtered_sorted_wifi_names()
        self.assertEqual(ordered[0], "Perfil_Distinto")


if __name__ == "__main__":
    unittest.main()
