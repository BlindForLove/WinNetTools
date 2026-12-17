"""Pruebas de flujo de las páginas nuevas (v1.1.0) en modo demo, sin tocar el sistema."""

from __future__ import annotations

import asyncio
import os
import threading
import unittest
from unittest import mock

import _bootstrap  # noqa: F401
from winnettools import demo as demo_mod
from winnettools import troubleshoot as ts
from winnettools.app import WinNetToolsApp
from test_app_async import _FakePage


class TestNewPagesDemo(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.env = mock.patch.dict(os.environ, {"WINNETTOOLS_DEMO": "1", "WINNETTOOLS_DEMO_FAST": "1"})
        self.env.start()
        demo_mod._DEMO_STATE["dns_override"].clear()
        demo_mod._DEMO_STATE["dns_backup"] = None
        self.page = _FakePage()
        self.app = WinNetToolsApp(self.page)  # type: ignore[arg-type]
        await self.app.refresh_interfaces(prefill_form=False)
        await self.app.refresh_routes(silent=True)

    async def asyncTearDown(self) -> None:
        for t in list(self.page.tasks):
            t.cancel()
        self.env.stop()
        demo_mod._DEMO_STATE["dns_override"].clear()
        demo_mod._DEMO_STATE["dns_backup"] = None

    def test_nav_contains_new_pages(self) -> None:
        for key in ("assistant", "speed", "devices"):
            self.assertIn(key, self.app._nav_keys)

    async def test_assistant_dns_scenario_fix_and_rediagnose(self) -> None:
        app = self.app
        app._switch_to_page("assistant")
        app._assist_selected_alias = "Wi-Fi"
        app._assist_user_picked = True
        await app._run_assistant_task("Wi-Fi")
        self.assertFalse(app._assist_running)
        verdict = app._assist_verdict
        assert verdict is not None
        self.assertEqual([f.kind for f in verdict.fixes], [ts.FIX_CHANGE_DNS])
        self.assertEqual(verdict.fixes[0].label, "Cambiar DNS a Cloudflare")

        # Aplicar el arreglo (simulado) y comprobar copia de seguridad + nuevo diagnóstico
        await app._apply_fix_task(verdict.fixes[0])
        self.assertIsNotNone(app._dns_backup)
        self.assertEqual(app._busy_ops, 0)
        wifi = next(i for i in app._all_interfaces if i.alias == "Wi-Fi")
        self.assertEqual(wifi.dns, ["1.1.1.1", "1.0.0.1"])
        for _ in range(100):
            await asyncio.sleep(0.05)
            if not app._assist_running and app._assist_verdict is not None:
                break
        for t in list(self.page.tasks):
            await t
        self.assertEqual(app._assist_verdict.severity, ts.OK)  # type: ignore[union-attr]

        # Deshacer
        restore = ts.FixSuggestion(ts.FIX_RESTORE_DNS, "Deshacer cambio de DNS")
        app._current_page_key = "interfaces"
        await app._apply_fix_task(restore)
        self.assertIsNone(app._dns_backup)
        wifi = next(i for i in app._all_interfaces if i.alias == "Wi-Fi")
        self.assertEqual(wifi.dns, ["192.168.1.1"])

    async def test_fix_buttons_disabled_without_admin(self) -> None:
        app = self.app
        app._is_admin = False
        app._current_page_key = "assistant"
        await app._run_assistant_task("Wi-Fi")
        app._render_assist_verdict()
        card = app._assist_verdict_host.content
        col = card.content.content
        buttons = [c.controls[0] for c in col.controls if hasattr(c, "controls") and c.controls and hasattr(c.controls[0], "disabled")]
        self.assertTrue(buttons)
        self.assertTrue(all(b.disabled for b in buttons))
        # Un clic directo tampoco hace nada
        app._on_assist_fix_clicked(app._assist_verdict.fixes[0])  # type: ignore[union-attr]
        self.assertEqual(self.page.dialogs, [])

    async def test_speedtest_demo_runs_and_saves_history(self) -> None:
        app = self.app
        app._switch_to_page("speed")
        await app.load_speed_history()
        before = len(app._speed_history)
        iface = next(i for i in app._all_interfaces if i.alias == "Ethernet")
        app._speed_running = True
        await app._run_speedtest_task(iface, threading.Event())
        self.assertFalse(app._speed_running)
        self.assertEqual(len(app._speed_history), before + 1)
        self.assertGreater(app._speed_last.down_mbps or 0, 100)  # type: ignore[union-attr]
        self.assertTrue(app._speed_down_points and app._speed_up_points)
        self.assertEqual(app._speed_start_btn.content, "Iniciar prueba")

    async def test_speedtest_cancel(self) -> None:
        app = self.app
        ev = threading.Event()
        iface = next(i for i in app._all_interfaces if i.alias == "Ethernet")
        task = asyncio.create_task(app._run_speedtest_task(iface, ev))
        await asyncio.sleep(0.3)
        ev.set()
        await asyncio.wait_for(task, 5)
        self.assertTrue(app._speed_last.cancelled)  # type: ignore[union-attr]
        self.assertFalse(app._speed_running)

    async def test_lan_scan_demo(self) -> None:
        app = self.app
        app._switch_to_page("devices")
        app._lan_selected_alias = "Wi-Fi"
        app._sync_lan_interfaces()
        app._lan_running = True
        await app._run_lan_scan_task("Wi-Fi", app._lan_stop_event)
        devices = list(app._lan_devices.values())
        self.assertEqual(len(devices), 13)
        self.assertTrue(any(d.is_self for d in devices))
        self.assertTrue(any(d.is_gateway for d in devices))
        self.assertTrue(any(d.is_random_mac for d in devices))
        self.assertIn("Wi-Fi", app._lan_cache)
        # Búsqueda y orden
        app._lan_search = "synology"
        self.assertEqual([d.ip for d in app._sorted_lan_devices()], ["192.168.1.10"])
        app._lan_search = ""
        app._lan_sort_col = 0
        app._lan_sort_asc = False
        self.assertEqual(app._sorted_lan_devices()[0].ip, "192.168.1.102")
        # Ping desde la tabla rellena Diagnóstico
        app._on_lan_ping("192.168.1.10")
        self.assertEqual(app._current_page_key, "diag")
        self.assertEqual(app._diag_target_field.value, "192.168.1.10")
        self.assertEqual(app._diag_selected_alias, "Wi-Fi")

    async def test_wifi_nearby_scan_demo(self) -> None:
        app = self.app
        self.assertTrue(app._has_wifi)
        app._switch_to_page("wifi")
        app._set_wifi_segment("nearby")
        for t in list(self.page.tasks):
            await t
        self.assertTrue(app._wifi_scan_loaded_once)
        self.assertGreaterEqual(len(app._wifi_nearby), 15)
        self.assertTrue(any(n.hidden for n in app._wifi_nearby))
        app._wifi_band_filter = "5 GHz"
        self.assertTrue(all(n.band == "5 GHz" for n in app._filtered_sorted_nearby()))
        self.assertFalse(app._wifi_scan_due())  # recién escaneado
        app._wifi_scan_last -= 11
        self.assertTrue(app._wifi_scan_due())
        app._set_wifi_segment("saved")
        self.assertFalse(app._wifi_scan_due())


if __name__ == "__main__":
    unittest.main()
