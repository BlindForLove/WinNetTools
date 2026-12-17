"""Pruebas de protección de kill_process (H1) y helpers de URL/IPv6/Dev de puertos (L1)."""

from __future__ import annotations

import os
import subprocess
import sys
import unittest
from unittest import mock

import psutil

import _bootstrap  # noqa: F401
from winnettools import ports


class TestKillProcessProtection(unittest.TestCase):
    def test_refuses_critical_system_names_and_pids(self) -> None:
        for pid, name in (
            (0, "System Idle Process"),
            (4, "System"),
            (os.getpid(), "python.exe"),
            (999999, "lsass.exe"),
            (999999, "lsass"),
            (999999, "svchost.exe"),
            (999999, "services.exe"),
            (999999, "csrss.exe"),
            (999999, "wininit.exe"),
            (999999, "MsMpEng.exe"),
        ):
            with self.subTest(pid=pid, name=name):
                ok, msg = ports.kill_process(pid, name)
                self.assertFalse(ok)
                self.assertTrue(msg)

    def test_explorer_is_not_in_protected_names(self) -> None:
        self.assertFalse(ports.is_protected_process_name("explorer.exe"))
        self.assertTrue(ports.is_protected_process_name("lsass.exe"))
        self.assertTrue(ports.is_protected_process_name("svchost.exe"))
        self.assertTrue(ports.is_protected_process_name("Memory Compression"))

    def test_system_service_accounts_and_elevated_access_denied_protected(self) -> None:
        for user in (
            r"NT AUTHORITY\SYSTEM",
            r"NT AUTHORITY\LOCAL SERVICE",
            r"NT AUTHORITY\NETWORK SERVICE",
        ):
            protected, tip = ports.check_process_protection(5000, "custom.exe", username=user)
            self.assertTrue(protected)
            self.assertEqual(tip, "Proceso protegido del sistema")

        protected_elev, tip_elev = ports.check_process_protection(
            5000,
            "custom.exe",
            username=None,
            username_access_denied=True,
            elevated=True,
        )
        self.assertTrue(protected_elev)
        self.assertEqual(tip_elev, "Proceso protegido del sistema")

    def test_refuses_real_svchost_pid_without_touching_it(self) -> None:
        svchost_pid = None
        for p in psutil.process_iter(["pid", "name"]):
            if (p.info.get("name") or "").lower() == "svchost.exe":
                svchost_pid = int(p.info["pid"])
                break
        if svchost_pid is None:
            self.skipTest("No se encontró svchost.exe en ejecución")
        with mock.patch("psutil.Process.terminate") as mock_term:
            ok, msg = ports.kill_process(svchost_pid, "svchost.exe")
            self.assertFalse(ok)
            self.assertIn("protegido", msg.lower())
            mock_term.assert_not_called()

    def test_spawn_dummy_process_refuse_own_child_and_mismatch_then_kill_safely(self) -> None:
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            ps_proc = psutil.Process(proc.pid)
            real_name = ps_proc.name()
            real_ct = ps_proc.create_time()

            # 0. Como hijo directo de este proceso, kill_process debe protegerlo (como flet.exe)
            ok_child, msg_child = ports.kill_process(proc.pid, real_name, real_ct)
            self.assertFalse(ok_child)
            self.assertIn("propia aplicación", msg_child.lower())
            self.assertIsNone(proc.poll())

            # Simular proceso externo (solo protegemos os.getpid())
            with mock.patch("winnettools.ports.get_own_protected_pids", return_value={os.getpid()}):
                # 1. Nombre distinto -> debe rechazarse y seguir vivo
                ok_bad_name, msg_bad_name = ports.kill_process(proc.pid, "notepad.exe", real_ct)
                self.assertFalse(ok_bad_name)
                self.assertIn("seguridad", msg_bad_name.lower())
                self.assertIsNone(proc.poll())

                # 2. create_time distinto (reutilización de PID) -> debe rechazarse y seguir vivo
                ok_bad_ct, msg_bad_ct = ports.kill_process(proc.pid, real_name, real_ct - 120.0)
                self.assertFalse(ok_bad_ct)
                self.assertIn("reutilizado", msg_bad_ct.lower())
                self.assertIsNone(proc.poll())

                # 3. Nombre y create_time correctos -> debe terminar correctamente
                ok_good, msg_good = ports.kill_process(proc.pid, real_name, real_ct)
                self.assertTrue(ok_good, msg_good)
                proc.wait(timeout=5)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


class TestPortUrlAndDevHelpers(unittest.TestCase):
    def _entry(
        self,
        local_addr: str,
        port: int,
        remote_addr: str = "",
        remote_port: int | None = None,
    ) -> ports.PortEntry:
        scope, ip_ver = ports.classify_scope(local_addr)
        return ports.PortEntry(
            protocol="TCP",
            local_address=local_addr,
            port=port,
            state="Listen" if not remote_addr else "Established",
            pid=12345,
            process_name="node.exe",
            process_path="",
            scope=scope,
            ip_version=ip_ver,
            remote_address=remote_addr,
            remote_port=remote_port,
        )

    def test_build_port_url_scope_https_and_ipv6(self) -> None:
        self.assertEqual(ports.build_port_url(self._entry("0.0.0.0", 3000)), "http://localhost:3000")
        self.assertEqual(ports.build_port_url(self._entry("127.0.0.1", 443)), "https://localhost:443")
        self.assertEqual(ports.build_port_url(self._entry("0.0.0.0", 8443)), "https://localhost:8443")
        self.assertEqual(
            ports.build_port_url(self._entry("192.168.1.50", 8080)),
            "http://192.168.1.50:8080",
        )
        self.assertEqual(
            ports.build_port_url(self._entry("fe80::1%15", 8443)),
            "https://[fe80::1]:8443",
        )

    def test_format_host_port_brackets_ipv6(self) -> None:
        self.assertEqual(ports.format_host_port("140.82.121.4", 443), "140.82.121.4:443")
        self.assertEqual(ports.format_host_port("2606:4700::1", 443), "[2606:4700::1]:443")
        self.assertEqual(ports.format_host_port("", None), "—")

    def test_dev_entry_checks_remote_port_in_established_mode(self) -> None:
        conn = self._entry("127.0.0.1", 54302, "127.0.0.1", 5432)
        self.assertFalse(ports.is_dev_entry(conn, established=False))
        self.assertTrue(ports.is_dev_entry(conn, established=True))


if __name__ == "__main__":
    unittest.main()
