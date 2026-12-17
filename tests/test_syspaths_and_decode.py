"""Pruebas para syspaths (C1) y orden de decodificación OEM-primero (M1)."""

from __future__ import annotations

import os
import unittest
from unittest import mock

import _bootstrap  # noqa: F401
from winnettools import syspaths
from winnettools.wifi import decode_console_bytes


class TestSyspaths(unittest.TestCase):
    def test_system32_and_helpers_return_absolute_paths(self) -> None:
        s32 = syspaths.get_system32_dir()
        self.assertTrue(os.path.isabs(s32))
        self.assertTrue(s32.lower().endswith("system32"))

        for fn, expected_suffix in (
            (syspaths.powershell_exe, os.path.join("windowspowershell", "v1.0", "powershell.exe")),
            (syspaths.netsh_exe, "netsh.exe"),
            (syspaths.ipconfig_exe, "ipconfig.exe"),
            (syspaths.ping_exe, "ping.exe"),
            (syspaths.tracert_exe, "tracert.exe"),
            (syspaths.cmd_exe, "cmd.exe"),
        ):
            path = fn()
            self.assertTrue(os.path.isabs(path), f"{fn.__name__} debe devolver ruta absoluta")
            self.assertTrue(
                path.lower().startswith(s32.lower()),
                f"{path} debe estar bajo {s32}",
            )
            self.assertTrue(
                path.lower().endswith(expected_suffix),
                f"{path} debe terminar en {expected_suffix}",
            )

        self.assertEqual(syspaths.safe_subprocess_cwd(), s32)

    def test_system32_executables_exist_on_windows(self) -> None:
        if os.name != "nt":
            self.skipTest("Solo Windows")
        for path in (
            syspaths.powershell_exe(),
            syspaths.netsh_exe(),
            syspaths.ping_exe(),
            syspaths.tracert_exe(),
        ):
            self.assertTrue(os.path.isfile(path), f"No existe ejecutable esperado: {path}")


class TestDecodeConsoleBytes(unittest.TestCase):
    def test_oem_decoded_before_utf8(self) -> None:
        # En cp850, b"\xc3\xa1" son dos caracteres válidos ('├' y 'í'), que en UTF-8 sería 'á'.
        # Si OEM se prueba primero, debe decodificarse como cp850 y NO como UTF-8.
        ambiguous = b"\xc3\xa1"
        with mock.patch("winnettools.wifi._get_oem_encoding", return_value="cp850"):
            decoded = decode_console_bytes(ambiguous)
        self.assertEqual(decoded, ambiguous.decode("cp850"))
        self.assertNotEqual(decoded, "á")

    def test_spanish_oem_ping_output(self) -> None:
        raw = "Estadísticas de ping: mínimo = 1ms, máximo = 3ms, tránsito".encode("cp850")
        with mock.patch("winnettools.wifi._get_oem_encoding", return_value="cp850"):
            decoded = decode_console_bytes(raw)
        self.assertIn("Estadísticas", decoded)
        self.assertIn("tránsito", decoded)

    def test_utf8_fallback_when_oem_fails(self) -> None:
        # cp1252 no define el byte 0x81, así que UTF-8 válido que contiene 0x81 cae a UTF-8
        utf8_bytes = "日本語".encode("utf-8")
        # Verificar que falla en cp1252 o usar ascii como OEM simulado para forzar fallback
        with mock.patch("winnettools.wifi._get_oem_encoding", return_value="ascii"):
            decoded = decode_console_bytes(utf8_bytes)
        self.assertEqual(decoded, "日本語")

    def test_empty_bytes(self) -> None:
        self.assertEqual(decode_console_bytes(b""), "")


if __name__ == "__main__":
    unittest.main()
