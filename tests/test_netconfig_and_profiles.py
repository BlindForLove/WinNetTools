"""Pruebas de validación IPv4, set_static, CIM DHCP, restart_as_admin y perfiles atómicos."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap  # noqa: F401
from winnettools import netconfig, profiles


class TestMaskAndStaticValidation(unittest.TestCase):
    def test_valid_masks_and_prefixes(self) -> None:
        self.assertEqual(netconfig.parse_mask_or_prefix("255.255.255.0"), ("255.255.255.0", 24))
        self.assertEqual(netconfig.parse_mask_or_prefix("/24"), ("255.255.255.0", 24))
        self.assertEqual(netconfig.parse_mask_or_prefix("24"), ("255.255.255.0", 24))
        self.assertEqual(netconfig.parse_mask_or_prefix("255.255.240.0"), ("255.255.240.0", 20))

    def test_wildcard_inverted_masks_rejected(self) -> None:
        for bad in ("0.0.0.255", "0.0.255.255", "0.255.255.255", "0.0.0.3"):
            with self.subTest(mask=bad):
                with self.assertRaises(ValueError) as ctx:
                    netconfig.parse_mask_or_prefix(bad)
                self.assertIn("máscara", str(ctx.exception).lower())

    def test_non_ascii_digits_rejected_with_spanish_error(self) -> None:
        # Dígitos árabe-índicos y superíndices pasan str.isdigit() pero NO isascii()
        for bad in ("/٢٤", "٢٤", "/²⁴", "²⁴"):
            with self.subTest(raw=bad):
                with self.assertRaises(ValueError) as ctx:
                    netconfig.parse_mask_or_prefix(bad)
                msg = str(ctx.exception).lower()
                self.assertTrue("no válida" in msg or "no válido" in msg)

    def test_loopback_allowed_only_for_dns(self) -> None:
        # Permitido en DNS primario y secundario
        ok, _msg, cfg = netconfig.validate_static_config(
            "192.168.1.50", "/24", "192.168.1.1", "127.0.0.1", "1.1.1.1"
        )
        self.assertTrue(ok)
        self.assertIsNotNone(cfg)
        assert cfg is not None
        self.assertEqual(cfg.dns1, "127.0.0.1")

        ok2, _msg2, cfg2 = netconfig.validate_static_config(
            "192.168.1.50", "255.255.255.0", "192.168.1.1", "1.1.1.1", "127.0.0.1"
        )
        self.assertTrue(ok2)
        assert cfg2 is not None
        self.assertEqual(cfg2.dns2, "127.0.0.1")

        # Rechazado en IP y en puerta de enlace
        ok_ip, msg_ip, _ = netconfig.validate_static_config("127.0.0.1", "/24")
        self.assertFalse(ok_ip)
        self.assertIn("loopback", msg_ip.lower())

        ok_gw, msg_gw, _ = netconfig.validate_static_config(
            "192.168.1.50", "/24", "127.0.0.1"
        )
        self.assertFalse(ok_gw)
        self.assertIn("loopback", msg_gw.lower())

    def test_class_e_reserved_rejected(self) -> None:
        ok_ip, msg_ip, _ = netconfig.validate_static_config("240.0.0.10", "/24")
        self.assertFalse(ok_ip)
        self.assertIn("clase e", msg_ip.lower())

        ok_gw, msg_gw, _ = netconfig.validate_static_config(
            "192.168.1.50", "/24", "240.0.0.1"
        )
        self.assertFalse(ok_gw)
        self.assertIn("clase e", msg_gw.lower())

        ok_dns, msg_dns, _ = netconfig.validate_static_config(
            "192.168.1.50", "/24", "192.168.1.1", "250.1.2.3"
        )
        self.assertFalse(ok_dns)
        self.assertIn("clase e", msg_dns.lower())


class TestSetStaticAndCimDhcp(unittest.TestCase):
    def test_set_static_passes_gateway_none_and_continues_on_already_exists(self) -> None:
        calls: list[list[str]] = []

        def fake_run(cmd: list[str], timeout: int = 25) -> tuple[int, str]:
            calls.append(cmd)
            if len(calls) == 1:
                return 1, "El objeto ya existe."
            return 0, ""

        with mock.patch("winnettools.netconfig._run_cmd", side_effect=fake_run):
            ok, msg = netconfig.set_static(
                "Ethernet", "192.168.1.50", "/24", gateway="", dns1="1.1.1.1", index=12
            )

        self.assertTrue(ok, msg)
        self.assertEqual(len(calls), 2)
        self.assertIn("gateway=none", calls[0])
        self.assertIn("address=192.168.1.50", calls[0])
        self.assertIn("mask=255.255.255.0", calls[0])
        self.assertIn("dnsservers", calls[1])
        self.assertIn("ya configurada", msg.lower())
        self.assertIn("1.1.1.1", msg)

    def test_set_static_explicit_gateway(self) -> None:
        cfg = netconfig.ValidatedStaticConfig(
            ip="192.168.1.50",
            mask="255.255.255.0",
            prefix=24,
            gateway="192.168.1.1",
            dns1="",
            dns2="",
        )
        cmd = netconfig.build_set_static_address_cmd("name=12", cfg)
        self.assertTrue(os.path.isabs(cmd[0]))
        self.assertIn("gateway=192.168.1.1", cmd)
        self.assertNotIn("gateway=none", cmd)

    def test_interpret_cim_dhcp_return_codes(self) -> None:
        ok0, msg0 = netconfig.interpret_cim_dhcp_return(0, renew=True, alias="Ethernet")
        self.assertTrue(ok0)
        self.assertIn("renovada", msg0.lower())

        ok1, msg1 = netconfig.interpret_cim_dhcp_return(1, renew=False, alias="Ethernet")
        self.assertTrue(ok1)
        self.assertIn("reiniciar", msg1.lower())

        ok82, msg82 = netconfig.interpret_cim_dhcp_return(82, renew=True, alias="Ethernet")
        self.assertFalse(ok82)
        self.assertIn("dhcp", msg82.lower())

        ok91, msg91 = netconfig.interpret_cim_dhcp_return(91, renew=False, alias="Ethernet")
        self.assertFalse(ok91)
        self.assertIn("administrador", msg91.lower())

    def test_restart_as_admin_from_dunder_main_prefers_run_py(self) -> None:
        main_py = os.path.join(os.path.dirname(netconfig.__file__), "__main__.py")
        exe, params, cwd = netconfig._build_restart_as_admin_launch(
            frozen=False,
            executable=r"C:\Python310\python.exe",
            argv=[main_py],
        )
        self.assertTrue(params.lower().endswith("run.py") or "run.py" in params.lower())
        self.assertTrue(os.path.isfile(os.path.join(cwd, "run.py")))

    def test_restart_as_admin_from_dunder_main_without_run_py_uses_bootstrap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_pkg = Path(tmp) / "src" / "winnettools"
            fake_pkg.mkdir(parents=True)
            fake_mod = fake_pkg / "netconfig.py"
            fake_main = fake_pkg / "__main__.py"
            fake_mod.write_text("", encoding="utf-8")
            fake_main.write_text("", encoding="utf-8")
            _exe, params, _cwd = netconfig._build_restart_as_admin_launch(
                frozen=False,
                executable=r"C:\Python310\python.exe",
                argv=[str(fake_main)],
                module_file=str(fake_mod),
            )
            self.assertIn("-c", params)
            self.assertIn("runpy.run_module('winnettools'", params)


class TestProfilesAtomicAndBackup(unittest.TestCase):
    def test_corrupt_profiles_backed_up_before_atomic_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"APPDATA": tmp}):
                path = profiles.get_profiles_path()
                path.parent.mkdir(parents=True, exist_ok=True)
                corrupt_text = "{ esto no es json válido"
                path.write_text(corrupt_text, encoding="utf-8")

                self.assertEqual(profiles.load_profiles(), {})

                prof = profiles.NetworkProfile(
                    name="Oficina",
                    mode="static",
                    ip="192.168.1.50",
                    mask="255.255.255.0",
                    gateway="192.168.1.1",
                )
                profiles.save_profile(prof)

                bak = path.with_name("profiles.json.bak")
                self.assertTrue(bak.is_file())
                self.assertEqual(bak.read_text(encoding="utf-8"), corrupt_text)

                loaded = profiles.load_profiles()
                self.assertIn("Oficina", loaded)
                self.assertEqual(loaded["Oficina"].ip, "192.168.1.50")

                # No deben quedar archivos temporales .tmp
                leftovers = list(path.parent.glob("*.tmp"))
                self.assertEqual(leftovers, [])


if __name__ == "__main__":
    unittest.main()
