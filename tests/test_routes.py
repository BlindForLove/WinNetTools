"""Pruebas de validación de rutas IPv4 y construcción de comandos on-link (M3, M4, C1)."""

from __future__ import annotations

import os
import unittest

import _bootstrap  # noqa: F401
from winnettools import routes


class TestRouteValidation(unittest.TestCase):
    def test_valid_destinations_cidr_and_dotted(self) -> None:
        self.assertEqual(routes.parse_destination_network("10.0.0.0/8"), "10.0.0.0/8")
        self.assertEqual(routes.parse_destination_network("0.0.0.0/0"), "0.0.0.0/0")
        self.assertEqual(routes.parse_destination_network("0.0.0.0/0.0.0.0"), "0.0.0.0/0")
        self.assertEqual(routes.parse_destination_network("192.168.20.0 255.255.255.0"), "192.168.20.0/24")
        self.assertEqual(routes.parse_destination_network("192.168.1.10/32"), "192.168.1.10/32")

    def test_wildcard_mask_rejected(self) -> None:
        for bad in ("10.0.0.0/0.255.255.255", "192.168.1.0 0.0.0.255"):
            with self.subTest(dest=bad):
                with self.assertRaises(ValueError) as ctx:
                    routes.parse_destination_network(bad)
                self.assertIn("comodín", str(ctx.exception).lower())

    def test_non_ascii_prefix_and_metric_rejected(self) -> None:
        with self.assertRaises(ValueError):
            routes.parse_destination_network("10.0.0.0/٢٤")
        with self.assertRaises(ValueError):
            routes.parse_metric("١٠")
        with self.assertRaises(ValueError):
            routes.parse_metric("²")
        ok, msg, _ = routes.validate_route_input("10.0.0.0/8", "192.168.1.1", "١٢", "10")
        self.assertFalse(ok)
        self.assertIn("interfaz", msg.lower())

    def test_reject_default_route_with_zero_nexthop(self) -> None:
        ok, msg, val = routes.validate_route_input("0.0.0.0/0", "0.0.0.0", 12, 10)
        self.assertFalse(ok)
        self.assertIsNone(val)
        self.assertIn("0.0.0.0", msg)

    def test_allow_onlink_for_non_default_route(self) -> None:
        ok, _msg, val = routes.validate_route_input("10.20.0.0/16", "0.0.0.0", 12, 10, persistent=True)
        self.assertTrue(ok)
        self.assertIsNotNone(val)

    def test_reject_class_e_nexthop(self) -> None:
        ok, msg, _ = routes.validate_route_input("10.0.0.0/8", "240.0.0.1", 12, 10)
        self.assertFalse(ok)
        self.assertIn("clase e", msg.lower())


class TestRouteCommandBuilding(unittest.TestCase):
    def test_add_route_cmd_omits_nexthop_for_onlink(self) -> None:
        val = routes.ValidatedRoute(
            destination="10.20.0.0/16",
            next_hop="0.0.0.0",
            interface_index=12,
            metric=10,
            persistent=True,
        )
        cmd = routes.build_add_route_cmd(val)
        self.assertTrue(os.path.isabs(cmd[0]))
        self.assertTrue(cmd[0].lower().endswith("netsh.exe"))
        self.assertEqual(
            cmd[1:],
            ["interface", "ipv4", "add", "route", "prefix=10.20.0.0/16", "interface=12", "metric=10", "store=persistent"],
        )
        self.assertFalse(any(arg.startswith("nexthop=") for arg in cmd))

    def test_add_route_cmd_includes_nexthop_when_gateway_set(self) -> None:
        val = routes.ValidatedRoute(
            destination="10.20.0.0/16",
            next_hop="192.168.1.254",
            interface_index=12,
            metric=15,
            persistent=False,
        )
        cmd = routes.build_add_route_cmd(val)
        self.assertEqual(
            cmd[1:],
            [
                "interface",
                "ipv4",
                "add",
                "route",
                "prefix=10.20.0.0/16",
                "interface=12",
                "nexthop=192.168.1.254",
                "metric=15",
                "store=active",
            ],
        )

    def test_delete_route_cmd_omits_nexthop_for_onlink(self) -> None:
        cmd = routes.build_delete_route_cmd("192.168.1.0/24", 12, "0.0.0.0")
        self.assertTrue(os.path.isabs(cmd[0]))
        self.assertEqual(
            cmd[1:],
            ["interface", "ipv4", "delete", "route", "prefix=192.168.1.0/24", "interface=12"],
        )

    def test_delete_route_cmd_includes_nexthop_when_non_zero(self) -> None:
        cmd = routes.build_delete_route_cmd("10.20.0.0/16", 12, "192.168.1.254")
        self.assertEqual(
            cmd[1:],
            [
                "interface",
                "ipv4",
                "delete",
                "route",
                "prefix=10.20.0.0/16",
                "interface=12",
                "nexthop=192.168.1.254",
            ],
        )

    def test_delete_warnings_cover_default_loopback_and_local(self) -> None:
        def _mk(dest: str, nh: str, proto: str) -> routes.Route:
            return routes.Route(dest, nh, "Ethernet", 12, 0, 25, 25, proto, False)

        w_def, _ = routes.classify_route_delete_warning(_mk("0.0.0.0/0", "192.168.1.1", "NetMgmt"))
        self.assertIsNotNone(w_def)

        w_lo, _ = routes.classify_route_delete_warning(_mk("127.0.0.0/8", "0.0.0.0", "Local"))
        self.assertIsNotNone(w_lo)
        self.assertIn("loopback", (w_lo or "").lower())

        w_loc, _ = routes.classify_route_delete_warning(_mk("192.168.1.0/24", "0.0.0.0", "Local"))
        self.assertIsNotNone(w_loc)
        self.assertIn("local", (w_loc or "").lower())

        w_norm, _ = routes.classify_route_delete_warning(_mk("10.20.0.0/16", "192.168.1.254", "NetMgmt"))
        self.assertIsNone(w_norm)


if __name__ == "__main__":
    unittest.main()
