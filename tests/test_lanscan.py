"""Pruebas del escaneo de red local: límites de subred, hosts, marcas, OUI y ARP."""

from __future__ import annotations

import gzip
import ipaddress
import json
import os
import tempfile
import unittest

import _bootstrap  # noqa: F401
from winnettools import lanscan as ls


class TestPlan(unittest.TestCase):
    def test_normal_24(self) -> None:
        plan = ls.plan_scan("192.168.1.73", 24)
        self.assertEqual(str(plan.network), "192.168.1.0/24")
        self.assertFalse(plan.too_large)

    def test_22_is_allowed(self) -> None:
        plan = ls.plan_scan("10.0.5.20", 22)
        self.assertEqual(str(plan.network), "10.0.4.0/22")
        self.assertEqual(len(ls.enumerate_hosts(plan.network)), 1022)

    def test_too_large_suggests_24(self) -> None:
        plan = ls.plan_scan("10.20.30.40", 16)
        self.assertTrue(plan.too_large)
        self.assertIsNone(plan.network)
        self.assertEqual(str(plan.suggested), "10.20.30.0/24")
        forced = ls.plan_scan("10.20.30.40", 16, force_24=True)
        self.assertEqual(str(forced.network), "10.20.30.0/24")

    def test_invalid_inputs(self) -> None:
        self.assertTrue(ls.plan_scan("", 24).error)
        self.assertTrue(ls.plan_scan("169.254.1.1", 16).error)
        self.assertTrue(ls.plan_scan("127.0.0.1", 8).error)
        self.assertTrue(ls.plan_scan("192.168.1.2", None).error)
        self.assertTrue(ls.plan_scan("192.168.1.2", 31).error)

    def test_hosts_exclude_network_broadcast_and_self(self) -> None:
        net = ipaddress.IPv4Network("192.168.1.0/24")
        hosts = ls.enumerate_hosts(net, exclude=["192.168.1.73"])
        self.assertEqual(len(hosts), 253)
        self.assertNotIn("192.168.1.0", hosts)
        self.assertNotIn("192.168.1.255", hosts)
        self.assertNotIn("192.168.1.73", hosts)
        self.assertEqual(hosts[0], "192.168.1.1")
        self.assertEqual(ls.enumerate_hosts(ipaddress.IPv4Network("10.0.0.0/30")), ["10.0.0.1", "10.0.0.2"])


class TestMacAndVendor(unittest.TestCase):
    def setUp(self) -> None:
        self.table = {"3C7C3F": "ASUS", "001132": "Synology"}

    def test_normalize(self) -> None:
        self.assertEqual(ls.normalize_mac("3c-7c-3f-12-ab-01"), "3C:7C:3F:12:AB:01")
        self.assertEqual(ls.normalize_mac("3c7c.3f12.ab01"), "3C:7C:3F:12:AB:01")
        self.assertEqual(ls.normalize_mac("zz-00"), "")

    def test_lookup(self) -> None:
        self.assertEqual(ls.lookup_vendor("00-11-32-8A-4C-19", self.table), ("Synology", False))
        self.assertEqual(ls.lookup_vendor("00:11:33:00:00:00", self.table), ("", False))
        # Bit 0x02 del primer octeto = MAC administrada localmente (aleatoria)
        self.assertEqual(ls.lookup_vendor("7A:2F:9E:41:C3:5D", self.table), (ls.RANDOM_MAC_VENDOR, True))
        self.assertTrue(ls.is_locally_administered("02:00:00:00:00:01"))
        self.assertFalse(ls.is_locally_administered("00:11:32:00:00:01"))
        self.assertTrue(ls.is_multicast_mac("01:00:5E:00:00:FB"))

    def test_bundled_oui_table(self) -> None:
        table = ls.load_oui_table()
        self.assertGreater(len(table), 30000)
        self.assertEqual(table.get("000C29"), "VMware")

    def test_load_custom_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "oui.tsv.gz")
            with gzip.open(path, "wt", encoding="utf-8") as fh:
                fh.write("AABBCC\tAcme\nbad line\n")
            self.assertEqual(ls.load_oui_table(path), {"AABBCC": "Acme"})

    def test_build_device_flags(self) -> None:
        dev = ls.build_device(
            "192.168.1.1", "3c-7c-3f-a1-10-00", own_ip="192.168.1.73", own_mac="", gateway="192.168.1.1",
            latency_ms=1.0, table=self.table,
        )
        self.assertTrue(dev.is_gateway)
        self.assertFalse(dev.is_self)
        self.assertEqual(dev.vendor, "ASUS")
        me = ls.build_device(
            "192.168.1.73", "", own_ip="192.168.1.73", own_mac="00-11-32-00-00-01", gateway="192.168.1.1",
            latency_ms=None, table=self.table,
        )
        self.assertTrue(me.is_self)
        self.assertEqual(me.mac, "00:11:32:00:00:01")
        self.assertFalse(me.via_arp_only)
        arp_only = ls.build_device(
            "192.168.1.66", "7A:00:00:00:00:01", own_ip="192.168.1.73", own_mac="", gateway="",
            latency_ms=None, table=self.table,
        )
        self.assertTrue(arp_only.via_arp_only and arp_only.is_random_mac)


class TestNeighborParsing(unittest.TestCase):
    NET = ipaddress.IPv4Network("192.168.1.0/24")

    def test_filters(self) -> None:
        rows = [
            {"IPAddress": "192.168.1.1", "LinkLayerAddress": "3C-7C-3F-A1-10-00", "State": "Reachable"},
            {"IPAddress": "192.168.1.20", "LinkLayerAddress": "00-11-32-8A-4C-19", "State": "Stale"},
            {"IPAddress": "192.168.1.30", "LinkLayerAddress": "00-00-00-00-00-00", "State": "Unreachable"},
            {"IPAddress": "192.168.1.31", "LinkLayerAddress": "", "State": "Incomplete"},
            {"IPAddress": "192.168.1.255", "LinkLayerAddress": "FF-FF-FF-FF-FF-FF", "State": "Permanent"},
            {"IPAddress": "224.0.0.22", "LinkLayerAddress": "01-00-5E-00-00-16", "State": "Permanent"},
            {"IPAddress": "239.255.255.250", "LinkLayerAddress": "01-00-5E-7F-FF-FA", "State": "Permanent"},
            {"IPAddress": "10.0.0.5", "LinkLayerAddress": "00-11-32-00-00-05", "State": "Reachable"},
            {"IPAddress": "192.168.1.40", "LinkLayerAddress": "01-00-5E-00-00-01", "State": "Permanent"},
        ]
        out = ls.parse_neighbor_json(json.dumps(rows), self.NET)
        self.assertEqual(out, {"192.168.1.1": "3C:7C:3F:A1:10:00", "192.168.1.20": "00:11:32:8A:4C:19"})

    def test_single_object_and_garbage(self) -> None:
        one = {"IPAddress": "192.168.1.9", "LinkLayerAddress": "00-11-32-00-00-09", "State": "Reachable"}
        self.assertEqual(ls.parse_neighbor_json("aviso previo\r\n" + json.dumps(one), self.NET), {"192.168.1.9": "00:11:32:00:00:09"})
        self.assertEqual(ls.parse_neighbor_json("", self.NET), {})
        self.assertEqual(ls.parse_neighbor_json("{roto", self.NET), {})


class TestScanEntryPoint(unittest.TestCase):
    def test_too_large_is_refused_without_network_activity(self) -> None:
        res = ls.scan_lan("10.20.30.40", 16, 12)
        self.assertIsNotNone(res.error)
        self.assertIn("10.20.30.0/24", res.error or "")
        self.assertEqual(res.devices, [])


if __name__ == "__main__":
    unittest.main()
