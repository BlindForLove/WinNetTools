"""Pruebas del escáner Wi-Fi: estructuras, frecuencias y parseo de búferes sintéticos."""

from __future__ import annotations

import ctypes
import struct
import unittest

import _bootstrap  # noqa: F401
from winnettools import wifi
from winnettools.wifi import (
    WLAN_AVAILABLE_NETWORK,
    WLAN_BSS_ENTRY,
    AvailableNetwork,
    BssEntry,
    NearbyNetwork,
    channel_usage,
    freq_to_channel_band,
    least_congested_24ghz,
    merge_scan_results,
    parse_available_network_buffer,
    parse_bss_list_buffer,
)


def _bss_entry(ssid: bytes, bssid: bytes, rssi: int, quality: int, freq_khz: int) -> bytes:
    e = WLAN_BSS_ENTRY()
    e.dot11Ssid.uSSIDLength = len(ssid)
    for i, b in enumerate(ssid):
        e.dot11Ssid.ucSSID[i] = b
    for i, b in enumerate(bssid):
        e.dot11Bssid[i] = b
    e.dot11BssType = 1
    e.lRssi = rssi
    e.uLinkQuality = quality
    e.ulChCenterFrequency = freq_khz
    e.ullTimestamp = 0xFFFFFFFFFFFFFFFF  # relleno para detectar desalineaciones
    return bytes(e)


def _avail(ssid: bytes, profile: str, auth: int, cipher: int, flags: int, security: bool = True) -> bytes:
    n = WLAN_AVAILABLE_NETWORK()
    n.strProfileName = profile
    n.dot11Ssid.uSSIDLength = len(ssid)
    for i, b in enumerate(ssid):
        n.dot11Ssid.ucSSID[i] = b
    n.bSecurityEnabled = security
    n.dot11DefaultAuthAlgorithm = auth
    n.dot11DefaultCipherAlgorithm = cipher
    n.wlanSignalQuality = 80
    n.dwFlags = flags
    return bytes(n)


class TestStructLayouts(unittest.TestCase):
    def test_sizes_and_offsets_match_wlanapi_h(self) -> None:
        self.assertEqual(ctypes.sizeof(WLAN_BSS_ENTRY), 360)
        self.assertEqual(WLAN_BSS_ENTRY.dot11Bssid.offset, 40)
        self.assertEqual(WLAN_BSS_ENTRY.dot11BssType.offset, 48)
        self.assertEqual(WLAN_BSS_ENTRY.lRssi.offset, 56)
        self.assertEqual(WLAN_BSS_ENTRY.ullTimestamp.offset, 72)
        self.assertEqual(WLAN_BSS_ENTRY.ulChCenterFrequency.offset, 92)
        self.assertEqual(WLAN_BSS_ENTRY.ulIeOffset.offset, 352)
        self.assertEqual(ctypes.sizeof(WLAN_AVAILABLE_NETWORK), 628)
        self.assertEqual(WLAN_AVAILABLE_NETWORK.dot11Ssid.offset, 512)
        self.assertEqual(WLAN_AVAILABLE_NETWORK.wlanSignalQuality.offset, 604)
        self.assertEqual(WLAN_AVAILABLE_NETWORK.dwFlags.offset, 620)


class TestFrequencies(unittest.TestCase):
    def test_table(self) -> None:
        cases = {
            2412000: (1, "2.4 GHz"),
            2437000: (6, "2.4 GHz"),
            2472000: (13, "2.4 GHz"),
            2484000: (14, "2.4 GHz"),
            5180000: (36, "5 GHz"),
            5500000: (100, "5 GHz"),
            5745000: (149, "5 GHz"),
            5825000: (165, "5 GHz"),
            5935000: (2, "6 GHz"),
            5955000: (1, "6 GHz"),
            6115000: (33, "6 GHz"),
            7115000: (233, "6 GHz"),
        }
        for khz, expected in cases.items():
            self.assertEqual(freq_to_channel_band(khz), expected, khz)

    def test_unknown(self) -> None:
        self.assertEqual(freq_to_channel_band(900000), (None, ""))
        self.assertEqual(freq_to_channel_band("x"), (None, ""))  # type: ignore[arg-type]

    def test_rssi_to_quality(self) -> None:
        self.assertEqual(wifi.rssi_to_quality(-40), 100)
        self.assertEqual(wifi.rssi_to_quality(-75), 50)
        self.assertEqual(wifi.rssi_to_quality(-105), 0)


class TestBufferParsing(unittest.TestCase):
    def test_parse_bss_list(self) -> None:
        entries = _bss_entry(b"Casa", bytes.fromhex("3c7c3fa11004"), -45, 90, 5500000)
        entries += _bss_entry(b"", bytes.fromhex("6245b10c33e0"), -70, 60, 2437000)
        entries += _bss_entry(b"\x00\x00\x00", bytes.fromhex("aabbccddeeff"), -80, 40, 2412000)
        header = struct.pack("<II", 8 + len(entries), 3)
        parsed = parse_bss_list_buffer(header + entries)
        self.assertEqual(len(parsed), 3)
        self.assertEqual(parsed[0].ssid, "Casa")
        self.assertEqual(parsed[0].bssid, "3C:7C:3F:A1:10:04")
        self.assertEqual((parsed[0].rssi_dbm, parsed[0].channel, parsed[0].band), (-45, 100, "5 GHz"))
        self.assertEqual(parsed[1].ssid, "")
        self.assertEqual(parsed[2].ssid, "")  # SSID de ceros = oculta
        self.assertEqual(parsed[2].channel, 1)

    def test_parse_bss_truncated_buffer(self) -> None:
        entry = _bss_entry(b"A", b"\x01" * 6, -50, 80, 2412000)
        header = struct.pack("<II", 0, 2)  # dice 2 entradas pero solo hay 1
        self.assertEqual(len(parse_bss_list_buffer(header + entry)), 1)
        self.assertEqual(parse_bss_list_buffer(b"\x00"), [])

    def test_parse_available(self) -> None:
        nets = _avail(b"Casa", "Casa", 7, 4, 0x3)
        nets += _avail(b"Libre", "", 1, 0, 0, security=False)
        nets += _avail("Café ☕".encode("utf-8"), "", 9, 8, 0)
        header = struct.pack("<II", 3, 0)
        parsed = parse_available_network_buffer(header + nets)
        self.assertEqual([p.ssid for p in parsed], ["Casa", "Libre", "Café ☕"])
        self.assertTrue(parsed[0].connected and parsed[0].has_profile)
        self.assertEqual((parsed[0].auth, parsed[0].cipher), ("WPA2-Personal", "AES"))
        self.assertFalse(parsed[1].security_enabled)
        self.assertEqual((parsed[2].auth, parsed[2].cipher), ("WPA3-Personal", "GCMP"))


class TestMergeAndChannels(unittest.TestCase):
    def _bss(self, ssid: str, bssid: str, rssi: int, freq: int) -> BssEntry:
        ch, band = freq_to_channel_band(freq * 1000)
        return BssEntry(ssid, bssid, rssi, 0, freq, ch, band)

    def test_merge_by_bssid_with_security(self) -> None:
        bss = [
            self._bss("Casa", "AA:00:00:00:00:01", -40, 5500),
            self._bss("Casa", "AA:00:00:00:00:02", -70, 2437),
            self._bss("Casa", "AA:00:00:00:00:02", -65, 2437),  # duplicado: se queda la más fuerte
            self._bss("", "BB:00:00:00:00:01", -60, 2412),
            self._bss("Libre", "CC:00:00:00:00:01", -80, 2462),
        ]
        avail = [
            AvailableNetwork("Casa", "Casa", True, "WPA2-Personal", "AES", 90, True, True),
            AvailableNetwork("Casa", "", True, "WPA2-Personal", "AES", 90, False, False),
            AvailableNetwork("Libre", "", False, "Abierta", "Ninguno", 20, False, False),
        ]
        rows = merge_scan_results(bss, avail, connected_bssid="aa:00:00:00:00:01")
        self.assertEqual(len(rows), 4)
        by = {r.bssid: r for r in rows}
        self.assertTrue(by["AA:00:00:00:00:01"].connected)
        self.assertFalse(by["AA:00:00:00:00:02"].connected)
        self.assertTrue(by["AA:00:00:00:00:02"].has_profile)
        self.assertEqual(by["AA:00:00:00:00:02"].rssi_dbm, -65)
        self.assertEqual(by["AA:00:00:00:00:01"].security, "WPA2-Personal · AES")
        self.assertTrue(by["BB:00:00:00:00:01"].hidden)
        self.assertEqual(by["BB:00:00:00:00:01"].security, "Desconocida")
        self.assertEqual(by["CC:00:00:00:00:01"].security, "Abierta")
        self.assertEqual(rows[0].bssid, "AA:00:00:00:00:01")  # ordenado por señal

    def test_merge_without_connected_bssid_uses_flag(self) -> None:
        bss = [self._bss("Casa", "AA:00:00:00:00:01", -40, 5500)]
        avail = [AvailableNetwork("Casa", "Casa", True, "WPA2-Personal", "AES", 90, True, True)]
        self.assertTrue(merge_scan_results(bss, avail)[0].connected)

    def _net(self, ch: int, rssi: int, band: str = "2.4 GHz") -> NearbyNetwork:
        return NearbyNetwork("x", f"00:00:00:00:00:{ch:02X}", rssi, 50, ch, band, 0, "Abierta")

    def test_channel_usage(self) -> None:
        nets = [self._net(6, -50), self._net(6, -70), self._net(36, -60, "5 GHz")]
        self.assertEqual(channel_usage(nets, "2.4 GHz"), {6: (2, -50)})
        self.assertEqual(channel_usage(nets, "5 GHz"), {36: (1, -60)})

    def test_least_congested_considers_overlap(self) -> None:
        # Mucho ruido en 1-3 y en 6; 11 libre → 11
        nets = [self._net(1, -40), self._net(3, -50), self._net(6, -45), self._net(7, -60)]
        self.assertEqual(least_congested_24ghz(nets), 11)
        # Red fuerte en 9 solapa con 11 y 6 → el 1 es el mejor
        self.assertEqual(least_congested_24ghz([self._net(9, -35), self._net(6, -80)]), 1)
        self.assertIsNone(least_congested_24ghz([self._net(36, -50, "5 GHz")]))


if __name__ == "__main__":
    unittest.main()
