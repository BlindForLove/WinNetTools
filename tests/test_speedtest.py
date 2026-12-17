"""Pruebas de cálculos y del historial de la prueba de velocidad (sin red)."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from unittest import mock

import _bootstrap  # noqa: F401
from winnettools import speedtest as st


class TestSpeedtestMath(unittest.TestCase):
    def test_latency_median_and_jitter(self) -> None:
        ping, jitter = st.compute_latency_stats([10.0, 12.0, 11.0, 30.0, 10.0])
        self.assertEqual(ping, 11.0)
        # |12-10| + |11-12| + |30-11| + |10-30| = 2 + 1 + 19 + 20 = 42 / 4
        self.assertAlmostEqual(jitter, 10.5)

    def test_latency_edge_cases(self) -> None:
        self.assertEqual(st.compute_latency_stats([]), (None, None))
        self.assertEqual(st.compute_latency_stats([7.5]), (7.5, 0.0))

    def test_server_timing_sum(self) -> None:
        hdr = 'cfSpeedEdge;dur=3, cfSpeedWorker;dur=22.5, cfL4;desc="?proto=TCP&rtt=16097"'
        self.assertAlmostEqual(st.parse_server_timing_ms(hdr), 25.5)
        self.assertEqual(st.parse_server_timing_ms(None), 0.0)
        self.assertEqual(st.parse_server_timing_ms("cfL4;desc=x"), 0.0)

    def test_throughput_ignores_ramp_up(self) -> None:
        # Primer segundo lento (1 MB), después 12.5 MB/s constantes = 100 Mbps
        samples = [(0.0, 0), (0.5, 500_000), (1.0, 1_000_000)]
        for k in range(1, 11):
            samples.append((1.0 + k * 0.5, 1_000_000 + k * 6_250_000))
        mbps = st.compute_throughput_mbps(samples, ramp_up_s=1.0)
        self.assertAlmostEqual(mbps, 100.0, places=3)

    def test_throughput_short_phase_uses_all(self) -> None:
        mbps = st.compute_throughput_mbps([(0.0, 0), (0.4, 1_000_000)], ramp_up_s=1.0)
        self.assertAlmostEqual(mbps, 20.0)
        self.assertIsNone(st.compute_throughput_mbps([(0.0, 0)]))

    def test_window_mbps(self) -> None:
        samples = [(0.0, 0), (0.5, 1_000_000), (1.0, 2_000_000), (1.5, 4_500_000)]
        # Ventana de 1 s: de t=0.5 a 1.5 → 3.5 MB → 28 Mbps
        self.assertAlmostEqual(st.window_mbps(samples, 1.0), 28.0)

    def test_block_size_progression(self) -> None:
        sizes = (1, 2, 3)
        self.assertEqual(st.next_block_size(sizes, -1, 0.0), 0)
        self.assertEqual(st.next_block_size(sizes, 0, 0.2), 1)
        self.assertEqual(st.next_block_size(sizes, 1, 1.5), 1)
        self.assertEqual(st.next_block_size(sizes, 2, 0.1), 2)

    def test_trace_and_colo(self) -> None:
        info = st.parse_trace("fl=123\nh=speed.cloudflare.com\ncolo=MAD\nloc=ES\n")
        self.assertEqual(info["colo"], "MAD")
        self.assertEqual(st.describe_colo("mad"), "Cloudflare · Madrid (MAD)")
        self.assertEqual(st.describe_colo("XYZ"), "Cloudflare · XYZ")
        self.assertEqual(st.describe_colo(""), "Cloudflare")

    def test_invalid_source_ip(self) -> None:
        res = st.run_speedtest("999.1.1.1")
        self.assertIsNotNone(res.error)
        self.assertEqual(res.bytes_used, 0)


class TestSpeedtestHistory(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"APPDATA": self.tmp.name})
        self.env.start()

    def tearDown(self) -> None:
        self.env.stop()
        self.tmp.cleanup()

    def _result(self, down: float = 100.0) -> st.SpeedtestResult:
        return st.SpeedtestResult(
            timestamp="2026-12-17T10:00:00",
            interface_alias="Ethernet",
            interface_type="Ethernet",
            server="Cloudflare · Madrid (MAD)",
            down_mbps=down,
            up_mbps=50.123,
            ping_ms=9.87,
            jitter_ms=1.234,
        )

    def test_append_load_and_cap(self) -> None:
        self.assertEqual(st.load_history(), [])
        for i in range(st.HISTORY_LIMIT + 5):
            st.append_history(self._result(float(i)))
        hist = st.load_history()
        self.assertEqual(len(hist), st.HISTORY_LIMIT)
        self.assertEqual(hist[-1]["down_mbps"], float(st.HISTORY_LIMIT + 4))
        self.assertEqual(hist[0]["up_mbps"], 50.12)
        self.assertEqual(hist[0]["ping_ms"], 9.9)
        # Archivo válido y sin temporales sueltos
        folder = os.path.join(self.tmp.name, "WinNetTools")
        self.assertEqual(sorted(os.listdir(folder)), ["speedtest_history.json"])
        with open(os.path.join(folder, "speedtest_history.json"), encoding="utf-8") as fh:
            self.assertIn("results", json.load(fh))

    def test_failed_or_cancelled_not_saved(self) -> None:
        bad = self._result()
        bad.error = "fallo"
        st.append_history(bad)
        cancelled = self._result()
        cancelled.cancelled = True
        st.append_history(cancelled)
        self.assertEqual(st.load_history(), [])

    def test_corrupt_file_and_clear(self) -> None:
        path = st.get_history_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{no es json", encoding="utf-8")
        self.assertEqual(st.load_history(), [])
        st.append_history(self._result())
        self.assertEqual(len(st.load_history()), 1)
        st.clear_history()
        self.assertEqual(st.load_history(), [])
        self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
