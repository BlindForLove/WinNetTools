"""Pruebas de diagnóstico: parseo de ping ES/EN incl. TTL expirado y PingStats O(1)/deque (H7)."""

from __future__ import annotations

import io
import unittest
from collections import deque
from unittest import mock

import _bootstrap  # noqa: F401
from winnettools.diag import PingStats, parse_ping_line, ping_stream


class TestPingLineParsing(unittest.TestCase):
    def test_spanish_and_english_replies(self) -> None:
        self.assertEqual(
            parse_ping_line("Respuesta desde 8.8.8.8: bytes=32 tiempo=14ms TTL=118"),
            ("reply", 14.0),
        )
        self.assertEqual(
            parse_ping_line("Respuesta desde 192.168.1.1: bytes=32 tiempo<1m TTL=64"),
            ("reply", 0.5),
        )
        self.assertEqual(
            parse_ping_line("Reply from 1.1.1.1: bytes=32 time=11ms TTL=56"),
            ("reply", 11.0),
        )
        self.assertEqual(
            parse_ping_line("Reply from 192.168.1.1: bytes=32 time<1ms TTL=64"),
            ("reply", 0.5),
        )

    def test_timeouts_unreachable_and_ttl_expired(self) -> None:
        loss_lines = [
            "Tiempo de espera agotado para esta solicitud.",
            "Request timed out.",
            "Respuesta desde 192.168.1.50: Host de destino inaccesible.",
            "Reply from 192.168.1.50: Destination host unreachable.",
            "Respuesta desde 10.0.0.1: TTL expirado en tránsito.",
            "Reply from 10.0.0.1: TTL expired in transit.",
            "From 10.0.0.1 icmp_seq=1 Time to live exceeded",
            "Error general.",
            "General failure.",
        ]
        for line in loss_lines:
            with self.subTest(line=line):
                self.assertEqual(parse_ping_line(line), ("loss", None))

    def test_headers_and_summary_ignored(self) -> None:
        self.assertEqual(parse_ping_line(""), (None, None))
        self.assertEqual(parse_ping_line("Haciendo ping a 8.8.8.8 con 32 bytes de datos:"), (None, None))
        self.assertEqual(parse_ping_line("Pinging 8.8.8.8 with 32 bytes of data:"), (None, None))


class TestPingStatsO1Deque(unittest.TestCase):
    def test_deque_bounded_to_50_and_running_stats_accurate(self) -> None:
        stats = PingStats()
        self.assertIsInstance(stats.rtts, deque)
        self.assertEqual(stats.rtts.maxlen, 50)

        # Enviar 120 respuestas (1..120) y 10 pérdidas
        for i in range(1, 121):
            stats.record_reply(float(i))
        for _ in range(10):
            stats.record_loss()

        self.assertEqual(stats.sent, 130)
        self.assertEqual(stats.received, 120)
        self.assertEqual(stats.lost, 10)
        self.assertAlmostEqual(stats.loss_pct, 10 / 130 * 100.0, places=5)
        # Mínimo global (1.0) sigue preservado aunque salió de la ventana de 50 muestras
        self.assertEqual(stats.min_ms, 1.0)
        self.assertEqual(stats.max_ms, 120.0)
        self.assertAlmostEqual(stats.avg_ms or 0.0, 60.5, places=5)
        self.assertEqual(len(stats.rtts), 50)
        # Últimas 10 muestras son pérdidas (None)
        self.assertEqual(list(stats.rtts)[-10:], [None] * 10)

        snap = stats.snapshot()
        self.assertIsInstance(snap.rtts, deque)
        self.assertEqual(snap.rtts.maxlen, 50)
        self.assertEqual(len(snap.rtts), 50)
        self.assertEqual(snap.min_ms, 1.0)
        self.assertEqual(snap.max_ms, 120.0)

    def test_ping_stream_reports_nonzero_exit_without_sent_as_error(self) -> None:
        fake_stdout = io.BytesIO(
            "La solicitud de ping no pudo encontrar el host invalid.local.\r\n".encode("cp850")
        )
        fake_proc = mock.MagicMock()
        fake_proc.stdout = fake_stdout
        fake_proc.poll.return_value = 1
        fake_proc.wait.return_value = 1

        with (
            mock.patch("winnettools.diag.subprocess.Popen", return_value=fake_proc),
            mock.patch("winnettools.wifi._get_oem_encoding", return_value="cp850"),
        ):
            stats = ping_stream("invalid.local", "192.168.1.50", count=4)

        self.assertEqual(stats.sent, 0)
        self.assertIsNotNone(stats.error)
        self.assertIn("invalid.local", stats.error or "")


if __name__ == "__main__":
    unittest.main()
