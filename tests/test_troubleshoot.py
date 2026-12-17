"""Pruebas del asistente: paquetes DNS, veredicto (tabla de escenarios) y argv de netsh."""

from __future__ import annotations

import os
import socket
import struct
import tempfile
import threading
import unittest
from typing import Optional
from unittest import mock

import _bootstrap  # noqa: F401
from winnettools import troubleshoot as ts
from winnettools.syspaths import netsh_exe, powershell_exe
from winnettools.troubleshoot import (
    CheckResult,
    DiagnosisContext,
    DnsBackup,
    DnsParseError,
    DnsQueryResult,
    Probes,
    WebProbeResult,
)


def _response(qid: int, name: str, ips: list[str], *, rcode: int = 0, flags_extra: int = 0, qr: bool = True) -> bytes:
    query = ts.build_dns_query(name, qid)
    question = query[12:]
    flags = (0x8000 if qr else 0) | 0x0100 | 0x0080 | rcode | flags_extra
    header = struct.pack("!HHHHHH", qid, flags, 1, len(ips), 0, 0)
    answers = b""
    for ip in ips:
        answers += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + socket.inet_aton(ip)
    return header + question + answers


class TestDnsPackets(unittest.TestCase):
    def test_build_query(self) -> None:
        pkt = ts.build_dns_query("www.google.com", 0x1234)
        self.assertEqual(pkt[:2], b"\x12\x34")
        self.assertEqual(struct.unpack("!H", pkt[2:4])[0], 0x0100)  # RD
        self.assertIn(b"\x03www\x06google\x03com\x00", pkt)
        self.assertEqual(pkt[-4:], b"\x00\x01\x00\x01")  # A / IN
        with self.assertRaises(ValueError):
            ts.build_dns_query("", 1)
        with self.assertRaises(ValueError):
            ts.build_dns_query("a" * 64 + ".com", 1)
        with self.assertRaises(ValueError):
            ts.build_dns_query("ok.com", 70000)

    def test_parse_ok_with_compression_and_cname(self) -> None:
        qid = 0xBEEF
        base = _response(qid, "www.microsoft.com", ["13.107.246.51", "13.107.213.51"])
        rcode, ips = ts.parse_dns_response(base, qid)
        self.assertEqual(rcode, 0)
        self.assertEqual(ips, ["13.107.246.51", "13.107.213.51"])
        # CNAME antes del A: se ignora y se sigue leyendo
        header = struct.pack("!HHHHHH", qid, 0x8180, 1, 2, 0, 0)
        q = ts.build_dns_query("www.x.com", qid)[12:]
        cname = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, 4) + b"\x01a\xc0\x10"
        arec = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("1.2.3.4")
        self.assertEqual(ts.parse_dns_response(header + q + cname + arec, qid), (0, ["1.2.3.4"]))

    def test_parse_nxdomain(self) -> None:
        rcode, ips = ts.parse_dns_response(_response(7, "noexiste.invalid", [], rcode=3), 7)
        self.assertEqual((rcode, ips), (3, []))

    def test_parse_wrong_id(self) -> None:
        with self.assertRaisesRegex(DnsParseError, "identificador"):
            ts.parse_dns_response(_response(1, "a.com", ["1.1.1.1"]), 2)

    def test_parse_not_a_response(self) -> None:
        with self.assertRaisesRegex(DnsParseError, "no es una respuesta"):
            ts.parse_dns_response(_response(1, "a.com", [], qr=False), 1)

    def test_parse_truncated(self) -> None:
        full = _response(9, "a.com", ["1.1.1.1"])
        for cut in (5, 20, len(full) - 2):
            with self.assertRaisesRegex(DnsParseError, "truncada"):
                ts.parse_dns_response(full[:cut], 9)
        with self.assertRaisesRegex(DnsParseError, "TC"):
            ts.parse_dns_response(_response(9, "a.com", [], flags_extra=0x0200), 9)

    def test_dns_query_local_server(self) -> None:
        """Servidor DNS falso en 127.0.0.1 (solo bucle local): valida ID y respuesta."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]

        def _serve() -> None:
            data, addr = srv.recvfrom(512)
            qid = struct.unpack("!H", data[:2])[0]
            srv.sendto(_response(qid ^ 0xFFFF, "x", ["9.9.9.9"]), addr)  # ID erróneo: se ignora
            srv.sendto(_response(qid, "www.google.com", ["142.250.1.1"]), addr)

        th = threading.Thread(target=_serve, daemon=True)
        th.start()
        real_sendto = socket.socket.sendto

        def _sendto(sock: socket.socket, data: bytes, addr: tuple) -> int:
            # Solo se redirige la consulta (puerto 53) al servidor de prueba local
            target = ("127.0.0.1", port) if addr[1] == 53 else addr
            return real_sendto(sock, data, target)

        with mock.patch.object(socket.socket, "sendto", _sendto):
            res = ts.dns_query("127.0.0.1", "www.google.com", None, timeout=2.0)
        srv.close()
        self.assertTrue(res.ok, res.error)
        self.assertEqual(res.addresses, ["142.250.1.1"])
        self.assertIsNotNone(res.latency_ms)

    def test_connect_test_interpretation(self) -> None:
        self.assertTrue(ts.interpret_connect_test(200, "Microsoft Connect Test").ok)
        portal = ts.interpret_connect_test(302, "", "http://login.hotel/")
        self.assertTrue(portal.captive)
        self.assertEqual(portal.location, "http://login.hotel/")
        self.assertTrue(ts.interpret_connect_test(200, "<html>Login</html>").captive)
        self.assertFalse(ts.interpret_connect_test(503, "").ok)
        self.assertFalse(ts.interpret_connect_test(None, "").ok)

    def test_apipa(self) -> None:
        self.assertTrue(ts.is_apipa("169.254.10.3"))
        self.assertFalse(ts.is_apipa("192.168.1.2"))
        self.assertFalse(ts.is_apipa("nope"))


def _ctx(**kw) -> DiagnosisContext:
    base = dict(
        alias="Ethernet",
        interface_index=12,
        iface_type="Ethernet",
        dhcp=True,
        ipv4="192.168.1.50",
        gateway="192.168.1.1",
        dns=["192.168.1.1"],
        status="Up",
    )
    base.update(kw)
    return DiagnosisContext(**base)


def _results(**statuses) -> dict[str, CheckResult]:
    out = {k: CheckResult(k, ts.OK) for k in ts.CHECK_ORDER}
    out[ts.CHECK_DNS_PUBLIC].status = ts.SKIPPED
    for key, val in statuses.items():
        if isinstance(val, tuple):
            out[key].status, out[key].data = val[0], val[1]
        else:
            out[key].status = val
    return out


_BEST = {"provider": "Cloudflare", "primary": "1.1.1.1", "secondary": "1.0.0.1", "latency_ms": 11.0}


class TestVerdict(unittest.TestCase):
    SCENARIOS = [
        # (nombre, resultados, contexto, severidad, fragmento de título, arreglos)
        ("todo bien", _results(), _ctx(), ts.OK, "funciona", []),
        ("un dns falla", _results(dns_configured=ts.WARN), _ctx(), ts.WARN, "DNS falla", []),
        (
            "cable",
            _results(adapter=(ts.FAIL, {"down": True})),
            _ctx(status="Down"),
            ts.FAIL,
            "cable",
            [ts.FIX_RESTART_ADAPTER],
        ),
        (
            "wifi sin red",
            _results(adapter=(ts.FAIL, {"down": True})),
            _ctx(iface_type="Wi-Fi", status="Down"),
            ts.FAIL,
            "Wi-Fi",
            [ts.FIX_RESTART_ADAPTER],
        ),
        (
            "apipa",
            _results(adapter=(ts.FAIL, {"apipa": True})),
            _ctx(ipv4="169.254.3.4"),
            ts.FAIL,
            "DHCP",
            [ts.FIX_RENEW_DHCP, ts.FIX_RESTART_ADAPTER],
        ),
        (
            "estática sin ip",
            _results(adapter=(ts.FAIL, {"no_ip": True})),
            _ctx(dhcp=False, ipv4=""),
            ts.FAIL,
            "no tiene IP",
            [ts.FIX_SET_DHCP],
        ),
        (
            "router no responde con ip fija",
            _results(gateway=ts.FAIL),
            _ctx(dhcp=False),
            ts.FAIL,
            "router",
            [ts.FIX_SET_DHCP, ts.FIX_RESTART_ADAPTER],
        ),
        ("router no responde wifi", _results(gateway=ts.FAIL), _ctx(iface_type="Wi-Fi"), ts.FAIL, "router", [ts.FIX_RESTART_ADAPTER]),
        ("router no responde cable", _results(gateway=ts.FAIL), _ctx(), ts.FAIL, "router", [ts.FIX_RESTART_ADAPTER]),
        ("sin gateway dhcp", _results(gateway=(ts.FAIL, {"missing": True})), _ctx(gateway=""), ts.FAIL, "puerta", [ts.FIX_RENEW_DHCP]),
        ("sin internet", _results(internet_ip=ts.FAIL), _ctx(), ts.FAIL, "salida a Internet", []),
        (
            "dns caído, públicos ok",
            _results(dns_configured=ts.FAIL, dns_public=(ts.OK, {"best": _BEST})),
            _ctx(),
            ts.FAIL,
            "DNS no responden",
            [ts.FIX_CHANGE_DNS],
        ),
        ("dns bloqueado", _results(dns_configured=ts.FAIL, dns_public=ts.FAIL), _ctx(), ts.FAIL, "bloqueadas", [ts.FIX_RESET_STACK]),
        ("resolución windows", _results(system_resolve=ts.FAIL), _ctx(), ts.FAIL, "no resuelve", [ts.FIX_FLUSH_DNS, ts.FIX_RESET_STACK]),
        ("portal", _results(web=(ts.WARN, {"captive": True})), _ctx(), ts.WARN, "iniciar sesión", [ts.FIX_OPEN_PORTAL]),
        ("web falla", _results(web=ts.FAIL), _ctx(), ts.FAIL, "web", [ts.FIX_RESET_STACK]),
    ]

    def test_scenarios(self) -> None:
        for name, results, ctx, sev, title_part, fixes in self.SCENARIOS:
            with self.subTest(name):
                v = ts.compute_verdict(results, ctx)
                self.assertEqual(v.severity, sev)
                self.assertIn(title_part.lower(), v.title.lower())
                self.assertEqual([f.kind for f in v.fixes], fixes)

    def test_change_dns_fix_params_target_interface(self) -> None:
        v = ts.compute_verdict(_results(dns_configured=ts.FAIL, dns_public=(ts.OK, {"best": _BEST})), _ctx())
        fix = v.fixes[0]
        self.assertEqual(fix.params["interface_index"], 12)
        self.assertEqual(fix.params["servers"], ["1.1.1.1", "1.0.0.1"])
        self.assertEqual(fix.label, "Cambiar DNS a Cloudflare")
        self.assertTrue(fix.needs_admin)

    def test_reset_stack_is_last_resort_and_destructive(self) -> None:
        for _name, results, ctx, _sev, _t, fixes in self.SCENARIOS:
            if ts.FIX_RESET_STACK in fixes:
                self.assertEqual(fixes[-1], ts.FIX_RESET_STACK)
        v = ts.compute_verdict(_results(web=ts.FAIL), _ctx())
        self.assertTrue(v.fixes[-1].destructive)
        self.assertFalse(ts.FixSuggestion(ts.FIX_OPEN_PORTAL, "x").needs_admin)


class TestRunDiagnosis(unittest.TestCase):
    def _probes(self, *, gw: bool = True, internet: bool = True, dns_ok: set[str] = frozenset({"1.1.1.1"}), resolve: bool = True) -> Probes:
        calls: list[str] = []

        def ping(target: str, src: str) -> tuple[bool, Optional[float], str]:
            calls.append(f"ping {target}")
            if target.startswith("192.168."):
                return gw, 1.0 if gw else None, ""
            return internet, 10.0 if internet else None, ""

        def dns(server: str, name: str, src: Optional[str]) -> DnsQueryResult:
            calls.append(f"dns {server}")
            if server in dns_ok:
                return DnsQueryResult(server, name, True, ["1.2.3.4"], 12.0, 0)
            return DnsQueryResult(server, name, False, error="Sin respuesta en 2 s.")

        probes = Probes(
            ping=ping,
            dns_query=dns,
            system_resolve=lambda name: (resolve, ["1.2.3.4"] if resolve else [], 5.0, "" if resolve else "falló"),
            web_probe=lambda src: WebProbeResult(True, status=200, latency_ms=30.0),
        )
        probes.calls = calls  # type: ignore[attr-defined]
        return probes

    def test_dns_failure_flow(self) -> None:
        updates: list[tuple[str, str]] = []
        probes = self._probes(resolve=False)
        res = ts.run_diagnosis(_ctx(), probes, lambda r: updates.append((r.key, r.status)))
        self.assertEqual(res[ts.CHECK_DNS_CONFIGURED].status, ts.FAIL)
        self.assertEqual(res[ts.CHECK_DNS_PUBLIC].status, ts.OK)
        self.assertEqual(res[ts.CHECK_DNS_PUBLIC].data["best"]["provider"], "Cloudflare")
        self.assertEqual(res[ts.CHECK_WEB].status, ts.SKIPPED)
        self.assertIn((ts.CHECK_GATEWAY, ts.RUNNING), updates)
        # Solo un ping a Internet si el primero responde
        self.assertEqual([c for c in probes.calls if c.startswith("ping 8.8.8.8")], [])  # type: ignore[attr-defined]
        verdict = ts.compute_verdict(res, _ctx())
        self.assertEqual([f.kind for f in verdict.fixes], [ts.FIX_CHANGE_DNS])

    def test_apipa_skips_rest(self) -> None:
        res = ts.run_diagnosis(_ctx(ipv4="169.254.9.9"), self._probes())
        self.assertEqual(res[ts.CHECK_ADAPTER].status, ts.FAIL)
        for key in ts.CHECK_ORDER[1:]:
            self.assertEqual(res[key].status, ts.SKIPPED)

    def test_no_internet_skips_dns(self) -> None:
        res = ts.run_diagnosis(_ctx(), self._probes(internet=False))
        self.assertEqual(res[ts.CHECK_INTERNET_IP].status, ts.FAIL)
        self.assertEqual(res[ts.CHECK_DNS_CONFIGURED].status, ts.SKIPPED)

    def test_cancel(self) -> None:
        ev = threading.Event()
        ev.set()
        res = ts.run_diagnosis(_ctx(), self._probes(), stop_event=ev)
        self.assertEqual(res[ts.CHECK_ADAPTER].status, ts.OK)
        self.assertTrue(all(res[k].status == ts.SKIPPED for k in ts.CHECK_ORDER[1:]))


class TestDnsBackupAndCommands(unittest.TestCase):
    def test_set_dns_argv(self) -> None:
        cmds = ts.build_set_dns_cmds(15, ["1.1.1.1", "1.0.0.1"])
        self.assertEqual(
            cmds,
            [
                [netsh_exe(), "interface", "ipv4", "set", "dnsservers", "name=15", "static", "1.1.1.1", "primary", "validate=no"],
                [netsh_exe(), "interface", "ipv4", "add", "dnsservers", "name=15", "1.0.0.1", "index=2", "validate=no"],
            ],
        )
        with self.assertRaises(ValueError):
            ts.build_set_dns_cmds(0, ["1.1.1.1"])
        with self.assertRaises(ValueError):
            ts.build_set_dns_cmds(15, ["no-ip; rm -rf"])

    def test_restore_argv(self) -> None:
        dhcp = DnsBackup(interface_index=15, alias="Ethernet", mode="dhcp")
        self.assertEqual(
            ts.build_restore_dns_cmds(dhcp),
            [[netsh_exe(), "interface", "ipv4", "set", "dnsservers", "name=15", "source=dhcp"]],
        )
        static = DnsBackup(interface_index=15, alias="Ethernet", mode="static", servers=["10.0.0.53", "10.0.0.54", "10.0.0.55"])
        cmds = ts.build_restore_dns_cmds(static)
        self.assertEqual(cmds[0][-4:], ["static", "10.0.0.53", "primary", "validate=no"])
        self.assertEqual(cmds[2][-3:], ["10.0.0.55", "index=3", "validate=no"])

    def test_other_fix_argv(self) -> None:
        self.assertEqual(ts.build_reset_stack_cmds(), [[netsh_exe(), "winsock", "reset"], [netsh_exe(), "int", "ip", "reset"]])
        flush = ts.build_flush_dns_cmd()
        self.assertEqual(flush[0], powershell_exe())
        self.assertIn("Clear-DnsClientCache", flush[-1])
        restart = ts.build_restart_adapter_cmd(15)
        self.assertIn("Get-NetAdapter -InterfaceIndex 15", restart[-1])
        self.assertIn("Disable-NetAdapter", restart[-1])
        with self.assertRaises(ValueError):
            ts.build_restart_adapter_cmd(True)  # type: ignore[arg-type]

    def test_name_server_parsing(self) -> None:
        self.assertEqual(ts.parse_name_server_value(""), [])
        self.assertEqual(ts.parse_name_server_value("8.8.8.8,8.8.4.4"), ["8.8.8.8", "8.8.4.4"])
        self.assertEqual(ts.parse_name_server_value("1.1.1.1 basura 9.9.9.9"), ["1.1.1.1", "9.9.9.9"])

    def test_backup_roundtrip_and_change_flow_without_executing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"APPDATA": tmp}):
            self.assertIsNone(ts.load_dns_backup())
            ran: list[list[str]] = []
            with mock.patch.object(ts, "get_dns_source", return_value=("static", ["10.0.0.53"])), mock.patch.object(
                ts, "_run", side_effect=lambda cmd, timeout=60: (ran.append(cmd), (0, "Aceptar"))[1]
            ):
                ok, _msg = ts.change_dns_with_backup(15, "Ethernet", ["1.1.1.1", "1.0.0.1"])
                self.assertTrue(ok)
                b = ts.load_dns_backup()
                assert b is not None
                self.assertEqual((b.interface_index, b.mode, b.servers), (15, "static", ["10.0.0.53"]))
                # Un segundo cambio no sobrescribe la copia original
                ts.change_dns_with_backup(15, "Ethernet", ["8.8.8.8"])
                self.assertEqual(ts.load_dns_backup().servers, ["10.0.0.53"])  # type: ignore[union-attr]
                ok, _msg = ts.restore_dns_backup()
                self.assertTrue(ok)
            self.assertIsNone(ts.load_dns_backup())
            self.assertEqual(ran[-1], [netsh_exe(), "interface", "ipv4", "set", "dnsservers", "name=15", "static", "10.0.0.53", "primary", "validate=no"])
            self.assertTrue(all(cmd[0] in (netsh_exe(),) for cmd in ran))


if __name__ == "__main__":
    unittest.main()
