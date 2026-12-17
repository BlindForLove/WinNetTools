"""Pruebas del actualizador: versiones, parseo de releases, SHA-256 e instalación."""

from __future__ import annotations

import hashlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap  # noqa: F401
from winnettools import updater

GH = "https://github.com/BlindForLove/WinNetTools/releases/download/v9.9.9/"


def _release(tag="v9.9.9", with_sha=True, **extra):
    assets = [{"name": "WinNetTools.exe", "browser_download_url": GH + "WinNetTools.exe", "size": 0}]
    if with_sha:
        assets.append(
            {"name": "WinNetTools.exe.sha256", "browser_download_url": GH + "WinNetTools.exe.sha256"}
        )
    data = {"tag_name": tag, "html_url": "https://github.com/x", "assets": assets}
    data.update(extra)
    return data


class _FakeResp(io.BytesIO):
    def __init__(self, data: bytes):
        super().__init__(data)
        self.headers = {"Content-Length": str(len(data))}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class TestVersions(unittest.TestCase):
    def test_parse_version(self) -> None:
        self.assertEqual(updater.parse_version("v1.0.1"), (1, 0, 1))
        self.assertEqual(updater.parse_version("2.1"), (2, 1, 0))
        self.assertIsNone(updater.parse_version("latest"))
        self.assertIsNone(updater.parse_version("v1.0.1-beta"))

    def test_is_newer(self) -> None:
        self.assertTrue(updater.is_newer("v1.0.10", "1.0.9"))
        self.assertTrue(updater.is_newer("1.1.0", "1.0.99"))
        self.assertFalse(updater.is_newer("v1.0.1", "1.0.1"))
        self.assertFalse(updater.is_newer("v1.0.0", "1.0.1"))
        self.assertFalse(updater.is_newer("garbage", "1.0.0"))


class TestReleaseParsing(unittest.TestCase):
    def test_parse_valid_release(self) -> None:
        info = updater.parse_release(_release())
        self.assertIsNotNone(info)
        self.assertEqual(info.version, "9.9.9")
        self.assertTrue(info.exe_url.endswith("WinNetTools.exe"))

    def test_missing_checksum_or_prerelease_ignored(self) -> None:
        self.assertIsNone(updater.parse_release(_release(with_sha=False)))
        self.assertIsNone(updater.parse_release(_release(prerelease=True)))
        self.assertIsNone(updater.parse_release(_release(draft=True)))
        self.assertIsNone(updater.parse_release(_release(tag="nightly")))

    def test_check_for_update_only_when_newer(self) -> None:
        import json

        with mock.patch.object(updater, "_open", return_value=_FakeResp(json.dumps(_release()).encode())):
            self.assertIsNotNone(updater.check_for_update())
        same = _release(tag="v" + updater.__version__)
        with mock.patch.object(updater, "_open", return_value=_FakeResp(json.dumps(same).encode())):
            self.assertIsNone(updater.check_for_update())

    def test_sha_file_formats(self) -> None:
        h = "a" * 64
        self.assertEqual(updater.parse_sha256_file(h), h)
        self.assertEqual(updater.parse_sha256_file(f"{h.upper()}  WinNetTools.exe\n"), h)
        with self.assertRaises(ValueError):
            updater.parse_sha256_file("nope")

    def test_url_allowlist(self) -> None:
        updater._check_url("https://github.com/a")
        updater._check_url("https://release-assets.githubusercontent.com/x")
        for bad in ("http://github.com/a", "https://evil.example.com/a", "https://github.com.evil.io/"):
            with self.assertRaises(ValueError):
                updater._check_url(bad)


class TestInstall(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.exe = Path(self.tmp.name) / "WinNetTools.exe"
        self.exe.write_bytes(b"OLD-VERSION")
        self.new_bytes = b"NEW-VERSION" * 1000
        self.info = updater.parse_release(_release())
        self.patches = [
            mock.patch.object(sys, "frozen", True, create=True),
            mock.patch.object(sys, "executable", str(self.exe)),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self) -> None:
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def _fake_open(self, sha: str):
        def _open(url, timeout, accept="*/*"):
            if url.endswith(".sha256"):
                return _FakeResp(f"{sha}  WinNetTools.exe".encode())
            return _FakeResp(self.new_bytes)

        return _open

    def test_successful_install_swaps_and_keeps_old(self) -> None:
        sha = hashlib.sha256(self.new_bytes).hexdigest()
        seen = []
        with mock.patch.object(updater, "_open", self._fake_open(sha)):
            result = updater.download_and_install(self.info, lambda d, t: seen.append((d, t)))
        self.assertEqual(Path(result).read_bytes(), self.new_bytes)
        self.assertEqual((Path(self.tmp.name) / "WinNetTools.exe.old").read_bytes(), b"OLD-VERSION")
        self.assertFalse((Path(self.tmp.name) / "WinNetTools.exe.new").exists())
        self.assertEqual(seen[-1][0], len(self.new_bytes))
        updater.cleanup_old_executable()
        self.assertFalse((Path(self.tmp.name) / "WinNetTools.exe.old").exists())

    def test_checksum_mismatch_leaves_original_untouched(self) -> None:
        with mock.patch.object(updater, "_open", self._fake_open("0" * 64)):
            with self.assertRaises(ValueError):
                updater.download_and_install(self.info)
        self.assertEqual(self.exe.read_bytes(), b"OLD-VERSION")
        self.assertFalse((Path(self.tmp.name) / "WinNetTools.exe.new").exists())
        self.assertFalse((Path(self.tmp.name) / "WinNetTools.exe.old").exists())

    def test_refuses_when_not_frozen(self) -> None:
        with mock.patch.object(sys, "frozen", False, create=True):
            with self.assertRaises(RuntimeError):
                updater.download_and_install(self.info)


class TestSettings(unittest.TestCase):
    def test_toggle_persists(self) -> None:
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"APPDATA": d}):
            self.assertTrue(updater.is_auto_check_enabled())
            updater.set_auto_check_enabled(False)
            self.assertFalse(updater.is_auto_check_enabled())
            updater.set_auto_check_enabled(True)
            self.assertTrue(updater.is_auto_check_enabled())



class TestRenameCompatibility(unittest.TestCase):
    """El proyecto se llamó NetworkGUI hasta la v1.0.1."""

    def test_prefers_new_asset_names(self) -> None:
        data = _release()
        data["assets"] += [
            {"name": "NetworkGUI.exe", "browser_download_url": GH + "NetworkGUI.exe"},
            {"name": "NetworkGUI.exe.sha256", "browser_download_url": GH + "NetworkGUI.exe.sha256"},
        ]
        info = updater.parse_release(data)
        self.assertTrue(info.exe_url.endswith("/WinNetTools.exe"))
        self.assertTrue(info.sha_url.endswith("/WinNetTools.exe.sha256"))

    def test_falls_back_to_legacy_asset_names(self) -> None:
        data = {
            "tag_name": "v9.9.9",
            "assets": [
                {"name": "NetworkGUI.exe", "browser_download_url": GH + "NetworkGUI.exe", "size": 5},
                {"name": "NetworkGUI.exe.sha256", "browser_download_url": GH + "NetworkGUI.exe.sha256"},
            ],
        }
        info = updater.parse_release(data)
        self.assertIsNotNone(info)
        self.assertTrue(info.exe_url.endswith("/NetworkGUI.exe"))

    def test_mismatched_pairs_not_mixed(self) -> None:
        data = {
            "tag_name": "v9.9.9",
            "assets": [
                {"name": "WinNetTools.exe", "browser_download_url": GH + "WinNetTools.exe"},
                {"name": "NetworkGUI.exe.sha256", "browser_download_url": GH + "NetworkGUI.exe.sha256"},
            ],
        }
        self.assertIsNone(updater.parse_release(data))

    def test_migrates_legacy_appdata_once(self) -> None:
        from winnettools import appdata

        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"APPDATA": d}):
            legacy = Path(d) / "NetworkGUI"
            legacy.mkdir()
            (legacy / "profiles.json").write_text('{"Casa": {}}', encoding="utf-8")
            self.assertTrue(appdata.migrate_legacy_data())
            self.assertEqual(
                (Path(d) / "WinNetTools" / "profiles.json").read_text(encoding="utf-8"), '{"Casa": {}}'
            )
            self.assertTrue((legacy / "profiles.json").exists())  # se copia, no se mueve
            self.assertFalse(appdata.migrate_legacy_data())  # solo una vez


if __name__ == "__main__":
    unittest.main()
