"""Pruebas de parseo XML de perfiles Wi-Fi y errores de Native Wifi API (H5, H6)."""

from __future__ import annotations

import unittest

import _bootstrap  # noqa: F401
from winnettools.wifi import (
    ERROR_ACCESS_DENIED,
    ERROR_NOT_FOUND,
    ERROR_SERVICE_NOT_ACTIVE,
    map_wlan_error,
    parse_profile_xml,
)

_XML_WPA2 = """<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
    <name>Casa_5G</name>
    <SSIDConfig>
        <SSID>
            <hex>436173615F3547</hex>
            <name>Casa_5G</name>
        </SSID>
    </SSIDConfig>
    <connectionType>ESS</connectionType>
    <connectionMode>auto</connectionMode>
    <MSM>
        <security>
            <authEncryption>
                <authentication>WPA2PSK</authentication>
                <encryption>AES</encryption>
                <useOneX>false</useOneX>
            </authEncryption>
            <sharedKey>
                <keyType>passPhrase</keyType>
                <protected>false</protected>
                <keyMaterial>MiClave-Secreta 123 </keyMaterial>
            </sharedKey>
        </security>
    </MSM>
</WLANProfile>
"""

_XML_WPA3 = """<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
    <name>Oficina_WPA3</name>
    <SSIDConfig>
        <SSID>
            <name>Oficina_WPA3</name>
        </SSID>
    </SSIDConfig>
    <connectionType>ESS</connectionType>
    <connectionMode>manual</connectionMode>
    <MSM>
        <security>
            <authEncryption>
                <authentication>WPA3SAE</authentication>
                <encryption>GCMP256</encryption>
                <useOneX>false</useOneX>
            </authEncryption>
            <sharedKey>
                <keyType>passPhrase</keyType>
                <protected>false</protected>
                <keyMaterial>sae-passphrase-2026</keyMaterial>
            </sharedKey>
        </security>
    </MSM>
</WLANProfile>
"""

_XML_OPEN = """<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
    <name>Cafeteria_Free</name>
    <SSIDConfig>
        <SSID>
            <name>Cafeteria_Free</name>
        </SSID>
    </SSIDConfig>
    <connectionType>ESS</connectionType>
    <connectionMode>manual</connectionMode>
    <MSM>
        <security>
            <authEncryption>
                <authentication>open</authentication>
                <encryption>none</encryption>
                <useOneX>false</useOneX>
            </authEncryption>
        </security>
    </MSM>
</WLANProfile>
"""

_XML_PROTECTED_KEY = """<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
    <name>Corp_WiFi</name>
    <SSIDConfig>
        <SSID>
            <name>Corp_WiFi</name>
        </SSID>
    </SSIDConfig>
    <connectionType>ESS</connectionType>
    <connectionMode>auto</connectionMode>
    <MSM>
        <security>
            <authEncryption>
                <authentication>WPA2PSK</authentication>
                <encryption>AES</encryption>
                <useOneX>false</useOneX>
            </authEncryption>
            <sharedKey>
                <keyType>passPhrase</keyType>
                <protected>true</protected>
                <keyMaterial>01000000D08C9DDF0115D1118C7A00C04FC297EB</keyMaterial>
            </sharedKey>
        </security>
    </MSM>
</WLANProfile>
"""

_UNICODE_SSID = "Juan\u2019s iPhone ☕"
_UNICODE_HEX = _UNICODE_SSID.encode("utf-8").hex().upper()

_XML_UNICODE_NAME = f"""<?xml version="1.0" encoding="utf-8"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
    <name>{_UNICODE_SSID}</name>
    <SSIDConfig>
        <SSID>
            <hex>{_UNICODE_HEX}</hex>
            <name>{_UNICODE_SSID}</name>
        </SSID>
    </SSIDConfig>
    <connectionType>ESS</connectionType>
    <connectionMode>auto</connectionMode>
    <MSM>
        <security>
            <authEncryption>
                <authentication>WPA2PSK</authentication>
                <encryption>AES</encryption>
            </authEncryption>
        </security>
    </MSM>
</WLANProfile>
"""

_XML_UNICODE_HEX_ONLY = f"""<?xml version="1.0" encoding="utf-8"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
    <name>HexFallback</name>
    <SSIDConfig>
        <SSID>
            <hex>{_UNICODE_HEX}</hex>
        </SSID>
    </SSIDConfig>
    <connectionType>ESS</connectionType>
    <connectionMode>manual</connectionMode>
    <MSM>
        <security>
            <authEncryption>
                <authentication>WPA2PSK</authentication>
                <encryption>AES</encryption>
            </authEncryption>
        </security>
    </MSM>
</WLANProfile>
"""

_XML_SPACES_AND_NONE = """<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
    <name>  None  </name>
    <SSIDConfig>
        <SSID>
            <name>None</name>
        </SSID>
    </SSIDConfig>
    <connectionType>ESS</connectionType>
    <connectionMode>auto</connectionMode>
    <MSM>
        <security>
            <authEncryption>
                <authentication>open</authentication>
                <encryption>none</encryption>
            </authEncryption>
        </security>
    </MSM>
</WLANProfile>
"""


class TestWifiProfileXmlParsing(unittest.TestCase):
    def test_wpa2_plaintext_preserves_password_spaces(self) -> None:
        details = parse_profile_xml(_XML_WPA2, interface_guid="{11111111-1111-1111-1111-111111111111}")
        self.assertEqual(details.name, "Casa_5G")
        self.assertEqual(details.ssid, "Casa_5G")
        self.assertEqual(details.authentication, "WPA2-Personal")
        self.assertEqual(details.cipher, "AES")
        self.assertEqual(details.connection_mode, "Conexión automática")
        self.assertEqual(details.password, "MiClave-Secreta 123 ")
        self.assertFalse(details.is_group_policy)
        self.assertEqual(details.interface_guid, "{11111111-1111-1111-1111-111111111111}")

    def test_wpa3_sae(self) -> None:
        details = parse_profile_xml(_XML_WPA3)
        self.assertEqual(details.authentication, "WPA3-Personal")
        self.assertEqual(details.cipher, "GCMP-256")
        self.assertEqual(details.connection_mode, "Conexión manual")
        self.assertEqual(details.password, "sae-passphrase-2026")

    def test_open_network(self) -> None:
        details = parse_profile_xml(_XML_OPEN)
        self.assertEqual(details.authentication, "Abierta")
        self.assertEqual(details.cipher, "Ninguno")
        self.assertIsNone(details.password)

    def test_protected_key_not_exposed(self) -> None:
        details = parse_profile_xml(_XML_PROTECTED_KEY, is_group_policy=True)
        self.assertEqual(details.authentication, "WPA2-Personal")
        self.assertIsNone(details.password)
        self.assertTrue(details.is_group_policy)

    def test_unicode_ssid_name_and_hex_fallback(self) -> None:
        d1 = parse_profile_xml(_XML_UNICODE_NAME)
        self.assertEqual(d1.ssid, _UNICODE_SSID)
        self.assertEqual(d1.name, _UNICODE_SSID)

        d2 = parse_profile_xml(_XML_UNICODE_HEX_ONLY)
        self.assertEqual(d2.ssid, _UNICODE_SSID)

    def test_ssid_named_none_and_leading_trailing_spaces_preserved(self) -> None:
        d = parse_profile_xml(_XML_SPACES_AND_NONE)
        self.assertEqual(d.name, "  None  ")
        self.assertEqual(d.ssid, "None")

    def test_wlan_error_messages_in_spanish(self) -> None:
        self.assertIn("administrador", map_wlan_error(ERROR_ACCESS_DENIED).lower())
        self.assertIn("encontró", map_wlan_error(ERROR_NOT_FOUND).lower())
        self.assertIn("no hay interfaz wi-fi", map_wlan_error(ERROR_SERVICE_NOT_ACTIVE).lower())


if __name__ == "__main__":
    unittest.main()
