"""Lectura y gestión de perfiles Wi-Fi en Windows mediante la Native Wifi API (wlanapi.dll).

Incluye un respaldo de solo lectura basado en netsh únicamente para el listado en caso de
fallo inesperado de la API nativa; las operaciones de conexión y eliminación usan
exclusivamente wlanapi.dll para evitar inyecciones de comodines (* / ?) y pérdidas de
codificación OEM.
"""

from __future__ import annotations

import contextlib
import ctypes
import locale
import os
import re
import subprocess
import sys
import time
import unicodedata
import uuid
import xml.etree.ElementTree as ET
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any, Iterator, Optional

from winnettools.syspaths import netsh_exe, safe_subprocess_cwd, system32_path

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Códigos de error Win32 habituales de wlanapi.dll
ERROR_SUCCESS = 0
ERROR_FILE_NOT_FOUND = 2
ERROR_ACCESS_DENIED = 5
ERROR_NOT_READY = 21
ERROR_GEN_FAILURE = 31
ERROR_NOT_SUPPORTED = 50
ERROR_INVALID_PARAMETER = 87
ERROR_BUSY = 170
ERROR_ALREADY_EXISTS = 183
ERROR_SERVICE_NOT_ACTIVE = 1062
ERROR_NOT_FOUND = 1168
ERROR_BAD_PROFILE = 1206
ERROR_CANCELLED = 1223
ERROR_INVALID_STATE = 5023

# Banderas y enumeraciones de Native Wifi API (wlanapi.h)
WLAN_PROFILE_GROUP_POLICY = 0x00000001
WLAN_PROFILE_USER = 0x00000002
WLAN_PROFILE_GET_PLAINTEXT_KEY = 0x00000004

WLAN_INTF_OPCODE_CURRENT_CONNECTION = 7
WLAN_INTERFACE_STATE_CONNECTED = 1

WLAN_CONNECTION_MODE_PROFILE = 0
DOT11_BSS_TYPE_INFRASTRUCTURE = 1
DOT11_BSS_TYPE_INDEPENDENT = 2
DOT11_BSS_TYPE_ANY = 3
DOT11_SSID_MAX_LENGTH = 32


@dataclass(frozen=True)
class WifiProfileEntry:
    """Entrada resumida de un perfil Wi-Fi asociado a una interfaz específica."""

    name: str
    interface_guid: Optional[str] = None
    interface_name: str = ""
    is_group_policy: bool = False


@dataclass
class WifiProfileDetails:
    """Detalles de un perfil Wi-Fi guardado en el sistema."""

    name: str
    ssid: str
    authentication: str = ""
    cipher: str = ""
    connection_mode: str = ""
    password: Optional[str] = None
    connected: bool = False
    raw_error: Optional[str] = None
    interface_guid: Optional[str] = None
    interface_name: str = ""
    is_group_policy: bool = False


class _WlanApiError(Exception):
    """Error interno encapsulando un código DWORD de wlanapi.dll."""

    def __init__(self, code: int, message: Optional[str] = None) -> None:
        self.code = int(code)
        super().__init__(message or map_wlan_error(self.code))


def map_wlan_error(code: int) -> str:
    """Traduce códigos DWORD de la Native Wifi API a mensajes claros en español."""
    mapping = {
        ERROR_ACCESS_DENIED: (
            "Permiso denegado. Se requieren privilegios de administrador para esta operación Wi-Fi."
        ),
        ERROR_FILE_NOT_FOUND: "No se encontró el perfil Wi-Fi especificado.",
        ERROR_NOT_FOUND: "No se encontró el perfil Wi-Fi especificado.",
        ERROR_SERVICE_NOT_ACTIVE: (
            "No hay interfaz Wi-Fi disponible (el servicio WLAN AutoConfig no está activo)."
        ),
        ERROR_INVALID_PARAMETER: "Parámetro no válido en la solicitud Wi-Fi.",
        ERROR_NOT_SUPPORTED: "Operación Wi-Fi no compatible con este adaptador.",
        ERROR_NOT_READY: (
            "El adaptador Wi-Fi no está listo (puede estar deshabilitado o en modo avión)."
        ),
        ERROR_BUSY: "La interfaz Wi-Fi está ocupada; inténtalo de nuevo en unos segundos.",
        ERROR_INVALID_STATE: "La interfaz Wi-Fi no está en un estado válido para esta operación.",
        ERROR_BAD_PROFILE: "El perfil Wi-Fi está dañado o tiene un formato no válido.",
        ERROR_ALREADY_EXISTS: "El perfil Wi-Fi ya existe.",
        ERROR_CANCELLED: "Operación Wi-Fi cancelada.",
        ERROR_GEN_FAILURE: "Error general en el adaptador Wi-Fi.",
    }
    return mapping.get(int(code), f"Error de la API Wi-Fi de Windows (código {int(code)}).")


# ----------------------------------------------------------------------
# Decodificación de salida de herramientas de consola (OEM primero)
# ----------------------------------------------------------------------
def _get_oem_encoding() -> str:
    """Obtiene la página de códigos OEM activa de Windows (ej. cp850 en español)."""
    if sys.platform == "win32":
        try:
            cp = int(ctypes.windll.kernel32.GetOEMCP())
            if cp == 65001:
                return "utf-8"
            if cp:
                return f"cp{cp}"
        except Exception:
            pass
    return locale.getpreferredencoding(False) or "cp850"


def decode_console_bytes(data: bytes) -> str:
    """Decodifica salida de herramientas de consola (ping/tracert/netsh) probando OEM primero."""
    if not data:
        return ""

    oem_enc = _get_oem_encoding()
    candidates = [oem_enc, "utf-8", "cp850", "cp1252"]
    seen: set[str] = set()
    for enc in candidates:
        enc_lower = enc.lower()
        if enc_lower in seen:
            continue
        seen.add(enc_lower)
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue

    return data.decode(oem_enc, errors="replace")


# ----------------------------------------------------------------------
# Estructuras ctypes para wlanapi.dll e iphlpapi.dll
# ----------------------------------------------------------------------
class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class WLAN_INTERFACE_INFO(ctypes.Structure):
    _fields_ = [
        ("InterfaceGuid", GUID),
        ("strInterfaceDescription", wintypes.WCHAR * 256),
        ("isState", wintypes.DWORD),
    ]


class WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
    _fields_ = [
        ("dwNumberOfItems", wintypes.DWORD),
        ("dwIndex", wintypes.DWORD),
        ("InterfaceInfo", WLAN_INTERFACE_INFO * 1),
    ]


class WLAN_PROFILE_INFO(ctypes.Structure):
    _fields_ = [
        ("strProfileName", wintypes.WCHAR * 256),
        ("dwFlags", wintypes.DWORD),
    ]


class WLAN_PROFILE_INFO_LIST(ctypes.Structure):
    _fields_ = [
        ("dwNumberOfItems", wintypes.DWORD),
        ("dwIndex", wintypes.DWORD),
        ("ProfileInfo", WLAN_PROFILE_INFO * 1),
    ]


class DOT11_SSID(ctypes.Structure):
    _fields_ = [
        ("uSSIDLength", wintypes.ULONG),
        ("ucSSID", ctypes.c_ubyte * DOT11_SSID_MAX_LENGTH),
    ]


class WLAN_ASSOCIATION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("dot11Ssid", DOT11_SSID),
        ("dot11BssType", wintypes.DWORD),
        ("dot11Bssid", ctypes.c_ubyte * 6),
        ("dot11PhyType", wintypes.DWORD),
        ("uDot11PhyIndex", wintypes.ULONG),
        ("wlanSignalQuality", wintypes.ULONG),
        ("ulRxRate", wintypes.ULONG),
        ("ulTxRate", wintypes.ULONG),
    ]


class WLAN_SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("bSecurityEnabled", wintypes.BOOL),
        ("bOneXEnabled", wintypes.BOOL),
        ("dot11AuthAlgorithm", wintypes.DWORD),
        ("dot11CipherAlgorithm", wintypes.DWORD),
    ]


class WLAN_CONNECTION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("isState", wintypes.DWORD),
        ("wlanConnectionMode", wintypes.DWORD),
        ("strProfileName", wintypes.WCHAR * 256),
        ("wlanAssociationAttributes", WLAN_ASSOCIATION_ATTRIBUTES),
        ("wlanSecurityAttributes", WLAN_SECURITY_ATTRIBUTES),
    ]


class WLAN_CONNECTION_PARAMETERS(ctypes.Structure):
    _fields_ = [
        ("wlanConnectionMode", wintypes.DWORD),
        ("strProfile", wintypes.LPCWSTR),
        ("pDot11Ssid", ctypes.POINTER(DOT11_SSID)),
        ("pDesiredBssidList", ctypes.c_void_p),
        ("dot11BssType", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
    ]


def _guid_to_str(guid: GUID) -> str:
    return "{" + str(uuid.UUID(bytes_le=bytes(guid))).upper() + "}"


def _str_to_guid(guid_str: str) -> GUID:
    u = uuid.UUID(guid_str)
    return GUID.from_buffer_copy(u.bytes_le)


def _decode_ssid_bytes(raw: bytes) -> str:
    if not raw:
        return ""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")


_wlanapi_dll: Optional[ctypes.WinDLL] = None
_iphlpapi_dll: Optional[ctypes.WinDLL] = None

# Caché ligera nombre -> metadatos (GUID de interfaz y bandera GPO) para llamadas sin GUID
_profile_meta_cache: dict[str, WifiProfileEntry] = {}


def _get_wlanapi() -> ctypes.WinDLL:
    global _wlanapi_dll
    if _wlanapi_dll is not None:
        return _wlanapi_dll
    if sys.platform != "win32":
        raise OSError("Native Wifi API solo está disponible en Windows.")

    dll_path = system32_path("wlanapi.dll")
    dll = ctypes.WinDLL(dll_path)

    dll.WlanOpenHandle.argtypes = [
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.HANDLE),
    ]
    dll.WlanOpenHandle.restype = wintypes.DWORD

    dll.WlanCloseHandle.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    dll.WlanCloseHandle.restype = wintypes.DWORD

    dll.WlanFreeMemory.argtypes = [ctypes.c_void_p]
    dll.WlanFreeMemory.restype = None

    dll.WlanEnumInterfaces.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    dll.WlanEnumInterfaces.restype = wintypes.DWORD

    dll.WlanGetProfileList.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(GUID),
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    dll.WlanGetProfileList.restype = wintypes.DWORD

    dll.WlanGetProfile.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(GUID),
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
    ]
    dll.WlanGetProfile.restype = wintypes.DWORD

    dll.WlanDeleteProfile.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(GUID),
        wintypes.LPCWSTR,
        ctypes.c_void_p,
    ]
    dll.WlanDeleteProfile.restype = wintypes.DWORD

    dll.WlanConnect.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(GUID),
        ctypes.POINTER(WLAN_CONNECTION_PARAMETERS),
        ctypes.c_void_p,
    ]
    dll.WlanConnect.restype = wintypes.DWORD

    dll.WlanQueryInterface.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(GUID),
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.DWORD),
    ]
    dll.WlanQueryInterface.restype = wintypes.DWORD

    _wlanapi_dll = dll
    return dll


def _get_interface_alias_from_guid(guid: GUID, fallback: str) -> str:
    """Resuelve el alias amigable de red (ej. 'Wi-Fi') desde un GUID mediante iphlpapi.dll."""
    global _iphlpapi_dll
    if sys.platform != "win32":
        return fallback
    try:
        if _iphlpapi_dll is None:
            iph = ctypes.WinDLL(system32_path("iphlpapi.dll"))
            iph.ConvertInterfaceGuidToLuid.argtypes = [
                ctypes.POINTER(GUID),
                ctypes.POINTER(ctypes.c_uint64),
            ]
            iph.ConvertInterfaceGuidToLuid.restype = wintypes.DWORD
            iph.ConvertInterfaceLuidToAlias.argtypes = [
                ctypes.POINTER(ctypes.c_uint64),
                wintypes.LPWSTR,
                ctypes.c_size_t,
            ]
            iph.ConvertInterfaceLuidToAlias.restype = wintypes.DWORD
            _iphlpapi_dll = iph

        luid = ctypes.c_uint64()
        rc = _iphlpapi_dll.ConvertInterfaceGuidToLuid(ctypes.byref(guid), ctypes.byref(luid))
        if rc != ERROR_SUCCESS:
            return fallback
        buf = ctypes.create_unicode_buffer(257)
        rc = _iphlpapi_dll.ConvertInterfaceLuidToAlias(ctypes.byref(luid), buf, len(buf))
        if rc == ERROR_SUCCESS and buf.value:
            return buf.value
    except Exception:
        pass
    return fallback


@contextlib.contextmanager
def _open_wlan_handle() -> Iterator[tuple[ctypes.WinDLL, wintypes.HANDLE]]:
    dll = _get_wlanapi()
    negotiated = wintypes.DWORD()
    handle = wintypes.HANDLE()
    rc = int(dll.WlanOpenHandle(2, None, ctypes.byref(negotiated), ctypes.byref(handle)))
    if rc != ERROR_SUCCESS:
        raise _WlanApiError(rc)
    try:
        yield dll, handle
    finally:
        if handle.value:
            try:
                dll.WlanCloseHandle(handle, None)
            except Exception:
                pass


def _enum_wlan_interfaces(
    dll: ctypes.WinDLL, handle: wintypes.HANDLE
) -> list[tuple[GUID, str, str, int]]:
    """Devuelve [(guid, guid_str, alias_o_desc, state)] para cada interfaz Wi-Fi."""
    p_list = ctypes.c_void_p()
    rc = int(dll.WlanEnumInterfaces(handle, None, ctypes.byref(p_list)))
    if rc != ERROR_SUCCESS:
        raise _WlanApiError(rc)
    if not p_list.value:
        return []
    try:
        header = WLAN_INTERFACE_INFO_LIST.from_address(p_list.value)
        count = int(header.dwNumberOfItems)
        if count <= 0:
            return []
        base_addr = p_list.value + WLAN_INTERFACE_INFO_LIST.InterfaceInfo.offset
        items = (WLAN_INTERFACE_INFO * count).from_address(base_addr)
        results: list[tuple[GUID, str, str, int]] = []
        for idx in range(count):
            info = items[idx]
            guid_copy = GUID.from_buffer_copy(info.InterfaceGuid)
            guid_str = _guid_to_str(guid_copy)
            desc = info.strInterfaceDescription or ""
            alias = _get_interface_alias_from_guid(guid_copy, desc or guid_str)
            results.append((guid_copy, guid_str, alias, int(info.isState)))
        return results
    finally:
        dll.WlanFreeMemory(p_list)


def _get_interface_profiles(
    dll: ctypes.WinDLL,
    handle: wintypes.HANDLE,
    guid: GUID,
    guid_str: str,
    iface_name: str,
) -> list[WifiProfileEntry]:
    """Lista los perfiles de una interfaz concreta mediante WlanGetProfileList."""
    p_list = ctypes.c_void_p()
    rc = int(dll.WlanGetProfileList(handle, ctypes.byref(guid), None, ctypes.byref(p_list)))
    if rc != ERROR_SUCCESS:
        raise _WlanApiError(rc)
    if not p_list.value:
        return []
    try:
        header = WLAN_PROFILE_INFO_LIST.from_address(p_list.value)
        count = int(header.dwNumberOfItems)
        if count <= 0:
            return []
        base_addr = p_list.value + WLAN_PROFILE_INFO_LIST.ProfileInfo.offset
        items = (WLAN_PROFILE_INFO * count).from_address(base_addr)
        entries: list[WifiProfileEntry] = []
        for idx in range(count):
            item = items[idx]
            # Preservar el nombre exacto (sin strip ni alteración de caracteres)
            prof_name = item.strProfileName
            if not prof_name:
                continue
            is_gpo = bool(int(item.dwFlags) & WLAN_PROFILE_GROUP_POLICY)
            entries.append(
                WifiProfileEntry(
                    name=prof_name,
                    interface_guid=guid_str,
                    interface_name=iface_name,
                    is_group_policy=is_gpo,
                )
            )
        return entries
    finally:
        dll.WlanFreeMemory(p_list)


def _query_profile_xml_raw(
    dll: ctypes.WinDLL,
    handle: wintypes.HANDLE,
    guid: GUID,
    name: str,
    *,
    include_key: bool,
) -> tuple[int, str, int]:
    """Llama a WlanGetProfile y devuelve (rc, xml_text, out_flags), liberando siempre memoria."""
    xml_ptr = ctypes.c_void_p()
    flags = wintypes.DWORD(WLAN_PROFILE_GET_PLAINTEXT_KEY if include_key else 0)
    try:
        rc = int(
            dll.WlanGetProfile(
                handle,
                ctypes.byref(guid),
                name,
                None,
                ctypes.byref(xml_ptr),
                ctypes.byref(flags),
                None,
            )
        )
        xml_text = ctypes.wstring_at(xml_ptr.value) if (rc == ERROR_SUCCESS and xml_ptr.value) else ""
        return rc, xml_text, int(flags.value)
    finally:
        if xml_ptr.value:
            dll.WlanFreeMemory(xml_ptr)


# ----------------------------------------------------------------------
# Parseo XML de perfiles WLAN (WLANProfile v1)
# ----------------------------------------------------------------------
_AUTH_LABELS = {
    "open": "Abierta",
    "shared": "WEP compartida",
    "wpa": "WPA-Enterprise",
    "wpapsk": "WPA-Personal",
    "wpa2": "WPA2-Enterprise",
    "wpa2psk": "WPA2-Personal",
    "wpa3": "WPA3-Enterprise",
    "wpa3ent": "WPA3-Enterprise",
    "wpa3ent192": "WPA3-Enterprise 192 bits",
    "wpa3sae": "WPA3-Personal",
    "owe": "OWE (Abierta cifrada)",
}

_CIPHER_LABELS = {
    "none": "Ninguno",
    "wep": "WEP",
    "tkip": "TKIP",
    "aes": "AES",
    "gcmp": "GCMP",
    "gcmp256": "GCMP-256",
}

_CONN_MODE_LABELS = {
    "auto": "Conexión automática",
    "manual": "Conexión manual",
}


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _find_child(elem: Optional[ET.Element], local_name: str) -> Optional[ET.Element]:
    if elem is None:
        return None
    for child in elem:
        if _local_tag(child.tag) == local_name:
            return child
    return None


def _find_path(root: Optional[ET.Element], *names: str) -> Optional[ET.Element]:
    cur = root
    for name in names:
        cur = _find_child(cur, name)
        if cur is None:
            return None
    return cur


def _extract_connection_type_from_xml(xml_text: str) -> str:
    if not xml_text:
        return ""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return ""
    ct_el = _find_child(root, "connectionType")
    if ct_el is not None and ct_el.text:
        return ct_el.text.strip().upper()
    return ""


def parse_profile_xml(
    xml_text: str,
    profile_name: Optional[str] = None,
    *,
    is_group_policy: bool = False,
    interface_guid: Optional[str] = None,
    interface_name: str = "",
    connected: bool = False,
) -> WifiProfileDetails:
    """Parsea el XML de un perfil WLAN devuelto por WlanGetProfile."""
    fallback_name = profile_name if profile_name is not None else ""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        return WifiProfileDetails(
            name=fallback_name,
            ssid=fallback_name,
            authentication="Desconocida",
            cipher="Desconocido",
            connection_mode="Desconocido",
            password=None,
            connected=connected,
            raw_error=f"XML de perfil Wi-Fi no válido: {exc}",
            interface_guid=interface_guid,
            interface_name=interface_name,
            is_group_policy=is_group_policy,
        )

    name_el = _find_child(root, "name")
    resolved_name = (
        profile_name
        if profile_name is not None and profile_name != ""
        else (name_el.text if (name_el is not None and name_el.text is not None) else "")
    )

    # SSID: preferir <SSIDConfig><SSID><name>, con respaldo en <hex>
    ssid: Optional[str] = None
    ssid_el = _find_path(root, "SSIDConfig", "SSID")
    if ssid_el is not None:
        ssid_name_el = _find_child(ssid_el, "name")
        if ssid_name_el is not None and ssid_name_el.text is not None and ssid_name_el.text != "":
            ssid = ssid_name_el.text
        else:
            ssid_hex_el = _find_child(ssid_el, "hex")
            if ssid_hex_el is not None and ssid_hex_el.text:
                hex_clean = "".join(ssid_hex_el.text.split())
                try:
                    ssid = _decode_ssid_bytes(bytes.fromhex(hex_clean))
                except ValueError:
                    ssid = None

    if ssid is None or ssid == "":
        ssid = resolved_name

    # Modo de conexión
    conn_mode_el = _find_child(root, "connectionMode")
    conn_mode_raw = (conn_mode_el.text or "").strip() if conn_mode_el is not None else ""
    connection_mode = _CONN_MODE_LABELS.get(conn_mode_raw.lower(), conn_mode_raw or "Desconocido")

    # Autenticación y cifrado
    auth_el = _find_path(root, "MSM", "security", "authEncryption", "authentication")
    auth_raw = (auth_el.text or "").strip() if auth_el is not None else ""
    authentication = _AUTH_LABELS.get(auth_raw.lower(), auth_raw or "Desconocida")

    enc_el = _find_path(root, "MSM", "security", "authEncryption", "encryption")
    enc_raw = (enc_el.text or "").strip() if enc_el is not None else ""
    cipher = _CIPHER_LABELS.get(enc_raw.lower(), enc_raw or "Desconocido")

    # Clave compartida: solo devolver keyMaterial cuando <protected> es explícitamente false
    password: Optional[str] = None
    shared_key_el = _find_path(root, "MSM", "security", "sharedKey")
    if shared_key_el is not None:
        protected_el = _find_child(shared_key_el, "protected")
        key_el = _find_child(shared_key_el, "keyMaterial")
        is_unprotected = (
            protected_el is not None
            and (protected_el.text or "").strip().lower() == "false"
        )
        if is_unprotected and key_el is not None and key_el.text is not None and key_el.text != "":
            password = key_el.text

    return WifiProfileDetails(
        name=resolved_name,
        ssid=ssid,
        authentication=authentication,
        cipher=cipher,
        connection_mode=connection_mode,
        password=password,
        connected=connected,
        raw_error=None,
        interface_guid=interface_guid,
        interface_name=interface_name,
        is_group_policy=is_group_policy,
    )


# ----------------------------------------------------------------------
# Resolución de interfaz propietaria de un perfil
# ----------------------------------------------------------------------
def _resolve_profile_interface(
    dll: ctypes.WinDLL,
    handle: wintypes.HANDLE,
    name: str,
    interface_guid: Optional[str] = None,
) -> tuple[Optional[GUID], str, str, bool]:
    """Localiza (guid, guid_str, iface_name, is_group_policy) para un perfil exacto."""
    ifaces = _enum_wlan_interfaces(dll, handle)
    if not ifaces:
        raise _WlanApiError(ERROR_SERVICE_NOT_ACTIVE, "No hay interfaz Wi-Fi disponible.")

    preferred_guid = interface_guid
    if not preferred_guid and name in _profile_meta_cache:
        preferred_guid = _profile_meta_cache[name].interface_guid

    # Si tenemos un GUID preferido, comprobar primero esa interfaz
    if preferred_guid:
        preferred_upper = preferred_guid.strip().upper()
        for guid, g_str, alias, _state in ifaces:
            if g_str.upper() == preferred_upper:
                try:
                    entries = _get_interface_profiles(dll, handle, guid, g_str, alias)
                except _WlanApiError:
                    entries = []
                for entry in entries:
                    if entry.name == name:
                        return guid, g_str, alias, entry.is_group_policy

    # Buscar en todas las interfaces Wi-Fi del sistema por coincidencia exacta de nombre
    for guid, g_str, alias, _state in ifaces:
        try:
            entries = _get_interface_profiles(dll, handle, guid, g_str, alias)
        except _WlanApiError:
            continue
        for entry in entries:
            if entry.name == name:
                _profile_meta_cache[name] = entry
                return guid, g_str, alias, entry.is_group_policy

    return None, "", "", False


# ----------------------------------------------------------------------
# API pública principal (Native Wifi API)
# ----------------------------------------------------------------------
def get_connected_ssids() -> dict[str, str]:
    """Devuelve {alias_interfaz: ssid} para las interfaces Wi-Fi conectadas."""
    try:
        with _open_wlan_handle() as (dll, handle):
            ifaces = _enum_wlan_interfaces(dll, handle)
            if not ifaces:
                return {}
            result: dict[str, str] = {}
            for guid, _g_str, alias, state in ifaces:
                if state != WLAN_INTERFACE_STATE_CONNECTED:
                    continue
                data_size = wintypes.DWORD(0)
                p_data = ctypes.c_void_p()
                opcode_val_type = wintypes.DWORD(0)
                rc = int(
                    dll.WlanQueryInterface(
                        handle,
                        ctypes.byref(guid),
                        WLAN_INTF_OPCODE_CURRENT_CONNECTION,
                        None,
                        ctypes.byref(data_size),
                        ctypes.byref(p_data),
                        ctypes.byref(opcode_val_type),
                    )
                )
                if rc != ERROR_SUCCESS or not p_data.value:
                    continue
                try:
                    attrs = WLAN_CONNECTION_ATTRIBUTES.from_address(p_data.value)
                    if int(attrs.isState) != WLAN_INTERFACE_STATE_CONNECTED:
                        continue
                    ssid_struct = attrs.wlanAssociationAttributes.dot11Ssid
                    ssid_len = min(int(ssid_struct.uSSIDLength), DOT11_SSID_MAX_LENGTH)
                    if ssid_len > 0:
                        raw_ssid = bytes(ssid_struct.ucSSID[:ssid_len])
                        ssid = _decode_ssid_bytes(raw_ssid)
                        if ssid:
                            result[alias] = ssid
                finally:
                    dll.WlanFreeMemory(p_data)
            return result
    except _WlanApiError as exc:
        if exc.code == ERROR_SERVICE_NOT_ACTIVE:
            return {}
    except Exception:
        pass

    # Respaldo de solo lectura vía netsh si la API nativa falló inesperadamente
    rc, stdout, _ = _run_netsh_wlan(["show", "interfaces"])
    if rc != 0 and not stdout.strip():
        return {}
    return parse_wlan_interfaces_output(stdout)


def list_saved_profile_entries() -> list[WifiProfileEntry]:
    """Devuelve la lista detallada de perfiles Wi-Fi guardados por interfaz (con GUID y bandera GPO)."""
    with _open_wlan_handle() as (dll, handle):
        ifaces = _enum_wlan_interfaces(dll, handle)
        if not ifaces:
            return []
        entries: list[WifiProfileEntry] = []
        for guid, g_str, alias, _state in ifaces:
            try:
                iface_entries = _get_interface_profiles(dll, handle, guid, g_str, alias)
            except _WlanApiError:
                continue
            for entry in iface_entries:
                entries.append(entry)
                if entry.name not in _profile_meta_cache:
                    _profile_meta_cache[entry.name] = entry
        return entries


def list_saved_profiles() -> list[str]:
    """Devuelve la lista de nombres exactos de perfiles Wi-Fi guardados en Windows."""
    try:
        entries = list_saved_profile_entries()
        _profile_meta_cache.clear()
        names: list[str] = []
        seen: set[str] = set()
        for entry in entries:
            if entry.name not in seen:
                seen.add(entry.name)
                names.append(entry.name)
                _profile_meta_cache[entry.name] = entry
        return names
    except _WlanApiError as exc:
        if exc.code == ERROR_SERVICE_NOT_ACTIVE:
            return []
    except Exception:
        pass

    # Respaldo de solo lectura vía netsh únicamente si la API nativa falla inesperadamente
    rc, stdout, _ = _run_netsh_wlan(["show", "profiles"])
    if not stdout.strip():
        return []
    return parse_saved_profiles_output(stdout)


def get_profile_details(
    name: str,
    connected_ssids: Optional[set[str]] = None,
    *,
    include_key: bool = True,
    interface_guid: Optional[str] = None,
) -> WifiProfileDetails:
    """
    Obtiene los detalles de un perfil Wi-Fi mediante WlanGetProfile.
    Solo solicita la clave en texto claro (WLAN_PROFILE_GET_PLAINTEXT_KEY) cuando include_key=True.
    """
    is_conn_by_name = bool(connected_ssids and name in connected_ssids)
    try:
        with _open_wlan_handle() as (dll, handle):
            guid, g_str, iface_name, is_gpo_list = _resolve_profile_interface(
                dll, handle, name, interface_guid=interface_guid
            )
            if guid is None:
                return WifiProfileDetails(
                    name=name,
                    ssid=name,
                    authentication="Desconocida",
                    cipher="Desconocido",
                    connection_mode="Desconocido",
                    connected=is_conn_by_name,
                    raw_error=map_wlan_error(ERROR_NOT_FOUND),
                    interface_guid=interface_guid,
                )

            rc, xml_text, out_flags = _query_profile_xml_raw(
                dll, handle, guid, name, include_key=include_key
            )

            # Sin privilegios de administrador, solicitar clave en claro devuelve ERROR_ACCESS_DENIED:
            # reintentar sin clave para mostrar igualmente SSID, cifrado y modo de conexión.
            if rc == ERROR_ACCESS_DENIED and include_key:
                rc, xml_text, out_flags = _query_profile_xml_raw(
                    dll, handle, guid, name, include_key=False
                )

            if rc != ERROR_SUCCESS or not xml_text:
                return WifiProfileDetails(
                    name=name,
                    ssid=name,
                    authentication="Desconocida",
                    cipher="Desconocido",
                    connection_mode="Desconocido",
                    connected=is_conn_by_name,
                    raw_error=map_wlan_error(rc),
                    interface_guid=g_str,
                    interface_name=iface_name,
                    is_group_policy=is_gpo_list,
                )

            is_gpo = is_gpo_list or bool(out_flags & WLAN_PROFILE_GROUP_POLICY)
            details = parse_profile_xml(
                xml_text,
                profile_name=name,
                is_group_policy=is_gpo,
                interface_guid=g_str,
                interface_name=iface_name,
                connected=is_conn_by_name,
            )
            if not include_key:
                details.password = None
            if connected_ssids is not None:
                details.connected = (
                    details.ssid in connected_ssids or details.name in connected_ssids
                )
            return details
    except _WlanApiError as exc:
        err_msg = (
            "No hay interfaz Wi-Fi disponible."
            if exc.code == ERROR_SERVICE_NOT_ACTIVE
            else str(exc)
        )
        return WifiProfileDetails(
            name=name,
            ssid=name,
            authentication="Desconocida",
            cipher="Desconocido",
            connection_mode="Desconocido",
            connected=is_conn_by_name,
            raw_error=err_msg,
            interface_guid=interface_guid,
        )
    except Exception as exc:
        return WifiProfileDetails(
            name=name,
            ssid=name,
            authentication="Desconocida",
            cipher="Desconocido",
            connection_mode="Desconocido",
            connected=is_conn_by_name,
            raw_error=f"No se pudo leer el perfil Wi-Fi: {exc}",
            interface_guid=interface_guid,
        )


def delete_profile(name: str, interface_guid: Optional[str] = None) -> tuple[bool, str]:
    """Elimina un perfil Wi-Fi exacto mediante WlanDeleteProfile (nunca usa netsh)."""
    if not name:
        return False, "Nombre de perfil Wi-Fi no válido."
    try:
        with _open_wlan_handle() as (dll, handle):
            guid, _g_str, _iface_name, is_gpo = _resolve_profile_interface(
                dll, handle, name, interface_guid=interface_guid
            )
            if guid is None:
                return False, map_wlan_error(ERROR_NOT_FOUND)
            if is_gpo:
                return (
                    False,
                    f'El perfil "{name}" está administrado por Directiva de Grupo (solo lectura) y no se puede eliminar.',
                )
            rc = int(dll.WlanDeleteProfile(handle, ctypes.byref(guid), name, None))
            if rc == ERROR_SUCCESS:
                _profile_meta_cache.pop(name, None)
                return True, f'Perfil "{name}" eliminado correctamente.'
            return False, map_wlan_error(rc)
    except _WlanApiError as exc:
        if exc.code == ERROR_SERVICE_NOT_ACTIVE:
            return False, "No hay interfaz Wi-Fi disponible."
        return False, str(exc)
    except Exception as exc:
        return False, f'No se pudo eliminar el perfil "{name}": {exc}'


def connect_profile(name: str, interface_guid: Optional[str] = None) -> tuple[bool, str]:
    """Solicita a Windows conectarse al perfil Wi-Fi exacto mediante WlanConnect (nunca usa netsh)."""
    if not name:
        return False, "Nombre de perfil Wi-Fi no válido."
    try:
        with _open_wlan_handle() as (dll, handle):
            guid, _g_str, iface_name, _is_gpo = _resolve_profile_interface(
                dll, handle, name, interface_guid=interface_guid
            )
            if guid is None:
                return False, map_wlan_error(ERROR_NOT_FOUND)

            # Determinar BSS type desde el XML del perfil (sin solicitar clave en texto claro)
            bss_type = DOT11_BSS_TYPE_INFRASTRUCTURE
            rc_xml, xml_text, _ = _query_profile_xml_raw(
                dll, handle, guid, name, include_key=False
            )
            if rc_xml == ERROR_SUCCESS and xml_text:
                conn_type = _extract_connection_type_from_xml(xml_text)
                if conn_type == "IBSS":
                    bss_type = DOT11_BSS_TYPE_INDEPENDENT
                elif conn_type == "ESS":
                    bss_type = DOT11_BSS_TYPE_INFRASTRUCTURE
                else:
                    bss_type = DOT11_BSS_TYPE_ANY

            params = WLAN_CONNECTION_PARAMETERS()
            params.wlanConnectionMode = WLAN_CONNECTION_MODE_PROFILE
            params.strProfile = name
            params.pDot11Ssid = None
            params.pDesiredBssidList = None
            params.dot11BssType = bss_type
            params.dwFlags = 0

            rc = int(dll.WlanConnect(handle, ctypes.byref(guid), ctypes.byref(params), None))
            if rc == ERROR_SUCCESS:
                suffix = f' en "{iface_name}"' if iface_name else ""
                return True, f'Solicitud de conexión enviada para "{name}"{suffix}.'
            return False, map_wlan_error(rc)
    except _WlanApiError as exc:
        if exc.code == ERROR_SERVICE_NOT_ACTIVE:
            return False, "No hay interfaz Wi-Fi disponible."
        return False, str(exc)
    except Exception as exc:
        return False, f'No se pudo conectar al perfil "{name}": {exc}'


# ----------------------------------------------------------------------
# Respaldo de solo lectura vía netsh (solo si falla la API nativa)
# ----------------------------------------------------------------------
def _normalize_key(text: str) -> str:
    """Normaliza una etiqueta quitando tildes, espacios extra y pasando a minúsculas."""
    decomposed = unicodedata.normalize("NFD", text)
    stripped = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    return " ".join(stripped.lower().strip().split())


def _run_netsh_wlan(args: list[str], timeout: int = 15) -> tuple[int, str, str]:
    """Ejecuta `netsh wlan <args>` de solo lectura usando ruta absoluta bajo System32."""
    cmd = [netsh_exe(), "wlan", *args]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=False,
            shell=False,
            cwd=safe_subprocess_cwd(),
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
        stdout = decode_console_bytes(proc.stdout or b"")
        stderr = decode_console_bytes(proc.stderr or b"")
        return proc.returncode, stdout, stderr
    except FileNotFoundError:
        return -1, "", "No se encontró el comando netsh en el sistema."
    except subprocess.TimeoutExpired:
        return -1, "", "Tiempo de espera agotado al ejecutar netsh wlan."
    except Exception as exc:
        return -1, "", str(exc)


def parse_wlan_interfaces_output(output: str) -> dict[str, str]:
    """Extrae un mapa {alias_interfaz: ssid_conectado} desde `netsh wlan show interfaces`."""
    result: dict[str, str] = {}
    current_name: Optional[str] = None
    current_state: str = ""
    current_ssid: str = ""

    def _flush() -> None:
        if current_name and current_ssid:
            state_norm = _normalize_key(current_state)
            disconnected_markers = ("desconect", "disconnect", "getrennt", "deconnect")
            if not any(m in state_norm for m in disconnected_markers):
                result[current_name] = current_ssid

    for raw_line in output.splitlines():
        line = raw_line.rstrip("\r\n")
        if not line.strip() or ":" not in line:
            continue
        raw_key, raw_val = line.split(":", 1)
        key = _normalize_key(raw_key)
        val_raw = raw_val[1:] if raw_val.startswith(" ") else raw_val
        val = val_raw.strip()

        if key in ("name", "nombre", "nom"):
            _flush()
            current_name = val
            current_state = ""
            current_ssid = ""
        elif key in ("state", "estado", "etat", "status"):
            current_state = val
        elif key == "ssid":
            current_ssid = val_raw

    _flush()
    return result


def parse_saved_profiles_output(output: str) -> list[str]:
    """Parsea la salida de solo lectura de `netsh wlan show profiles`."""
    profiles: list[str] = []
    seen: set[str] = set()

    lines = output.splitlines()
    in_user_section = False
    in_group_section = False

    empty_placeholders = {"<none>", "<ninguno>", "<kein>", "<aucun>"}
    group_keywords = (
        "group policy",
        "directiva de grupo",
        "gruppenrichtlinie",
        "strategie de groupe",
        "read only",
        "solo lectura",
    )
    user_keywords = (
        "user profile",
        "perfil de usuario",
        "perfiles de usuario",
        "benutzerprofil",
        "profil utilisateur",
        "profils utilisateur",
    )
    known_profile_labels = (
        "all user profile",
        "perfil de todos los usuarios",
        "current user profile",
        "perfil de usuario actual",
        "profil tous les utilisateurs",
        "profil fur alle benutzer",
    )

    for idx, raw_line in enumerate(lines):
        line_no_eol = raw_line.rstrip("\r\n")
        stripped = line_no_eol.strip()
        if not stripped:
            continue

        if set(stripped) <= {"-", "="} and len(stripped) >= 3:
            prev_header = ""
            for back in range(idx - 1, -1, -1):
                candidate = lines[back].strip()
                if candidate:
                    prev_header = _normalize_key(candidate)
                    break

            if any(k in prev_header for k in group_keywords):
                in_group_section = True
                in_user_section = False
            elif any(k in prev_header for k in user_keywords):
                in_user_section = True
                in_group_section = False
            else:
                in_user_section = True
                in_group_section = False
            continue

        if stripped.endswith(":") and not line_no_eol.startswith(" "):
            in_user_section = False
            in_group_section = False
            continue

        if ":" not in line_no_eol:
            continue

        left, right = line_no_eol.split(":", 1)
        left_norm = _normalize_key(left)
        # Quita solo el espacio separador tras ':' para preservar espacios en nombres de perfil
        profile_name = right[1:] if right.startswith(" ") else right

        if not profile_name or profile_name.strip().lower() in empty_placeholders:
            continue

        is_known_label = any(lbl in left_norm for lbl in known_profile_labels)
        if (in_user_section and not in_group_section) or is_known_label:
            if profile_name not in seen:
                seen.add(profile_name)
                profiles.append(profile_name)

    return profiles


_KEY_FALLBACK_RE = re.compile(
    r"^\s*(?:key\s+content|contenido\s+de\s+la\s+clave|contenu\s+de\s+la\s+cl.|schl.sselinhalt)\s*:\s?(.*)$",
    re.IGNORECASE,
)


def parse_profile_details_output(
    name: str,
    output: str,
    connected: bool = False,
) -> WifiProfileDetails:
    """Parsea la salida textual de `netsh wlan show profile` (mantenido por compatibilidad)."""
    ssid = name
    authentication = ""
    cipher = ""
    connection_mode = ""
    password: Optional[str] = None

    for raw_line in output.splitlines():
        line_no_eol = raw_line.rstrip("\r\n")
        if ":" not in line_no_eol:
            continue

        left, right = line_no_eol.split(":", 1)
        key = _normalize_key(left)
        val_raw = right[1:] if right.startswith(" ") else right
        val_clean = val_raw.strip()

        if key in ("ssid name", "nombre de ssid", "nom du ssid", "ssid-name"):
            cleaned = val_raw
            if len(cleaned) >= 2 and cleaned.startswith('"') and cleaned.endswith('"'):
                cleaned = cleaned[1:-1]
            if cleaned:
                ssid = cleaned
        elif key in ("authentication", "autenticacion", "authentification", "authentifizierung"):
            if not authentication:
                authentication = val_clean
        elif key in ("cipher", "cifrado", "chiffrement", "verschlusselung"):
            if not cipher:
                cipher = val_clean
        elif key in (
            "connection mode",
            "modo de conexion",
            "mode de connexion",
            "verbindungsmodus",
        ):
            if not connection_mode:
                connection_mode = val_clean
        elif key in (
            "key content",
            "contenido de la clave",
            "contenu de la cle",
            "schlusselinhalt",
        ):
            if val_raw != "":
                password = val_raw
        else:
            if password is None:
                m = _KEY_FALLBACK_RE.match(line_no_eol)
                if m and m.group(1) != "":
                    password = m.group(1)

    return WifiProfileDetails(
        name=name,
        ssid=ssid,
        authentication=authentication or "Desconocida",
        cipher=cipher or "Desconocido",
        connection_mode=connection_mode or "Desconocido",
        password=password,
        connected=connected,
    )


# ----------------------------------------------------------------------
# Escáner de redes cercanas (WlanScan + WlanGetNetworkBssList + WlanGetAvailableNetworkList)
# ----------------------------------------------------------------------
WLAN_AVAILABLE_NETWORK_CONNECTED = 0x00000001
WLAN_AVAILABLE_NETWORK_HAS_PROFILE = 0x00000002


class WLAN_RATE_SET(ctypes.Structure):
    _fields_ = [
        ("uRateSetLength", wintypes.ULONG),
        ("usRateSet", wintypes.USHORT * 126),
    ]


class WLAN_BSS_ENTRY(ctypes.Structure):
    """wlanapi.h: sizeof == 360 en x86 y x64 (alineación natural, ULONGLONG a 8)."""

    _fields_ = [
        ("dot11Ssid", DOT11_SSID),
        ("uPhyId", wintypes.ULONG),
        ("dot11Bssid", ctypes.c_ubyte * 6),
        ("dot11BssType", wintypes.DWORD),
        ("dot11BssPhyType", wintypes.DWORD),
        ("lRssi", wintypes.LONG),
        ("uLinkQuality", wintypes.ULONG),
        ("bInRegDomain", ctypes.c_ubyte),
        ("usBeaconPeriod", wintypes.USHORT),
        ("ullTimestamp", ctypes.c_ulonglong),
        ("ullHostTimestamp", ctypes.c_ulonglong),
        ("usCapabilityInformation", wintypes.USHORT),
        ("ulChCenterFrequency", wintypes.ULONG),
        ("wlanRateSet", WLAN_RATE_SET),
        ("ulIeOffset", wintypes.ULONG),
        ("ulIeSize", wintypes.ULONG),
    ]


class WLAN_BSS_LIST_HEADER(ctypes.Structure):
    _fields_ = [
        ("dwTotalSize", wintypes.DWORD),
        ("dwNumberOfItems", wintypes.DWORD),
    ]


class WLAN_AVAILABLE_NETWORK(ctypes.Structure):
    """wlanapi.h: sizeof == 628."""

    _fields_ = [
        ("strProfileName", wintypes.WCHAR * 256),
        ("dot11Ssid", DOT11_SSID),
        ("dot11BssType", wintypes.DWORD),
        ("uNumberOfBssids", wintypes.ULONG),
        ("bNetworkConnectable", wintypes.BOOL),
        ("wlanNotConnectableReason", wintypes.DWORD),
        ("uNumberOfPhyTypes", wintypes.ULONG),
        ("dot11PhyTypes", wintypes.DWORD * 8),
        ("bMorePhyTypes", wintypes.BOOL),
        ("wlanSignalQuality", wintypes.ULONG),
        ("bSecurityEnabled", wintypes.BOOL),
        ("dot11DefaultAuthAlgorithm", wintypes.DWORD),
        ("dot11DefaultCipherAlgorithm", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("dwReserved", wintypes.DWORD),
    ]


# Cabecera común de WLAN_BSS_LIST / WLAN_AVAILABLE_NETWORK_LIST: dos DWORD (8 bytes) antes del array
_LIST_HEADER_SIZE = 8

_DOT11_AUTH_LABELS = {
    1: "Abierta",
    2: "WEP compartida",
    3: "WPA-Enterprise",
    4: "WPA-Personal",
    5: "WPA (ninguno)",
    6: "WPA2-Enterprise",
    7: "WPA2-Personal",
    8: "WPA3-Enterprise 192",
    9: "WPA3-Personal",
    10: "OWE",
    11: "WPA3-Enterprise",
}

_DOT11_CIPHER_LABELS = {
    0x00: "Ninguno",
    0x01: "WEP-40",
    0x02: "TKIP",
    0x04: "AES",
    0x05: "WEP-104",
    0x06: "BIP",
    0x08: "GCMP",
    0x09: "GCMP-256",
    0x0A: "CCMP-256",
    0x100: "Grupo WPA",
    0x101: "WEP",
}


@dataclass
class BssEntry:
    """Punto de acceso (BSSID) visto en el último escaneo."""

    ssid: str
    bssid: str
    rssi_dbm: int
    link_quality: int
    freq_mhz: int
    channel: Optional[int]
    band: str


@dataclass
class AvailableNetwork:
    """Red (SSID) disponible según WlanGetAvailableNetworkList."""

    ssid: str
    profile_name: str
    security_enabled: bool
    auth: str
    cipher: str
    signal_quality: int
    connected: bool
    has_profile: bool


@dataclass
class NearbyNetwork:
    """Fila del escáner: un BSSID con los datos de seguridad de su SSID."""

    ssid: str
    bssid: str
    rssi_dbm: int
    quality: int
    channel: Optional[int]
    band: str
    freq_mhz: int
    security: str
    auth: str = ""
    cipher: str = ""
    connected: bool = False
    has_profile: bool = False
    interface_name: str = ""

    @property
    def hidden(self) -> bool:
        return not self.ssid


@dataclass
class WifiScanResult:
    networks: list[NearbyNetwork]
    error: Optional[str] = None
    no_adapter: bool = False
    interfaces: list[str] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.interfaces is None:
            self.interfaces = []


def freq_to_channel_band(freq_khz: int) -> tuple[Optional[int], str]:
    """Convierte ulChCenterFrequency (kHz) en (canal, banda '2.4 GHz' | '5 GHz' | '6 GHz')."""
    try:
        mhz = int(round(int(freq_khz) / 1000))
    except (TypeError, ValueError):
        return None, ""
    if mhz == 2484:
        return 14, "2.4 GHz"
    if 2412 <= mhz <= 2472:
        return (mhz - 2407) // 5, "2.4 GHz"
    if mhz == 5935:
        return 2, "6 GHz"
    if 5955 <= mhz <= 7115:
        return (mhz - 5950) // 5, "6 GHz"
    if 5150 <= mhz <= 5925:
        return (mhz - 5000) // 5, "5 GHz"
    if 4900 <= mhz < 5150:
        return (mhz - 4000) // 5, "5 GHz"
    return None, ""


def rssi_to_quality(rssi_dbm: int) -> int:
    """Aproximación estándar de Windows: -100 dBm → 0 %, -50 dBm → 100 %."""
    if rssi_dbm <= -100:
        return 0
    if rssi_dbm >= -50:
        return 100
    return int(2 * (rssi_dbm + 100))


def format_bssid(raw: bytes) -> str:
    return ":".join(f"{b:02X}" for b in raw[:6])


def _ssid_from_struct(ssid_struct: DOT11_SSID) -> str:
    n = min(int(ssid_struct.uSSIDLength), DOT11_SSID_MAX_LENGTH)
    raw = bytes(ssid_struct.ucSSID[:n])
    # SSID oculto: longitud 0 o todo ceros
    if not raw or all(b == 0 for b in raw):
        return ""
    return _decode_ssid_bytes(raw)


def security_label(security_enabled: bool, auth: str, cipher: str) -> str:
    if not security_enabled and auth in ("", "Abierta"):
        return "Abierta"
    if auth and cipher and cipher not in ("Ninguno",):
        return f"{auth} · {cipher}"
    return auth or "Protegida"


def parse_bss_list_buffer(buf: bytes) -> list[BssEntry]:
    """Parsea una copia en bytes de WLAN_BSS_LIST (cabecera + n × WLAN_BSS_ENTRY)."""
    if len(buf) < _LIST_HEADER_SIZE:
        return []
    header = WLAN_BSS_LIST_HEADER.from_buffer_copy(buf[:_LIST_HEADER_SIZE])
    count = int(header.dwNumberOfItems)
    entry_size = ctypes.sizeof(WLAN_BSS_ENTRY)
    out: list[BssEntry] = []
    for i in range(count):
        start = _LIST_HEADER_SIZE + i * entry_size
        end = start + entry_size
        if end > len(buf):
            break
        e = WLAN_BSS_ENTRY.from_buffer_copy(buf[start:end])
        channel, band = freq_to_channel_band(int(e.ulChCenterFrequency))
        out.append(
            BssEntry(
                ssid=_ssid_from_struct(e.dot11Ssid),
                bssid=format_bssid(bytes(e.dot11Bssid)),
                rssi_dbm=int(e.lRssi),
                link_quality=int(e.uLinkQuality),
                freq_mhz=int(round(int(e.ulChCenterFrequency) / 1000)),
                channel=channel,
                band=band,
            )
        )
    return out


def parse_available_network_buffer(buf: bytes) -> list[AvailableNetwork]:
    """Parsea una copia en bytes de WLAN_AVAILABLE_NETWORK_LIST (cabecera + n × 628 bytes)."""
    if len(buf) < _LIST_HEADER_SIZE:
        return []
    count = int.from_bytes(buf[0:4], "little")
    entry_size = ctypes.sizeof(WLAN_AVAILABLE_NETWORK)
    out: list[AvailableNetwork] = []
    for i in range(count):
        start = _LIST_HEADER_SIZE + i * entry_size
        end = start + entry_size
        if end > len(buf):
            break
        n = WLAN_AVAILABLE_NETWORK.from_buffer_copy(buf[start:end])
        flags = int(n.dwFlags)
        auth = _DOT11_AUTH_LABELS.get(int(n.dot11DefaultAuthAlgorithm), "Desconocida")
        cipher = _DOT11_CIPHER_LABELS.get(int(n.dot11DefaultCipherAlgorithm), "Desconocido")
        out.append(
            AvailableNetwork(
                ssid=_ssid_from_struct(n.dot11Ssid),
                profile_name=n.strProfileName or "",
                security_enabled=bool(n.bSecurityEnabled),
                auth=auth,
                cipher=cipher,
                signal_quality=int(n.wlanSignalQuality),
                connected=bool(flags & WLAN_AVAILABLE_NETWORK_CONNECTED),
                has_profile=bool(flags & WLAN_AVAILABLE_NETWORK_HAS_PROFILE),
            )
        )
    return out


def merge_scan_results(
    bss_entries: list[BssEntry],
    available: list[AvailableNetwork],
    *,
    connected_bssid: Optional[str] = None,
    interface_name: str = "",
) -> list[NearbyNetwork]:
    """Une BSSIDs y redes disponibles por SSID (una fila por BSSID, sin duplicados)."""
    by_ssid: dict[str, dict[str, Any]] = {}
    for net in available:
        info = by_ssid.setdefault(
            net.ssid,
            {
                "security_enabled": net.security_enabled,
                "auth": net.auth,
                "cipher": net.cipher,
                "connected": False,
                "has_profile": False,
            },
        )
        info["connected"] = info["connected"] or net.connected
        info["has_profile"] = info["has_profile"] or net.has_profile
        # Preferir la entrada con datos de seguridad más completos
        if info["auth"] in ("", "Desconocida") and net.auth:
            info.update(security_enabled=net.security_enabled, auth=net.auth, cipher=net.cipher)

    conn_bssid = (connected_bssid or "").upper()
    merged: dict[str, NearbyNetwork] = {}
    for bss in bss_entries:
        key = bss.bssid.upper()
        info = by_ssid.get(bss.ssid, {})
        auth = str(info.get("auth", ""))
        cipher = str(info.get("cipher", ""))
        sec_enabled = bool(info.get("security_enabled", True))
        if conn_bssid:
            is_connected = key == conn_bssid
        else:
            is_connected = bool(info.get("connected", False))
        row = NearbyNetwork(
            ssid=bss.ssid,
            bssid=key,
            rssi_dbm=bss.rssi_dbm,
            quality=bss.link_quality if bss.link_quality else rssi_to_quality(bss.rssi_dbm),
            channel=bss.channel,
            band=bss.band,
            freq_mhz=bss.freq_mhz,
            security=security_label(sec_enabled, auth, cipher) if info else "Desconocida",
            auth=auth,
            cipher=cipher,
            connected=is_connected,
            has_profile=bool(info.get("has_profile", False)),
            interface_name=interface_name,
        )
        prev = merged.get(key)
        if prev is None or row.rssi_dbm > prev.rssi_dbm:
            merged[key] = row
    return sorted(merged.values(), key=lambda n: (-n.rssi_dbm, n.ssid.lower(), n.bssid))


def channel_usage(networks: list[NearbyNetwork], band: str) -> dict[int, tuple[int, int]]:
    """Por canal de una banda: (número de redes, señal más fuerte en dBm)."""
    usage: dict[int, tuple[int, int]] = {}
    for n in networks:
        if n.band != band or n.channel is None:
            continue
        count, best = usage.get(n.channel, (0, -200))
        usage[n.channel] = (count + 1, max(best, n.rssi_dbm))
    return usage


def least_congested_24ghz(networks: list[NearbyNetwork]) -> Optional[int]:
    """
    Recomienda 1, 6 u 11 en 2.4 GHz. Cada red penaliza los canales que solapa (±4) con un
    peso según su señal (más fuerte = más interferencia). Devuelve None si no hay datos.
    """
    nets = [n for n in networks if n.band == "2.4 GHz" and n.channel is not None]
    if not nets:
        return None
    scores: dict[int, float] = {}
    for cand in (1, 6, 11):
        score = 0.0
        for n in nets:
            dist = abs(int(n.channel) - cand)  # type: ignore[arg-type]
            if dist <= 4:
                strength = max(1.0, float(n.rssi_dbm) + 100.0)
                score += strength * (5 - dist) / 5.0
        scores[cand] = score
    return min(scores, key=lambda c: (scores[c], c))


def _setup_scan_functions(dll: ctypes.WinDLL) -> None:
    if getattr(dll, "_winnettools_scan_ready", False):
        return
    dll.WlanScan.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(GUID),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    dll.WlanScan.restype = wintypes.DWORD
    dll.WlanGetNetworkBssList.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(GUID),
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.BOOL,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    dll.WlanGetNetworkBssList.restype = wintypes.DWORD
    dll.WlanGetAvailableNetworkList.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(GUID),
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    dll.WlanGetAvailableNetworkList.restype = wintypes.DWORD
    dll._winnettools_scan_ready = True


def map_scan_error(code: int) -> str:
    if int(code) == ERROR_ACCESS_DENIED:
        return (
            "Windows no permite leer las redes cercanas. Activa la ubicación en "
            "Configuración > Privacidad y seguridad > Ubicación y permite que las "
            "aplicaciones de escritorio accedan a ella."
        )
    return map_wlan_error(code)


def _current_bssid(dll: ctypes.WinDLL, handle: wintypes.HANDLE, guid: GUID) -> Optional[str]:
    data_size = wintypes.DWORD(0)
    p_data = ctypes.c_void_p()
    opcode_val_type = wintypes.DWORD(0)
    rc = int(
        dll.WlanQueryInterface(
            handle,
            ctypes.byref(guid),
            WLAN_INTF_OPCODE_CURRENT_CONNECTION,
            None,
            ctypes.byref(data_size),
            ctypes.byref(p_data),
            ctypes.byref(opcode_val_type),
        )
    )
    if rc != ERROR_SUCCESS or not p_data.value:
        return None
    try:
        attrs = WLAN_CONNECTION_ATTRIBUTES.from_address(p_data.value)
        if int(attrs.isState) != WLAN_INTERFACE_STATE_CONNECTED:
            return None
        return format_bssid(bytes(attrs.wlanAssociationAttributes.dot11Bssid))
    finally:
        dll.WlanFreeMemory(p_data)


def scan_nearby_networks(
    wait_seconds: float = 3.5,
    stop_event: Optional[Any] = None,
) -> WifiScanResult:
    """
    Lanza WlanScan en cada interfaz Wi-Fi, espera unos segundos y devuelve las redes
    cercanas (una fila por BSSID). Nunca solicita ni devuelve claves.
    """
    try:
        with _open_wlan_handle() as (dll, handle):
            _setup_scan_functions(dll)
            ifaces = _enum_wlan_interfaces(dll, handle)
            if not ifaces:
                return WifiScanResult(
                    networks=[],
                    error="Este equipo no tiene ningún adaptador Wi-Fi.",
                    no_adapter=True,
                )
            scan_errors: list[str] = []
            for guid, _g_str, alias, _state in ifaces:
                rc = int(dll.WlanScan(handle, ctypes.byref(guid), None, None, None))
                if rc != ERROR_SUCCESS:
                    scan_errors.append(f"{alias}: {map_scan_error(rc)}")

            # Windows tarda ~2-4 s en completar el escaneo; se espera de forma cancelable
            deadline = wait_seconds
            step = 0.1
            waited = 0.0
            while waited < deadline:
                if stop_event is not None and stop_event.is_set():
                    break
                time.sleep(step)
                waited += step

            networks: list[NearbyNetwork] = []
            errors: list[str] = []
            for guid, _g_str, alias, _state in ifaces:
                bss_ptr = ctypes.c_void_p()
                rc = int(
                    dll.WlanGetNetworkBssList(
                        handle,
                        ctypes.byref(guid),
                        None,
                        DOT11_BSS_TYPE_ANY,
                        False,
                        None,
                        ctypes.byref(bss_ptr),
                    )
                )
                if rc != ERROR_SUCCESS:
                    errors.append(map_scan_error(rc))
                    continue
                try:
                    if not bss_ptr.value:
                        bss_entries: list[BssEntry] = []
                    else:
                        hdr = WLAN_BSS_LIST_HEADER.from_address(bss_ptr.value)
                        total = int(hdr.dwTotalSize)
                        min_size = _LIST_HEADER_SIZE + int(hdr.dwNumberOfItems) * ctypes.sizeof(
                            WLAN_BSS_ENTRY
                        )
                        size = max(total, min_size)
                        bss_entries = parse_bss_list_buffer(ctypes.string_at(bss_ptr.value, size))
                finally:
                    if bss_ptr.value:
                        dll.WlanFreeMemory(bss_ptr)

                avail_ptr = ctypes.c_void_p()
                rc = int(
                    dll.WlanGetAvailableNetworkList(
                        handle, ctypes.byref(guid), 0, None, ctypes.byref(avail_ptr)
                    )
                )
                available: list[AvailableNetwork] = []
                try:
                    if rc == ERROR_SUCCESS and avail_ptr.value:
                        count = int(ctypes.c_uint32.from_address(avail_ptr.value).value)
                        size = _LIST_HEADER_SIZE + count * ctypes.sizeof(WLAN_AVAILABLE_NETWORK)
                        available = parse_available_network_buffer(
                            ctypes.string_at(avail_ptr.value, size)
                        )
                    elif rc != ERROR_SUCCESS:
                        errors.append(map_scan_error(rc))
                finally:
                    if avail_ptr.value:
                        dll.WlanFreeMemory(avail_ptr)

                networks.extend(
                    merge_scan_results(
                        bss_entries,
                        available,
                        connected_bssid=_current_bssid(dll, handle, guid),
                        interface_name=alias,
                    )
                )

            networks.sort(key=lambda n: (-n.rssi_dbm, n.ssid.lower(), n.bssid))
            err = None
            if not networks and (errors or scan_errors):
                err = (errors or scan_errors)[0]
            return WifiScanResult(
                networks=networks,
                error=err,
                interfaces=[alias for _g, _s, alias, _st in ifaces],
            )
    except _WlanApiError as exc:
        if exc.code == ERROR_SERVICE_NOT_ACTIVE:
            return WifiScanResult(
                networks=[],
                error="Este equipo no tiene ningún adaptador Wi-Fi (el servicio WLAN AutoConfig no está activo).",
                no_adapter=True,
            )
        return WifiScanResult(networks=[], error=str(exc))
    except OSError as exc:
        return WifiScanResult(
            networks=[],
            error=f"No se pudo cargar la API Wi-Fi de Windows: {exc}",
            no_adapter=True,
        )
    except Exception as exc:
        return WifiScanResult(networks=[], error=f"No se pudo escanear redes Wi-Fi: {exc}")
