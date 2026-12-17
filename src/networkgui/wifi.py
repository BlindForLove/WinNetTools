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
import unicodedata
import uuid
import xml.etree.ElementTree as ET
from ctypes import wintypes
from dataclasses import dataclass
from typing import Iterator, Optional

from networkgui.syspaths import netsh_exe, safe_subprocess_cwd, system32_path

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
