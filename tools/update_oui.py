"""Regenera src/winnettools/data/oui.tsv.gz a partir del registro oficial MA-L del IEEE.

Uso:
    .\\.venv\\Scripts\\python.exe tools\\update_oui.py [ruta_csv_local]

Sin argumentos descarga https://standards-oui.ieee.org/oui/oui.csv. El resultado es un
TSV comprimido con una línea por prefijo: ``AABBCC<TAB>Fabricante abreviado``.
"""

from __future__ import annotations

import csv
import gzip
import io
import os
import re
import ssl
import sys
import urllib.error
import urllib.request

OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_PATH = os.path.join(REPO_ROOT, "src", "winnettools", "data", "oui.tsv.gz")

# Sufijos societarios que no aportan nada en una lista de dispositivos
_SUFFIX_RE = re.compile(
    r"[\s,.]*(?:\b(?:co\.?,?\s*ltd|company\s+limited|co\.?\s*limited|corporation|corp|incorporated|inc|"
    r"limited|ltd|llc|l\.l\.c|gmbh(?:\s*&\s*co\.?\s*kg)?|ag|s\.?a\.?s?|s\.?p\.?a|s\.?r\.?l|b\.?v|n\.?v|"
    r"a/s|ab|oy|kg|pte|pty|plc|sa\s+de\s+cv|technologies|technology|tech|electronics|international|"
    r"intl|holdings|group)\b\.?)+\s*$",
    re.IGNORECASE,
)

# Nombres conocidos acortados a su forma habitual
_ALIASES = {
    "HUAWEI TECHNOLOGIES": "Huawei",
    "SAMSUNG ELECTRONICS": "Samsung",
    "APPLE": "Apple",
    "XIAOMI COMMUNICATIONS": "Xiaomi",
    "BEIJING XIAOMI MOBILE SOFTWARE": "Xiaomi",
    "BEIJING XIAOMI ELECTRONICS": "Xiaomi",
    "RASPBERRY PI FOUNDATION": "Raspberry Pi",
    "TP-LINK TECHNOLOGIES": "TP-Link",
    "TP-LINK CORPORATION": "TP-Link",
    "INTEL CORPORATE": "Intel",
    "AMAZON TECHNOLOGIES": "Amazon",
    "GOOGLE": "Google",
    "LG ELECTRONICS (MOBILE COMMUNICATIONS)": "LG",
    "LG ELECTRONICS": "LG",
    "SONY INTERACTIVE ENTERTAINMENT": "Sony",
    "HEWLETT PACKARD": "HP",
    "HP": "HP",
    "MICROSOFT": "Microsoft",
    "ZTE": "ZTE",
    "SAGEMCOM BROADBAND SAS": "Sagemcom",
    "ASKEY COMPUTER": "Askey",
    "MITRASTAR TECHNOLOGY": "MitraStar",
    "AVM AUDIOVISUELLES MARKETING UND COMPUTERSYSTEME": "AVM (FRITZ!)",
    "ESPRESSIF": "Espressif",
    "RASPBERRY PI TRADING": "Raspberry Pi",
    "RASPBERRY PI (TRADING)": "Raspberry Pi",
    "SYNOLOGY": "Synology",
    "QNAP SYSTEMS": "QNAP",
    "REALTEK SEMICONDUCTOR": "Realtek",
    "ASUSTEK COMPUTER": "ASUS",
    "MICRO-STAR INTL": "MSI",
    "GIGA-BYTE TECHNOLOGY": "Gigabyte",
    "MURATA MANUFACTURING": "Murata",
    "AZUREWAVE TECHNOLOGY": "AzureWave",
    "HON HAI PRECISION IND.": "Foxconn",
    "HON HAI PRECISION INDUSTRY": "Foxconn",
    "CLOUD NETWORK TECHNOLOGY SINGAPORE PTE.": "Foxconn",
    "UBIQUITI": "Ubiquiti",
    "UBIQUITI NETWORKS": "Ubiquiti",
    "NINTENDO": "Nintendo",
    "ROKU": "Roku",
    "SONOS": "Sonos",
    "PHILIPS LIGHTING BV": "Philips Hue",
    "SIGNIFY NETHERLANDS B.V.": "Philips Hue",
    "CANON": "Canon",
    "SEIKO EPSON": "Epson",
    "BROTHER INDUSTRIES": "Brother",
    "VMWARE": "VMware",
    "ARRIS GROUP": "Arris",
    "CISCO SYSTEMS": "Cisco",
    "NETGEAR": "Netgear",
    "D-LINK INTERNATIONAL": "D-Link",
    "D-LINK": "D-Link",
    "MIKROTIKLS SIA": "MikroTik",
    "ONEPLUS TECHNOLOGY (SHENZHEN)": "OnePlus",
    "GUANGDONG OPPO MOBILE TELECOMMUNICATIONS": "OPPO",
    "VIVO MOBILE COMMUNICATION": "vivo",
    "MOTOROLA MOBILITY LLC, A LENOVO COMPANY": "Motorola",
    "LENOVO MOBILE COMMUNICATION (WUHAN)": "Lenovo",
    "DELL": "Dell",
    "DELL INC.": "Dell",
}


def shorten_vendor(name: str) -> str:
    """Abrevia el nombre de la organización conservando lo reconocible."""
    raw = " ".join((name or "").replace("\t", " ").split())
    if not raw:
        return ""
    upper = raw.upper().rstrip(".")
    for key in sorted(_ALIASES, key=len, reverse=True):
        if upper == key or upper.startswith(key + " ") or upper.startswith(key + ","):
            return _ALIASES[key]
    short = raw
    for _ in range(4):
        new = _SUFFIX_RE.sub("", short).strip(" ,.-")
        if new == short or not new:
            break
        short = new
    if short.isupper() and len(short) > 4:
        short = short.title()
    return short[:40]


def build_table(csv_text: str) -> dict[str, str]:
    table: dict[str, str] = {}
    reader = csv.DictReader(io.StringIO(csv_text))
    for row in reader:
        if (row.get("Registry") or "").strip() != "MA-L":
            continue
        prefix = (row.get("Assignment") or "").strip().upper()
        if len(prefix) != 6 or any(c not in "0123456789ABCDEF" for c in prefix):
            continue
        vendor = shorten_vendor(row.get("Organization Name") or "")
        if vendor:
            table[prefix] = vendor
    return table


def download_csv() -> str:
    """Descarga el CSV verificando TLS; si el almacén de Windows no tiene la raíz, usa certifi."""
    req = urllib.request.Request(OUI_URL, headers={"User-Agent": "WinNetTools-oui-updater"})
    contexts = [ssl.create_default_context()]
    try:
        import certifi  # type: ignore[import-not-found]

        contexts.append(ssl.create_default_context(cafile=certifi.where()))
    except ImportError:
        pass
    last_exc: Exception | None = None
    for ctx in contexts:
        try:
            with urllib.request.urlopen(req, timeout=60, context=ctx) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except urllib.error.URLError as exc:
            last_exc = exc
            if not isinstance(exc.reason, ssl.SSLCertVerificationError):
                raise
    assert last_exc is not None
    raise last_exc


def main(argv: list[str]) -> int:
    if len(argv) > 1:
        with open(argv[1], "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    else:
        text = download_csv()
    table = build_table(text)
    if len(table) < 10000:
        print(f"Tabla sospechosamente pequeña ({len(table)} entradas); no se escribe.", file=sys.stderr)
        return 1
    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    payload = "".join(f"{k}\t{v}\n" for k, v in sorted(table.items())).encode("utf-8")
    tmp = OUT_PATH + ".tmp"
    with gzip.GzipFile(tmp, "wb", compresslevel=9, mtime=0) as gz:
        gz.write(payload)
    os.replace(tmp, OUT_PATH)
    print(f"{len(table)} prefijos -> {OUT_PATH} ({os.path.getsize(OUT_PATH) / 1024:.0f} KB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
