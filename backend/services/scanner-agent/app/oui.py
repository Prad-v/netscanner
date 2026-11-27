"""MAC OUI → vendor lookup (Fing-like manufacturer recognition).

Loads Wireshark `manuf` if present, else a large built-in prefix map.
"""

from __future__ import annotations

import logging
import re
from functools import lru_cache
from pathlib import Path

logger = logging.getLogger(__name__)

MANUF_PATHS = (
    Path(__file__).parent / "data" / "manuf",
    Path("/app/app/data/manuf"),
)

_LINE_RE = re.compile(
    r"^(?P<prefix>(?:[0-9A-Fa-f]{2}[:-]){2,5}[0-9A-Fa-f]{2})(?:/(?P<bits>\d+))?\s+(?P<short>\S+)(?:\s+(?P<long>.+))?$"
)

# High-signal home-device prefixes used when manuf file is unavailable.
_FALLBACK: dict[str, str] = {
    "001a2b": "Demo Vendor",
    "000c29": "VMware",
    "005056": "VMware",
    "001c42": "Parallels",
    "080027": "PCS Systemtechnik (VirtualBox)",
    "525400": "QEMU/KVM",
    "b827eb": "Raspberry Pi",
    "dca632": "Raspberry Pi",
    "e45f01": "Raspberry Pi",
    "28cdc1": "Raspberry Pi",
    "2cf05d": "Raspberry Pi",
    "3c22fb": "Apple",
    "f01898": "Apple",
    "f45c89": "Apple",
    "a483e7": "Apple",
    "002500": "Apple",
    "d0034b": "Apple",
    "784f43": "Apple",
    "2cf0a2": "Apple",
    "30d9d9": "Apple",
    "88665a": "Apple",
    "001ec2": "Apple",
    "acde48": "Apple",
    "a4c3f0": "Apple",
    "f0d1a9": "Apple",
    "bc926b": "Apple",
    "14109f": "Apple",
    "dc2b61": "Apple",
    "001a11": "Google",
    "f4f5d8": "Google",
    "3c5ab4": "Google",
    "54e019": "Google",
    "94eb2c": "Google",
    "001788": "Philips Lighting",
    "ecb5fa": "Philips Lighting",
    "18b430": "Nest Labs",
    "641666": "Nest Labs",
    "50c7bf": "TP-Link",
    "14ebb6": "TP-Link",
    "b0be76": "TP-Link",
    "60a4b7": "TP-Link",
    "9c8ecd": "Amazon Technologies",
    "6837e9": "Amazon Technologies",
    "fc65de": "Amazon Technologies",
    "446d57": "Amazon Technologies",
    "0017c8": "Samsung Electronics",
    "001d7d": "Samsung Electronics",
    "286aba": "Samsung Electronics",
    "b072bf": "Samsung Electronics",
    "04d6aa": "Samsung Electronics",
    "5c0a5b": "Samsung Electronics",
    "0024e4": "Cisco / Linksys",
    "10da43": "Netgear",
    "a00460": "Netgear",
    "20e52a": "Netgear",
    "c83a35": "Tenda",
    "00e04c": "Realtek",
    "b03956": "Netgear",
    "3c286d": "Google",
    "68fef7": "Apple",
    "f8e43b": "ASUSTek",
    "a840f8": "TP-Link",
    "001e58": "D-Link",
    "001b11": "D-Link",
    "c0ffee": "Unknown",
}


def _norm_prefix(mac_or_prefix: str) -> str:
    return re.sub(r"[^0-9a-fA-F]", "", mac_or_prefix).lower()


def _clean_vendor(name: str) -> str:
    name = name.strip().strip('"')
    # Drop overly long IEEE legal suffixes for UI readability.
    for sep in (" Inc", " INC", " Ltd", " LTD", " LLC", " Corp", " Co.", " GmbH"):
        if sep in name:
            name = name.split(sep)[0].strip(" ,")
    return name[:80] if name else name


@lru_cache(maxsize=1)
def _load_manuf() -> dict[str, str]:
    table = dict(_FALLBACK)
    path = next((p for p in MANUF_PATHS if p.exists()), None)
    if not path:
        logger.info("OUI manuf file not found — using built-in fallback (%s prefixes)", len(table))
        return table

    count = 0
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                match = _LINE_RE.match(line)
                if not match:
                    continue
                prefix = _norm_prefix(match.group("prefix"))
                # Prefer 24-bit (6 hex) assignments for home LAN matching.
                if len(prefix) < 6:
                    continue
                key = prefix[:6]
                long_name = match.group("long") or match.group("short")
                if not long_name:
                    continue
                table[key] = _clean_vendor(long_name)
                count += 1
        logger.info("Loaded OUI manuf from %s (%s entries, table=%s)", path, count, len(table))
    except OSError as exc:
        logger.warning("Failed reading manuf: %s", exc)
    return table


def vendor_from_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    # Skip locally administered / random MACs (bit 1 of first octet).
    cleaned = _norm_prefix(mac)
    if len(cleaned) < 6:
        return None
    first = int(cleaned[0:2], 16)
    if first & 0x02:
        return None  # randomized / locally administered — OUI unreliable
    table = _load_manuf()
    return table.get(cleaned[:6])


def brand_from_vendor(vendor: str | None) -> str | None:
    if not vendor:
        return None
    v = vendor.lower()
    mapping = (
        ("apple", "Apple"),
        ("samsung", "Samsung"),
        ("google", "Google"),
        ("amazon", "Amazon"),
        ("raspberry", "Raspberry Pi"),
        ("tp-link", "TP-Link"),
        ("tplink", "TP-Link"),
        ("netgear", "Netgear"),
        ("asus", "ASUS"),
        ("cisco", "Cisco"),
        ("linksys", "Linksys"),
        ("d-link", "D-Link"),
        ("philips", "Philips"),
        ("nest", "Google Nest"),
        ("vmware", "VMware"),
        ("microsoft", "Microsoft"),
        ("intel", "Intel"),
        ("realtek", "Realtek"),
        ("espressif", "Espressif"),
        ("xiaomi", "Xiaomi"),
        ("huawei", "Huawei"),
        ("sonos", "Sonos"),
        ("roku", "Roku"),
        ("lg ", "LG"),
        ("sony", "Sony"),
    )
    for needle, brand in mapping:
        if needle in v:
            return brand
    return vendor.split()[0][:40]
