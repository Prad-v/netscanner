"""Live Wi‑Fi status from the host OS (defensive / own-network only).

Uses connected-interface metadata — no monitor mode, sniffing, or injection.
In Docker without host networking this often returns empty; callers fall back
to NETSCANNER_WIFI_* env and router inventory.
"""

from __future__ import annotations

import asyncio
import logging
import platform
import re
from dataclasses import asdict, dataclass
from typing import Any, Callable, Awaitable

logger = logging.getLogger(__name__)

RunFn = Callable[[list[str]], Awaitable[str]]


@dataclass
class WifiStatus:
    ssid: str | None = None
    bssid: str | None = None
    security: str | None = None  # normalized: wpa3|wpa2|wpa|wep|open|unknown
    channel: int | None = None
    band: str | None = None  # 2.4|5|6
    signal_dbm: float | None = None
    signal_pct: float | None = None
    link: str | None = None  # wireless|wired|unknown
    iface: str | None = None
    source: str = "none"  # host|env|router|none
    detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def normalize_security(raw: str | None) -> str:
    s = (raw or "").strip().lower()
    if not s or s in {"unknown", "n/a", "none", "-"}:
        return "unknown"
    if "wpa3" in s or "sae" in s:
        return "wpa3"
    if "wpa2" in s or "rsn" in s:
        return "wpa2"
    if re.search(r"\bwpa\b", s) and "wpa2" not in s and "wpa3" not in s:
        return "wpa"
    if "wep" in s:
        return "wep"
    if s in {"open", "none", "opn"} or "open" in s:
        return "open"
    return s


def _band_from_channel(channel: int | None, freq_mhz: float | None = None) -> str | None:
    if freq_mhz:
        if freq_mhz >= 5900:
            return "6"
        if freq_mhz >= 4900:
            return "5"
        if freq_mhz >= 2400:
            return "2.4"
    if channel is None:
        return None
    if 1 <= channel <= 14:
        return "2.4"
    if 30 <= channel <= 196:
        return "5"
    return None


async def _default_run(cmd: list[str]) -> str:
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        out, _ = await proc.communicate()
        return out.decode(errors="ignore")
    except (FileNotFoundError, OSError) as exc:
        logger.debug("wifi cmd failed %s: %s", cmd[:2], exc)
        return ""


def _parse_airport_info(text: str) -> WifiStatus:
    status = WifiStatus(link="wireless", source="host")
    for line in text.splitlines():
        line = line.strip()
        if ":" not in line:
            continue
        key, _, val = line.partition(":")
        key = key.strip().lower()
        val = val.strip()
        if key == "ssid":
            status.ssid = val or None
        elif key == "bssid":
            status.bssid = val.lower() if val else None
        elif key == "channel":
            # e.g. "36 (5GHz, 80MHz)" or "6"
            m = re.search(r"(\d+)", val)
            if m:
                status.channel = int(m.group(1))
            low = val.lower()
            if "5g" in low or "5 ghz" in low:
                status.band = "5"
            elif "2.4" in low or "2g" in low:
                status.band = "2.4"
            elif "6g" in low or "6 ghz" in low:
                status.band = "6"
        elif key in {"agrctlrssi", "rssi"}:
            try:
                status.signal_dbm = float(val)
            except ValueError:
                pass
        elif key in {"link auth", "security"}:
            status.security = normalize_security(val)
        elif key == "op mode" and "station" in val.lower():
            status.link = "wireless"
    if status.band is None:
        status.band = _band_from_channel(status.channel)
    return status


def _split_nmcli_line(line: str) -> list[str]:
    """Split nmcli terse fields; colons in values are escaped as \\:."""
    parts: list[str] = []
    buf: list[str] = []
    escape = False
    for ch in line:
        if escape:
            buf.append(ch)
            escape = False
        elif ch == "\\":
            escape = True
        elif ch == ":":
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    return parts


def _parse_nmcli(text: str) -> WifiStatus:
    # ACTIVE:SSID:BSSID:CHAN:RATE:SIGNAL:SECURITY  (BSSID colons escaped)
    status = WifiStatus(source="host", link="wireless")
    for line in text.splitlines():
        parts = _split_nmcli_line(line.strip())
        if len(parts) < 7:
            continue
        active, ssid, bssid, chan, _rate, signal, security = parts[:7]
        if active.lower() not in {"yes", "y", "1"}:
            continue
        status.ssid = ssid or None
        status.bssid = bssid.lower() if bssid else None
        try:
            status.channel = int(chan) if chan else None
        except ValueError:
            status.channel = None
        try:
            status.signal_pct = float(signal) if signal else None
        except ValueError:
            pass
        status.security = normalize_security(security)
        status.band = _band_from_channel(status.channel)
        return status
    return WifiStatus(source="none", detail="nmcli: no active Wi‑Fi")


def _parse_iwconfig(text: str) -> WifiStatus:
    status = WifiStatus(source="host", link="wireless")
    m_iface = re.search(r"^(\w+)\s+IEEE\s+802\.11", text, re.M | re.I)
    if m_iface:
        status.iface = m_iface.group(1)
    m_essid = re.search(r'ESSID:"([^"]*)"', text)
    if m_essid:
        status.ssid = m_essid.group(1) or None
    m_ap = re.search(r"Access Point:\s*([0-9A-Fa-f:]{11,})", text)
    if m_ap and "Not-Associated" not in m_ap.group(0):
        status.bssid = m_ap.group(1).lower()
    m_freq = re.search(r"Frequency:([\d.]+)\s*GHz", text, re.I)
    if m_freq:
        ghz = float(m_freq.group(1))
        status.band = "5" if ghz >= 5.0 else "2.4"
    m_qual = re.search(r"Signal level[=:](-?\d+)", text)
    if m_qual:
        status.signal_dbm = float(m_qual.group(1))
    if not status.ssid and not status.bssid:
        return WifiStatus(source="none", detail="iwconfig: not associated")
    return status


def _parse_iw_link(text: str) -> WifiStatus:
    status = WifiStatus(source="host", link="wireless")
    m_ssid = re.search(r"SSID:\s*(.+)", text)
    if m_ssid:
        status.ssid = m_ssid.group(1).strip() or None
    m_bssid = re.search(r"Connected to\s+([0-9a-f:]{11,})", text, re.I)
    if m_bssid:
        status.bssid = m_bssid.group(1).lower()
    m_freq = re.search(r"freq:\s*(\d+)", text)
    if m_freq:
        freq = float(m_freq.group(1))
        status.band = _band_from_channel(None, freq)
        # rough channel from freq
        if 2400 <= freq <= 2500:
            status.channel = int(round((freq - 2407) / 5))
        elif 5000 <= freq <= 5900:
            status.channel = int(round((freq - 5000) / 5))
    m_sig = re.search(r"signal:\s*(-?\d+)", text)
    if m_sig:
        status.signal_dbm = float(m_sig.group(1))
    if not status.ssid and not status.bssid:
        return WifiStatus(source="none", detail="iw: not connected")
    return status


async def detect_host_wifi(run: RunFn | None = None) -> WifiStatus:
    """Best-effort live Wi‑Fi association status on the agent host."""
    run = run or _default_run
    system = platform.system().lower()

    if system == "darwin":
        airport = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
        text = await run([airport, "-I"])
        if text.strip():
            status = _parse_airport_info(text)
            if status.ssid or status.bssid:
                status.iface = status.iface or "en0"
                return status
        # Fallback: networksetup only gives SSID
        for iface in ("en0", "en1"):
            text = await run(["networksetup", "-getairportnetwork", iface])
            m = re.search(r"Current Wi-Fi Network:\s*(.+)", text)
            if m:
                return WifiStatus(
                    ssid=m.group(1).strip(),
                    link="wireless",
                    iface=iface,
                    source="host",
                    security="unknown",
                )
        return WifiStatus(source="none", detail="macOS: no Wi‑Fi association")

    # Linux
    text = await run(
        ["nmcli", "-t", "-f", "active,ssid,bssid,chan,rate,signal,security", "dev", "wifi"]
    )
    if text.strip():
        status = _parse_nmcli(text)
        if status.source == "host" and (status.ssid or status.bssid):
            return status

    text = await run(["iw", "dev"])
    ifaces = re.findall(r"Interface\s+(\w+)", text or "")
    for iface in ifaces:
        link = await run(["iw", "dev", iface, "link"])
        status = _parse_iw_link(link)
        if status.source == "host" and (status.ssid or status.bssid):
            status.iface = iface
            return status

    text = await run(["iwconfig"])
    if text.strip():
        status = _parse_iwconfig(text)
        if status.source == "host":
            return status

    return WifiStatus(source="none", detail="No live Wi‑Fi interface detected")


def merge_wifi_status(
    host: WifiStatus,
    *,
    env_ssid: str = "",
    env_security: str = "",
) -> WifiStatus:
    """Prefer host detection; fill gaps from env hints."""
    out = WifiStatus(**host.to_dict())
    if not out.ssid and env_ssid.strip():
        out.ssid = env_ssid.strip()
        if out.source == "none":
            out.source = "env"
            out.link = out.link or "wireless"
    if (not out.security or out.security == "unknown") and env_security.strip():
        out.security = normalize_security(env_security)
        if out.source == "none":
            out.source = "env"
    if out.ssid and not out.link:
        out.link = "wireless"
    return out
