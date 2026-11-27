"""Fing-like device enrichment — defensive fingerprinting only.

Probes: reverse DNS, NetBIOS name, SSDP/UPnP, mDNS (best-effort),
safe HTTP Server header. No authentication or exploit attempts.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import socket
from dataclasses import dataclass, field

from app.oui import brand_from_vendor, vendor_from_mac

logger = logging.getLogger(__name__)


@dataclass
class Enrichment:
    hostname: str | None = None
    vendor: str | None = None
    brand: str | None = None
    model: str | None = None
    device_type: str | None = None
    os_guess: str | None = None
    protocols: list[str] = field(default_factory=list)
    notes: dict = field(default_factory=dict)


@dataclass(frozen=True)
class ProbeFlags:
    """Which enrichment probes to run (from Settings)."""

    dns: bool = True
    netbios: bool = True
    http: bool = True
    ssdp: bool = True
    mdns: bool = True
    snmp: bool = True
    smb: bool = True

    @classmethod
    def all_enabled(cls) -> "ProbeFlags":
        return cls()

    @classmethod
    def from_settings(cls, settings: object | None) -> "ProbeFlags":
        if settings is None:
            return cls.all_enabled()
        return cls(
            dns=bool(getattr(settings, "probe_dns", True)),
            netbios=bool(getattr(settings, "probe_netbios", True)),
            http=bool(getattr(settings, "probe_http", True)),
            ssdp=bool(getattr(settings, "probe_ssdp", True)),
            mdns=bool(getattr(settings, "probe_mdns", True)),
            snmp=bool(getattr(settings, "probe_snmp", True)),
            smb=bool(getattr(settings, "probe_smb", True)),
        )


def _add_proto(result: Enrichment, name: str) -> None:
    if name not in result.protocols:
        result.protocols.append(name)


async def reverse_dns(ip: str) -> str | None:
    try:
        host, *_ = await asyncio.to_thread(socket.gethostbyaddr, ip)
        return host.rstrip(".")
    except Exception:
        return None


async def netbios_name(ip: str, timeout: float = 0.8) -> str | None:
    """UDP NetBIOS Node Status query (port 137) — name only."""
    # Wildcard name query for status
    payload = bytes.fromhex(
        "a2e5"  # transaction ID
        "0000"  # flags
        "0001"  # questions
        "0000"  # answers
        "0000"
        "0000"
        "20"  # name length
        + ("CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".encode().hex())
        + "00"
        "0021"  # NBSTAT
        "0001"  # IN
    )
    try:
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        try:
            await loop.sock_sendto(sock, payload, (ip, 137))
            data, _addr = await asyncio.wait_for(loop.sock_recvfrom(sock, 1024), timeout=timeout)
        finally:
            sock.close()
    except Exception:
        return None
    if len(data) < 57:
        return None
    # Names start after header; first name is 15 chars padded
    try:
        # Offset varies; search for printable name block after NBSTAT response marker
        body = data[57:]
        if len(body) < 18:
            body = data[56:]
        raw = body[1:16] if body and body[0] == 0x20 else body[0:15]
        name = raw.decode("ascii", errors="ignore").split("\x00")[0].strip()
        name = re.sub(r"[^A-Za-z0-9\-_ ]", "", name).strip()
        return name or None
    except Exception:
        return None


async def http_server_header(ip: str, ports: tuple[int, ...] = (80, 8080, 8443, 443), timeout: float = 0.7) -> dict:
    """Safe HTTP(S) HEAD/GET — capture Server / title hints only."""
    import ssl

    out: dict = {}
    for port in ports:
        use_ssl = port in {443, 8443}
        try:
            reader: asyncio.StreamReader
            writer: asyncio.StreamWriter
            if use_ssl:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port, ssl=ctx),
                    timeout=timeout,
                )
            else:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
            req = f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: NetScanner/0.1\r\nConnection: close\r\n\r\n"
            writer.write(req.encode())
            await writer.drain()
            data = await asyncio.wait_for(reader.read(2048), timeout=timeout)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            text = data.decode("utf-8", errors="ignore")
            server = None
            for line in text.splitlines():
                if line.lower().startswith("server:"):
                    server = line.split(":", 1)[1].strip()
                    break
            if server:
                out[f"http_{port}_server"] = server[:120]
                out.setdefault("server", server[:120])
                break
        except Exception:
            continue
    return out


async def ssdp_probe(ip: str, timeout: float = 1.0) -> dict:
    """Directed SSDP M-SEARCH — UPnP device description hints."""
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: ssdp:all\r\n"
        "\r\n"
    ).encode()
    try:
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        sock.settimeout(timeout)
        try:
            await loop.sock_sendto(sock, msg, (ip, 1900))
            data, _ = await asyncio.wait_for(loop.sock_recvfrom(sock, 4096), timeout=timeout)
        finally:
            sock.close()
    except Exception:
        return {}
    text = data.decode("utf-8", errors="ignore")
    info: dict = {"ssdp": True}
    for line in text.splitlines():
        lower = line.lower()
        if lower.startswith("server:"):
            info["ssdp_server"] = line.split(":", 1)[1].strip()[:160]
        if lower.startswith("st:"):
            info["ssdp_st"] = line.split(":", 1)[1].strip()[:160]
        if lower.startswith("location:"):
            info["ssdp_location"] = line.split(":", 1)[1].strip()[:200]
    return info


async def mdns_browse_host(ip: str, timeout: float = 1.5) -> dict:
    """Best-effort mDNS via zeroconf address match (may no-op in Docker)."""
    try:
        from zeroconf import ServiceBrowser, ServiceListener, Zeroconf
    except ImportError:
        return {}

    found: dict = {}

    class Listener(ServiceListener):
        def add_service(self, zc: Zeroconf, type_: str, name: str) -> None:
            info = zc.get_service_info(type_, name, timeout=500)
            if not info or not info.addresses:
                return
            addrs = [socket.inet_ntoa(a) for a in info.addresses if len(a) == 4]
            if ip not in addrs:
                return
            found["mdns_name"] = name.split(".")[0][:80]
            found["mdns_type"] = type_
            if info.server:
                found["mdns_server"] = info.server.rstrip(".")[:80]

        def remove_service(self, *args) -> None:
            return

        def update_service(self, *args) -> None:
            return

    types = [
        "_http._tcp.local.",
        "_https._tcp.local.",
        "_airplay._tcp.local.",
        "_googlecast._tcp.local.",
        "_printer._tcp.local.",
        "_ipp._tcp.local.",
        "_smb._tcp.local.",
        "_device-info._tcp.local.",
        "_hap._tcp.local.",
        "_spotify-connect._tcp.local.",
    ]
    try:
        zc = Zeroconf()
        listener = Listener()
        browsers = [ServiceBrowser(zc, t, listener) for t in types]
        await asyncio.sleep(timeout)
        for b in browsers:
            b.cancel()
        zc.close()
    except Exception as exc:
        logger.debug("mdns browse failed: %s", exc)
        return {}
    return found


def classify_device(
    *,
    ip: str,
    mac: str | None,
    hostname: str | None,
    vendor: str | None,
    brand: str | None,
    notes: dict,
    local_ip: str | None = None,
) -> tuple[str | None, str | None, str | None]:
    """Return (device_type, os_guess, model_hint)."""
    host = (hostname or "").lower()
    vend = (vendor or "").lower()
    brand_l = (brand or "").lower()
    mdns_services = notes.get("mdns_services") or []
    if isinstance(mdns_services, str):
        mdns_services = [mdns_services]
    blob = " ".join(
        [
            host,
            vend,
            brand_l,
            str(notes.get("server", "")),
            str(notes.get("ssdp_server", "")),
            str(notes.get("ssdp_st", "")),
            str(notes.get("mdns_type", "")),
            str(notes.get("mdns_name", "")),
            " ".join(str(x) for x in mdns_services),
            str(notes.get("model_hint", "")),
        ]
    ).lower()

    device_type = None
    os_guess = None
    model = None

    # Prefer explicit model hints from host mDNS first.
    if notes.get("model_hint"):
        model = str(notes["model_hint"])[:80]

    last = ip.rsplit(".", 1)[-1]
    if local_ip and ip == local_ip:
        device_type = "laptop"
        if "apple" in vend or "apple" in brand_l:
            os_guess = "macOS"
    if last in {"1", "254"} or any(x in host for x in ("router", "gateway", "modem", "fw", "humax", "eero", "orbi")):
        device_type = device_type or "router"

    # Service-type driven classification (Fing-like).
    svc = " ".join(str(x) for x in mdns_services).lower() + " " + str(notes.get("mdns_type", "")).lower()
    if any(x in svc for x in ("_airplay", "_raop", "_companion-link", "_sleep-proxy")):
        device_type = device_type or "apple-device"
        os_guess = os_guess or "Apple"
        if "apple tv" in blob or "appletv" in blob or "_airplay" in svc:
            model = model or "Apple TV / AirPlay device"
    if "_googlecast" in svc or "chromecast" in blob:
        device_type = "media"
        model = model or "Chromecast / Google Cast"
        os_guess = os_guess or "Cast OS"
    if any(x in svc for x in ("_ipp", "_printer", "_pdl-datastream", "_scanner")):
        device_type = device_type or "printer"
    if any(x in svc for x in ("_smb", "_afpovertcp", "_adisk", "_device-info")):
        if "macbook" in blob or "imac" in blob:
            device_type = device_type or "laptop"
            os_guess = os_guess or "macOS"
        else:
            device_type = device_type or "computer"
    if "_hap" in svc or "homekit" in blob:
        device_type = device_type or "iot"
        model = model or "HomeKit accessory"
    if "_spotify-connect" in svc:
        device_type = device_type or "media"

    if any(x in blob for x in ("iphone", "ipad", "android", "galaxy", "pixel")):
        device_type = "phone"
        if "iphone" in blob:
            os_guess = "iOS"
            model = model or "iPhone"
        elif "ipad" in blob:
            os_guess = "iPadOS"
            model = model or "iPad"
        elif "android" in blob or "galaxy" in blob or "pixel" in blob:
            os_guess = "Android"
    if any(x in blob for x in ("macbook", "imac", "mac-mini", "mac mini", "desktop", "laptop", "this-laptop")):
        device_type = device_type or "laptop"
        if "apple" in brand_l or "apple" in vend or "macbook" in blob:
            os_guess = os_guess or "macOS"
            if "macbook" in blob:
                model = model or "MacBook"
            elif "imac" in blob:
                model = model or "iMac"
            elif "mac-mini" in blob or "mac mini" in blob:
                model = model or "Mac mini"
    if any(x in blob for x in ("printer", "ipp", "jetdirect", "epson", "hp ", "canon", "brother")):
        device_type = device_type or "printer"
    if any(x in blob for x in ("tv", "roku", "firetv", "bravia", "chromecast", "appletv", "airplay", "googlecast", "shield")):
        device_type = device_type or "media"
        if "chromecast" in blob or "googlecast" in blob:
            model = model or "Chromecast"
        if "appletv" in blob or ("airplay" in blob and "tv" in blob):
            model = model or "Apple TV"
        if "roku" in blob:
            model = model or "Roku"
    if any(x in blob for x in ("nas", "synology", "qnap", "truenas", "diskstation", "time capsule")):
        device_type = device_type or "nas"
    if any(x in blob for x in ("hue", "nest", "smartthings", "tuya", "iot", "esp", "shelly", "camera", "ring", "ecobee", "homekit")):
        device_type = device_type or "iot"
    if any(x in blob for x in ("raspberry", "pi-hole", "ubuntu", "debian", "homeassistant")):
        device_type = device_type or "server"
        os_guess = os_guess or "Linux"
    if "windows" in blob or notes.get("netbios"):
        os_guess = os_guess or "Windows"
        device_type = device_type or "computer"
    if "apple" in brand_l or "apple" in vend:
        if not device_type:
            device_type = "apple-device"
        if not os_guess and device_type == "phone":
            os_guess = "iOS"
    if "samsung" in brand_l:
        device_type = device_type or "phone"
    if "google" in brand_l and not device_type:
        device_type = "iot"
    if not device_type:
        device_type = "unknown"

    if not model and hostname and hostname not in {"this-laptop"} and "." not in hostname:
        if len(hostname) < 40:
            model = hostname

    return device_type, os_guess, model


async def snmp_sysdescr(ip: str, timeout: float = 0.7) -> str | None:
    """Best-effort SNMPv2c public get for sysDescr — no write community abuse."""
    # Minimal SNMPv2c GET for 1.3.6.1.2.1.1.1.0 (sysDescr)
    payload = bytes.fromhex(
        "302902010104067075626c6963"  # version=1 (v2c), community=public
        "a01c020404d2f0a0020100020100300e300c06082b060102010101000500"
    )
    try:
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        try:
            await loop.sock_sendto(sock, payload, (ip, 161))
            data, _ = await asyncio.wait_for(loop.sock_recvfrom(sock, 2048), timeout=timeout)
        finally:
            sock.close()
    except Exception:
        return None
    try:
        text = data.decode("latin-1", errors="ignore")
        printable = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in text)
        printable = re.sub(r"\s+", " ", printable).strip()
        # Drop protocol noise; keep a short descriptive slice
        for marker in ("Linux", "Windows", "Cisco", "Router", "Apple", "Synology", "Ubuntu"):
            idx = printable.find(marker)
            if idx >= 0:
                return printable[idx : idx + 80].strip()
        return printable[-80:] if printable else None
    except Exception:
        return None


async def smb_port_hint(ip: str, timeout: float = 0.5) -> bool:
    """TCP connect to 445 only — presence hint, no SMB dialect negotiation."""
    try:
        _reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, 445), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def _noop_none() -> None:
    return None


async def _noop_dict() -> dict:
    return {}


async def _noop_false() -> bool:
    return False


async def enrich_host(
    ip: str,
    mac: str | None = None,
    hostname: str | None = None,
    vendor: str | None = None,
    local_ip: str | None = None,
    probes: ProbeFlags | None = None,
) -> Enrichment:
    flags = probes or ProbeFlags.all_enabled()
    result = Enrichment(hostname=hostname, vendor=vendor)
    if not result.vendor:
        result.vendor = vendor_from_mac(mac)
    result.brand = brand_from_vendor(result.vendor)

    dns_name, nb_name, http_info, ssdp_info, mdns_info, snmp_desc, smb_open = await asyncio.gather(
        reverse_dns(ip) if flags.dns else _noop_none(),
        netbios_name(ip) if flags.netbios else _noop_none(),
        http_server_header(ip) if flags.http else _noop_dict(),
        ssdp_probe(ip) if flags.ssdp else _noop_dict(),
        mdns_browse_host(ip) if flags.mdns else _noop_dict(),
        snmp_sysdescr(ip) if flags.snmp else _noop_none(),
        smb_port_hint(ip) if flags.smb else _noop_false(),
    )

    if dns_name:
        result.hostname = result.hostname or dns_name
        _add_proto(result, "dns")
        result.notes["dns"] = dns_name
    if nb_name:
        result.hostname = result.hostname or nb_name
        _add_proto(result, "netbios")
        result.notes["netbios"] = nb_name
    if http_info:
        _add_proto(result, "http")
        result.notes.update(http_info)
        server = str(http_info.get("server", "")).lower()
        if "ubuntu" in server or "apache" in server or "nginx" in server:
            result.os_guess = result.os_guess or "Linux"
        if "microsoft" in server or "iis" in server:
            result.os_guess = result.os_guess or "Windows"
    if ssdp_info:
        _add_proto(result, "upnp")
        result.notes.update(ssdp_info)
    if mdns_info:
        _add_proto(result, "mdns")
        result.notes.update(mdns_info)
        if mdns_info.get("mdns_name") and not result.hostname:
            result.hostname = mdns_info["mdns_name"]
        if mdns_info.get("mdns_server") and not result.hostname:
            result.hostname = mdns_info["mdns_server"]
    if snmp_desc:
        _add_proto(result, "snmp")
        result.notes["snmp_sysdescr"] = snmp_desc[:120]
        lower = snmp_desc.lower()
        if "linux" in lower:
            result.os_guess = result.os_guess or "Linux"
        if "windows" in lower:
            result.os_guess = result.os_guess or "Windows"
        if "cisco" in lower or "router" in lower:
            result.device_type = result.device_type or "router"
    if smb_open:
        _add_proto(result, "smb")
        result.notes["smb_445"] = "open"
        result.os_guess = result.os_guess or "Windows"
        result.device_type = result.device_type or "computer"

    dtype, os_guess, model = classify_device(
        ip=ip,
        mac=mac,
        hostname=result.hostname,
        vendor=result.vendor,
        brand=result.brand,
        notes=result.notes,
        local_ip=local_ip,
    )
    result.device_type = dtype
    result.os_guess = result.os_guess or os_guess
    result.model = model

    # Special-case laptop label
    if hostname == "this-laptop" or (local_ip and ip == local_ip):
        result.hostname = result.hostname or "this-laptop"
        result.device_type = "laptop"

    return result


async def enrich_many(
    hosts: list[tuple[str, str | None, str | None, str | None]],
    local_ip: str | None = None,
    concurrency: int = 16,
    probes: ProbeFlags | None = None,
) -> dict[str, Enrichment]:
    """hosts: list of (ip, mac, hostname, vendor)."""
    flags = probes or ProbeFlags.all_enabled()
    sem = asyncio.Semaphore(concurrency)
    out: dict[str, Enrichment] = {}

    async def one(ip: str, mac: str | None, hostname: str | None, vendor: str | None) -> None:
        async with sem:
            out[ip] = await enrich_host(ip, mac, hostname, vendor, local_ip=local_ip, probes=flags)

    await asyncio.gather(*(one(*h) for h in hosts))
    return out


def enrichment_to_json(e: Enrichment) -> str:
    return json.dumps({"notes": e.notes, "protocols": e.protocols}, default=str)
