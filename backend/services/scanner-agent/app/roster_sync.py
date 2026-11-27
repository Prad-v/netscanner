"""Encrypted roster backup (labels / trust / owners) — local-first sync."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import zlib
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.identity import new_stable_id, record_mac_history
from app.models import Device, DeviceMacHistory

FORMAT = "netscanner-roster-v1"
ITERATIONS = 100_000


def _derive(passphrase: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, ITERATIONS, dklen=32)


def _xor(data: bytes, key: bytes) -> bytes:
    out = bytearray(len(data))
    for i, b in enumerate(data):
        out[i] = b ^ key[i % len(key)]
    return bytes(out)


def encrypt_blob(passphrase: str, payload: dict[str, Any]) -> tuple[str, str]:
    salt = secrets.token_bytes(16)
    key = _derive(passphrase, salt)
    raw = zlib.compress(json.dumps(payload, default=str).encode("utf-8"))
    cipher = _xor(raw, key)
    tag = hmac.new(key, cipher, hashlib.sha256).digest()
    blob = base64.urlsafe_b64encode(tag + cipher).decode("ascii")
    return blob, base64.urlsafe_b64encode(salt).decode("ascii")


def decrypt_blob(passphrase: str, ciphertext: str, salt_b64: str) -> dict[str, Any]:
    salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
    key = _derive(passphrase, salt)
    packed = base64.urlsafe_b64decode(ciphertext.encode("ascii"))
    tag, cipher = packed[:32], packed[32:]
    expect = hmac.new(key, cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expect):
        raise ValueError("invalid passphrase or corrupt blob")
    raw = zlib.decompress(_xor(cipher, key))
    data = json.loads(raw.decode("utf-8"))
    if data.get("format") != FORMAT:
        raise ValueError("unsupported roster format")
    return data


async def export_roster(session: AsyncSession, settings: Settings) -> dict[str, str]:
    passphrase = (settings.sync_passphrase or settings.api_token or "").strip()
    if not passphrase:
        raise ValueError("Set sync_passphrase (or rely on api_token) before export")
    devices = list((await session.execute(select(Device))).scalars().all())
    hist = list((await session.execute(select(DeviceMacHistory))).scalars().all())
    by_dev: dict[int, list[str]] = {}
    for h in hist:
        by_dev.setdefault(h.device_id, []).append(h.mac)
    payload = {
        "format": FORMAT,
        "devices": [
            {
                "stable_id": d.stable_id or new_stable_id(),
                "mac": d.mac,
                "display_name": d.display_name,
                "owner": d.owner,
                "is_known": d.is_known,
                "is_trusted": d.is_trusted,
                "alert_muted": bool(getattr(d, "alert_muted", False)),
                "notes": d.notes,
                "mac_history": by_dev.get(d.id, []),
            }
            for d in devices
        ],
    }
    ciphertext, salt = encrypt_blob(passphrase, payload)
    return {
        "format": FORMAT,
        "ciphertext": ciphertext,
        "salt": salt,
        "message": f"Exported {len(devices)} device label(s)",
    }


async def import_roster(
    session: AsyncSession,
    settings: Settings,
    *,
    ciphertext: str,
    salt: str,
    passphrase: str | None = None,
) -> dict[str, int | str]:
    secret = (passphrase or settings.sync_passphrase or settings.api_token or "").strip()
    if not secret:
        raise ValueError("passphrase required")
    data = decrypt_blob(secret, ciphertext, salt)
    created = 0
    updated = 0
    for entry in data.get("devices") or []:
        mac = (entry.get("mac") or "").lower()
        stable = entry.get("stable_id")
        device = None
        if stable:
            device = (
                await session.execute(select(Device).where(Device.stable_id == stable))
            ).scalar_one_or_none()
        if device is None and mac:
            device = (
                await session.execute(select(Device).where(Device.mac == mac))
            ).scalar_one_or_none()
        if device is None:
            # Labels-only restore: skip unknown MACs (no inventing ghost devices)
            continue
        device.display_name = entry.get("display_name") or device.display_name
        device.owner = entry.get("owner") or device.owner
        if "is_known" in entry:
            device.is_known = bool(entry["is_known"])
        if "is_trusted" in entry:
            device.is_trusted = bool(entry["is_trusted"])
        if "alert_muted" in entry:
            device.alert_muted = bool(entry["alert_muted"])
        if entry.get("notes") is not None:
            device.notes = entry.get("notes")
        if stable and not device.stable_id:
            device.stable_id = stable
        for old_mac in entry.get("mac_history") or []:
            await record_mac_history(session, device_id=device.id, mac=old_mac)
        updated += 1
    await session.commit()
    return {"updated": updated, "created": created, "message": f"Restored labels on {updated} device(s)"}
