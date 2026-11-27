"""Local household users with admin/viewer roles."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import HouseholdUser, utcnow

ITERATIONS = 120_000


def hash_password(password: str, *, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS)
    return f"pbkdf2_sha256${ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters_s, salt_hex, digest_hex = stored.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iters = int(iters_s)
        salt = bytes.fromhex(salt_hex)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
        return hmac.compare_digest(digest.hex(), digest_hex)
    except Exception:
        return False


async def list_users(session: AsyncSession) -> list[HouseholdUser]:
    return list(
        (await session.execute(select(HouseholdUser).order_by(HouseholdUser.username))).scalars().all()
    )


async def get_user_by_username(session: AsyncSession, username: str) -> HouseholdUser | None:
    return (
        await session.execute(select(HouseholdUser).where(HouseholdUser.username == username))
    ).scalar_one_or_none()


async def create_user(
    session: AsyncSession,
    *,
    username: str,
    password: str,
    role: str = "viewer",
) -> HouseholdUser:
    if await get_user_by_username(session, username):
        raise ValueError("username already exists")
    if role not in {"admin", "viewer"}:
        raise ValueError("role must be admin or viewer")
    row = HouseholdUser(
        username=username.strip(),
        password_hash=hash_password(password),
        role=role,
        created_at=utcnow(),
        updated_at=utcnow(),
    )
    session.add(row)
    await session.commit()
    await session.refresh(row)
    return row


async def update_user(
    session: AsyncSession,
    user_id: int,
    *,
    password: str | None = None,
    role: str | None = None,
) -> HouseholdUser:
    row = await session.get(HouseholdUser, user_id)
    if not row:
        raise LookupError("user not found")
    if password:
        row.password_hash = hash_password(password)
    if role:
        if role not in {"admin", "viewer"}:
            raise ValueError("role must be admin or viewer")
        row.role = role
    row.updated_at = utcnow()
    await session.commit()
    await session.refresh(row)
    return row


async def delete_user(session: AsyncSession, user_id: int) -> None:
    row = await session.get(HouseholdUser, user_id)
    if not row:
        raise LookupError("user not found")
    admins = (
        await session.execute(select(HouseholdUser).where(HouseholdUser.role == "admin"))
    ).scalars().all()
    if row.role == "admin" and len(admins) <= 1:
        raise ValueError("cannot delete the last admin")
    await session.delete(row)
    await session.commit()


async def authenticate(session: AsyncSession, username: str, password: str) -> HouseholdUser | None:
    row = await get_user_by_username(session, username)
    if not row:
        return None
    if not verify_password(password, row.password_hash):
        return None
    return row
