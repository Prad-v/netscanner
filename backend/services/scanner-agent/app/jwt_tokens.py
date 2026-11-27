"""JWT access/refresh tokens for mobile and other dynamic clients."""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

import jwt

from app.config import Settings

TokenType = Literal["access", "refresh"]


class JwtError(ValueError):
    pass


def jwt_signing_key(settings: Settings) -> str:
    if settings.jwt_secret.strip():
        return settings.jwt_secret.strip()
    # Derive a stable HMAC key from the long-lived API token (not equal to the token itself).
    digest = hashlib.sha256(f"netscanner-jwt::{settings.api_token}".encode("utf-8")).hexdigest()
    return digest


def _now() -> datetime:
    return datetime.now(timezone.utc)


def issue_token_pair(
    settings: Settings,
    *,
    subject: str = "companion",
    client_id: str | None = None,
    device_name: str | None = None,
    role: str = "admin",
) -> dict[str, Any]:
    if not settings.jwt_enabled:
        raise JwtError("JWT auth is disabled")
    key = jwt_signing_key(settings)
    now = _now()
    jti = secrets.token_urlsafe(16)
    role_norm = role if role in {"admin", "viewer"} else "admin"
    base_claims = {
        "iss": settings.jwt_issuer,
        "sub": subject or "companion",
        "iat": int(now.timestamp()),
        "jti": jti,
        "role": role_norm,
    }
    if client_id:
        base_claims["cid"] = client_id
    if device_name:
        base_claims["device"] = device_name

    access_exp = now + timedelta(seconds=max(60, settings.jwt_access_ttl_sec))
    refresh_exp = now + timedelta(seconds=max(300, settings.jwt_refresh_ttl_sec))

    access = jwt.encode(
        {**base_claims, "typ": "access", "exp": int(access_exp.timestamp())},
        key,
        algorithm="HS256",
    )
    refresh = jwt.encode(
        {**base_claims, "typ": "refresh", "exp": int(refresh_exp.timestamp()), "jti": secrets.token_urlsafe(16)},
        key,
        algorithm="HS256",
    )
    return {
        "access_token": access,
        "refresh_token": refresh,
        "token_type": "bearer",
        "expires_in": int((access_exp - now).total_seconds()),
        "refresh_expires_in": int((refresh_exp - now).total_seconds()),
        "role": role_norm,
    }


def decode_token(settings: Settings, token: str, *, expected_type: TokenType | None = None) -> dict[str, Any]:
    if not settings.jwt_enabled:
        raise JwtError("JWT auth is disabled")
    try:
        claims = jwt.decode(
            token,
            jwt_signing_key(settings),
            algorithms=["HS256"],
            issuer=settings.jwt_issuer,
            options={"require": ["exp", "iat", "sub", "typ"]},
        )
    except jwt.PyJWTError as exc:
        raise JwtError(str(exc)) from exc
    typ = claims.get("typ")
    if expected_type and typ != expected_type:
        raise JwtError(f"Expected {expected_type} token, got {typ}")
    return claims


def refresh_access_token(settings: Settings, refresh_token: str) -> dict[str, Any]:
    claims = decode_token(settings, refresh_token, expected_type="refresh")
    return issue_token_pair(
        settings,
        subject=str(claims.get("sub") or "companion"),
        client_id=claims.get("cid"),
        device_name=claims.get("device"),
        role=str(claims.get("role") or "admin"),
    )
