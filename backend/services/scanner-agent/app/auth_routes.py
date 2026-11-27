"""Auth endpoints that bootstrap JWT sessions from the static API token."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, Field

from app.config import Settings, get_settings
from app.jwt_tokens import JwtError, issue_token_pair, refresh_access_token

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class TokenRequest(BaseModel):
    client_id: str | None = Field(default=None, max_length=128)
    device_name: str | None = Field(default=None, max_length=128)
    subject: str | None = Field(default=None, max_length=128)


class RefreshRequest(BaseModel):
    refresh_token: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    refresh_expires_in: int


def _require_api_token(api_key: str | None, settings: Settings) -> None:
    if not api_key or api_key != settings.api_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Valid X-API-Token required to issue JWT sessions",
        )


@router.post("/token", response_model=TokenResponse)
async def issue_jwt(
    body: TokenRequest | None = None,
    x_api_token: str | None = Header(default=None, alias="X-API-Token"),
    settings: Settings = Depends(get_settings),
) -> TokenResponse:
    """Exchange the long-lived agent API token for access + refresh JWTs."""
    if not settings.jwt_enabled:
        raise HTTPException(status_code=503, detail="JWT auth is disabled on this agent")
    _require_api_token(x_api_token, settings)
    req = body or TokenRequest()
    try:
        pair = issue_token_pair(
            settings,
            subject=req.subject or "companion",
            client_id=req.client_id,
            device_name=req.device_name,
        )
    except JwtError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return TokenResponse(**pair)


@router.post("/refresh", response_model=TokenResponse)
async def refresh_jwt(
    body: RefreshRequest,
    settings: Settings = Depends(get_settings),
) -> TokenResponse:
    """Rotate access (+ refresh) tokens using a valid refresh JWT."""
    if not settings.jwt_enabled:
        raise HTTPException(status_code=503, detail="JWT auth is disabled on this agent")
    try:
        pair = refresh_access_token(settings, body.refresh_token)
    except JwtError as exc:
        raise HTTPException(status_code=401, detail=f"Invalid refresh token: {exc}") from exc
    return TokenResponse(**pair)


@router.get("/health")
async def auth_health(settings: Settings = Depends(get_settings)) -> dict[str, object]:
    return {
        "jwt_enabled": settings.jwt_enabled,
        "access_ttl_sec": settings.jwt_access_ttl_sec,
        "refresh_ttl_sec": settings.jwt_refresh_ttl_sec,
        "issuer": settings.jwt_issuer,
    }
