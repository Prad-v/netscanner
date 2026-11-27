from fastapi import Depends, HTTPException, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

from app.config import Settings, get_settings
from app.jwt_tokens import JwtError, decode_token

api_key_header = APIKeyHeader(name="X-API-Token", auto_error=False)
bearer_scheme = HTTPBearer(auto_error=False)


async def require_token(
    api_key: str | None = Security(api_key_header),
    bearer: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
    settings: Settings = Depends(get_settings),
) -> dict:
    """Accept either static X-API-Token or Authorization: Bearer <JWT access>."""
    # 1) JWT Bearer access token (preferred for mobile)
    if settings.jwt_enabled and bearer and bearer.scheme.lower() == "bearer" and bearer.credentials:
        try:
            claims = decode_token(settings, bearer.credentials, expected_type="access")
            return {"auth": "jwt", "claims": claims, "role": claims.get("role") or "admin"}
        except JwtError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid JWT: {exc}",
            ) from exc

    # 2) Long-lived agent API token (dashboard / bootstrap) — full admin
    if api_key and api_key == settings.api_token:
        return {"auth": "api_token", "role": "admin"}

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing credentials (X-API-Token or Bearer JWT)",
    )


async def require_admin(auth: dict = Depends(require_token)) -> dict:
    if (auth or {}).get("role") != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin role required")
    return auth
