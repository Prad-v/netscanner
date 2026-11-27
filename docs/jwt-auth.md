# JWT auth for mobile clients

The scanner agent accepts two credential styles:

1. **Static API token** — `X-API-Token: <NETSCANNER_API_TOKEN>` (dashboard, scripts, bootstrap)
2. **JWT Bearer** — `Authorization: Bearer <access_token>` (mobile companions)

Mobile apps should exchange the long-lived API token **once**, store the refresh token securely, and send short-lived access tokens on every API call.

## Endpoints

### `GET /api/v1/auth/health`

Unauthenticated. Returns whether JWT is enabled and TTL settings.

### `POST /api/v1/auth/token`

Requires `X-API-Token`. Issues an access + refresh pair.

```http
POST /api/v1/auth/token
X-API-Token: <NETSCANNER_API_TOKEN>
Content-Type: application/json

{
  "client_id": "expo",
  "device_name": "Alex iPhone",
  "subject": "companion"
}
```

Response:

```json
{
  "access_token": "eyJ…",
  "refresh_token": "eyJ…",
  "token_type": "bearer",
  "expires_in": 3600,
  "refresh_expires_in": 2592000
}
```

### `POST /api/v1/auth/refresh`

No API token needed — body carries the refresh JWT.

```json
{ "refresh_token": "eyJ…" }
```

Returns a new access + refresh pair (rotation).

## Calling protected APIs

```http
GET /api/v1/overview
Authorization: Bearer <access_token>
```

The dashboard can keep using `X-API-Token`; both work on the same routes.

## Environment

| Variable | Default | Notes |
|----------|---------|--------|
| `NETSCANNER_JWT_ENABLED` | `true` | Set `false` to disable JWT minting/validation |
| `NETSCANNER_JWT_SECRET` | _(empty)_ | HMAC key; if empty, derived from `NETSCANNER_API_TOKEN` |
| `NETSCANNER_JWT_ISSUER` | `netscanner` | Must match token `iss` claim |
| `NETSCANNER_JWT_ACCESS_TTL_SEC` | `3600` | Access token lifetime (min 60s) |
| `NETSCANNER_JWT_REFRESH_TTL_SEC` | `2592000` | Refresh lifetime (~30 days, min 300s) |

`NETSCANNER_API_TOKEN` remains the bootstrap secret and is **not** moved into SQLite.

## Household users

When users exist (`POST /api/v1/users`), `POST /api/v1/auth/token` accepts JSON `{ "username", "password" }` and returns a JWT with `role` (`admin`|`viewer`). Viewers cannot change settings, firewall, disposition, or sync.

API-token bootstrap still issues an **admin** JWT.

## Mobile clients

- **Expo / TypeScript**: `mobile/shared/netscannerClient.ts` — `loginWithApiToken()` then auto-refresh on 401.
- **Native iOS**: `APIClient.loginWithApiToken()`; JWT pair stored in Keychain.

## Security notes

- Prefer Tailscale / LAN-only exposure of the agent.
- Rotate `NETSCANNER_API_TOKEN` if a phone is lost **and** you stored the API token on device; JWTs alone expire with refresh TTL.
- Set an explicit `NETSCANNER_JWT_SECRET` in production so rotating the API token does not invalidate all JWTs unexpectedly (or accept that derived-secret rotation does).
