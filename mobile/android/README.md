# Android companion (Expo)

Prefer the shared Expo app under [`../expo`](../expo) for Android — same API client as iOS Expo fallback.

## Run on Android

```bash
make device-android
# or
make expo   # choose Android in Expo Go / emulator
```

## Capabilities (parity with dashboard)

- Overview metrics + device list
- Trust / Guest / Block via `POST /api/v1/devices/{id}/disposition`
- Health report + timeline screens (see Expo `App.tsx`)
- `POST /api/v1/push/register` on launch when a notify webhook/topic is configured
- JWT bootstrap from API token (`/api/v1/auth/token`)

## Native Kotlin sketch

A full Jetpack Compose rewrite is optional. If you add one:

1. Store agent URL + token in EncryptedSharedPreferences / Keystore
2. Use OkHttp/Retrofit against `/api/v1/*`
3. Allow cleartext to private LAN IPs only in debug builds

Do **not** ship raw socket LAN scanners — rely on the home agent API.
