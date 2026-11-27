# Mobile app lock (Face ID / Apple / Google)

The native iOS companion **requires an unlock** before showing inventory, settings, or stored agent credentials. This is a **device gate** — it does not replace JWT/API-token auth to the home agent.

```text
App open → Face ID / Apple / Google unlock → existing agent JWT session
```

## Unlock methods

| Method | Setup | Notes |
|--------|--------|------|
| **Face ID / Touch ID / Passcode** | None (default) | Uses `LocalAuthentication`. Passcode fallback if biometrics unavailable. |
| **Sign in with Apple** | Automatic Signing + Apple Sign In capability | First unlock binds Apple user ID in Keychain; later unlocks must match. |
| **Google** | `NETSCANNER_GOOGLE_IOS_CLIENT_ID` (iOS OAuth client) | Optional. First unlock binds Google `sub` + email. |

App lock is **on by default**. Disabling it in Settings requires a Face ID / passcode confirmation. The app re-locks after ~15s in background.

## Enable Google Sign-In

1. In [Google Cloud Console](https://console.cloud.google.com/) create an **OAuth client ID** type **iOS** with bundle ID `com.kekaflow.netscanner`.
2. Export the client ID and redeploy:

```bash
export NETSCANNER_GOOGLE_IOS_CLIENT_ID="123456789-xxxx.apps.googleusercontent.com"
make device
```

3. On the lock screen, choose **Google**, sign in once to bind, then use Google to unlock.

Add the reversed client ID URL scheme as an authorized redirect if Google’s console requires it (`com.googleusercontent.apps.<prefix>`).

## Face ID / Apple

No extra env vars. On first `make device` / Xcode Run:

1. Allow **Face ID** when prompted (`NSFaceIDUsageDescription`).
2. For Apple: the Xcode project includes the **Sign in with Apple** entitlement (`NetScanner.entitlements`).

## Settings

In the companion → **Settings → App lock**:

- Toggle require unlock (biometric confirm to change)
- Pick unlock method
- **Lock now**

## Security model

- Unlock proves **device presence / chosen identity** on the phone.
- Agent API access still uses JWT after bootstrap with `NETSCANNER_API_TOKEN` ([jwt-auth.md](jwt-auth.md)).
- Lost phone: rotate `NETSCANNER_API_TOKEN`, clear Keychain by reinstalling, revoke Apple/Google bindings as needed.

## Expo

Expo Go can use `expo-local-authentication` for a biometric gate; Sign in with Apple / Google need a dev client / store build. Prefer `make device` (native) for full app lock.
