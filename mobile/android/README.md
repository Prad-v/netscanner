# Android companion (Kotlin sketch)

Create an Android app (Jetpack Compose) that:

1. Stores agent URL + token in EncryptedSharedPreferences / Keystore
2. Uses OkHttp/Retrofit against `/api/v1/*`
3. Allows cleartext to private LAN IPs only in debug builds via network security config

Do not ship raw socket LAN scanners — rely on the home agent API.
