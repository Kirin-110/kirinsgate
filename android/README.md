# Kirins;Gate Android (Root Edition)

Root-only Android companion for Kirins;Gate targeting Android 16 (API 36) and Android 17 (API 37) with Magisk / KernelSU / APatch + LSPosed.

- **Layer 1 (`../cmd/kirinsgate-android`, `../internal/android`, `magisk-module/`):** Native Go `arm64` root daemon (`CGO_ENABLED=0`, 16 KB page-size safe) providing per-UID `iptables`/`ip6tables` kill-switch (`KG_OUT`/`KG_OUT6`), `SIGSTOP` + `am force-stop`, Linux `netlink` monitoring, hybrid DNS leak protection, and HWID telemetry.
- **Layer 2 (`app/`):** Unified Kotlin / Jetpack Compose APK (`com.kirinsgate.android`) acting as both the Control Panel UI + Quick Settings Tile and a scoped **LSPosed module** covering all 7 mobile leak vectors (SIM/cellular, Wi-Fi, GPS/GNSS, TimeZone/Locale, Network/VPN flag, BLE, Identity).

## Building the APK

Requires JDK 21 and Android SDK (`platforms;android-36`, `build-tools;35.0.0`).

```bash
cd android
./gradlew testDebugUnitTest assembleDebug
```

For a release build:
- Unsigned (open-source default): `./gradlew assembleRelease`
- Signed (used by local private builds): export `KG_KEYSTORE_PATH`, `KG_KEYSTORE_PASSWORD`, `KG_KEY_ALIAS`, and `KG_KEY_PASSWORD`, then run `./gradlew assembleRelease`.

## LSPosed Manager Scope Rules

1. Enable **Kirins;Gate** in LSPosed Manager (JingMatrix/LSPosed recommended for Android 16/17).
2. Check **ONLY** the specific user apps you want to protect (for example `ChatGPT`, `Claude`, `Perplexity`, `Telegram`).
3. **NEVER** add `system_server`, `Android System`, or `Google Play Services` (`com.google.android.gms`) to the scope (the module also enforces a hard runtime blocklist).
4. Reboot or force-stop the selected apps once so the scoped hooks attach cleanly.

See [docs/ANDROID_ARCHITECTURE.md](../docs/ANDROID_ARCHITECTURE.md) for the complete architecture, Android 16/17 guardrails, and roadmap.
