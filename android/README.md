# Kirins;Gate Android (Root Edition)

Root-only Android companion for Kirins;Gate targeting Android 16 (API 36) and Android 17 (API 37) with Magisk / KernelSU / APatch + LSPosed.

- **Layer 1 (`../cmd/kirinsgate-android`, `../internal/android`, `magisk-module/`):** Native Go `arm64` root daemon (`CGO_ENABLED=0`, 16 KB page-size safe) providing per-UID `iptables`/`ip6tables` kill-switch (`KG_OUT`/`KG_OUT6`), `SIGSTOP` + `am force-stop`, Linux `netlink` monitoring, hybrid DNS leak protection, and HWID telemetry.
- **Layer 2 (`app/`):** Unified Kotlin / Jetpack Compose APK (`com.kirinsgate.android`) acting as both the Control Panel UI + Quick Settings Tile and a scoped **LSPosed module** covering all 7 mobile leak vectors (SIM/cellular, Wi-Fi, GPS/GNSS, TimeZone/Locale, Network/VPN flag, BLE, Identity).
- **Canary Test App (`probe/`):** Standalone diagnostic APK (`com.kirinsgate.probe`, **Kirins;Gate Probe**) for safely testing both Layer 1 (`iptables DROP`, `SIGSTOP` freeze gaps, `am force-stop` PID restarts) and all 7 Layer 2 LSPosed hook groups (plus WebView JS timezone/locale), with local JSONL logging and one-tap Markdown/JSONL report export via Android SAF.

## Building the APKs

Requires JDK 21 and Android SDK (`platforms;android-36`, `build-tools;35.0.0`).

```bash
cd android
./gradlew testDebugUnitTest :app:assembleDebug :probe:assembleDebug
```

For release builds:
- Unsigned (open-source default): `./gradlew :app:assembleRelease :probe:assembleRelease`
- Signed (used by local private builds): export `KG_KEYSTORE_PATH`, `KG_KEYSTORE_PASSWORD`, `KG_KEY_ALIAS`, and `KG_KEY_PASSWORD`, then run `./gradlew :app:assembleRelease :probe:assembleRelease`.

## Verifying with Kirins;Gate Probe (`:probe`)

1. Install `Kirins;Gate Probe` (`com.kirinsgate.probe`) alongside Kirins;Gate.
2. Add `com.kirinsgate.probe` to protected apps in Kirins;Gate AND enable it in LSPosed Manager scope for Kirins;Gate.
3. Open **Kirins;Gate Probe**, run **Full Test** (plus **BLE Test**) to verify all 7 Layer 2 vectors and WebView JS timezone/locale.
4. Enable **Freeze Ticker (1s)** + **Auto-Ping IP (5s)**, toggle VPN off/on to verify `SIGSTOP` freeze gaps, `iptables DROP` blocks, and `am force-stop` PID restarts, then tap **Save Report (.md)** to export the full diagnostic report.

## LSPosed Manager Scope Rules

1. Enable **Kirins;Gate** in LSPosed Manager (JingMatrix/LSPosed recommended for Android 16/17).
2. Check **ONLY** the specific user apps you want to protect (for example `ChatGPT`, `Claude`, `Perplexity`, `Telegram`).
3. **NEVER** add `system_server`, `Android System`, or `Google Play Services` (`com.google.android.gms`) to the scope (the module also enforces a hard runtime blocklist).
4. Reboot or force-stop the selected apps once so the scoped hooks attach cleanly.

See [docs/ANDROID_ARCHITECTURE.md](../docs/ANDROID_ARCHITECTURE.md) for the complete architecture, Android 16/17 guardrails, and roadmap.
