# Kirins;Gate Android (Root Edition)

Root-only Android companion for Kirins;Gate targeting Android 16 (API 36) and Android 17 (API 37) with Magisk / KernelSU / APatch + LSPosed.

- **Layer 1 (`../cmd/kirinsgate-android`, `../internal/android`, `magisk-module/`):** Native Go `arm64` root daemon providing per-UID `iptables`/`ip6tables` kill-switch (`KG_OUT`/`KG_OUT6`), `SIGSTOP` + `am force-stop`, Linux `netlink` monitoring, hybrid DNS leak protection, and HWID telemetry.
- **Layer 2 (`app/`):** Single Kotlin / Jetpack Compose APK acting as both the Control Panel UI and a scoped LSPosed module for per-app SIM/Wi-Fi/GPS/TimeZone/Locale/BLE/VPN-flag spoofing.

See [docs/ANDROID_ARCHITECTURE.md](../docs/ANDROID_ARCHITECTURE.md) for the complete architecture, Android 16/17 guardrails, and staged roadmap.
