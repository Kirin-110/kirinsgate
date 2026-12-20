# Kirins;Gate Android (Root Edition) — Architecture & Roadmap

## 1. Design Decisions

- **Target platform:** **Root-only** (no limited non-root/Shizuku compromises).
- **Target Android versions:** Android 16 (API 36) and Android 17 (API 37) with **Magisk** (also fully compatible with **KernelSU** and **APatch**).
- **Two-layer stack:**
  1. **Magisk / KernelSU / APatch module (`.zip`)** bundling a native Go root daemon (`GOOS=linux GOARCH=arm64 CGO_ENABLED=0`) — per-UID `iptables`/`ip6tables` kill-switch, `SIGSTOP`/cgroup freeze + `am force-stop`, Linux `netlink` monitoring, hybrid DNS leak protection, quiet `--canary`, and HWID telemetry to self-hosted `kirinsgate_cloud.py`.
  2. **Single APK (`Kotlin + Jetpack Compose`)** — serves as both the Control Panel UI (plus Quick Settings Tile) and a scoped **LSPosed module** for per-app mobile sensor/radio spoofing strictly inside protected apps.
- **Monorepo placement:** lives inside this repository (`cmd/kirinsgate-android/`, `internal/android/`, `android/`) so the Android daemon directly reuses `internal/guard`, `internal/config`, `internal/netwatch`, and `internal/app` without code duplication, while keeping desktop Go builds (`go test -race ./...`, `GOOS=windows GOARCH=amd64 go build ./...`) completely isolated and fast.

---

## 2. Repository Structure

```text
kirinsgate/
├── cmd/
│   ├── kirinsgate/                  # Desktop binary (Linux/Windows)
│   ├── kg-dns/                      # Self-hosted DNS whoami server
│   └── kirinsgate-android/          # Android root daemon entry point (Go arm64)
├── internal/
│   ├── app/                         # Shared telemetry, HWID, canary, runner
│   ├── config/                      # Shared config.yaml & Build* ldflags
│   ├── guard/                       # Shared state machine (OK/Suspect/Blocked)
│   ├── netwatch/                    # Shared IP/Geo/DNS/netlink checks
│   └── android/                     # Android root drivers (iptables, packages/UID, procs, stealth, IPC)
├── android/                         # Self-contained Gradle project (Kotlin + Compose + LSPosed)
│   ├── app/                         # Unified APK: Compose UI + QS Tile + scoped LSPosed hooks
│   └── magisk-module/               # Magisk/KernelSU/APatch module template (module.prop, service.sh, etc.)
├── docs/
│   └── ANDROID_ARCHITECTURE.md      # This document
├── server/
│   └── kirinsgate_cloud.py          # Supports os="android" alongside windows/linux/darwin
└── dist/android/                    # Gitignored private build outputs (.zip + signed .apk)
```

---

## 3. Two-Layer Technical Architecture

```mermaid
flowchart LR
    subgraph RootLayer["Layer 1: Magisk Module (root, outside app processes)"]
        D["kirinsgate-daemon (Go arm64)"]
        FW["iptables / ip6tables (KG_OUT, KG_OUT6)"]
        PR["SIGSTOP / cgroup / am force-stop"]
        ST["Module SharedPreferences (stealth profile)"]
        D --> FW
        D --> PR
        D --> ST
    end

    subgraph AppLayer["Layer 2: Unified APK (UI + LSPosed)"]
        UI["Compose UI + QS Tile"]
        XP["LSPosed Hooks (protected app scope only)"]
    end

    UI <-->|"HTTP 127.0.0.1 + token"| D
    ST -->|"XSharedPreferences (SELinux-safe)"| XP
    D -->|"POST /api/telemetry (HWID, os=android)"| VPS["kirinsgate_cloud.py"]
```

### Layer 1 — Go Root Daemon (`cmd/kirinsgate-android/` + `internal/android/`)
- **Kernel-level network kill-switch (primary):**
  - Creates isolated chains `KG_OUT` (IPv4) and `KG_OUT6` (IPv6) jumped from `OUTPUT` (`iptables -w -I OUTPUT 1 -j KG_OUT`), leaving Android `netd`/`bw_*`/`fw_*` chains untouched.
  - In `Starting` / `Suspect` / `Blocked`, inserts `-m owner --uid-owner <uid> -j DROP` per protected app UID (and enforces `ip6tables` DROP against direct carrier IPv6 leaks).
  - Instant reaction (< 5–10 ms) to `tun0` up/down, Wi-Fi ↔ LTE switches, and Doze wakeups via Linux `netlink`.
- **Process control:**
  - Resolves package names (`com.openai.chatgpt`, `com.anthropic.claude`, etc.) to UIDs via `/data/system/packages.list` and PIDs via `/proc/<pid>/status`.
  - `Suspect`: `SIGSTOP` all PIDs of the target UID.
  - `Blocked` (after grace): `am force-stop <package>` while holding `iptables DROP` to block background relaunches (FCM / WorkManager).
- **Stealth profile synchronization:**
  - Once VPN country is verified (e.g., `LV`), atomically updates the stealth profile (`country`, `timezone`, `locale`, `lat/lon` with micro-jitter, `mcc`/`mnc`, `operator_name`, `enabled_flags`) for the LSPosed layer.
- **Hybrid DNS & calibration:**
  - Directly reuses v0.2.0 hybrid DNS leak protection (`dns_blocked_countries`, `home_country`, `dns_check: off/warn/block/strict`, without-VPN calibration) and HWID telemetry (`os: "android"`).

### Layer 2 — Unified APK (`android/` = Compose UI + LSPosed Module)
- **Strict per-app scoping:** LSPosed loads hooks **only** into selected protected apps. System processes, telephony/dialer, navigation, banking apps, and Google Play Services (`com.google.android.gms`) are never hooked.
- **7 mobile leak vectors covered:**
  1. **SIM & cellular (`TelephonyHooks`):** `getSimCountryIso`, `getNetworkCountryIso`, `getSimOperator` (MCC/MNC), `getSimOperatorName`, `getNetworkOperatorName`, `SubscriptionInfo`, empty `getAllCellInfo` / `getCellLocation`.
  2. **Wi-Fi environment (`WifiHooks`):** empty `getScanResults()` (prevents BSSID geolocation), sanitized BSSID/SSID in `getConnectionInfo()`.
  3. **Geolocation (`LocationHooks`):** VPN-country city coordinates with subtle jitter in `LocationManager` and client-side `FusedLocationProviderClient`, clearing `isMock()` / `isFromMockProvider()` → `false`, empty `GnssStatus` / NMEA.
  4. **Timezone & locale (`TimeLocaleHooks`):** per-app `TimeZone.getDefault()` and `Locale`/`Configuration` matching the VPN country (automatically reflected inside `WebView` and JS `Intl.DateTimeFormat`).
  5. **Network interfaces & VPN flag (`NetworkHooks`):** hiding real `wlan0`/`rmnet*` addresses in `NetworkInterface` (WebRTC protection) + optional hiding of `NetworkCapabilities.TRANSPORT_VPN`.
  6. **Bluetooth / BLE beacons (`BluetoothHooks`):** empty `BluetoothLeScanner` results inside protected apps.
  7. **Device identifiers (`IdentityHooks`):** optional per-app `Settings.Secure.ANDROID_ID` isolation and zeroed Advertising ID (GAID).

---

## 4. Android 16 (API 36) & Android 17 (API 37) + Magisk Guardrails

1. **16 KB kernel page size:** static Go `arm64` binaries (`CGO_ENABLED=0`) are 16 KB page-size safe. Any future native `.so` libraries must be linked with `-Wl,-z,max-page-size=16384`.
2. **ART resilience on Android 16/17:**
   - Recommended LSPosed stack: **JingMatrix/LSPosed** over Magisk Zygisk / **Zygisk Next** / **ReZygisk**.
   - Every hook MUST be wrapped in `runCatching` via `HookTelemetry`. If an Android 17 internal signature changes, the target app never crashes; instead a structured `hook_failed` event (method name + `sdk_int`) is reported to the daemon and telemetry.
   - Layer 1 (Go root daemon + `iptables-nft` + `SIGSTOP`) has zero ART dependency and works across Android 14–17.
3. **`iptables-nft` & `netd`/eBPF compatibility:** use `iptables -w` / `ip6tables -w` with dedicated `KG_OUT` / `KG_OUT6` chains, cleanly flushed and unhooked on daemon exit or module uninstall.
4. **Play Integrity & SELinux hygiene:**
   - Never hook `com.google.android.gms` or `system_server`.
   - Exchange stealth profiles via LSPosed `XSharedPreferences` inside the Kirins;Gate APK's own preferences (SELinux-safe; protected apps never touch `/data/adb/`).
   - Recommended stealth companion setup on rooted devices: Magisk + Zygisk Next/ReZygisk + Shamiko/Zygisk Assistant + Hide My Applist.

---

## 5. Implementation Stages

- **Stage 0 (Repository & Server Setup):** `docs/ANDROID_ARCHITECTURE.md`, `android/README.md`, `server/kirinsgate_cloud.py` (`"android"` in `OSES`), workspace agent skills (`android-dev`, `android-builder`).
- **Stage 1 (MVP — Magisk Root Daemon):** `cmd/kirinsgate-android/`, `internal/android/` (`firewall.go`, `apps.go`, `procs.go`, `ipc.go`, `stealth.go`, `hwid_android.go`), `android/magisk-module/`, unit tests, private `dist/android/kirinsgate-android-magisk.zip`, ADB validation on Android 16 & 17.
- **Stage 2 (Unified APK — Compose UI + LSPosed Spoofer):** Gradle project in `android/` (UI, Quick Settings Tile, DNS calibration, 7 hook groups with `HookTelemetry`), signed `dist/android/kirinsgate-android.apk`, live Play Integrity & leak tests on Android 16 & 17.
