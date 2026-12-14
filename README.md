# Kirins;Gate

Open-source, self-hostable application kill switch for **Linux** and **Windows** (GPL-3.0).  
Freezes chosen desktop apps, CLI agents, and browser AI tabs the instant your VPN drops, network changes, system sleeps, or an IP/IPv6/DNS/split-route leak is detected — with zero paywalls, zero mandatory logins, and **100% configurable self-hosted infrastructure**.

> Independent open-source fork based on the GPL-3.0 codebase originally published at `ef1m03/kordon` up to commit `e01c7c4` (03 Nov 2026). See [NOTICE](NOTICE) and [LICENSE](LICENSE).

---

## Features

### Core Protection (Linux + Windows)
- **Process-tree freeze (`SIGSTOP` / `NtSuspendProcess`)** — freezes apps and all child processes (MCP servers, `curl`, `git`, interpreters) with PID-reuse protection (`pidfd` on Linux, process handle creation time on Windows).
- **Keep-paused mode (`close_apps: false`)** — hold apps frozen indefinitely until VPN returns, or close after `grace` / via manual **Close now** button.
- **Sleep/suspend hook (`freeze_on_sleep`)** — freezes protected apps *before* system sleep (systemd-logind D-Bus on Linux, `WM_POWERBROADCAST` on Windows) and resumes only after a fresh IP check on wake.
- **Fail-closed watchdog** — if the daemon crashes, the supervisor immediately freezes protected apps until restart + IP verification.
- **Split-routing & AI route checks** — checks direct vs proxy routes (`HTTPS_PROXY`, `~/.claude/settings.json`), instant pause when system proxy turns off (v2rayN/Hiddify/Clash), multi-IP same-country tolerance, and Cloudflare trace checks to Claude/ChatGPT/Perplexity/OpenAI.
- **DNS leak detection & automatic DNS cache flush** (`resolvectl` / `DnsFlushResolverCache`) on network changes.
- **Timezone vs IP country check** — warns when OS timezone mismatches VPN country (toggleable).
- **Per-app rules, trusted local networks (by router MAC), and named Rule Profiles** (`kirinsgate profile`).
- **Single-command wrapper**: `kirinsgate run -- <command> [args...]` protects a one-off CLI command.

### Browser Extension (Chromium MV3) & Local Panel
- **Fallback loopback ports** (`47833`, `41833`, `35833`, `29833` — resilient to WSL2 port reservations).
- **Selective tab pausing** across categorized site groups (AI, Work, Freelance, Crypto, Streaming) + custom domains.
- **Dynamic STUN & WebRTC leak check** — automatically uses the STUN server configured in Kirins;Gate + one-click `disable_non_proxied_udp` fix + orange `!` warning badge on WebRTC/TZ leaks.
- **Local Web Panel** (`127.0.0.1`, random token + CSRF/DNS-rebinding protection) with Light/Dark/System themes, Favorites, AI latency tracker, and self-hosted Infrastructure editor.
- **Ed25519-signed updates** & optional idle auto-updates.

### Optional Self-Hosted Internet Infrastructure (2-Subdomain Stack, Zero Hardcoded Domains)
Works 100% locally out of the box. When you want your own infrastructure, set just **2 customizable subdomains** (`app` + `dns`) in `config.yaml` or panel Settings → Self-Hosted Infrastructure:
- **Main subdomain (`app`, e.g. `sync.<domain>`):** single HTTPS host serving `/api` (Telegram bot, interactive remote, profile sync without IPs, `/api/latest` mirror, local open-list IP Reputation & GeoIP), `/panel` (Web Remote & Telegram Mini App), `/ip` (IPv4 + IPv6 echo), and `:3478` (`coturn` STUN-only for WebRTC checks).
- **DNS subdomain (`dns`, e.g. `ns1.<domain>`):** zero-dependency authoritative DNS whoami responder ([`cmd/kg-dns`](cmd/kg-dns/main.go)) on UDP/53 for self-hosted DNS leak checks.

---

## Quick Start

### Build from source (Go 1.24+, `CGO_ENABLED=0`)
```bash
# Linux
CGO_ENABLED=0 go build -o kirinsgate ./cmd/kirinsgate

# Windows (cross-compile from Linux)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags "-H windowsgui" -o kirinsgate.exe ./cmd/kirinsgate

# Optional DNS whoami responder for your VPS
CGO_ENABLED=0 go build -o kg-dns ./cmd/kg-dns
```

### Bake your own default infrastructure into a build (`-ldflags`)
Anyone hosting builds for friends or a team can inject their own domain, 2 custom subdomain names, custom HTTPS port (never touching 80/443), and Ed25519 update public key at compile time:
```bash
go build -ldflags "\
  -X main.version=0.1.0 \
  -X github.com/Kirin-110/kirinsgate/internal/config.BuildDomain=example.org \
  -X github.com/Kirin-110/kirinsgate/internal/config.BuildSubApp=sync \
  -X github.com/Kirin-110/kirinsgate/internal/config.BuildSubDNS=ns1 \
  -X github.com/Kirin-110/kirinsgate/internal/config.BuildHTTPSPort=8443 \
  -X github.com/Kirin-110/kirinsgate/internal/config.BuildUpdatePubKey=<base64-ed25519-pub>" \
  ./cmd/kirinsgate
```

### Configure custom subdomains at runtime (`config.yaml`)
```yaml
infra:
  domain: "example.org"
  https_port: 8443   # set 0 or 443 for standard HTTPS; use 8443 to leave 80/443 untouched
  stun_port: 3478
  subdomains:
    app: "sync"
    dns: "ns1"
```
Verify resolved endpoints anytime with:
```bash
kirinsgate infra
```

### Self-Hosting Your Own Server
See [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md) and the ready-to-deploy templates in [`deploy/`](deploy/).

---

## License
GNU General Public License v3.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
