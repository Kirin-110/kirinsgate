# Self-Hosting Kirins;Gate Infrastructure (2-Subdomain Stack, Zero 80/443 Usage)

Kirins;Gate runs 95% locally on your PC. The entire optional internet infrastructure uses just **2 customizable subdomains** on a single minimal VPS (1 vCPU, 512 MB–1 GB RAM), **never touches ports 80 or 443** (safe alongside Xray/Reality/VPN panels), and keeps zero access logs.

> **Domain tip:** Use a clean, neutral domain **outside `.ru`** and neutral subdomain labels (avoid words like `vpn`, `proxy`, `bypass`, `panel`, `admin`) so split-tunneling routes all checks through your VPN.

---

## 1. Two Subdomains, Ports & DNS Records

Pick any two neutral labels — for example `sync` (main) and `ns1` (DNS whoami) on `example.org`:

| # | Role | Example FQDN | DNS Records | Ports Used | What runs on it |
| :-: | :--- | :--- | :--- | :--- | :--- |
| **1** | **Main host (`app`)** | `sync.example.org` | `A` (+ `AAAA`) → VPS IP | **`8443/tcp`** (configurable), **`3478/udp,tcp`** | `/api` (Cloud API, Telegram bot, profile sync, GeoIP, IP reputation), `/panel` (Web Remote / Mini App), `/ip` (IPv4/IPv6 echo), and `:3478` (`coturn` STUN-only) |
| **2** | **DNS whoami (`dns`)** | `ns1.example.org` | `A` → VPS IP + `NS` delegation to `ns1.example.org` | **`53/udp`** | `kg-dns` authoritative UDP/53 responder (returns your recursive DNS resolver's IPv4, TTL=0, zero logs) |

- **Ports 80 and 443 are completely untouched.** Port `8443` is recommended because Telegram WebApp / Mini App supports HTTPS on `8443` natively (alongside `443`).
- **TLS Certificate without port 80/443:** either reuse your existing wildcard/domain certificate on the VPS, or issue a Let's Encrypt certificate via **DNS-01** (`acme.sh --issue --dns ...` or `certbot --manual --preferred-challenges dns`).
- **Port 53 note (Ubuntu/Debian):** If `systemd-resolved` listens on `127.0.0.53:53`, set `DNS_BIND_IP=<YOUR_VPS_PUBLIC_IP>` in `deploy/.env` (or pass `-listen <VPS_PUBLIC_IP>:53` to `kg-dns`) so it never conflicts with the local stub resolver.

---

## 2. Option A: Docker Compose (Recommended — Zero 80/443)

```bash
cd deploy
cp .env.example .env
nano .env   # set APP_HOST, DNS_HOST, HTTPS_PORT=8443, TLS_CERT_PATH, TLS_KEY_PATH, KG_BOT_TOKEN

docker compose up -d
```

If your VPS already runs Nginx and you prefer adding a `server` block there instead of running the Caddy container:
```bash
docker compose up -d kirinsgate-cloud coturn kg-dns
```
Then add `deploy/nginx.conf.example` (listening on `8443`, `access_log off`) to your existing Nginx config and reload Nginx.

---

## 3. Option B: Native systemd + Nginx (Zero Docker)

1. Copy `server/` to `/opt/kirinsgate/server`, build `kg-dns` (`CGO_ENABLED=0 go build -o /usr/local/bin/kg-dns ./cmd/kg-dns`).
2. Create `/etc/kirinsgate-cloud.env` with `KG_BOT_TOKEN`, `KG_PANEL_URL=https://sync.example.org:8443/panel`, `KG_DB=/var/lib/kirinsgate/kirinsgate.db`, `KG_REPUTATION=1`.
3. Enable `deploy/systemd/kirinsgate-cloud.service` and `deploy/systemd/kg-dns.service` (edit `-listen <VPS_PUBLIC_IP>:53` if needed).
4. Install `coturn` with `deploy/coturn.conf.example` (`stun-only`, `no-log`).
5. Add `deploy/nginx.conf.example` on port `8443` and open firewall ports `8443/tcp`, `3478/udp`, `3478/tcp`, `53/udp`.

---

## 4. Connect Your Kirins;Gate Client

In Kirins;Gate Panel → **Settings** → **Self-Hosted Infrastructure**, set:
- **Base domain:** `example.org`
- **Main subdomain (`app`):** `sync`
- **DNS subdomain (`dns`):** `ns1`
- **HTTPS port:** `8443`

Or in `config.yaml`:
```yaml
infra:
  domain: "example.org"
  https_port: 8443
  stun_port: 3478
  subdomains:
    app: "sync"
    dns: "ns1"
```

Run `kirinsgate infra` to verify all resolved endpoints (`https://sync.example.org:8443/api`, `/ip`, `stun:sync.example.org:3478`, `ns1.example.org`).

---

## 5. Optional: Signing Releases with Ed25519

```bash
openssl genpkey -algorithm ED25519 -out kg-release-priv.pem
openssl pkey -in kg-release-priv.pem -pubout -outform DER | base64 -w0
```
- Put the **private PEM** in GitHub Actions Secret `KG_ED25519_PRIVKEY_PEM`.
- Put the **base64 public key** in GitHub Actions Secret `KG_UPDATE_PUBKEY` (or in clients' `infra.update_pubkey`).
