# Self-Hosting Kirins;Gate Infrastructure

Kirins;Gate runs 95% locally on your PC. All optional internet services fit on a single minimal VPS (1 vCPU, 512 MB–1 GB RAM) with zero access logging.

> **Domain tip:** Pick a clean, neutral domain **outside `.ru`** (e.g. `.org`, `.net`, `.dev`) and neutral subdomain names (avoid words like `vpn`, `proxy`, or `bypass`) so split-tunneling routes your IP/DNS/STUN checks through the VPN just like AI services.

---

## 1. Choose Your Subdomains & DNS Records

Every subdomain name is customizable! Example with neutral names on `example.org`:

| Role | Example FQDN | DNS Record | Notes |
| :--- | :--- | :--- | :--- |
| Cloud API & Bot | `gate.example.org` | `A` / `AAAA` -> VPS IP | Runs `kirinsgate_cloud.py` behind Caddy/Nginx |
| Web Remote Panel | `panel.example.org` | `A` / `AAAA` -> VPS IP | Serves `/panel` (browser & Telegram Mini App) |
| IPv4 / IPv6 Echo | `echo4.example.org`, `echo6.example.org` | `A` / `AAAA` -> VPS IP | Pure Caddy/Nginx `$remote_addr` response |
| WebRTC STUN | `rtc.example.org` | `A` -> VPS IP | `coturn` in `stun-only` mode on UDP/TCP `3478` |
| DNS Whoami *(opt.)* | `ns1.example.org` | `A` -> VPS IP + `NS` for `dns-check.example.org` -> `ns1.example.org` | Runs `cmd/kg-dns` on UDP `53` |

---

## 2. Option A: Docker Compose (Fastest)

```bash
git clone https://github.com/Kirin-110/kirinsgate.git
cd kirinsgate/deploy
cp .env.example .env
# Edit .env: set your custom API_HOST, PANEL_HOST, IP_HOST, IP6_HOST, STUN_HOST, KG_BOT_TOKEN
nano .env

docker compose up -d
# Optional: also start the authoritative DNS whoami responder (requires free UDP/53):
docker compose --profile dns up -d
```

Caddy automatically obtains Let's Encrypt TLS certificates for all configured hostnames and disables access logs (`output discard`).

---

## 3. Option B: Native Nginx + systemd

1. Copy `server/` to `/opt/kirinsgate/server`, create system user `kirinsgate` and state dir `/var/lib/kirinsgate`.
2. Create `/etc/kirinsgate-cloud.env` based on `deploy/.env.example`:
   ```env
   KG_BOT_TOKEN=123456:your-bot-token
   KG_OWNER_CHAT=
   KG_DB=/var/lib/kirinsgate/kirinsgate.db
   KG_DATA_DIR=/var/lib/kirinsgate/data
   KG_PANEL_URL=https://panel.example.org/panel
   KG_GITHUB_REPO=Kirin-110/kirinsgate
   KG_REPUTATION=1
   ```
3. Install `deploy/systemd/kirinsgate-cloud.service` (and optionally `kg-dns.service`):
   ```bash
   sudo cp deploy/systemd/kirinsgate-cloud.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now kirinsgate-cloud
   ```
4. Configure Nginx from `deploy/nginx.conf.example` (remember to replace the placeholder `server_name` hostnames with your custom subdomains and keep `access_log off;`).
5. Install `coturn` and apply `deploy/coturn.conf.example` (`stun-only`, `no-log`).

---

## 4. Connect Your Kirins;Gate Client

Open Kirins;Gate Panel → **Settings** → **Self-Hosted Infrastructure**, enter your domain and your custom subdomain labels, click **Save infrastructure**, and click **Telegram → Connect**.

Or set it in `config.yaml`:
```yaml
infra:
  domain: "example.org"
  subdomains:
    api: "gate"
    ip: "echo4"
    ip6: "echo6"
    dns: "ns1"
    stun: "rtc"
```

---

## 5. Optional: Signing Releases with Ed25519

```bash
openssl genpkey -algorithm ED25519 -out kg-release-priv.pem
openssl pkey -in kg-release-priv.pem -pubout -outform DER | base64 -w0
```
- Put the **private PEM** in GitHub Actions Secret `KG_ED25519_PRIVKEY_PEM`.
- Put the **base64 public key** in GitHub Actions Secret `KG_UPDATE_PUBKEY` (or in clients' `infra.update_pubkey`).
