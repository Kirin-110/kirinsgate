#!/usr/bin/env python3
"""Kirins;Gate Cloud: self-hosted Telegram remote, alerts, profile sync,
release mirror, GeoIP, and IP reputation (Python 3.10+ stdlib + SQLite only).

Privacy design:
- HTTP access logging is disabled; client IPs are never stored in SQLite.
- Only SHA-256 hashes of client secrets are stored alongside Telegram chat_id and device name.
- Device heartbeat status and remote command queues live in memory only.
- IP reputation and GeoIP run locally against downloaded open blocklists/IPtoASN without forwarding queries.

Environment variables:
  KG_BOT_TOKEN        Telegram bot token from @BotFather (empty = bot disabled)
  KG_OWNER_CHAT       Optional Telegram chat_id allowed to call /stats, /diag, /issues and receive critical alerts
  KG_TELEMETRY_TOKEN  Optional shared token required in X-KirinsGate-Telemetry-Token for POST /api/telemetry
  KG_ADMIN_TOKEN      Optional admin token required for GET /api/admin/diag and GET /api/admin/issues
  KG_DB               Path to SQLite file (default ./kirinsgate.db)
  KG_DATA_DIR     Directory for cached open IP reputation/ASN lists (default ./data)
  KG_PORT         Listen port on 127.0.0.1 (default 8095)
  KG_BIND         Listen address (default 127.0.0.1; set 0.0.0.0 inside Docker)
  KG_PREFIX       API URL prefix (default /api)
  KG_PANEL_URL    Public URL to the web remote panel (e.g. https://panel.example.org/panel)
  KG_GITHUB_REPO  GitHub repo for /api/latest mirror (default Kirin-110/kirinsgate)
  KG_REPUTATION   Set "1" to enable background download of open Tor/VPN/DROP/IPtoASN lists
"""

import array
import bisect
import csv
import gzip
import hashlib
import hmac
import io
import ipaddress
import json
import os
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TOKEN = os.environ.get("KG_BOT_TOKEN", "").strip()
OWNER = os.environ.get("KG_OWNER_CHAT", "").strip()
TELEMETRY_TOKEN = os.environ.get("KG_TELEMETRY_TOKEN", "").strip()
ADMIN_TOKEN = os.environ.get("KG_ADMIN_TOKEN", "").strip()
DB = os.environ.get("KG_DB", "kirinsgate.db")
DATA_DIR = Path(os.environ.get("KG_DATA_DIR", "data"))
BIND = os.environ.get("KG_BIND", "127.0.0.1")
PORT = int(os.environ.get("KG_PORT", "8095"))
PREFIX = os.environ.get("KG_PREFIX", "/api").rstrip("/")
PANEL_URL = os.environ.get("KG_PANEL_URL", "").strip()
GITHUB_REPO = os.environ.get("KG_GITHUB_REPO", "Kirin-110/kirinsgate").strip()
ENABLE_REPUTATION = os.environ.get("KG_REPUTATION", "0") == "1"

CODE_TTL = 15 * 60
SEND_LIMIT = 40
PANEL_TOKEN_TTL = 24 * 3600
TELEMETRY_RATE_LIMIT = 60
TELEMETRY_MAX_ROWS = 10000
TELEMETRY_RETENTION_DAYS = 30
CRITICAL_ALERT_COOLDOWN = 5 * 60
OSES = {"windows", "linux", "darwin", "android"}
SEVERITIES = {"critical", "warn", "info"}
STRIP_IP_KEYS = {"ip", "ip6", "ipv4", "ipv6"}
NOTIFY_CATS = ("vpn", "leaks", "remote", "weekly")

WEB_DIR = Path(__file__).resolve().parent / "web"

db_lock = threading.Lock()
state_lock = threading.Lock()
bot_name = ""
codes = {}          # link_code -> (secret_hash, device, os_name, created)
sent = {}           # secret_hash -> [timestamps]
heartbeats = {}     # secret_hash -> {"updated": ts, "data": {...}}
cmd_queues = {}     # secret_hash -> [RemoteCommand, ...]
panel_tokens = {}   # token -> (chat_id, expires_at)
latest_cache = {"at": 0.0, "data": None}
telemetry_rates = {}          # hwid -> [timestamps]
critical_alert_cooldowns = {} # (hwid, event) -> last_sent_ts


# ---- Open-list IP Reputation & GeoIP (local in-memory, zero external lookup per IP) ----

class ReputationDB:
    def __init__(self):
        self.lock = threading.RLock()
        self.tor_ips = set()
        self.vpn_nets = []
        self.dc_nets = []
        self.drop_nets = []
        self.asn_starts = []
        self.asn_rows = []  # (start_int, end_int, asn, country, org)
        self.geo4_starts = array.array("I")
        self.geo4_ends = array.array("I")
        self.geo4_ccs = bytearray()  # 2 ASCII bytes per range
        self.loaded = False

    def load_from_disk(self):
        if not DATA_DIR.exists():
            return
        tor = set()
        tor_file = DATA_DIR / "tor.txt"
        if tor_file.exists():
            for line in tor_file.read_text(errors="ignore").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    tor.add(line)

        def read_nets(path):
            out = []
            if not path.exists():
                return out
            for line in path.read_text(errors="ignore").splitlines():
                line = line.split(";")[0].split("#")[0].strip()
                if not line:
                    continue
                try:
                    out.append(ipaddress.ip_network(line, strict=False))
                except ValueError:
                    pass
            return out

        vpn = read_nets(DATA_DIR / "vpn_ipv4.txt")
        dc = read_nets(DATA_DIR / "dc_ipv4.txt")
        drop = read_nets(DATA_DIR / "drop.txt")

        starts, rows = [], []
        asn_file = DATA_DIR / "ip2asn-v4.tsv.gz"
        if asn_file.exists():
            try:
                with gzip.open(asn_file, "rt", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        parts = line.rstrip("\n").split("\t")
                        if len(parts) < 5:
                            continue
                        try:
                            s = int(ipaddress.IPv4Address(parts[0]))
                            e = int(ipaddress.IPv4Address(parts[1]))
                        except ValueError:
                            continue
                        starts.append(s)
                        rows.append((s, e, "AS" + parts[2] if parts[2] != "0" else "", parts[3], parts[4]))
            except Exception:
                pass

        geo_starts = array.array("I")
        geo_ends = array.array("I")
        geo_ccs = bytearray()
        geo_file = DATA_DIR / "dbip-country-lite.csv.gz"
        if geo_file.exists():
            try:
                with gzip.open(geo_file, "rt", encoding="utf-8", errors="ignore") as f:
                    for row in csv.reader(f):
                        if len(row) < 3 or ":" in row[0]:
                            continue
                        cc = row[2].strip().upper()
                        if len(cc) != 2 or not cc.isalpha() or cc == "ZZ":
                            continue
                        try:
                            s = int(ipaddress.IPv4Address(row[0]))
                            e = int(ipaddress.IPv4Address(row[1]))
                        except ValueError:
                            continue
                        geo_starts.append(s)
                        geo_ends.append(e)
                        geo_ccs.extend(cc.encode("ascii"))
            except Exception:
                pass

        with self.lock:
            self.tor_ips = tor
            self.vpn_nets = vpn
            self.dc_nets = dc
            self.drop_nets = drop
            self.asn_starts = starts
            self.asn_rows = rows
            self.geo4_starts = geo_starts
            self.geo4_ends = geo_ends
            self.geo4_ccs = geo_ccs
            self.loaded = True

    def lookup_country(self, ip_str):
        """Returns PoP-accurate ISO-3166 country code from DB-IP Country Lite, falling back to IPtoASN."""
        try:
            n = int(ipaddress.IPv4Address(ip_str))
        except ValueError:
            return ""
        with self.lock:
            if self.geo4_starts:
                idx = bisect.bisect_right(self.geo4_starts, n) - 1
                if idx >= 0 and self.geo4_starts[idx] <= n <= self.geo4_ends[idx]:
                    return self.geo4_ccs[idx * 2 : idx * 2 + 2].decode("ascii")
        _, cc, _ = self.lookup_asn(ip_str)
        return cc

    def lookup_asn(self, ip_str):
        try:
            addr = ipaddress.IPv4Address(ip_str)
        except ValueError:
            return "", "", ""
        n = int(addr)
        with self.lock:
            if not self.asn_starts:
                return "", "", ""
            idx = bisect.bisect_right(self.asn_starts, n) - 1
            if idx >= 0:
                s, e, asn, cc, org = self.asn_rows[idx]
                if s <= n <= e:
                    return asn, cc if cc != "None" else "", org
        return "", "", ""

    def evaluate(self, ip_str):
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return None
        flags = []
        score = 100
        with self.lock:
            if ip_str in self.tor_ips:
                flags.append("tor")
                score -= 60
            if any(addr in net for net in self.drop_nets):
                flags.append("spamhaus_drop")
                score -= 70
            if any(addr in net for net in self.vpn_nets):
                flags.append("vpn")
                score -= 25
            if any(addr in net for net in self.dc_nets):
                flags.append("datacenter")
                score -= 25
        asn, asn_cc, org = self.lookup_asn(ip_str)
        cc = self.lookup_country(ip_str) or asn_cc
        org_l = org.lower()
        if "datacenter" not in flags and any(k in org_l for k in ("digitalocean", "hetzner", "ovh", "amazon", "aws", "google cloud", "vultr", "linode", "contabo", "oracle")):
            flags.append("hosting")
            score -= 20
        score = max(0, min(100, score))
        level = "good" if score >= 75 else "warn" if score >= 45 else "bad"
        return {
            "ip": ip_str,
            "score": score,
            "level": level,
            "asn": asn,
            "org": org,
            "country": cc,
            "flags": flags,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }


rep_db = ReputationDB()

REPUTATION_SOURCES = {
    "tor.txt": "https://check.torproject.org/torbulkexitlist",
    "drop.txt": "https://www.spamhaus.org/drop/drop.txt",
    "vpn_ipv4.txt": "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt",
    "dc_ipv4.txt": "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt",
    "ip2asn-v4.tsv.gz": "https://iptoasn.com/data/ip2asn-v4.tsv.gz",
}


def dbip_urls():
    now = datetime.now(timezone.utc)
    y, m = now.year, now.month
    py, pm = (y - 1, 12) if m == 1 else (y, m - 1)
    return [
        f"https://download.db-ip.com/free/dbip-country-lite-{y}-{m:02d}.csv.gz",
        f"https://download.db-ip.com/free/dbip-country-lite-{py}-{pm:02d}.csv.gz",
    ]


def reputation_updater_loop():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    rep_db.load_from_disk()
    while True:
        for fname, url in REPUTATION_SOURCES.items():
            dst = DATA_DIR / fname
            if dst.exists() and time.time() - dst.stat().st_mtime < 20 * 3600:
                continue
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "KirinsGate-Cloud/1.0"})
                with urllib.request.urlopen(req, timeout=60) as r:
                    tmp = dst.with_suffix(dst.suffix + ".tmp")
                    tmp.write_bytes(r.read())
                    tmp.replace(dst)
            except Exception:
                pass
        # DB-IP Country Lite updates monthly (refresh at most weekly)
        geo_dst = DATA_DIR / "dbip-country-lite.csv.gz"
        if not geo_dst.exists() or time.time() - geo_dst.stat().st_mtime > 7 * 24 * 3600:
            for url in dbip_urls():
                try:
                    req = urllib.request.Request(url, headers={"User-Agent": "KirinsGate-Cloud/1.0"})
                    with urllib.request.urlopen(req, timeout=60) as r:
                        tmp = geo_dst.with_suffix(".gz.tmp")
                        tmp.write_bytes(r.read())
                        tmp.replace(geo_dst)
                    break
                except Exception:
                    continue
        rep_db.load_from_disk()
        time.sleep(6 * 3600)


# ---- SQLite storage ----

def conn():
    c = sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS pings (day TEXT, version TEXT, os TEXT, n INTEGER, PRIMARY KEY (day, version, os))")
    c.execute("CREATE TABLE IF NOT EXISTS chats (secret TEXT PRIMARY KEY, chat INTEGER, lang TEXT, created TEXT, device TEXT DEFAULT '', os TEXT DEFAULT '')")
    c.execute("CREATE TABLE IF NOT EXISTS profiles (chat INTEGER PRIMARY KEY, body TEXT, updated TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS notify_prefs (chat INTEGER PRIMARY KEY, prefs TEXT)")
    c.execute(
        """CREATE TABLE IF NOT EXISTS telemetry_devices (
            hwid TEXT PRIMARY KEY,
            device TEXT,
            os TEXT,
            arch TEXT,
            version TEXT,
            apps TEXT,
            last_seen TEXT,
            total_events INTEGER DEFAULT 0,
            critical_events INTEGER DEFAULT 0
        )"""
    )
    c.execute(
        """CREATE TABLE IF NOT EXISTS telemetry_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT,
            hwid TEXT,
            device TEXT,
            os TEXT,
            version TEXT,
            severity TEXT,
            event TEXT,
            reason TEXT,
            country TEXT,
            react_ms INTEGER,
            payload TEXT
        )"""
    )
    c.execute("CREATE INDEX IF NOT EXISTS idx_telemetry_events_ts ON telemetry_events(ts)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_telemetry_events_hwid ON telemetry_events(hwid)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_telemetry_events_sev ON telemetry_events(severity)")
    # Migrate existing table if upgraded from older schema
    cols = {row[1] for row in c.execute("PRAGMA table_info(chats)").fetchall()}
    if "device" not in cols:
        c.execute("ALTER TABLE chats ADD COLUMN device TEXT DEFAULT ''")
    if "os" not in cols:
        c.execute("ALTER TABLE chats ADD COLUMN os TEXT DEFAULT ''")
    return c


def today():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def h(secret):
    return hashlib.sha256(secret.encode()).hexdigest()


def tg(method, **params):
    if not TOKEN:
        raise RuntimeError("no bot token")
    data = json.dumps(params).encode()
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{TOKEN}/{method}",
        data=data,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())["result"]


def get_notify_prefs(c, chat_id):
    row = c.execute("SELECT prefs FROM notify_prefs WHERE chat = ?", (chat_id,)).fetchone()
    prefs = {k: True for k in NOTIFY_CATS}
    if row:
        try:
            prefs.update(json.loads(row[0]))
        except Exception:
            pass
    return prefs


def verify_webapp_init_data(init_data: str):
    """Verifies Telegram Mini App initData HMAC-SHA256 and returns chat_id (user.id) or None."""
    if not TOKEN or not init_data:
        return None
    pairs = urllib.parse.parse_qsl(init_data, keep_blank_values=True)
    data = dict(pairs)
    got_hash = data.pop("hash", "")
    if not got_hash:
        return None
    check_str = "\n".join(f"{k}={v}" for k, v in sorted(data.items()))
    secret_key = hmac.new(b"WebAppData", TOKEN.encode(), hashlib.sha256).digest()
    expected = hmac.new(secret_key, check_str.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, got_hash):
        return None
    try:
        user = json.loads(data.get("user", "{}"))
        return int(user["id"])
    except Exception:
        return None


def issue_panel_token(chat_id: int) -> str:
    tok = secrets.token_urlsafe(24)
    with state_lock:
        now = time.time()
        for k, (_, exp) in list(panel_tokens.items()):
            if exp < now:
                panel_tokens.pop(k, None)
        panel_tokens[tok] = (chat_id, now + PANEL_TOKEN_TTL)
    return tok


def enqueue_command(secret_hash: str, action: str, value: str = ""):
    cmd = {"id": secrets.token_hex(6), "action": action, "value": value, "created": int(time.time())}
    with state_lock:
        q = cmd_queues.setdefault(secret_hash, [])
        q.append(cmd)
        if len(q) > 20:
            del q[:-20]
    return cmd


BUTTON_LABELS = {
    "ru": {
        "pause_15": "Пауза 15м",
        "pause_60": "Пауза 1ч",
        "unpause": "Снять паузу",
        "allow_ip": "Разрешить IP",
        "allow_country": "Разрешить страну",
        "check_now": "Проверить IP",
        "close_now": "Закрыть программы",
    },
    "en": {
        "pause_15": "Pause 15m",
        "pause_60": "Pause 1h",
        "unpause": "Resume",
        "allow_ip": "Allow IP",
        "allow_country": "Allow country",
        "check_now": "Check IP",
        "close_now": "Close apps",
    },
}

TEXTS = {
    "ru": {
        "linked": "Kirins;Gate подключён ({device}). Сюда будут приходить уведомления и кнопки управления.\n\nКоманды: /devices, /panel, /notify, /stop",
        "hello": "Это self-hosted бот Kirins;Gate — kill switch для приложений.\n\nПодключение: Панель Kirins;Gate → Настройки → Telegram → «Подключить».\nКоманды: /devices, /panel, /notify, /stop",
        "expired": "Ссылка устарела. Нажмите «Подключить» в панели Kirins;Gate ещё раз.",
        "stopped": "Готово, все устройства отвязаны. Подключить снова можно в панели Kirins;Gate.",
        "no_devices": "Подключённых устройств пока нет.",
        "cmd_sent": "Команда поставлена в очередь для {device}: {action}",
    },
    "en": {
        "linked": "Kirins;Gate connected ({device}). Alerts and quick control buttons will arrive here.\n\nCommands: /devices, /panel, /notify, /stop",
        "hello": "This is your self-hosted Kirins;Gate bot.\n\nConnect via Kirins;Gate Panel → Settings → Telegram → Connect.\nCommands: /devices, /panel, /notify, /stop",
        "expired": "Link expired. Click Connect in the Kirins;Gate panel again.",
        "stopped": "All devices unlinked. You can reconnect anytime from the panel.",
        "no_devices": "No linked devices yet.",
        "cmd_sent": "Command queued for {device}: {action}",
    },
}


def text(lang, key, **kw):
    s = TEXTS["en" if lang == "en" else "ru"][key]
    return s.format(**kw) if kw else s


def stats_text():
    with db_lock, conn() as c:
        rows = c.execute("SELECT day, SUM(n) FROM pings GROUP BY day ORDER BY day DESC LIMIT 14").fetchall()
        chats = c.execute("SELECT COUNT(DISTINCT chat) FROM chats").fetchone()[0]
        devs = c.execute("SELECT COUNT(*) FROM chats").fetchone()[0]
    lines = [f"Kirins;Gate Cloud stats: {chats} chats, {devs} devices"]
    lines += [f"{d}: {n}" for d, n in rows]
    return "\n".join(lines)


def strip_ip_fields(obj):
    """Recursively remove any raw IP keys from incoming telemetry JSON."""
    if isinstance(obj, dict):
        return {
            k: strip_ip_fields(v)
            for k, v in obj.items()
            if str(k).lower() not in STRIP_IP_KEYS
        }
    if isinstance(obj, list):
        return [strip_ip_fields(v) for v in obj]
    return obj


def sanitize_telemetry_event(raw):
    if not isinstance(raw, dict):
        return None
    d = strip_ip_fields(raw)
    hwid = str(d.get("hwid", "")).strip()[:64]
    event = str(d.get("event", "")).strip()[:64]
    if len(hwid) < 8 or not event:
        return None
    sev = str(d.get("severity", "info")).strip().lower()
    if sev not in SEVERITIES:
        sev = "info"
    device = str(d.get("device", "")).strip()[:64]
    os_name = str(d.get("os", "")).strip()[:24]
    arch = str(d.get("arch", "")).strip()[:24]
    version = str(d.get("version", "")).strip()[:32]
    reason = str(d.get("reason", "")).strip()[:400]
    country = str(d.get("country", "")).strip().upper()[:8]
    if len(country) != 2 or not country.isalpha():
        country = ""
    try:
        react_ms = max(0, int(d.get("react_ms", 0) or 0))
    except (TypeError, ValueError):
        react_ms = 0
    ts = str(d.get("ts", "")).strip()[:40]
    if not ts:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    apps = [str(a).strip()[:40] for a in (d.get("apps") or []) if isinstance(a, str) and a.strip()][:40]
    expected_countries = [
        str(cc).strip().upper()
        for cc in (d.get("expected_countries") or [])
        if isinstance(cc, str) and len(cc.strip()) == 2 and cc.strip().isalpha()
    ][:40]
    guard_state = str(d.get("guard_state", "")).strip()[:24]
    counters_raw = d.get("counters") if isinstance(d.get("counters"), dict) else {}
    counters = {
        "freezes": int(counters_raw.get("freezes", 0) or 0),
        "saves": int(counters_raw.get("saves", 0) or 0),
        "blocks": int(counters_raw.get("blocks", 0) or 0),
        "killed": int(counters_raw.get("killed", 0) or 0),
        "frozen_seconds": float(counters_raw.get("frozen_seconds", 0) or 0),
    }
    log_tail = [str(line)[:240] for line in (d.get("log_tail") or []) if isinstance(line, str)][:15]
    payload = {
        "hwid": hwid,
        "device": device,
        "os": os_name,
        "arch": arch,
        "version": version,
        "apps": apps,
        "severity": sev,
        "event": event,
        "reason": reason,
        "country": country,
        "expected_countries": expected_countries,
        "guard_state": guard_state,
        "react_ms": react_ms,
        "counters": counters,
        "log_tail": log_tail,
        "ts": ts,
    }
    return payload


def prune_telemetry(c):
    cutoff = (datetime.now(timezone.utc) - timedelta(days=TELEMETRY_RETENTION_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    c.execute("DELETE FROM telemetry_events WHERE ts < ?", (cutoff,))
    cnt = c.execute("SELECT COUNT(*) FROM telemetry_events").fetchone()[0]
    if cnt > TELEMETRY_MAX_ROWS:
        c.execute(
            "DELETE FROM telemetry_events WHERE id NOT IN (SELECT id FROM telemetry_events ORDER BY id DESC LIMIT ?)",
            (TELEMETRY_MAX_ROWS,),
        )


def maybe_alert_owner_critical(ev: dict):
    if ev.get("severity") != "critical" or not TOKEN or not OWNER:
        return
    now = time.time()
    key = (ev["hwid"], ev["event"])
    with state_lock:
        last = critical_alert_cooldowns.get(key, 0.0)
        if now - last < CRITICAL_ALERT_COOLDOWN:
            return
        critical_alert_cooldowns[key] = now
    short_id = ev["hwid"][:8]
    meta = f"{ev.get('os') or '?'}/{ev.get('arch') or '?'} v{ev.get('version') or '?'}"
    extra_parts = []
    if ev.get("country"):
        extra_parts.append(f"country={ev['country']}")
    if ev.get("guard_state"):
        extra_parts.append(f"guard={ev['guard_state']}")
    if ev.get("react_ms"):
        extra_parts.append(f"react={ev['react_ms']}ms")
    lines = [
        "Kirins;Gate CRITICAL",
        f"Device: {ev.get('device') or 'PC'} ({short_id}) | {meta}",
        f"Event: {ev['event']}",
    ]
    if ev.get("reason"):
        lines.append(f"Reason: {ev['reason']}")
    if extra_parts:
        lines.append(" | ".join(extra_parts))
    try:
        tg("sendMessage", chat_id=OWNER, text="\n".join(lines))
    except Exception:
        pass


def ingest_telemetry_events(raw_events: list):
    now = time.time()
    accepted = 0
    rate_limited = 0
    alerts = []
    with db_lock, conn() as c:
        for raw in raw_events[:50]:
            ev = sanitize_telemetry_event(raw)
            if not ev:
                continue
            hwid = ev["hwid"]
            with state_lock:
                recent = [t for t in telemetry_rates.get(hwid, []) if now - t < 3600]
                if len(recent) >= TELEMETRY_RATE_LIMIT:
                    telemetry_rates[hwid] = recent
                    rate_limited += 1
                    continue
                recent.append(now)
                telemetry_rates[hwid] = recent
            crit_inc = 1 if ev["severity"] == "critical" else 0
            c.execute(
                """INSERT INTO telemetry_devices (hwid, device, os, arch, version, apps, last_seen, total_events, critical_events)
                   VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
                   ON CONFLICT(hwid) DO UPDATE SET
                     device = excluded.device,
                     os = excluded.os,
                     arch = excluded.arch,
                     version = excluded.version,
                     apps = excluded.apps,
                     last_seen = excluded.last_seen,
                     total_events = telemetry_devices.total_events + 1,
                     critical_events = telemetry_devices.critical_events + excluded.critical_events""",
                (
                    hwid,
                    ev["device"],
                    ev["os"],
                    ev["arch"],
                    ev["version"],
                    json.dumps(ev["apps"], ensure_ascii=False),
                    ev["ts"],
                    crit_inc,
                ),
            )
            c.execute(
                """INSERT INTO telemetry_events (ts, hwid, device, os, version, severity, event, reason, country, react_ms, payload)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    ev["ts"],
                    hwid,
                    ev["device"],
                    ev["os"],
                    ev["version"],
                    ev["severity"],
                    ev["event"],
                    ev["reason"],
                    ev["country"],
                    ev["react_ms"],
                    json.dumps(ev, ensure_ascii=False),
                ),
            )
            accepted += 1
            if ev["severity"] == "critical":
                alerts.append(ev)
        if accepted > 0:
            prune_telemetry(c)
    for ev in alerts:
        maybe_alert_owner_critical(ev)
    return accepted, rate_limited


def get_admin_diag():
    now_utc = datetime.now(timezone.utc)
    cut_24h = (now_utc - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    cut_7d = (now_utc - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with db_lock, conn() as c:
        dev_rows = c.execute(
            """SELECT hwid, device, os, arch, version, apps, last_seen, total_events, critical_events
               FROM telemetry_devices ORDER BY last_seen DESC LIMIT 100"""
        ).fetchall()
        top_24h = c.execute(
            """SELECT event, severity, COUNT(*) AS n FROM telemetry_events
               WHERE ts >= ? GROUP BY event, severity ORDER BY n DESC LIMIT 15""",
            (cut_24h,),
        ).fetchall()
        top_7d = c.execute(
            """SELECT event, severity, COUNT(*) AS n FROM telemetry_events
               WHERE ts >= ? GROUP BY event, severity ORDER BY n DESC LIMIT 15""",
            (cut_7d,),
        ).fetchall()
        ev_24h = c.execute("SELECT COUNT(*) FROM telemetry_events WHERE ts >= ?", (cut_24h,)).fetchone()[0]
        crit_24h = c.execute(
            "SELECT COUNT(*) FROM telemetry_events WHERE ts >= ? AND severity = 'critical'", (cut_24h,)
        ).fetchone()[0]
        ev_7d = c.execute("SELECT COUNT(*) FROM telemetry_events WHERE ts >= ?", (cut_7d,)).fetchone()[0]
        crit_7d = c.execute(
            "SELECT COUNT(*) FROM telemetry_events WHERE ts >= ? AND severity = 'critical'", (cut_7d,)
        ).fetchone()[0]

    devices = []
    for r in dev_rows:
        try:
            apps = json.loads(r[5]) if r[5] else []
        except Exception:
            apps = []
        devices.append({
            "hwid": r[0],
            "device": r[1],
            "os": r[2],
            "arch": r[3],
            "version": r[4],
            "apps": apps,
            "last_seen": r[6],
            "total_events": r[7],
            "critical_events": r[8],
        })
    return {
        "devices": devices,
        "top_events_24h": [{"event": e, "severity": s, "count": n} for e, s, n in top_24h],
        "top_events_7d": [{"event": e, "severity": s, "count": n} for e, s, n in top_7d],
        "totals": {
            "devices": len(devices),
            "events_24h": ev_24h,
            "critical_24h": crit_24h,
            "events_7d": ev_7d,
            "critical_7d": crit_7d,
        },
    }


def get_admin_issues(hwid_prefix="", severity="", event="", limit=50):
    limit = max(1, min(int(limit or 50), 200))
    clauses = []
    params = []
    if hwid_prefix:
        clauses.append("hwid LIKE ?")
        params.append(hwid_prefix.strip()[:64] + "%")
    if severity:
        clauses.append("severity = ?")
        params.append(severity.strip().lower())
    if event:
        clauses.append("event = ?")
        params.append(event.strip()[:64])
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(limit)
    with db_lock, conn() as c:
        rows = c.execute(
            f"""SELECT id, ts, hwid, device, os, version, severity, event, reason, country, react_ms, payload
                FROM telemetry_events {where} ORDER BY id DESC LIMIT ?""",
            params,
        ).fetchall()
    out = []
    for r in rows:
        try:
            payload = json.loads(r[11]) if r[11] else {}
        except Exception:
            payload = {}
        out.append({
            "id": r[0],
            "ts": r[1],
            "hwid": r[2],
            "device": r[3],
            "os": r[4],
            "version": r[5],
            "severity": r[6],
            "event": r[7],
            "reason": r[8],
            "country": r[9],
            "react_ms": r[10],
            "payload": payload,
        })
    return out


def diag_text():
    d = get_admin_diag()
    tot = d["totals"]
    lines = [
        f"Kirins;Gate Diagnostics: {tot['devices']} devices | 24h: {tot['events_24h']} ({tot['critical_24h']} crit) | 7d: {tot['events_7d']} ({tot['critical_7d']} crit)"
    ]
    if d["devices"]:
        lines.append("\nDevices:")
        for dev in d["devices"][:20]:
            short_id = dev["hwid"][:8]
            seen = (dev["last_seen"] or "")[:16].replace("T", " ")
            lines.append(
                f"• {short_id} {dev['device'] or 'PC'} ({dev['os'] or '?'} v{dev['version'] or '?'}) — {seen} | ev:{dev['total_events']} crit:{dev['critical_events']}"
            )
    else:
        lines.append("\nNo diagnostic devices reported yet.")
    if d["top_events_7d"]:
        lines.append("\nTop events (7d):")
        for item in d["top_events_7d"][:10]:
            lines.append(f"• [{item['severity']}] {item['event']}: {item['count']}")
    return "\n".join(lines)[:3900]


def issues_text(arg=""):
    arg = (arg or "").strip()
    sev = ""
    hwid_prefix = ""
    if arg.lower() in SEVERITIES:
        sev = arg.lower()
    elif arg:
        hwid_prefix = arg
    rows = get_admin_issues(hwid_prefix=hwid_prefix, severity=sev, limit=12)
    if not rows:
        return "No matching diagnostic issues."
    header = "Recent diagnostic issues"
    if sev:
        header += f" (severity={sev})"
    elif hwid_prefix:
        header += f" (hwid={hwid_prefix})"
    lines = [header + ":"]
    for it in rows:
        ts = (it["ts"] or "")[5:16].replace("T", " ")
        short_id = (it["hwid"] or "")[:8]
        parts = [f"{ts} {short_id} {it['device'] or 'PC'} [{it['severity']}] {it['event']}"]
        if it["reason"]:
            parts.append(it["reason"][:100])
        meta = []
        if it["country"]:
            meta.append(it["country"])
        if it["react_ms"]:
            meta.append(f"{it['react_ms']}ms")
        if meta:
            parts.append("(" + ", ".join(meta) + ")")
        lines.append("• " + " — ".join(parts))
    return "\n".join(lines)[:3900]


def build_inline_keyboard(secret_hash: str, buttons: list, lang: str):
    if not buttons:
        return None
    labels = BUTTON_LABELS["en" if lang == "en" else "ru"]
    short = secret_hash[:12]
    row = []
    for act in buttons[:4]:
        if act in labels:
            row.append({"text": labels[act], "callback_data": f"cmd:{short}:{act}"})
    return {"inline_keyboard": [row]} if row else None


def bot_loop():
    global bot_name
    if not TOKEN:
        return
    while not bot_name:
        try:
            bot_name = tg("getMe")["username"]
        except Exception:
            time.sleep(10)
    offset = 0
    while True:
        try:
            updates = tg("getUpdates", offset=offset, timeout=50, allowed_updates=["message", "callback_query"])
        except Exception:
            time.sleep(5)
            continue
        for u in updates:
            offset = u["update_id"] + 1
            if "callback_query" in u:
                try:
                    handle_callback(u["callback_query"])
                except Exception:
                    pass
                continue
            m = u.get("message") or {}
            chat = (m.get("chat") or {}).get("id")
            body = (m.get("text") or "").strip()
            lang = ((m.get("from") or {}).get("language_code") or "ru")[:2]
            if not chat:
                continue
            try:
                handle_message(chat, body, lang)
            except Exception:
                pass


def handle_callback(cq):
    cid = cq["id"]
    chat = (cq.get("message") or {}).get("chat", {}).get("id")
    lang = ((cq.get("from") or {}).get("language_code") or "ru")[:2]
    data = cq.get("data", "")
    if not chat or not data:
        return
    if data.startswith("cmd:"):
        _, short, action = (data.split(":", 2) + ["", ""])[:3]
        with db_lock, conn() as c:
            rows = c.execute("SELECT secret, device FROM chats WHERE chat = ?", (chat,)).fetchall()
        match = next(((s, d) for s, d in rows if s.startswith(short)), None)
        if not match:
            tg("answerCallbackQuery", callback_query_id=cid, text="Device not found")
            return
        enqueue_command(match[0], action)
        tg("answerCallbackQuery", callback_query_id=cid, text=text(lang, "cmd_sent", device=match[1] or "PC", action=action))
    elif data.startswith("notify:"):
        cat = data.split(":", 1)[1]
        if cat in NOTIFY_CATS:
            with db_lock, conn() as c:
                prefs = get_notify_prefs(c, chat)
                prefs[cat] = not prefs.get(cat, True)
                c.execute("INSERT OR REPLACE INTO notify_prefs VALUES (?, ?)", (chat, json.dumps(prefs)))
            tg("answerCallbackQuery", callback_query_id=cid, text=f"{cat}: {'ON' if prefs[cat] else 'OFF'}")


def handle_message(chat, body, lang):
    if body.startswith("/start"):
        code = body[6:].strip()
        if not code:
            tg("sendMessage", chat_id=chat, text=text(lang, "hello"), disable_web_page_preview=True)
            return
        with state_lock:
            item = codes.pop(code, None)
        if not item or time.time() - item[3] > CODE_TTL:
            tg("sendMessage", chat_id=chat, text=text(lang, "expired"))
            return
        s_hash, device, os_name, _ = item
        with db_lock, conn() as c:
            c.execute("INSERT OR REPLACE INTO chats (secret, chat, lang, created, device, os) VALUES (?, ?, ?, ?, ?, ?)",
                      (s_hash, chat, lang, today(), device, os_name))
        tg("sendMessage", chat_id=chat, text=text(lang, "linked", device=device or os_name or "PC"))
    elif body == "/devices":
        with db_lock, conn() as c:
            rows = c.execute("SELECT secret, device, os FROM chats WHERE chat = ?", (chat,)).fetchall()
        if not rows:
            tg("sendMessage", chat_id=chat, text=text(lang, "no_devices"))
            return
        lines = []
        now = time.time()
        with state_lock:
            for s_hash, dev, os_name in rows:
                hb = heartbeats.get(s_hash)
                online = hb and (now - hb["updated"] < 60)
                st = hb["data"].get("status", "?") if online else "offline"
                cc = hb["data"].get("country", "") if online else ""
                lines.append(f"• {dev or 'PC'} ({os_name or '?'}) — {st} {cc}".strip())
        tg("sendMessage", chat_id=chat, text="\n".join(lines))
    elif body == "/panel":
        tok = issue_panel_token(chat)
        if PANEL_URL:
            sep = "&" if "?" in PANEL_URL else "?"
            url = f"{PANEL_URL}{sep}token={tok}"
            kb = {"inline_keyboard": [[{"text": "Open Remote Panel", "web_app": {"url": PANEL_URL}}]]}
            tg("sendMessage", chat_id=chat, text=f"Remote panel (browser link valid 24h):\n{url}", reply_markup=kb, disable_web_page_preview=True)
        else:
            tg("sendMessage", chat_id=chat, text=f"Set KG_PANEL_URL on the server. Session token: {tok}")
    elif body == "/notify":
        with db_lock, conn() as c:
            prefs = get_notify_prefs(c, chat)
        kb = {"inline_keyboard": [[{"text": f"{k}: {'ON' if prefs.get(k, True) else 'OFF'}", "callback_data": f"notify:{k}"}] for k in NOTIFY_CATS]}
        tg("sendMessage", chat_id=chat, text="Toggle notification categories:", reply_markup=kb)
    elif body == "/stop":
        with db_lock, conn() as c:
            c.execute("DELETE FROM chats WHERE chat = ?", (chat,))
        tg("sendMessage", chat_id=chat, text=text(lang, "stopped"))
    elif body == "/id":
        tg("sendMessage", chat_id=chat, text=f"chat id: {chat}")
    elif body == "/stats" and OWNER and str(chat) == OWNER:
        tg("sendMessage", chat_id=chat, text=stats_text())
    elif body == "/diag" and OWNER and str(chat) == OWNER:
        tg("sendMessage", chat_id=chat, text=diag_text())
    elif (body == "/issues" or body.startswith("/issues ")) and OWNER and str(chat) == OWNER:
        tg("sendMessage", chat_id=chat, text=issues_text(body[7:].strip()))
    else:
        tg("sendMessage", chat_id=chat, text=text(lang, "hello"), disable_web_page_preview=True)


def fetch_latest_release():
    now = time.time()
    with state_lock:
        if latest_cache["data"] and now - latest_cache["at"] < 300:
            return latest_cache["data"]
    url = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "KirinsGate-Cloud/1.0"})
    with urllib.request.urlopen(req, timeout=15) as r:
        data = json.loads(r.read())
    with state_lock:
        latest_cache["at"] = now
        latest_cache["data"] = data
    return data


def sanitize_profile(d: dict) -> dict:
    """Strictly keep only safe, non-IP settings for multi-device sync."""
    rp_clean = {}
    for name, ccs in (d.get("rule_profiles") or {}).items():
        if isinstance(name, str) and isinstance(ccs, list):
            valid = [c.upper() for c in ccs if isinstance(c, str) and len(c) == 2 and c.isalpha()]
            if valid:
                rp_clean[name[:40]] = valid
    return {
        "apps": [str(a)[:40] for a in (d.get("apps") or []) if isinstance(a, str)][:60],
        "countries": [c.upper() for c in (d.get("countries") or []) if isinstance(c, str) and len(c) == 2 and c.isalpha()][:60],
        "rule_profiles": rp_clean,
        "close_apps": bool(d.get("close_apps", True)),
        "check_ipv6": bool(d.get("check_ipv6", True)),
        "dns_check": d.get("dns_check") if d.get("dns_check") in ("warn", "block", "strict", "off") else "warn",
        "check_timezone": bool(d.get("check_timezone", True)),
        "flush_dns_on_change": bool(d.get("flush_dns_on_change", True)),
        "device": str(d.get("device", ""))[:64],
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "kirinsgate"

    def log_message(self, *args):
        pass  # zero access logging

    def reply(self, code, obj):
        b = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b)

    def reply_text(self, code, body_str, content_type="text/plain; charset=utf-8"):
        b = body_str.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b)

    def body(self, max_bytes=32768):
        n = min(int(self.headers.get("Content-Length") or 0), max_bytes)
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return {}

    def admin_auth(self):
        if not ADMIN_TOKEN:
            return False, 403, "admin api disabled"
        tok = (self.headers.get("X-Admin-Token") or "").strip()
        if not tok:
            auth = (self.headers.get("Authorization") or "").strip()
            if auth.lower().startswith("bearer "):
                tok = auth[7:].strip()
        if not tok:
            return False, 401, "unauthorized"
        if not hmac.compare_digest(tok, ADMIN_TOKEN):
            return False, 403, "forbidden"
        return True, 200, ""

    def secret(self):
        s = self.headers.get("X-KirinsGate-Secret", "")
        return h(s) if len(s) >= 32 else ""

    def panel_chat_id(self, query):
        init_data = self.headers.get("X-Telegram-Init-Data", "")
        if init_data:
            cid = verify_webapp_init_data(init_data)
            if cid is not None:
                return cid
        tok = self.headers.get("X-Panel-Token") or (query.get("token") or [""])[0]
        if tok:
            with state_lock:
                item = panel_tokens.get(tok)
                if item and item[1] > time.time():
                    return item[0]
        return None

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path in ("/panel", "/panel/", PREFIX + "/panel"):
            html_file = WEB_DIR / "panel.html"
            if html_file.exists():
                return self.reply_text(200, html_file.read_text(encoding="utf-8"), "text/html; charset=utf-8")
            return self.reply(404, {"error": "panel not found"})

        if path == PREFIX + "/health":
            return self.reply(200, {"ok": True, "bot": bool(TOKEN), "reputation_loaded": rep_db.loaded})

        if path == PREFIX + "/latest":
            try:
                return self.reply(200, fetch_latest_release())
            except Exception:
                return self.reply(502, {"error": "upstream release check failed"})

        if path.startswith(PREFIX + "/geo/"):
            ip_str = path[len(PREFIX + "/geo/"):].strip("/")
            cc = rep_db.lookup_country(ip_str)
            if cc:
                return self.reply_text(200, cc + "\n")
            return self.reply(404, {"error": "unknown"})

        if path == PREFIX + "/reputation":
            ip_str = (query.get("ip") or [""])[0].strip()
            res = rep_db.evaluate(ip_str)
            if not res:
                return self.reply(400, {"error": "invalid ip"})
            return self.reply(200, res)

        if path == PREFIX + "/tg/status":
            s = self.secret()
            if not s:
                return self.reply(400, {"error": "no secret"})
            with db_lock, conn() as c:
                linked = c.execute("SELECT 1 FROM chats WHERE secret = ?", (s,)).fetchone() is not None
            return self.reply(200, {"linked": linked})

        if path == PREFIX + "/profile":
            s = self.secret()
            if not s:
                return self.reply(400, {"error": "no secret"})
            with db_lock, conn() as c:
                row = c.execute("SELECT chat FROM chats WHERE secret = ?", (s,)).fetchone()
                if not row:
                    return self.reply(404, {"error": "not linked"})
                prow = c.execute("SELECT body FROM profiles WHERE chat = ?", (row[0],)).fetchone()
            return self.reply(200, json.loads(prow[0]) if prow else {})

        if path == PREFIX + "/admin/diag":
            ok, code, msg = self.admin_auth()
            if not ok:
                return self.reply(code, {"error": msg})
            return self.reply(200, get_admin_diag())

        if path == PREFIX + "/admin/issues":
            ok, code, msg = self.admin_auth()
            if not ok:
                return self.reply(code, {"error": msg})
            hwid_q = (query.get("hwid") or [""])[0]
            sev_q = (query.get("severity") or [""])[0]
            ev_q = (query.get("event") or [""])[0]
            try:
                lim_q = int((query.get("limit") or ["50"])[0])
            except ValueError:
                lim_q = 50
            return self.reply(200, {"issues": get_admin_issues(hwid_q, sev_q, ev_q, lim_q)})

        if path == PREFIX + "/panel/devices":
            cid = self.panel_chat_id(query)
            if cid is None:
                return self.reply(401, {"error": "unauthorized"})
            with db_lock, conn() as c:
                rows = c.execute("SELECT secret, device, os FROM chats WHERE chat = ?", (cid,)).fetchall()
            now = time.time()
            out = []
            with state_lock:
                for s_hash, dev, os_name in rows:
                    hb = heartbeats.get(s_hash)
                    online = bool(hb and (now - hb["updated"] < 60))
                    out.append({
                        "id": s_hash[:12],
                        "device": dev or "PC",
                        "os": os_name or "",
                        "online": online,
                        "data": hb["data"] if online else {},
                    })
            return self.reply(200, {"devices": out})

        self.reply(404, {"error": "not found"})

    def do_PUT(self):
        path = urllib.parse.urlparse(self.path).path
        if path == PREFIX + "/profile":
            s = self.secret()
            if not s:
                return self.reply(400, {"error": "no secret"})
            clean = sanitize_profile(self.body())
            with db_lock, conn() as c:
                row = c.execute("SELECT chat FROM chats WHERE secret = ?", (s,)).fetchone()
                if not row:
                    return self.reply(404, {"error": "not linked"})
                c.execute("INSERT OR REPLACE INTO profiles VALUES (?, ?, ?)",
                          (row[0], json.dumps(clean), clean["updated_at"]))
            return self.reply(200, {"ok": True})
        self.reply(404, {"error": "not found"})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path == PREFIX + "/ping":
            d = self.body()
            v, os_ = str(d.get("v", ""))[:20], str(d.get("os", ""))
            if os_ not in OSES or not v or not all(ch.isdigit() or ch == "." for ch in v):
                return self.reply(400, {"error": "bad ping"})
            with db_lock, conn() as c:
                c.execute("INSERT INTO pings VALUES (?, ?, ?, 1) ON CONFLICT (day, version, os) DO UPDATE SET n = n + 1", (today(), v, os_))
            return self.reply(200, {"ok": True})

        if path == PREFIX + "/telemetry":
            if TELEMETRY_TOKEN:
                got_tok = (self.headers.get("X-KirinsGate-Telemetry-Token") or "").strip()
                if not got_tok or not hmac.compare_digest(got_tok, TELEMETRY_TOKEN):
                    return self.reply(403, {"error": "forbidden"})
            d = self.body(max_bytes=131072)
            if isinstance(d, dict) and isinstance(d.get("events"), list):
                raw_events = d["events"]
            elif isinstance(d, dict) and d:
                raw_events = [d]
            else:
                return self.reply(400, {"error": "bad telemetry"})
            accepted, rate_limited = ingest_telemetry_events(raw_events)
            if accepted == 0 and rate_limited > 0:
                return self.reply(429, {"error": "rate limited", "accepted": 0, "rate_limited": rate_limited})
            if accepted == 0:
                return self.reply(400, {"error": "no valid telemetry events"})
            return self.reply(200, {"ok": True, "accepted": accepted, "rate_limited": rate_limited})

        if path == PREFIX + "/panel/cmd":
            cid = self.panel_chat_id(query)
            if cid is None:
                return self.reply(401, {"error": "unauthorized"})
            d = self.body()
            dev_id = str(d.get("device_id", ""))
            action = str(d.get("action", ""))
            value = str(d.get("value", ""))
            if action not in ("pause_15", "pause_60", "unpause", "allow_ip", "allow_country", "check_now", "close_now", "profile"):
                return self.reply(400, {"error": "bad action"})
            with db_lock, conn() as c:
                rows = c.execute("SELECT secret FROM chats WHERE chat = ?", (cid,)).fetchall()
            matched = [r[0] for r in rows if dev_id == "all" or r[0].startswith(dev_id)]
            if not matched:
                return self.reply(404, {"error": "device not found"})
            for s_hash in matched:
                enqueue_command(s_hash, action, value)
            return self.reply(200, {"ok": True, "queued": len(matched)})

        s = self.secret()
        if not s:
            return self.reply(400, {"error": "no secret"})

        if path == PREFIX + "/tg/heartbeat":
            d = self.body()
            # Never accept or keep any IP fields in heartbeat data.
            d.pop("ip", None)
            d.pop("ip6", None)
            with state_lock:
                heartbeats[s] = {"updated": time.time(), "data": d}
                cmds = cmd_queues.pop(s, [])
            if dev := str(d.get("device", ""))[:64]:
                with db_lock, conn() as c:
                    c.execute("UPDATE chats SET device = ? WHERE secret = ?", (dev, s))
            return self.reply(200, {"commands": cmds})

        if not TOKEN:
            return self.reply(503, {"error": "bot is off"})

        if path == PREFIX + "/tg/link":
            d = self.body()
            dev = str(d.get("device", ""))[:64]
            os_name = str(d.get("os", ""))[:20]
            with state_lock:
                now = time.time()
                for k, (_, _, _, t) in list(codes.items()):
                    if now - t > CODE_TTL:
                        codes.pop(k, None)
                code = secrets.token_urlsafe(12)
                codes[code] = (s, dev, os_name, now)
            return self.reply(200, {"url": f"https://t.me/{bot_name}?start={code}" if bot_name else ""})

        if path == PREFIX + "/tg/unlink":
            with db_lock, conn() as c:
                c.execute("DELETE FROM chats WHERE secret = ?", (s,))
            with state_lock:
                heartbeats.pop(s, None)
                cmd_queues.pop(s, None)
            return self.reply(200, {"ok": True})

        if path == PREFIX + "/tg/send":
            d = self.body()
            msg = str(d.get("text", ""))[:800]
            cat = str(d.get("category", "vpn"))
            buttons = d.get("buttons") if isinstance(d.get("buttons"), list) else []
            silent = bool(d.get("silent", False))
            dev = str(d.get("device", ""))[:64]
            now = time.time()
            with state_lock:
                recent = [t for t in sent.get(s, []) if now - t < 3600]
                if len(recent) >= SEND_LIMIT:
                    return self.reply(429, {"error": "too many"})
            with db_lock, conn() as c:
                row = c.execute("SELECT chat, lang, device FROM chats WHERE secret = ?", (s,)).fetchone()
                if not row:
                    return self.reply(404, {"error": "not linked"})
                prefs = get_notify_prefs(c, row[0])
                if cat in prefs and not prefs[cat]:
                    return self.reply(200, {"ok": True, "muted": True})
            with state_lock:
                sent[s] = recent + [now]
            label = dev or row[2]
            full_text = f"[{label}] {msg}" if label else msg
            params = {"chat_id": row[0], "text": full_text, "disable_notification": silent}
            if kb := build_inline_keyboard(s, buttons, row[1] or "ru"):
                params["reply_markup"] = kb
            try:
                tg("sendMessage", **params)
            except urllib.error.HTTPError as e:
                if e.code == 403:
                    with db_lock, conn() as c:
                        c.execute("DELETE FROM chats WHERE secret = ?", (s,))
                    return self.reply(404, {"error": "not linked"})
                return self.reply(502, {"error": "telegram"})
            except Exception:
                return self.reply(502, {"error": "telegram"})
            return self.reply(200, {"ok": True})

        self.reply(404, {"error": "not found"})


if __name__ == "__main__":
    conn().close()
    if ENABLE_REPUTATION:
        threading.Thread(target=reputation_updater_loop, daemon=True).start()
    else:
        rep_db.load_from_disk()
    threading.Thread(target=bot_loop, daemon=True).start()
    ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()
