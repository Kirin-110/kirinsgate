#!/usr/bin/env python3
import hashlib
import hmac
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

os.environ["KG_BOT_TOKEN"] = "123456:TEST_TOKEN"
os.environ["KG_REPUTATION"] = "0"

import kirinsgate_cloud as kg


class CloudServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        kg.DB = os.path.join(cls.tmp.name, "test.db")
        kg.DATA_DIR = Path(cls.tmp.name) / "data"
        kg.DATA_DIR.mkdir()
        (kg.DATA_DIR / "tor.txt").write_text("198.51.100.77\n")
        (kg.DATA_DIR / "vpn_ipv4.txt").write_text("203.0.113.0/24\n")
        import gzip
        with gzip.open(kg.DATA_DIR / "dbip-country-lite.csv.gz", "wt") as f:
            f.write("91.197.3.0,91.197.3.255,LV\n")
            f.write("172.69.188.0,172.69.188.255,LT\n")
        kg.rep_db.load_from_disk()
        kg.conn().close()

        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), kg.Handler)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.th = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.th.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.tmp.cleanup()

    def req(self, method, path, body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(self.base + path, data=data, method=method, headers=headers or {})
        if data is not None:
            r.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            raw = e.read()
            e.close()
            try:
                return e.code, json.loads(raw)
            except Exception:
                return e.code, {"raw": raw.decode(errors="ignore")}

    def test_health_and_reputation(self):
        code, j = self.req("GET", "/api/health")
        self.assertEqual(code, 200)
        self.assertTrue(j["ok"])

        code, tor = self.req("GET", "/api/reputation?ip=198.51.100.77")
        self.assertEqual(code, 200)
        self.assertIn("tor", tor["flags"])
        self.assertLessEqual(tor["score"], 40)

        code, clean = self.req("GET", "/api/reputation?ip=192.0.2.5")
        self.assertEqual(code, 200)
        self.assertEqual(clean["score"], 100)

        code, _ = self.req("POST", "/api/ping", {"v": "0.2.0", "os": "android"})
        self.assertEqual(code, 200)
        code, _ = self.req("POST", "/api/ping", {"v": "0.2.0", "os": "unknown_os"})
        self.assertEqual(code, 400)

        # Verify PoP-accurate DB-IP Country Lite lookup
        with urllib.request.urlopen(self.base + "/api/geo/172.69.188.75", timeout=5) as resp:
            self.assertEqual(resp.read().decode().strip(), "LT")
        with urllib.request.urlopen(self.base + "/api/geo/91.197.3.130", timeout=5) as resp:
            self.assertEqual(resp.read().decode().strip(), "LV")

    def test_heartbeat_commands_and_profile_sanitization(self):
        secret = "a" * 64
        s_hash = kg.h(secret)
        with kg.db_lock, kg.conn() as c:
            c.execute("INSERT OR REPLACE INTO chats (secret, chat, lang, created, device, os) VALUES (?, ?, ?, ?, ?, ?)",
                      (s_hash, 4242, "en", "2026-12-14", "Workstation", "linux"))

        # Profile PUT strips IPs and keeps only safe countries/apps/switches
        hdrs = {"X-KirinsGate-Secret": secret}
        code, _ = self.req("PUT", "/api/profile", {
            "apps": ["claude", "vscode"],
            "countries": ["nl", "INVALID", "de"],
            "ips": ["1.2.3.4"],
            "close_apps": False,
            "dns_check": "strict",
        }, hdrs)
        self.assertEqual(code, 200)
        code, prof = self.req("GET", "/api/profile", headers=hdrs)
        self.assertEqual(code, 200)
        self.assertEqual(prof["countries"], ["NL", "DE"])
        self.assertNotIn("ips", prof)
        self.assertFalse(prof["close_apps"])
        self.assertEqual(prof["dns_check"], "strict")
        self.assertEqual(kg.sanitize_profile({"dns_check": "invalid"})["dns_check"], "warn")

        # Enqueue remote command via panel token & receive it in heartbeat
        tok = kg.issue_panel_token(4242)
        code, res = self.req("POST", "/api/panel/cmd", {"device_id": s_hash[:12], "action": "pause_60"}, {"X-Panel-Token": tok})
        self.assertEqual(code, 200)
        self.assertEqual(res["queued"], 1)

        code, hb = self.req("POST", "/api/tg/heartbeat", {"status": "ok", "country": "NL", "ip": "9.9.9.9"}, hdrs)
        self.assertEqual(code, 200)
        self.assertEqual(len(hb["commands"]), 1)
        self.assertEqual(hb["commands"][0]["action"], "pause_60")
        # IP must have been stripped from stored heartbeat
        self.assertNotIn("ip", kg.heartbeats[s_hash]["data"])

    def test_webapp_hmac(self):
        user_json = json.dumps({"id": 9999, "username": "kirin"})
        fields = {"auth_date": "1700000000", "user": user_json}
        check = "\n".join(f"{k}={v}" for k, v in sorted(fields.items()))
        sk = hmac.new(b"WebAppData", kg.TOKEN.encode(), hashlib.sha256).digest()
        h_val = hmac.new(sk, check.encode(), hashlib.sha256).hexdigest()
        init_data = urllib.parse.urlencode({**fields, "hash": h_val})
        self.assertEqual(kg.verify_webapp_init_data(init_data), 9999)
        self.assertIsNone(kg.verify_webapp_init_data(init_data + "tamper"))

    def test_telemetry_admin_api_and_telegram_commands(self):
        orig_tt, orig_at, orig_owner, orig_tg = kg.TELEMETRY_TOKEN, kg.ADMIN_TOKEN, kg.OWNER, kg.tg
        sent_tg = []

        def fake_tg(method, **params):
            sent_tg.append((method, params))
            return {"ok": True}

        kg.TELEMETRY_TOKEN = "tel-secret-123"
        kg.ADMIN_TOKEN = "admin-secret-456"
        kg.OWNER = "777000"
        kg.tg = fake_tg
        with kg.state_lock:
            kg.telemetry_rates.clear()
            kg.critical_alert_cooldowns.clear()
        try:
            hwid_a = "a1b2c3d4" + "0" * 56
            hwid_b = "f9e8d7c6" + "1" * 56

            # 1. Missing or wrong telemetry token -> 403
            code, _ = self.req("POST", "/api/telemetry", {"hwid": hwid_a, "event": "guard_freeze", "severity": "warn"})
            self.assertEqual(code, 403)
            code, _ = self.req(
                "POST",
                "/api/telemetry",
                {"hwid": hwid_a, "event": "guard_freeze", "severity": "warn"},
                {"X-KirinsGate-Telemetry-Token": "wrong"},
            )
            self.assertEqual(code, 403)

            # 2. Single critical event with raw IP fields -> accepted, IPs stripped, owner alerted!
            tel_hdr = {"X-KirinsGate-Telemetry-Token": "tel-secret-123"}
            code, res = self.req(
                "POST",
                "/api/telemetry",
                {
                    "hwid": hwid_a,
                    "device": "WinLaptop",
                    "os": "windows",
                    "arch": "amd64",
                    "version": "0.2.0",
                    "apps": ["claude", "cursor"],
                    "severity": "critical",
                    "event": "canary_ip_leak",
                    "reason": "canary observed disallowed exit country RU",
                    "country": "RU",
                    "expected_countries": ["LV"],
                    "guard_state": "ok",
                    "react_ms": 412,
                    "ip": "203.0.113.55",
                    "ip6": "2a02:2698::1",
                    "counters": {"freezes": 2, "saves": 1, "blocks": 0, "killed": 0, "frozen_seconds": 8.5},
                    "log_tail": ["line1"],
                },
                tel_hdr,
            )
            self.assertEqual(code, 200)
            self.assertEqual(res["accepted"], 1)
            self.assertEqual(len(sent_tg), 1)
            self.assertEqual(sent_tg[0][1]["chat_id"], "777000")
            self.assertIn("canary_ip_leak", sent_tg[0][1]["text"])
            self.assertNotIn("203.0.113.55", sent_tg[0][1]["text"])

            # 3. Duplicate critical within 5m cooldown must NOT trigger a second Telegram alert
            code, _ = self.req(
                "POST",
                "/api/telemetry",
                {
                    "hwid": hwid_a,
                    "device": "WinLaptop",
                    "os": "windows",
                    "arch": "amd64",
                    "version": "0.2.0",
                    "severity": "critical",
                    "event": "canary_ip_leak",
                    "reason": "repeat",
                },
                tel_hdr,
            )
            self.assertEqual(code, 200)
            self.assertEqual(len(sent_tg), 1)

            # 4. Batch ingestion across second device
            code, res = self.req(
                "POST",
                "/api/telemetry",
                {
                    "events": [
                        {
                            "hwid": hwid_b,
                            "device": "ArchBox",
                            "os": "linux",
                            "arch": "amd64",
                            "version": "0.2.0",
                            "apps": ["claude"],
                            "severity": "warn",
                            "event": "dns_leak",
                            "reason": "DNS resolver mismatch",
                            "country": "DE",
                        },
                        {
                            "hwid": hwid_b,
                            "device": "ArchBox",
                            "os": "linux",
                            "arch": "amd64",
                            "version": "0.2.0",
                            "severity": "info",
                            "event": "daily_summary",
                            "reason": "ok",
                        },
                    ]
                },
                tel_hdr,
            )
            self.assertEqual(code, 200)
            self.assertEqual(res["accepted"], 2)

            # 5. Admin API auth checks
            code, _ = self.req("GET", "/api/admin/diag")
            self.assertEqual(code, 401)
            code, _ = self.req("GET", "/api/admin/diag", headers={"X-Admin-Token": "wrong"})
            self.assertEqual(code, 403)

            # Valid X-Admin-Token -> /api/admin/diag
            code, diag = self.req("GET", "/api/admin/diag", headers={"X-Admin-Token": "admin-secret-456"})
            self.assertEqual(code, 200)
            self.assertEqual(diag["totals"]["devices"], 2)
            self.assertEqual(diag["totals"]["critical_24h"], 2)

            # Valid Bearer token -> /api/admin/issues with filters + IP stripping verification
            code, iss = self.req(
                "GET",
                "/api/admin/issues?severity=critical&hwid=a1b2c3d4&limit=10",
                headers={"Authorization": "Bearer admin-secret-456"},
            )
            self.assertEqual(code, 200)
            self.assertEqual(len(iss["issues"]), 2)
            for item in iss["issues"]:
                self.assertEqual(item["severity"], "critical")
                self.assertNotIn("ip", item["payload"])
                self.assertNotIn("ip6", item["payload"])

            # Admin API disabled when KG_ADMIN_TOKEN empty -> 403
            kg.ADMIN_TOKEN = ""
            code, _ = self.req("GET", "/api/admin/diag", headers={"X-Admin-Token": "admin-secret-456"})
            self.assertEqual(code, 403)
            kg.ADMIN_TOKEN = "admin-secret-456"

            # 6. Telegram /diag and /issues commands for owner vs non-owner
            sent_tg.clear()
            kg.handle_message(777000, "/diag", "en")
            self.assertEqual(len(sent_tg), 1)
            self.assertIn("a1b2c3d4", sent_tg[0][1]["text"])
            self.assertIn("WinLaptop", sent_tg[0][1]["text"])

            sent_tg.clear()
            kg.handle_message(777000, "/issues critical", "en")
            self.assertEqual(len(sent_tg), 1)
            self.assertIn("canary_ip_leak", sent_tg[0][1]["text"])
            self.assertNotIn("dns_leak", sent_tg[0][1]["text"])

            sent_tg.clear()
            kg.handle_message(777000, "/issues f9e8d7c6", "en")
            self.assertEqual(len(sent_tg), 1)
            self.assertIn("dns_leak", sent_tg[0][1]["text"])

            # Non-owner calling /diag gets generic hello, NOT diagnostics
            sent_tg.clear()
            kg.handle_message(111111, "/diag", "en")
            self.assertEqual(len(sent_tg), 1)
            self.assertNotIn("a1b2c3d4", sent_tg[0][1]["text"])

            # 7. Per-HWID rate limit (60/hour -> 429)
            hwid_rl = "99998888" + "2" * 56
            with kg.state_lock:
                kg.telemetry_rates[hwid_rl] = [kg.time.time()] * kg.TELEMETRY_RATE_LIMIT
            code, _ = self.req(
                "POST",
                "/api/telemetry",
                {"hwid": hwid_rl, "event": "guard_freeze", "severity": "warn"},
                tel_hdr,
            )
            self.assertEqual(code, 429)
        finally:
            kg.TELEMETRY_TOKEN, kg.ADMIN_TOKEN, kg.OWNER, kg.tg = orig_tt, orig_at, orig_owner, orig_tg


if __name__ == "__main__":
    unittest.main()
