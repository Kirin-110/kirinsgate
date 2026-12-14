#!/usr/bin/env python3
import hashlib
import hmac
import json
import os
import tempfile
import threading
import unittest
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
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, json.loads(resp.read())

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
        }, hdrs)
        self.assertEqual(code, 200)
        code, prof = self.req("GET", "/api/profile", headers=hdrs)
        self.assertEqual(code, 200)
        self.assertEqual(prof["countries"], ["NL", "DE"])
        self.assertNotIn("ips", prof)
        self.assertFalse(prof["close_apps"])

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


if __name__ == "__main__":
    unittest.main()
