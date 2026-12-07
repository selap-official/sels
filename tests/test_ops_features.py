"""운영 기능 시험: HTTPS 인증서, 원본 로그 검색, 백업·복원, 감시 중단 알림, 대응 절차,
클라우드 메일 로그(M365/Google, 가짜 HTTP), 처음 설치 마법사, CSV/보고서."""
import base64
import io
import json
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sels import backup, cloud, health, pki, playbooks, setup, tlscert  # noqa: E402
from sels.eventlog import EventLog  # noqa: E402
from sels.models import Alert, Event  # noqa: E402
from sels.routes_sys import csv_bytes  # noqa: E402
from sels.storage import Storage  # noqa: E402

_KEY = None


def key():
    global _KEY
    if _KEY is None:
        _KEY = pki.RSAKey.generate(2048)
    return _KEY


class FakeEngine:
    def __init__(self, storage):
        self.s = storage
        self.alerts = []
        self.events = []

    def raise_alert(self, a):
        self.alerts.append(a)
        return self.s.insert_alert(a)

    def ingest_event(self, ev):
        self.events.append(ev)


# ====================================================================== HTTPS / PKI
class TestTLS(unittest.TestCase):
    def test_cert_handshake_and_reuse(self):
        d = tempfile.mkdtemp()
        info = tlscert.ensure_cert(d, ["localhost", "127.0.0.1"])
        self.assertTrue(info["created"])
        srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv.load_cert_chain(info["cert"], info["key"])
        ls = socket.socket()
        ls.bind(("127.0.0.1", 0))
        ls.listen(1)

        def serve():
            c, _ = ls.accept()
            c.settimeout(5)
            try:
                s = srv.wrap_socket(c, server_side=True)
                s.sendall(b"ok")
                s.close()
            except OSError:
                pass
        threading.Thread(target=serve, daemon=True).start()
        cli = ssl.create_default_context(cafile=info["cert"])  # 인증서 검증 + 호스트 이름 검증
        with cli.wrap_socket(socket.create_connection(ls.getsockname(), timeout=5), server_hostname="localhost") as s:
            self.assertEqual(s.recv(2), b"ok")
        ls.close()
        again = tlscert.ensure_cert(d)
        self.assertFalse(again["created"])
        self.assertEqual(again["fingerprint"], info["fingerprint"])
        # 만료 30일 전이면 새로 만든다
        self.assertTrue(tlscert.ensure_cert(d, ["localhost"], now=info["not_after"] - 86400)["created"])

    def test_prepare_off(self):
        cfg = {"server": {"https": "off"}}
        self.assertIsNone(tlscert.prepare(cfg, tempfile.mkdtemp()))
        self.assertEqual(cfg["server"]["scheme"], "http")

    def test_jwt_and_pkcs8(self):
        k = key()
        body = pki.seq(pki.der_int(0), pki.seq(pki.oid("1.2.840.113549.1.1.1"), pki.NULL),
                       pki.octets(pki.unpem(k.pkcs1_pem())))
        k8 = pki.RSAKey.from_pem(pki.pem("PRIVATE KEY", body))
        self.assertEqual((k8.n, k8.d), (k.n, k.d))
        tok = pki.jwt_rs256({"iss": "a"}, k8)
        h, c, sig = tok.split(".")
        pad = lambda s: s + "=" * (-len(s) % 4)  # noqa: E731
        self.assertEqual(json.loads(base64.urlsafe_b64decode(pad(h)))["alg"], "RS256")
        self.assertTrue(k.verify_sha256(f"{h}.{c}".encode(), base64.urlsafe_b64decode(pad(sig))))
        self.assertFalse(k.verify_sha256(b"other", base64.urlsafe_b64decode(pad(sig))))


# ====================================================================== 원본 로그
def ev(msg, ip=None, user=None, host="web01", source="web", ts=None):
    return Event(source=source, host=host, message=msg, raw=msg, src_ip=ip, user=user, ts=ts or time.time())


class TestEventLog(unittest.TestCase):
    def setUp(self):
        self.log = EventLog(os.path.join(tempfile.mkdtemp(), "e.db"), keep_days=30)

    def test_search_filters(self):
        now = time.time()
        self.log.add(ev("GET /up/shell.php?cmd=id 200", ip="203.0.113.5", ts=now - 60))
        self.log.add(ev("GET /index.html 200", ip="203.0.113.5", ts=now - 30))
        self.log.add(ev("Failed password for root", ip="198.51.100.1", user="root", host="db01", source="auth", ts=now - 10))
        self.log.add(ev("100% done_x", ts=now - 5))
        self.log.add(ev("old", ip="203.0.113.5", ts=now - 3 * 86400))
        r = self.log.search(ip="203.0.113.5", since=now - 86400)
        self.assertEqual([x["message"][:6] for x in r["rows"]], ["GET /i", "GET /u"])  # 최신순, 기간 밖 제외
        self.assertEqual(self.log.search(q="shell.php cmd=", since=0)["count"], 1)
        self.assertEqual(self.log.search(q="shell.php nothere", since=0)["count"], 0)  # 모두 포함
        self.assertEqual(self.log.search(user="root", host="db01", source="auth", since=0)["count"], 1)
        self.assertEqual(self.log.search(q="%", since=0)["count"], 1)    # LIKE 특수문자는 글자 그대로
        self.assertEqual(self.log.search(q="e_x", since=0)["count"], 1)
        self.assertEqual(self.log.search(q="o_e_", since=0)["count"], 0)
        self.assertTrue(self.log.search(since=0, limit=2)["limited"])
        self.log.keep_days = 2
        self.assertEqual(self.log.purge(), 1)
        self.assertEqual(self.log.status()["events"], 4)

    def test_buffer_cap(self):
        self.log.max_buffer = 3
        for i in range(5):
            self.log.add(ev(f"x{i}"))
        self.assertEqual(self.log.dropped, 2)
        self.assertEqual(self.log.flush(), 3)


# ====================================================================== 백업
class TestBackup(unittest.TestCase):
    def test_backup_restore_prune(self):
        base = tempfile.mkdtemp()
        data = os.path.join(base, "data")
        st = Storage(os.path.join(data, "sels.db"))
        st.insert_alert(Alert("r1", "원래 경보", 3, "web-attack", "", "1.2.3.4", None, "h", "web"))
        el = EventLog(os.path.join(data, "events.db"))
        el.add(ev("원본 로그 한 줄"))
        el.flush()
        conf = os.path.join(base, "config.yaml")
        with open(conf, "w", encoding="utf-8") as f:
            f.write("x: 1\n")
        extra = os.path.join(base, "usb")
        eng = FakeEngine(st)
        bm = backup.BackupManager({"database": st_path(st, data), "backup": {"keep": 2, "copy_to": [extra]}},
                                  base, eng, st, conf, os.path.join(data, "events.db"))
        r = bm.run()
        self.assertTrue(r["ok"], r)
        with zipfile.ZipFile(r["file"]) as z:
            names = set(z.namelist())
            man = json.loads(z.read("manifest.json"))
        self.assertTrue({"sels.db", "events.db", "config.yaml", "manifest.json"} <= names)
        self.assertEqual(set(man["files"]), {"sels.db", "events.db", "config.yaml"})
        self.assertEqual(os.listdir(extra), [os.path.basename(r["file"])])
        for i in range(3):  # keep=2
            with mock.patch("sels.backup.datetime") as dt:
                dt.now.return_value.strftime.return_value = f"2099010{i}-000000"
                self.assertTrue(bm.run()["ok"])
        self.assertEqual(len(bm.list()), 2)
        self.assertEqual(len(os.listdir(extra)), 2)

        # 복원: 경보를 지운 뒤 백업으로 되돌림
        st.db.close()
        el.db.close()
        os.remove(os.path.join(data, "sels.db"))
        latest = os.path.join(bm.dir, bm.list()[0]["name"])
        done = backup.restore(latest, os.path.join(data, "sels.db"), os.path.join(data, "events.db"), conf)
        self.assertEqual(len(done), 3)
        st2 = Storage(os.path.join(data, "sels.db"))
        self.assertEqual(st2.list_alerts()[0]["title"], "원래 경보")
        self.assertTrue(any(".before-restore-" in f for f in os.listdir(data)))

    def test_failure_raises_alert(self):
        base = tempfile.mkdtemp()
        st = Storage(os.path.join(base, "data", "m.db"))
        eng = FakeEngine(st)
        bm = backup.BackupManager({"database": os.path.join(base, "nope", "missing.db"), "backup": {}}, base, eng, st)
        with mock.patch("sels.backup._sqlite_copy", side_effect=RuntimeError("디스크 가득")):
            self.assertFalse(bm.run()["ok"])
        self.assertEqual(eng.alerts[0].rule_id, "soc.backup")
        self.assertEqual(eng.alerts[0].severity, 3)

    def test_due(self):
        from datetime import datetime
        bm = backup.BackupManager({"database": "x", "backup": {"time": "03:00"}}, tempfile.mkdtemp())
        self.assertFalse(bm.due(datetime(2026, 12, 4, 2, 59)))
        self.assertTrue(bm.due(datetime(2026, 12, 4, 3, 0)))
        bm.state["last_ok"] = datetime(2026, 12, 4, 3, 1).timestamp()
        self.assertFalse(bm.due(datetime(2026, 12, 4, 23, 0)))
        self.assertTrue(bm.due(datetime(2026, 12, 5, 3, 0)))


def st_path(st, data):
    return os.path.join(data, "sels.db")


# ====================================================================== 감시 중단
class FakeRegistry:
    offline_after = 180

    def __init__(self):
        self.agents = []

    def list_agents(self):
        return self.agents


class TestHealth(unittest.TestCase):
    def setUp(self):
        self.st = Storage(os.path.join(tempfile.mkdtemp(), "h.db"))
        self.eng = FakeEngine(self.st)
        self.reg = FakeRegistry()
        self.h = health.HealthMonitor({"health": {"disk_min_gb": 0}}, self.st, self.eng, self.reg, tempfile.gettempdir())

    def test_agent_offline_then_back(self):
        now = 1_800_000_000.0
        self.reg.agents = [{"id": "a1", "hostname": "web01", "last_seen": now - 600, "disabled": 0, "last_ip": "10.0.0.5"}]
        self.assertEqual(self.h.check(now), ["서버 에이전트 연락 끊김: web01"])
        self.assertEqual(self.h.check(now + 60), ["서버 에이전트 연락 끊김: web01"])
        self.assertEqual(len(self.eng.alerts), 1)  # 같은 문제로 반복 경보 안 함
        aid = self.h.state["agent_offline:a1"]["alert_id"]
        self.assertEqual(self.eng.alerts[0].severity, 3)
        self.reg.agents[0]["last_seen"] = now + 100
        self.assertEqual(self.h.check(now + 120), [])
        self.assertEqual(self.st.get_alert(aid)["status"], "closed")  # 다시 연결되면 자동 종결

    def test_silence_learns_quiet_nights(self):
        now = 1_800_000_000.0
        now_min = int(now // 60)
        counts = {}
        # 7일 동안: 낮 9~18시만 로그가 들어오는 서버 (밤에는 15시간 쉼)
        for d in range(1, 7):
            for m in range(9 * 60, 18 * 60, 5):
                counts[(now_min - d * 1440 + m - 18 * 60, "web")] = 3
        last = max(m for m, _ in counts)
        self.st.flush_stats(counts)
        limit = health.silence_threshold(sorted(m for m, _ in counts), now_min)
        self.assertGreaterEqual(limit, 15 * 60 * 1.5 - 1)
        self.assertEqual(self.h.check(last * 60 + 10 * 3600), [])  # 밤 10시간 조용함: 평소대로
        self.assertEqual(self.h.check(last * 60 + 23 * 3600), ["로그 수집 끊김: 웹 서버"])  # 평소보다 훨씬 길다

    def test_busy_source_hour_gap(self):
        now = 1_800_000_000.0
        now_min = int(now // 60)
        self.st.flush_stats({(now_min - 2000 + i, "auth"): 1 for i in range(1900)})  # 늘 들어오던 로그가 100분째 없음
        self.assertEqual(self.h.check(now), ["로그 수집 끊김: 리눅스 인증/syslog"])
        self.assertEqual(self.eng.alerts[0].rule_id, "soc.log_silent")

    def test_disk(self):
        self.h.disk_min_gb = 10 ** 9
        self.assertIn("관제 서버 디스크 공간 부족", self.h.check())


# ====================================================================== 대응 절차
class TestPlaybooks(unittest.TestCase):
    def test_mapping(self):
        t = lambda **a: playbooks.for_alert(a)["key"]  # noqa: E731
        self.assertEqual(t(rule_id="win.ransomware_prep", category="impact"), "ransomware")
        self.assertEqual(t(rule_id="web.webshell", category="web-attack"), "webshell")
        self.assertEqual(t(rule_id="auth.ssh_bruteforce_success"), "account_takeover")
        self.assertEqual(t(rule_id="soc.log_silent", category="monitoring"), "monitoring")
        self.assertEqual(t(rule_id="cloud.inbox_rule"), "mail_forward")
        self.assertEqual(t(rule_id="cloud.spray"), "cloud_signin")
        self.assertEqual(t(rule_id="sigma-123", category="lateral_movement"), "lateral-movement")
        self.assertEqual(t(rule_id="web.sqli", category="web-attack"), "web-attack")
        self.assertEqual(t(rule_id="x", category="???"), "default")
        for p in playbooks.P.values():
            self.assertTrue(p["steps"][1]["items"], p["key"])
        self.assertIn("118", " ".join(playbooks.for_alert({"rule_id": "win.ransomware_prep"})["steps"][3]["items"]))


# ====================================================================== 클라우드
def fake_http(routes):
    """routes: [(method, url 앞부분, 응답 함수 또는 (status, headers, body))]"""
    calls = []

    def h(method, url, headers=None, data=None, timeout=30):
        calls.append((method, url, headers or {}, data))
        for m, prefix, resp in routes:
            if m == method and url.startswith(prefix):
                r = resp(url, headers, data) if callable(resp) else resp
                st, hd, body = r
                return st, hd, body if isinstance(body, bytes) else json.dumps(body).encode()
        return 404, {}, b"not found"
    h.calls = calls
    return h


class KV(dict):
    def set(self, k, v):
        self[k] = v


M365_LOGIN_FAIL = {"CreationTime": "2026-12-04T01:00:00", "Operation": "UserLoginFailed", "UserId": "kim@corp.kr",
                   "ClientIP": "203.0.113.9", "ResultStatus": "Failed", "Workload": "AzureActiveDirectory"}


class TestCloud(unittest.TestCase):
    def test_m365_poll(self):
        rule = {"CreationTime": "2026-12-04T01:02:00", "Operation": "New-InboxRule", "UserId": "kim@corp.kr",
                "ClientIP": "203.0.113.9:51234", "Workload": "Exchange",
                "Parameters": [{"Name": "Name", "Value": "."}, {"Name": "ForwardTo", "Value": "evil@x.com"}]}
        api = "https://manage.office.com/api/v1.0/tenant1/activity/feed"
        http = fake_http([
            ("POST", "https://login.microsoftonline.com/tenant1/oauth2/v2.0/token", (200, {}, {"access_token": "T", "expires_in": 3600})),
            ("POST", api + "/subscriptions/start", (400, {}, {"error": {"code": "AF20024"}})),
            ("GET", api + "/subscriptions/content?contentType=Audit.AzureActiveDirectory",
             (200, {"nextpageuri": api + "/page2"}, [{"contentId": "c1", "contentUri": "https://manage.office.com/blob/c1"}])),
            ("GET", api + "/page2", (200, {}, [{"contentId": "c2", "contentUri": "https://manage.office.com/blob/c2"}])),
            ("GET", api + "/subscriptions/content?contentType=Audit.Exchange", (200, {}, [{"contentId": "c1", "contentUri": "x"}])),
            ("GET", "https://manage.office.com/blob/c1", (200, {}, [M365_LOGIN_FAIL])),
            ("GET", "https://manage.office.com/blob/c2", (200, {}, [rule])),
        ])
        kv = KV()
        src = cloud.M365Source({"tenant_id": "tenant1", "client_id": "cid", "client_secret": "s"}, kv, http)
        recs = src.poll(now=1_800_000_000)
        self.assertEqual([r["Operation"] for r in recs], ["UserLoginFailed", "New-InboxRule"])  # 중복 blob(c1) 건너뜀
        self.assertEqual(kv["cloud:m365:subscribed"], "Audit.AzureActiveDirectory,Audit.Exchange")
        self.assertTrue(all(c[2].get("Authorization") == "Bearer T" for c in http.calls if c[0] == "GET"))
        e = cloud.M365Source.to_event(recs[1])
        self.assertEqual((e.src_ip, e.user, e.source), ("203.0.113.9", "kim@corp.kr", "m365"))
        a = cloud.CloudDetector().process(e)
        self.assertEqual([x.rule_id for x in a], ["cloud.inbox_rule"])
        self.assertIn("evil@x.com", a[0].description)
        self.assertEqual(src.poll(now=1_800_000_300), [])  # 두 번째는 새 것 없음

    def test_m365_requires_secret(self):
        with self.assertRaises(cloud.CloudError):
            cloud.M365Source({"tenant_id": "t", "client_id": "c"}, KV(), fake_http([]))

    def test_detector_bruteforce_spray_takeover(self):
        det = cloud.CloudDetector()
        t = 1_800_000_000.0
        out = []
        for i in range(10):
            out += det.process(cloud.M365Source.to_event({**M365_LOGIN_FAIL, "CreationTime": "2026-12-04T01:00:%02d" % i}))
        self.assertEqual([a.rule_id for a in out], ["cloud.bruteforce"])
        out = []
        for u in ("a", "b", "c", "d", "e"):
            e = cloud.M365Source.to_event({**M365_LOGIN_FAIL, "UserId": f"{u}@corp.kr", "ClientIP": "198.51.100.7"})
            out += det.process(e)
        self.assertEqual([a.rule_id for a in out], ["cloud.spray"])
        ok = cloud.M365Source.to_event({**M365_LOGIN_FAIL, "Operation": "UserLoggedIn", "CreationTime": "2026-12-04T01:05:00"})
        a = det.process(ok)
        self.assertEqual([(x.rule_id, x.severity) for x in a], [("cloud.signin_after_fail", 4)])
        self.assertTrue(t)

    def test_google_poll_with_jwt(self):
        k = key()
        sa = {"client_email": "soc@proj.iam.gserviceaccount.com", "private_key": k.pkcs1_pem(),
              "token_uri": "https://oauth2.googleapis.com/token"}
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "sa.json"), "w", encoding="utf-8") as f:
            json.dump(sa, f)
        seen_jwt = {}

        def token(url, headers, data):
            from urllib.parse import parse_qs
            q = parse_qs(data.decode())
            jwt = q["assertion"][0]
            h, c, s = jwt.split(".")
            pad = lambda x: x + "=" * (-len(x) % 4)  # noqa: E731
            seen_jwt["claims"] = json.loads(base64.urlsafe_b64decode(pad(c)))
            seen_jwt["valid"] = k.verify_sha256(f"{h}.{c}".encode(), base64.urlsafe_b64decode(pad(s)))
            return 200, {}, {"access_token": "G", "expires_in": 3600}
        item = {"id": {"time": "2026-12-04T01:00:00.000Z", "uniqueQualifier": "1", "applicationName": "login"},
                "actor": {"email": "lee@corp.kr"}, "ipAddress": "203.0.113.20",
                "events": [{"type": "login", "name": "suspicious_login", "parameters": [{"name": "login_type", "value": "google_password"}]}]}
        page1 = {"items": [item], "nextPageToken": "p2"}
        page2 = {"items": [{**item, "id": {**item["id"], "uniqueQualifier": "2"},
                            "events": [{"name": "login_failure", "parameters": []}]}]}
        api = cloud.GoogleSource.API
        http = fake_http([
            ("POST", "https://oauth2.googleapis.com/token", token),
            ("GET", api + "/login?", lambda u, h, dd: (200, {}, page2 if "pageToken=p2" in u else page1)),
            ("GET", api + "/", (200, {}, {})),
        ])
        src = cloud.GoogleSource({"service_account_file": "sa.json", "admin_email": "admin@corp.kr"}, KV(), http, d)
        items = src.poll(now=1_800_000_000)
        self.assertTrue(seen_jwt["valid"])
        self.assertEqual(seen_jwt["claims"]["sub"], "admin@corp.kr")
        self.assertEqual(seen_jwt["claims"]["scope"], cloud.GoogleSource.SCOPE)
        self.assertEqual(len(items), 2)
        evs = [e for it in items for e in cloud.GoogleSource.to_events(it)]
        alerts = [a for e in evs for a in cloud.CloudDetector().process(e)]
        self.assertEqual([a.rule_id for a in alerts], ["cloud.suspicious_login"])
        self.assertEqual(src.poll(now=1_800_000_100), [])  # 중복 제거

    def test_collector_status_on_config_error(self):
        st = Storage(os.path.join(tempfile.mkdtemp(), "c.db"))
        cc = cloud.CloudCollector({"cloud": {"m365": {"enabled": True}}}, st, FakeEngine(st))
        self.assertFalse(cc.status()["sources"]["m365"]["ok"])
        self.assertIn("설정 오류", cc.status()["sources"]["m365"]["last_error"])

    def test_http_rejects_plain(self):
        with self.assertRaises(ValueError):
            cloud.http("GET", "http://example.com/")


# ====================================================================== 설치 마법사 도우미
class TestSetupHelpers(unittest.TestCase):
    def test_guess(self):
        self.assertEqual(setup.guess_smtp("a@naver.com")["smtp_host"], "smtp.naver.com")
        self.assertEqual(setup.guess_smtp("A@Gmail.com")["security"], "starttls")
        self.assertEqual(setup.guess_smtp("a@hanmail.net")["smtp_port"], 465)
        self.assertIsNone(setup.guess_smtp("a@company.co.kr"))

    def test_detect_linux_and_windows(self):
        files = {"/var/log/secure", "/var/log/nginx/access.log", "/var/log/audit/audit.log"}
        src = setup.detect_sources("Linux", exists=lambda p: p in files, glob=lambda p: [])
        self.assertEqual([(s["type"], s.get("kind"), s.get("path")) for s in src],
                         [("file", "auth", "/var/log/secure"), ("file", "web", "/var/log/nginx/access.log"),
                          ("file", "auditd", "/var/log/audit/audit.log")])
        src = setup.detect_sources("Linux", exists=lambda p: p == "/run/systemd/journal", glob=lambda p: [])
        self.assertEqual(src[0]["type"], "journald")
        src = setup.detect_sources("Windows", exists=lambda p: False,
                                   glob=lambda p: ["C:/inetpub/logs/LogFiles/W3SVC1"] if "W3SVC" in p else [])
        self.assertEqual([s["type"] for s in src], ["winevent", "file"])
        self.assertEqual(src[1]["path"], "C:/inetpub/logs/LogFiles/W3SVC1/u_ex*.log")

    def test_autodetect_merges_without_duplicates(self):
        cfg = {"sources": [{"type": "winevent", "enabled": False}, {"type": "file", "kind": "web",
                                                                    "path": "C:/inetpub/logs/LogFiles/W3SVC1/u_ex*.log"}]}
        added = setup.apply_autodetect(cfg, system="Windows", exists=lambda p: False,
                                       glob=lambda p: ["C:/inetpub/logs/LogFiles/W3SVC1"] if "W3SVC" in p else [])
        self.assertEqual(len(cfg["sources"]), 2)
        self.assertTrue(cfg["sources"][0]["enabled"])
        self.assertEqual([a["type"] for a in added], ["winevent"])
        self.assertEqual(setup.apply_autodetect({"auto_sources": False}), [])

    def test_overlay_and_secret(self):
        d = tempfile.mkdtemp()
        s = setup.Settings(d)
        s.save({"notify": {"email": {"enabled": True, "to": ["a@b.kr"]}}, "setup": {"done": True}})
        s.set_secret("smtp_password", "pw")
        cfg = setup.apply_overlay({"notify": {"email": {"enabled": False, "smtp_host": "h"}}, "x": 1}, d)
        self.assertEqual(cfg["notify"]["email"], {"enabled": True, "smtp_host": "h", "to": ["a@b.kr"], "password": "pw"})
        self.assertNotIn("setup", cfg)
        self.assertTrue(s.done)


class TestCSV(unittest.TestCase):
    def test_formula_guard_and_bom(self):
        b = csv_bytes([{"a": "=cmd|' /C calc'!A0", "b": "정상", "c": 1_800_000_000.0}], [("a", "A"), ("b", "B"), ("c", "시각")])
        self.assertTrue(b.startswith("\ufeff".encode()))
        text = b.decode("utf-8-sig")
        self.assertIn("'=cmd", text)
        self.assertIn("정상", text)
        self.assertIn("20", text.splitlines()[1].split(",")[-1])


# ====================================================================== 앱 통합
class TestAppFeatures(unittest.TestCase):
    def setUp(self):
        import run
        from fastapi.testclient import TestClient
        from tests.test_app import ADMIN_PW, NEW_PW, make_cfg
        self.tmp = tempfile.mkdtemp()
        cfg = make_cfg(self.tmp)
        cfg["server"]["scheme"] = "https"
        self.app, self.ctx = run.build(cfg, start_threads=False)
        self.c = TestClient(self.app)
        r = self.c.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PW})
        csrf = self.c.get("/api/auth/me").json()["csrf"]
        self.c.post("/api/auth/password", json={"current": ADMIN_PW, "new": NEW_PW}, headers={"X-CSRF-Token": csrf})
        r = self.c.post("/api/auth/login", json={"username": "admin", "password": NEW_PW})
        self.assertEqual(r.status_code, 200)
        self.H = {"X-CSRF-Token": self.c.get("/api/auth/me").json()["csrf"]}

    def test_setup_wizard_flow(self):
        r = self.c.get("/", follow_redirects=False)
        self.assertEqual((r.status_code, r.headers["location"]), (303, "/setup"))
        self.assertEqual(self.c.get("/setup").status_code, 200)
        self.assertEqual(self.c.get("/static/setup.js").status_code, 200)
        st = self.c.get("/api/setup").json()
        self.assertFalse(st["done"])
        self.assertIn("backup", st["modules"])
        self.assertEqual(self.c.post("/api/setup/guess", json={"email": "x@naver.com"}, headers=self.H).json()["smtp_port"], 465)
        bad = self.c.post("/api/setup/email", json={"to": "not-an-email", "password": "p"}, headers=self.H)
        self.assertEqual(bad.status_code, 400)
        sent = []
        with mock.patch("sels.notify.EmailNotifier._smtp_send", lambda self, s, t, h: sent.append((self.to, s))):
            r = self.c.post("/api/setup/email", json={"to": "boss@naver.com, it@naver.com", "password": "app-pw"},
                            headers=self.H)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(sent[0][0], ["boss@naver.com", "it@naver.com"])
        n = self.ctx["notifier"]
        self.assertTrue(n.enabled)
        self.assertEqual((n.host, n.port, n.security, n.password), ("smtp.naver.com", 465, "ssl", "app-pw"))
        saved = json.load(open(os.path.join(self.tmp, "settings.json"), encoding="utf-8"))
        self.assertNotIn("password", json.dumps(saved))  # 비밀번호는 secrets.json 에만
        self.assertEqual(json.load(open(os.path.join(self.tmp, "secrets.json")))["smtp_password"], "app-pw")
        # 시험 메일 실패면 저장 안 함
        with mock.patch("sels.notify.EmailNotifier._smtp_send", side_effect=OSError("auth failed")):
            r = self.c.post("/api/setup/email", json={"to": "new@gmail.com", "password": "x"}, headers=self.H)
        self.assertEqual(r.status_code, 400)
        self.assertEqual(n.to, ["boss@naver.com", "it@naver.com"])
        self.assertEqual(self.c.post("/api/setup/finish", headers=self.H).status_code, 200)
        self.assertEqual(self.c.get("/", follow_redirects=False).status_code, 200)

    def test_search_report_csv_backup_health(self):
        eng = self.ctx["engine"]
        from sels.parsers import WebParser
        wp = WebParser()
        eng.ingest(wp, '203.0.113.50 - - [02/Dec/2026:10:00:01 +0900] "GET /up/shell.php?cmd=id HTTP/1.1" 200 1 "-" "=HYPERLINK(1)"')
        eng.ingest(wp, '198.51.100.3 - - [02/Dec/2026:10:00:02 +0900] "GET / HTTP/1.1" 200 1 "-" "Mozilla"')
        r = self.c.get("/api/events", params={"ip": "203.0.113.50", "hours": 24 * 400}).json()
        self.assertEqual(r["count"], 1)
        self.assertIn("shell.php", r["rows"][0]["raw"])
        csv_text = self.c.get("/api/export/events.csv", params={"q": "shell.php", "hours": 24 * 400}).content.decode("utf-8-sig")
        self.assertIn("shell.php", csv_text)
        alerts_csv = self.c.get("/api/export/alerts.csv").content.decode("utf-8-sig")
        self.assertIn("웹셸", alerts_csv)
        self.assertTrue(self.c.get("/api/export/blocks.csv").content.startswith("\ufeff".encode()))
        self.assertIn("export.events", self.c.get("/api/export/audit.csv").content.decode("utf-8-sig"))
        aid = self.c.get("/api/alerts").json()[0]["id"]
        pb = self.c.get(f"/api/alerts/{aid}").json()["playbook"]
        self.assertTrue(pb["steps"][0]["items"])
        rep = self.c.get("/api/report/data", params={"hours": 24}).json()
        self.assertIn("stats", rep)
        self.assertTrue(rep["alerts"][0]["playbook"])
        for p in ("/search", "/report", "/static/search.js", "/static/report.js"):
            self.assertEqual(self.c.get(p).status_code, 200, p)
        self.assertTrue(self.c.post("/api/backup/run", headers=self.H).json()["ok"])
        for _ in range(100):
            if not self.ctx["extras"]["backup"].state.get("running") and self.ctx["extras"]["backup"].list():
                break
            time.sleep(0.1)
        self.assertEqual(len(self.c.get("/api/backup/status").json()["files"]), 1)
        self.assertEqual(self.c.post("/api/health/check", headers=self.H).status_code, 200)
        self.assertIn("open", self.c.get("/api/health").json())
        self.assertEqual(self.c.get("/api/cloud/status").json(), {"sources": {}})
        self.assertFalse(self.c.get("/api/tls").json()["https"] is None)

    def test_viewer_cannot_search_raw_logs(self):
        from fastapi.testclient import TestClient
        self.c.post("/api/users", json={"username": "viewer1", "password": "View3r!Passphrase", "role": "viewer"}, headers=self.H)
        v = TestClient(self.app)
        v.post("/api/auth/login", json={"username": "viewer1", "password": "View3r!Passphrase"})
        csrf = v.get("/api/auth/me").json()["csrf"]
        v.post("/api/auth/password", json={"current": "View3r!Passphrase", "new": "View3r!Passphrase-New9"},
               headers={"X-CSRF-Token": csrf})
        v.post("/api/auth/login", json={"username": "viewer1", "password": "View3r!Passphrase-New9"})
        self.assertEqual(v.get("/api/events").status_code, 403)
        self.assertEqual(v.get("/api/export/events.csv").status_code, 403)
        self.assertEqual(v.get("/setup").status_code, 403)
        self.assertEqual(v.get("/", follow_redirects=False).status_code, 200)  # 열람자는 마법사로 보내지 않음
        self.assertEqual(v.get("/api/report/data").status_code, 200)


class TestNewCoverageApp(unittest.TestCase):
    """자산·패치·미끼 파일·위변조 검사·에이전트 격리 API 가 화면과 맞물리는지 (실제 명령은 실행하지 않음)."""

    def setUp(self):
        import run
        from fastapi.testclient import TestClient
        from tests.test_app import ADMIN_PW, NEW_PW, make_cfg
        self.tmp = tempfile.mkdtemp()
        cfg = make_cfg(self.tmp)
        cfg["canary"] = {"enabled": True, "dirs": [os.path.join(self.tmp, "share")], "hide": False}
        os.makedirs(cfg["canary"]["dirs"][0])
        cfg["patches"] = {"enabled": True}
        cfg.setdefault("agents", {})["enabled"] = True
        self.app, self.ctx = run.build(cfg, start_threads=False)
        self.c = TestClient(self.app)
        self.c.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PW})
        csrf = self.c.get("/api/auth/me").json()["csrf"]
        self.c.post("/api/auth/password", json={"current": ADMIN_PW, "new": NEW_PW}, headers={"X-CSRF-Token": csrf})
        self.c.post("/api/auth/login", json={"username": "admin", "password": NEW_PW})
        self.H = {"X-CSRF-Token": self.c.get("/api/auth/me").json()["csrf"]}

    def test_new_apis(self):
        mods = self.c.get("/api/summary").json()["modules"]
        for m in ("canary", "patches", "assets", "integrity"):
            self.assertIn(m, self.ctx["extras"] if "extras" in self.ctx else mods)
        a = self.c.get("/api/assets").json()
        self.assertIn("summary", a)
        self.assertTrue(any(x["via"] and "관제 서버" in x["via"] for x in a["assets"]))
        self.assertIn(self.c.get("/api/patches/latest").status_code, (200,))
        r = self.c.post("/api/canary/rearm", headers=self.H)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(os.listdir(os.path.join(self.tmp, "share")))
        self.assertGreaterEqual(len(self.c.get("/api/canary").json()["files"]), 1)
        v = self.c.post("/api/integrity/verify", json={}, headers=self.H).json()
        self.assertTrue(v["ok"], v)
        self.assertIn("head", self.c.get("/api/integrity").json())
        page = self.c.get("/ops").text
        for k in ("tab-assets", "tab-patches", "canary-rearm", "integ-form", "pull-form"):
            self.assertIn(k, page)

    def test_agent_isolate_needs_admin_and_agent(self):
        r = self.c.post("/api/agents/nope/isolate", json={"minutes": 30, "reason": "t"}, headers=self.H)
        self.assertIn(r.status_code, (400, 404), r.text)
        r = self.c.post("/api/agents/nope/kill", json={"pid": 4}, headers=self.H)
        self.assertIn(r.status_code, (400, 404), r.text)


class TestMailPlaybook(unittest.TestCase):
    def test_alert_mail_has_steps(self):
        from sels.notify import EmailNotifier
        st = Storage(os.path.join(tempfile.mkdtemp(), "n.db"))
        n = EmailNotifier({"notify": {"email": {}}}, st)
        aid = st.insert_alert(Alert("win.ransomware_prep", "랜섬웨어 행위", 4, "impact", "T1490", None, "u", "pc1", "winevent"))
        subject, text, body = n.render_alerts([st.get_alert(aid)])
        self.assertIn("지금 할 일", text)
        self.assertIn("랜선", text)
        self.assertIn("지금 할 일", body)


if __name__ == "__main__":
    unittest.main()
