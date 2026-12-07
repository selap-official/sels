"""관제 화면(soc)과 나라 조회(geo) 테스트. 외부 통신 없음 (나라 목록은 가짜 내용으로 만든다)."""
import os
import sys
import tempfile
import time
import unittest
from datetime import datetime

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

from sels import geo  # noqa: E402
from sels.eventlog import EventLog  # noqa: E402
from sels.models import Alert, Event  # noqa: E402
from sels.soc import SocConsole, judge  # noqa: E402
from sels.storage import Storage  # noqa: E402

DELEGATED = """2|apnic|20261201|3|19830613|20261130|+0900
apnic|*|ipv4|*|2|summary
apnic|KR|ipv4|203.0.112.0|512|20110101|allocated
apnic|KR|ipv4|203.0.114.0|256|20110101|assigned
apnic|CN|ipv4|198.51.100.0|256|20110101|allocated
apnic|JP|ipv6|2001:200::|35|19990813|allocated
apnic|ZZ|ipv4|192.0.2.0|256|20110101|reserved
apnic|US|ipv4|bad|256|20110101|allocated
"""
WEB_RAW = '{ip} - - [04/Dec/2026:10:00:00 +0900] "{m} {p} HTTP/1.1" {s} 512 "-" "{ua}"'


def web(ip, path, status, ts, method="GET", ua="Mozilla/5.0"):
    return Event(source="web", host="web01", message=f"{method} {path} -> {status}",
                 raw=WEB_RAW.format(ip=ip, m=method, p=path, s=status, ua=ua), src_ip=ip, ts=ts)


def ev(source, ip, raw, ts, host="db01"):
    return Event(source=source, host=host, message=raw, raw=raw, src_ip=ip, ts=ts)


def alert(rule, ip, sev=3, cat="web-attack", ts=None, title=None, host="web01"):
    return Alert(rule_id=rule, title=title or "제목 " + rule, severity=sev, category=cat, mitre="", src_ip=ip, user=None,
                 host=host, source="web", description="d", ts=ts or time.time())


class TestGeo(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(tempfile.mkdtemp(), "geo", "ip-country.csv")

    def test_parse_and_merge(self):
        r = geo.merge(geo.parse_delegated(DELEGATED))
        self.assertEqual([c for _, _, c in r], ["CN", "KR"])       # 이어진 KR 대역 둘은 하나로
        kr = r[1]
        self.assertEqual(kr[1] - kr[0] + 1, 768)

    def test_update_and_lookup(self):
        g = geo.GeoIP(self.path)
        self.assertFalse(g.status()["ready"])
        self.assertEqual(g.lookup("203.0.113.9")["name"], "확인 안 됨")
        calls = []

        def fetch(url):
            calls.append(url)
            if "apnic" in url:
                return DELEGATED
            raise OSError("연결 안 됨")
        r = g.update(fetch)
        self.assertTrue(r["ok"])
        self.assertEqual(len(calls), 5)
        self.assertEqual(sorted(r["failed"]), ["afrinic", "arin", "lacnic", "ripencc"])
        self.assertEqual(g.lookup("203.0.113.9"), {"code": "KR", "name": "대한민국", "kind": "external"})
        self.assertEqual(g.lookup("198.51.100.200")["code"], "CN")
        self.assertEqual(g.lookup("8.8.8.8")["name"], "확인 안 됨")
        self.assertEqual(g.lookup("192.168.0.5")["kind"], "internal")
        self.assertEqual(g.lookup("::ffff:203.0.113.9")["code"], "KR")
        self.assertEqual(g.lookup("없는주소")["kind"], "unknown")
        self.assertTrue(geo.GeoIP(self.path).status()["ready"])   # 다시 열어도 읽힌다

    def test_all_failed_keeps_old_file(self):
        g = geo.GeoIP(self.path)
        g.update(lambda u: DELEGATED)
        n = g.status()["ranges"]

        def boom(url):
            raise OSError("x")
        self.assertFalse(g.update(boom)["ok"])
        self.assertEqual(g.status()["ranges"], n)

    def test_fetch_requires_https(self):
        with self.assertRaises(ValueError):
            geo._fetch("http://example.com/x")
        self.assertTrue(all(u.startswith("https://") for u in geo.SOURCES.values()))


class TestJudge(unittest.TestCase):
    def e(self, *events):
        return [{"source": x.source, "message": x.message, "raw": x.raw, "ts": x.ts, "host": x.host} for x in events]

    def test_sensitive_file_200_is_exposed(self):
        j = judge([], self.e(web("1.1.1.1", "/.env", 200, 1), web("1.1.1.1", "/backup.sql", 404, 2)))
        self.assertEqual(j["level"], "exposed")
        self.assertIn("/.env", j["reasons"][0])
        self.assertTrue(j["checks"])

    def test_sensitive_file_404_is_not_exposed(self):
        j = judge([{"title": "t", "severity": 2, "category": "recon", "rule_id": "r"}],
                  self.e(web("1.1.1.1", "/.env", 404, 1), web("1.1.1.1", "/.git/config", 403, 2)))
        self.assertEqual(j["level"], "attempt")

    def test_attack_with_200_needs_check_and_4xx_is_attempt(self):
        self.assertEqual(judge([], self.e(web("1.1.1.1", "/item?id=1 UNION SELECT 1,2", 200, 1)))["level"], "possible")
        self.assertEqual(judge([], self.e(web("1.1.1.1", "/item?id=1%27--", 500, 1)))["level"], "possible")
        self.assertEqual(judge([], self.e(web("1.1.1.1", "/a?x=../../etc/hosts", 404, 1)))["level"], "attempt")

    def test_normal_pages_are_not_flagged(self):
        j = judge([], self.e(web("1.1.1.1", "/", 200, 1), web("1.1.1.1", "/board/list.php?page=2", 200, 2)))
        self.assertEqual(j["level"], "none")

    def test_login_success_after_failures(self):
        fails = [ev("auth", "2.2.2.2", f"sshd[{i}]: Failed password for root from 2.2.2.2 port 1 ssh2", i) for i in range(6)]
        self.assertEqual(judge([], self.e(*fails))["level"], "attempt")
        ok = ev("auth", "2.2.2.2", "sshd[9]: Accepted password for root from 2.2.2.2 port 1 ssh2", 9)
        j = judge([], self.e(*fails, ok))
        self.assertEqual(j["level"], "exposed")
        self.assertIn("로그인에 성공", j["reasons"][0])

    def test_success_rule_alert(self):
        j = judge([{"rule_id": "auth.ssh_bruteforce_success", "title": "t", "severity": 4, "category": "initial-access"}], [])
        self.assertEqual(j["level"], "exposed")

    def test_firewall_all_dropped(self):
        fw = [ev("firewall", "3.3.3.3", f"[UFW BLOCK] SRC=3.3.3.3 DPT={p}", p, "fw01") for p in range(5)]
        self.assertEqual(judge([{"rule_id": "fw.portscan", "title": "t", "severity": 2, "category": "recon"}], self.e(*fw))["level"], "blocked")

    def test_attack_text_in_query_is_not_a_file_leak(self):
        j = judge([], self.e(web("1.1.1.1", "/api/ping?host=127.0.0.1;cat%20/etc/passwd", 200, 1)))
        self.assertEqual(j["level"], "possible")
        self.assertFalse(any("민감한 파일" in r for r in j["reasons"]))
        self.assertEqual(judge([], self.e(web("1.1.1.1", "/download?file=backup.sql", 200, 1)))["level"], "none")

    def test_exploit_attempt_from_outside_is_not_confirmed_breach(self):
        al = [{"rule_id": "sigma.x", "title": "SMB 원격 실행 취약점 공격", "severity": 4, "category": "privilege-escalation"}]
        out = judge(al, [], internal=False)
        self.assertEqual(out["level"], "possible")
        self.assertIn("성공 여부", out["reasons"][0])
        inside = judge(al, [], internal=True)
        self.assertEqual(inside["level"], "exposed")
        self.assertIn("감염 의심", inside["reasons"][0])

    def test_bruteforce_alert_alone_is_attempt(self):
        al = [{"rule_id": "auth.ssh_bruteforce", "title": "SSH 무차별 대입 공격", "severity": 3, "category": "credential-access"}]
        self.assertEqual(judge(al, [])["level"], "attempt")

    def test_alert_only(self):
        j = judge([{"rule_id": "x", "title": "t", "severity": 2, "category": "recon"}], [])
        self.assertEqual(j["level"], "attempt")
        self.assertEqual(judge([], [])["level"], "none")


class Clock:
    def __init__(self):
        self.t = time.time()

    def __call__(self):
        return self.t


class FakeNotifier:
    enabled = True

    def __init__(self):
        self.sent = []

    def send(self, subject, text, html_body, severity=None):
        self.sent.append((subject, text, html_body))
        return True, "ok"


class TestConsole(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.st = Storage(os.path.join(self.tmp, "t.db"))
        self.el = EventLog(os.path.join(self.tmp, "events.db"))
        self.geo = geo.GeoIP(os.path.join(self.tmp, "geo", "c.csv"))
        self.geo.update(lambda u: DELEGATED)
        self.clock = Clock()
        self.noti = FakeNotifier()
        self.soc = SocConsole({}, self.st, None, self.noti, None, self.el, self.geo, now=self.clock)
        t = self.clock.t
        # 203.0.113.9 (KR): 스캐너로 훑고 .env 를 가져감
        for i, (p, s) in enumerate([("/", 200), ("/admin", 404), ("/.env", 200), ("/.git/config", 404), ("/login.php", 200)]):
            self.el.add(web("203.0.113.9", p, s, t - 600 + i, ua="sqlmap/1.7"))
        self.st.insert_alert(alert("web.sensitive", "203.0.113.9", 3, "recon", t - 590))
        # 198.51.100.7 (CN): SQL 인젝션이 전부 403
        for i in range(3):
            self.el.add(web("198.51.100.7", f"/item?id={i}%27--", 403, t - 300 + i))
        self.st.insert_alert(alert("web.sqli", "198.51.100.7", 4, "web-attack", t - 299))
        # 사내 주소
        self.st.insert_alert(alert("auth.x", "192.168.0.20", 2, "initial-access", t - 100, host="pc7"))
        self.el.flush()

    def test_actors_sorted_by_exposure_then_severity(self):
        a = self.soc.actors(24)
        self.assertEqual([x["ip"] for x in a], ["203.0.113.9", "198.51.100.7", "192.168.0.20"])
        self.assertEqual(a[0]["exposure"]["level"], "exposed")
        self.assertEqual(a[0]["country"]["name"], "대한민국")
        self.assertEqual(a[1]["country"]["code"], "CN")
        self.assertEqual(a[1]["exposure"]["level"], "attempt")
        self.assertEqual(a[2]["country"]["kind"], "internal")
        self.assertFalse(a[0]["blocked"])

    def test_actor_detail_pages_and_actions(self):
        d = self.soc.actor("203.0.113.9", 24)
        paths = [p["path"] for p in d["pages"]]
        self.assertEqual(paths[0], "/.env")                         # 표시된 것이 위로
        self.assertEqual(set(paths), {"/", "/admin", "/.env", "/.git/config", "/login.php"})
        env = d["pages"][0]
        self.assertEqual((env["flag"], env["statuses"]), ("민감 파일", {"200": 1}))
        self.assertEqual([t["text"] for t in d["timeline"]][0], "GET / → 200")   # 시간순
        self.assertTrue(d["user_agents"][0]["tool"])
        self.assertTrue(any("sqlmap" in x for x in d["actions"]))
        self.assertTrue(any("5곳" in x for x in d["actions"]))
        self.assertEqual(d["exposure"]["level"], "exposed")
        self.assertEqual(len(d["alerts"]), 1)

    def test_blocked_state_shown(self):
        self.st.add_block("198.51.100.7", None, "r", None, "manual:admin", "dryrun", 1, "ok")
        self.clock.t += 11  # 목록 캐시가 지난 뒤
        a = {x["ip"]: x for x in self.soc.actors(24)}
        self.assertTrue(a["198.51.100.7"]["blocked"])
        d = self.soc.actor("198.51.100.7", 24)
        self.assertTrue(d["blocked"])
        self.assertEqual(len(d["blocks"]), 1)

    def test_overview(self):
        o = self.soc.overview(24)
        self.assertEqual((o["alerts_total"], o["actors"], o["exposed"]), (3, 3, 1))
        self.assertEqual({c["name"] for c in o["countries"]}, {"대한민국", "중국", "사내"})
        self.assertTrue(o["geo"]["ready"])
        self.assertEqual(o["schedule"]["times"], ["09:00"])

    def test_schedule_validation_and_due(self):
        self.assertEqual(SocConsole.clean_times(["9:00", "18:30", "25:00", "abc", "09:00", "12:60", 5]), ["09:00", "18:30"])
        s = self.soc.set_schedule(["18:00", "08:30"], mail=False)
        self.assertEqual((s["times"], s["mail"]), (["08:30", "18:00"], False))
        day = datetime(2030, 12, 4, 9, 0)
        self.assertEqual(self.soc.due_slots(day), ["08:30"])
        self.soc._mark_done("08:30", day)
        self.assertEqual(self.soc.due_slots(day), [])
        self.assertEqual(self.soc.due_slots(datetime(2030, 12, 4, 18, 0)), ["18:00"])
        self.assertEqual(self.soc.due_slots(datetime(2030, 12, 5, 8, 30)), ["08:30"])   # 다음 날 다시
        self.soc.set_schedule([], mail=False)
        self.assertEqual(self.soc.due_slots(datetime(2030, 12, 5, 23, 0)), [])
        self.soc.set_schedule(["01:00"], mail=False, enabled=False)
        self.assertEqual(self.soc.due_slots(datetime(2030, 12, 5, 23, 0)), [])

    def test_newly_added_past_time_waits_until_tomorrow(self):
        now = datetime.fromtimestamp(self.clock.t)
        past = f"{now.hour:02d}:{now.minute:02d}"
        self.soc.set_schedule([past], mail=False)
        self.assertEqual(self.soc.due_slots(now), [])
        self.assertEqual(self.soc.due_slots(datetime(now.year + 1, 1, 1, 23, 59)), [past])

    def test_briefing_text_mail_and_history(self):
        b = self.soc.run_briefing("09:00")
        self.assertIn("203.0.113.9 (대한민국) [노출·침입 의심]", b["text"])
        self.assertIn("근거:", b["text"])
        self.assertIn("권고:", b["text"])
        self.assertEqual(b["summary"]["exposed"], 1)
        self.assertEqual(b["mailed"], "보냄")
        self.assertIn("노출 의심 있음", self.noti.sent[0][0])
        self.assertNotIn("<script", self.noti.sent[0][2])
        self.soc.set_schedule(["09:00"], mail=False)
        self.clock.t += 3600
        b2 = self.soc.run_briefing("", "admin")
        self.assertEqual(b2["mailed"], "")
        self.assertEqual(len(self.noti.sent), 1)
        self.assertAlmostEqual(b2["since"], b["ts"], delta=1)       # 지난 브리핑 이후만
        hist = self.soc.briefings()
        self.assertEqual([h["id"] for h in hist], [b2["id"], b["id"]])
        self.assertEqual(hist[1]["summary"]["exposed"], 1)

    def test_quiet_period_briefing(self):
        st = Storage(os.path.join(tempfile.mkdtemp(), "t.db"))
        soc = SocConsole({"soc": {"briefing_times": ["07:00", "bad"]}}, st)
        self.assertEqual(soc.schedule()["times"], ["07:00"])
        b = soc.run_briefing()
        self.assertIn("탐지된 경보가 없습니다", b["text"])
        self.assertEqual(soc.actor("203.0.113.1")["pages"], [])
        self.assertEqual(soc.actor("203.0.113.1")["country"]["name"], "확인 안 됨")


class TestWiring(unittest.TestCase):
    def test_build_registers_console(self):
        import run
        tmp = tempfile.mkdtemp()
        cfg = {"server": {"host": "127.0.0.1", "port": 0, "password": "Test-Password-1"}, "database": os.path.join(tmp, "t.db"),
               "llm": {"enabled": False}, "ips": {"mode": "manual", "backend": "dryrun"},
               "sigma": {"enabled": False}, "fim": {"enabled": False}, "sca": {"enabled": False},
               "anomaly": {"enabled": False}, "agents": {"enabled": False}, "health": {"enabled": False},
               "backup": {"enabled": False}, "canary": {"enabled": False}, "patches": {"enabled": False},
               "integrity": {"enabled": False}, "incidents": {"enabled": False}}
        app, ctx = run.build(cfg, start_threads=False)
        soc = ctx["extras"]["soc"]
        self.assertIsNotNone(soc.eventlog)
        self.assertTrue(soc.geo.path.startswith(tmp))                # 나라 목록은 data 폴더 아래
        paths = {getattr(r, "path", "") for r in app.routes}
        for p in ("/soc", "/soc/wall", "/api/soc/overview", "/api/soc/actors", "/api/soc/actor", "/api/soc/schedule",
                  "/api/soc/briefing/run", "/api/soc/briefings", "/api/soc/geo/update"):
            self.assertIn(p, paths)


if __name__ == "__main__":
    unittest.main()
