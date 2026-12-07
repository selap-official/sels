"""2차 점검 지적 수정 확인 (대응·계정·기록 검사).

1 관제 서버 자신은 자동 격리하지 않는다 / 에이전트를 못 정하면 알림에 적는다   2 승인 대기 항목의 격리 시간·경보 번호
3 서버 격리 승인은 관리자만   4 승인 대기 목록에 서버 이름   5 자동 차단 한도는 실제 차단에만
6 게이트웨이·DNS 주소 보호   7 작업 기록 보관 기간·오래된 메일 확인값   8 2단계 인증 켜기·끄기와 다른 세션
9 OTP 입력 칸의 Enter

python -m unittest tests/test_audit2_resp.py
"""
import os
import re
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from sels import canary, integrity, responder as responder_mod  # noqa: E402
from sels.agent_api import AgentRegistry  # noqa: E402
from sels.auth import AuthStore, make_router, page_guard, totp  # noqa: E402
from sels.models import Alert  # noqa: E402
from sels.responder import ISOLATE_PREFIX, Responder  # noqa: E402
from sels.storage import Storage  # noqa: E402

PW = "Str0ng!Passphrase-2026"
STATIC = os.path.join(ROOT, "sels", "static")


class FakeNotifier:
    active, dashboard_url = True, ""

    def __init__(self):
        self.sent, self.pending = [], []

    def send(self, subject, text, html_body, severity=None):
        self.sent.append((subject, text, severity))
        return True, "ok"

    def on_pending(self, pid, ip, reason, severity):
        self.pending.append((pid, ip, reason, severity))

    def wait(self, n=1):
        end = time.time() + 3
        while len(self.sent) < n and time.time() < end:
            time.sleep(0.01)
        return self.sent


class FakeEngine:
    """raise_alert 가 경보 번호를 돌려주는 엔진 (실제 엔진과 같다)."""

    def __init__(self, alert_id=77):
        self.alert_id, self.alerts = alert_id, []

    def raise_alert(self, a):
        self.alerts.append(a)
        return self.alert_id


class Base(unittest.TestCase):
    MODE = "auto"
    CANARY = {"isolate_minutes": 90}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.share = os.path.join(self.tmp.name, "share")
        os.makedirs(self.share)
        self.cfg = {"ips": {"mode": self.MODE, "backend": "dryrun", "protect_self": False},
                    "canary": {"dirs": [self.share], **self.CANARY}}
        self.storage = Storage(os.path.join(self.tmp.name, "t.db"))
        self.addCleanup(self.storage.db.close)
        self.responder = Responder(self.cfg, self.storage)
        self.registry = AgentRegistry(self.storage.db, self.storage.lock, self.responder, self.cfg)
        self.notifier = FakeNotifier()
        self.responder.on_pending = self.notifier.on_pending
        self.responder.isolate_agent = self.registry.isolate
        self.engine = FakeEngine()

    def enroll(self, hostname, isolate=True):
        a = self.registry.enroll(self.registry.create_enroll_token()["token"], hostname)
        self.registry.touch(a["agent_id"], info={"response": {"isolate": isolate, "kill": False}})
        return a["agent_id"]

    def monitor(self):
        mon = canary.CanaryMonitor(self.cfg, self.storage.db, self.storage.lock, self.engine, hider=lambda p: None,
                                   on_trigger=canary.make_trigger(self.cfg, self.notifier, self.registry,
                                                                  self.responder))
        mon.deploy()
        return mon

    def trip(self, mon):
        with open(os.path.join(self.share, sorted(canary.DEFAULT_FILES)[0]), "ab") as f:
            f.write(b"ENCRYPTED")
        return mon.check()

    def commands(self):
        return [(c["type"], c["agent_id"], c["minutes"]) for c in self.registry.list_commands()]


# ====================================================================== 1·2번
class TestLocalHostNeverAutoIsolated(Base):
    def test_auto_mode_local_host_goes_to_approval_with_minutes_and_alert(self):
        aid = self.enroll(socket.gethostname())
        self.assertEqual(len(self.trip(self.monitor())), 1)
        self.assertEqual(self.commands(), [])                               # auto 여도 스스로를 끊지 않는다
        pend = self.storage.list_pending()
        self.assertEqual(len(pend), 1)
        p = pend[0]
        self.assertEqual(p["ip"], ISOLATE_PREFIX + aid)
        self.assertIn("관제 서버 자신", p["reason"])
        self.assertEqual(p["minutes"], 90)                                  # 2번: 요청한 시간이 함께 저장된다
        self.assertEqual(p["alert_id"], 77)                                 # 2번: 경보와 이어진다
        text = self.notifier.wait()[0][1]
        self.assertIn("관제 서버 자신", text)
        self.assertIn("승인 대기", text)
        self.assertNotIn("귀사", text)
        # 승인하면 저장해 둔 90분으로 격리 명령이 나간다 (기본 240분이 아니다)
        ok, msg = self.responder.approve(p["id"], "admin")
        self.assertTrue(ok, msg)
        self.assertEqual(self.commands(), [("isolate_host", aid, 90)])

    def test_local_name_with_domain_or_case_is_still_local(self):
        self.assertTrue(responder_mod.is_local_host(socket.gethostname().upper() + ".corp.example"))
        self.assertFalse(responder_mod.is_local_host("other-" + socket.gethostname()))
        self.assertFalse(responder_mod.is_local_host(""))
        aid = self.enroll("x")
        kind, _ = self.responder.request_isolation(aid, socket.gethostname().upper() + ".corp.example", "r", None, 4, 30)
        self.assertEqual(kind, "pending")
        self.assertEqual(self.commands(), [])

    def test_other_host_still_isolated_in_auto(self):
        aid = self.enroll("file-server-9")
        kind, _ = self.responder.request_isolation(aid, "file-server-9", "r", None, 4, 45)
        self.assertEqual(kind, "isolated")
        self.assertEqual(self.commands(), [("isolate_host", aid, 45)])
        self.assertEqual(self.storage.list_pending(), [])

    def test_no_matching_agent_says_so_in_notification(self):
        self.enroll("some-other-server")
        with self.assertLogs("sels.canary", level="WARNING") as lg:
            self.trip(self.monitor())
        self.assertTrue(any("격리를 요청하지 않았습니다" in m for m in lg.output))
        text = self.notifier.wait()[0][1]
        self.assertIn("서버 격리는 요청하지 않았습니다", text)
        self.assertIn("에이전트가 없거나 같은 이름이 여럿", text)
        self.assertEqual(self.commands(), [])
        self.assertEqual(self.storage.list_pending(), [])

    def test_ambiguous_name_reported_as_falsy_is_not_requested(self):
        # 같은 이름이 여럿이면 find_by_hostname 이 빈 값을 돌려준다 (다른 수정). 빈 값이면 요청하지 않는다.
        self.enroll(socket.gethostname())
        self.registry.find_by_hostname = lambda host: None
        self.trip(self.monitor())
        self.assertIn("서버 격리는 요청하지 않았습니다", self.notifier.wait()[0][1])
        self.assertEqual(self.storage.list_pending(), [])


class TestPendingMinutes(Base):
    MODE = "approval"

    def test_pending_without_minutes_uses_default_on_approve(self):
        aid = self.enroll("srv-a")
        calls = []
        self.responder.isolate_agent = lambda a, reason, minutes: (calls.append((a, minutes)), (True, "ok"))[1]
        kind, _ = self.responder.request_isolation(aid, "srv-a", "r")
        self.assertEqual(kind, "pending")
        p = self.storage.list_pending()[0]
        self.assertIsNone(p["minutes"])
        self.assertTrue(self.responder.approve(p["id"], "admin")[0])
        self.assertEqual(calls, [(aid, None)])

    def test_bad_minutes_and_alert_id_are_dropped_not_stored(self):
        aid = self.enroll("srv-b")
        kind, _ = self.responder.request_isolation(aid, "srv-b", "r", "x", 4, -5)
        self.assertEqual(kind, "pending")
        p = self.storage.list_pending()[0]
        self.assertEqual((p["minutes"], p["alert_id"]), (None, None))

    def test_existing_database_is_upgraded_in_place(self):
        path = os.path.join(self.tmp.name, "old.db")
        db = sqlite3.connect(path)
        db.execute("CREATE TABLE pending_blocks(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, ip TEXT, reason TEXT, "
                   "alert_id INTEGER, severity INTEGER, status TEXT DEFAULT 'pending', decided_by TEXT, "
                   "decided_ts REAL, result TEXT)")
        db.execute("INSERT INTO pending_blocks(ts,ip,reason,alert_id,severity) VALUES(1.0,'203.0.113.4','옛 항목',NULL,3)")
        db.commit()
        db.close()
        st = Storage(path)
        self.addCleanup(st.db.close)
        old = st.list_pending()
        self.assertEqual([(p["ip"], p["minutes"]) for p in old], [("203.0.113.4", None)])   # 옛 행은 그대로
        pid = st.add_pending("agent:ag-1", "r", None, 4, 120)
        self.assertEqual(st.get_pending(pid)["minutes"], 120)
        st.db.close()
        st2 = Storage(path)                                                 # 두 번 열어도 오류 없음
        self.addCleanup(st2.db.close)
        self.assertEqual(len(st2.list_pending()), 2)


# ====================================================================== 5번
class TestAutoQuota(unittest.TestCase):
    def make(self, **ips):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        st = Storage(os.path.join(tmp.name, "t.db"))
        self.addCleanup(st.db.close)
        r = Responder({"ips": {"mode": "auto", "backend": "dryrun", "protect_self": False,
                               "max_auto_blocks_per_hour": 2, **ips}}, st)
        r.block = mock.Mock(return_value=(True, "ok"))
        return r, st

    @staticmethod
    def alert(ip):
        return Alert(rule_id="r", title="t", severity=4, category="c", mitre="", src_ip=ip, user=None, host="h",
                     source="s", block=True)

    def wait(self, r, n):
        end = time.time() + 3
        while r.block.call_count < n and time.time() < end:
            time.sleep(0.01)
        return r.block.call_count

    def test_whitelisted_and_already_blocked_do_not_use_quota(self):
        r, st = self.make(whitelist=["198.51.100.0/24"])
        st.add_block("203.0.113.9", None, "이미 차단", None, "manual", "dryrun", True, "ok")
        for i in range(20):
            r.on_alert(self.alert(f"198.51.100.{i + 1}"), i + 1)            # 화이트리스트
            r.on_alert(self.alert("203.0.113.9"), 100 + i)                  # 이미 차단 중
            r.on_alert(self.alert("not-an-ip"), 200 + i)                    # 잘못된 주소
        self.assertEqual(len(r._auto_times), 0)                             # 한도를 하나도 쓰지 않았다
        time.sleep(0.1)
        r.block.assert_not_called()
        r.on_alert(self.alert("203.0.113.50"), 999)                         # 진짜 공격자는 막힌다
        self.assertEqual(self.wait(r, 1), 1)
        self.assertEqual(r.block.call_args[0][0], "203.0.113.50")
        self.assertEqual(len(r._auto_times), 1)

    def test_quota_still_caps_real_blocks(self):
        r, _ = self.make()
        for i in range(6):
            r.on_alert(self.alert(f"203.0.113.{i + 1}"), i + 1)
        self.wait(r, 2)
        time.sleep(0.2)
        self.assertEqual(r.block.call_count, 2)

    def test_hold_auto_error_fails_closed_to_approval(self):
        r, st = self.make()

        def boom():
            raise RuntimeError("학습 상태를 읽지 못함")
        r.hold_auto = boom
        r.on_alert(self.alert("203.0.113.77"), 5)
        time.sleep(0.1)
        r.block.assert_not_called()                                         # 자동으로 막지 않고
        self.assertEqual([p["ip"] for p in st.list_pending()], ["203.0.113.77"])  # 사람에게 묻는다
        self.assertEqual(len(r._auto_times), 0)


# ====================================================================== 6번
IPCONFIG_KO = """
Windows IP 구성

   호스트 이름 . . . . . . . . : SOC-PC
   DNS 서버 검색 목록. . . . . : corp.example

이더넷 어댑터 이더넷:

   설명. . . . . . . . . . . . : Intel(R) Ethernet Connection (7) I219-V
   물리적 주소 . . . . . . . . : 00-11-22-33-44-55
   DHCP 사용 . . . . . . . . . : 예
   링크-로컬 IPv6 주소 . . . . : fe80::1c2d:3e4f:5a6b:7c8d%12(기본 설정)
   IPv4 주소 . . . . . . . . . : 192.168.10.23(기본 설정)
   서브넷 마스크 . . . . . . . : 255.255.255.0
   임대 시작 날짜. . . . . . . : 2026년 12월 5일 토요일 오전 9:00:00
   기본 게이트웨이 . . . . . . : fe80::1%12
                                 192.168.10.1
   DHCP 서버 . . . . . . . . . : 192.168.10.2
   DHCPv6 IAID . . . . . . . . : 100000000
   DNS 서버. . . . . . . . . . : 168.126.63.1
                                 2001:4860:4860::8888
   Tcpip를 통한 NetBIOS. . . . : 사용
"""


class TestOwnAddresses(unittest.TestCase):
    def setUp(self):
        self.addCleanup(responder_mod._win_cache.update, {"at": 0.0, "found": None})
        responder_mod._win_cache.update({"at": 0.0, "found": None})

    def test_parse_ipconfig_any_language(self):
        got = responder_mod._parse_ipconfig(IPCONFIG_KO)
        for ip in ("192.168.10.1", "168.126.63.1", "2001:4860:4860::8888", "192.168.10.2", "fe80::1"):
            self.assertIn(ip, got)
        self.assertNotIn("255.255.255.0", got)
        self.assertEqual(responder_mod._parse_ipconfig(""), [])
        self.assertEqual(responder_mod._parse_ipconfig("아무 주소도 없는 출력\n : \n"), [])

    def test_systemd_resolved_real_servers_are_read(self):
        with tempfile.TemporaryDirectory() as d:
            stub, real = os.path.join(d, "resolv.conf"), os.path.join(d, "resolved.conf")
            with open(stub, "w", encoding="utf-8") as f:
                f.write("# stub\nnameserver 127.0.0.53\noptions edns0\n")
            with open(real, "w", encoding="utf-8") as f:
                f.write("nameserver 203.0.113.53\nnameserver 2001:db8::53\nsearch corp.example\n")
            got = responder_mod._resolv_servers((stub, real, os.path.join(d, "missing")))
        self.assertEqual(got, ["127.0.0.53", "203.0.113.53", "2001:db8::53"])
        self.assertIn("/run/systemd/resolve/resolv.conf", responder_mod.RESOLV_FILES)

    def test_windows_lookup_is_read_only_cached_and_never_raises(self):
        calls = []

        def run(cmd, **kw):
            calls.append((cmd, kw))
            return mock.Mock(returncode=0, stdout=IPCONFIG_KO.encode("cp949"))
        got = responder_mod._windows_net_addresses(run=run, now=1000.0)
        self.assertIn("192.168.10.1", got)
        self.assertIn("168.126.63.1", got)
        cmd, kw = calls[0]
        self.assertEqual(cmd[1:], ["/all"])                                 # 읽기만 하는 명령
        self.assertTrue(cmd[0].lower().endswith("ipconfig.exe"))
        self.assertFalse(kw.get("shell"))
        self.assertTrue(kw.get("timeout"))
        responder_mod._windows_net_addresses(run=run, now=1100.0)
        self.assertEqual(len(calls), 1)                                     # 잠시 기억해 두고 다시 실행하지 않는다
        responder_mod._windows_net_addresses(run=run, now=1000.0 + responder_mod.NET_CACHE_SECONDS + 1)
        self.assertEqual(len(calls), 2)

        def boom(cmd, **kw):
            raise OSError("ipconfig 없음")
        responder_mod._win_cache.update({"at": 0.0, "found": None})
        self.assertEqual(responder_mod._windows_net_addresses(run=boom, now=5000.0), [])

    def test_gateway_and_dns_end_up_protected(self):
        with mock.patch.object(responder_mod, "_resolv_servers", return_value=["203.0.113.53", "127.0.0.53"]), \
                mock.patch.object(responder_mod, "_windows_net_addresses", return_value=["203.0.113.1"]), \
                mock.patch.object(responder_mod.os, "name", "nt"):
            found = responder_mod.own_addresses()
        self.assertIn("203.0.113.53", found)
        self.assertIn("203.0.113.1", found)
        self.assertNotIn("127.0.0.53", found)
        with mock.patch.object(responder_mod, "own_addresses", return_value=["203.0.113.53"]):
            with tempfile.TemporaryDirectory() as d:
                st = Storage(os.path.join(d, "t.db"))
                r = Responder({"ips": {"mode": "manual", "backend": "dryrun"}}, st)
                ok, msg = r.block("203.0.113.53", "DNS 서버를 막으려는 시도")
                st.db.close()
        self.assertFalse(ok)
        self.assertIn("화이트리스트", msg)


# ====================================================================== 7번
class TestIntegrityRetention(unittest.TestCase):
    DAY = 86400.0

    def setUp(self):
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.addCleanup(self.conn.close)
        self.conn.executescript("""
CREATE TABLE alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, last_ts REAL, rule_id TEXT, title TEXT, severity INTEGER,
  category TEXT, mitre TEXT, src_ip TEXT, user TEXT, host TEXT, source TEXT, description TEXT, count INTEGER,
  status TEXT DEFAULT 'open');
CREATE TABLE audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, username TEXT, ip TEXT, action TEXT,
  target TEXT, detail TEXT, ok INTEGER);
""")
        self.now = 1_800_000_000.0

    def chain(self, cfg):
        return integrity.IntegrityChain(cfg, self.conn, threading.RLock(), None, clock=lambda: self.now)

    def audit(self, ts, action):
        self.conn.execute("INSERT INTO audit_log(ts,username,ip,action,target,detail,ok) VALUES(?,?,?,?,?,?,1)",
                          (ts, "admin", "127.0.0.1", action, "", "{}"))

    def alert(self, ts, title):
        self.conn.execute("INSERT INTO alerts(ts,last_ts,rule_id,title,severity,category,host,source,count) "
                          "VALUES(?,?,?,?,?,?,?,?,1)", (ts, ts, "r", title, 2, "c", "h", "s"))

    def test_audit_rows_purged_by_short_audit_retention_are_not_tampering(self):
        ch = self.chain({"retention_days": 90, "auth": {"audit_retention_days": 30}})
        self.audit(self.now - 40 * self.DAY, "old1")
        self.audit(self.now - 31 * self.DAY, "old2")
        self.audit(self.now - 5 * self.DAY, "recent")
        ch.sweep()
        # AuthStore.purge_audit 와 같은 정리: 30일이 지난 작업 기록을 지운다
        self.conn.execute("DELETE FROM audit_log WHERE ts<?", (self.now - 30 * self.DAY,))
        r = ch.verify()
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["checked"], 3)

    def test_deleting_audit_rows_inside_retention_is_still_caught(self):
        ch = self.chain({"retention_days": 90, "auth": {"audit_retention_days": 30}})
        self.audit(self.now - 40 * self.DAY, "old")
        self.audit(self.now - 29 * self.DAY, "inside")
        self.audit(self.now - 1 * self.DAY, "recent")
        ch.sweep()
        self.conn.execute("DELETE FROM audit_log")
        r = ch.verify()
        self.assertFalse(r["ok"])
        txt = " / ".join(p["problem"] for p in r["problems"])
        self.assertNotIn("작업 기록 #1 가 지워짐", txt)
        self.assertIn("작업 기록 #2 가 지워짐", txt)
        self.assertIn("작업 기록 #3 가 지워짐", txt)

    def test_default_and_never_purge_settings_keep_old_behaviour(self):
        for cfg in ({"retention_days": 90}, {"retention_days": 90, "auth": {"audit_retention_days": 0}}):
            self.setUp()                                                    # 설정마다 새 DB
            ch = self.chain(cfg)
            self.audit(self.now - 100 * self.DAY, "old")
            ch.sweep()
            self.conn.execute("DELETE FROM audit_log")
            r = ch.verify()                                                 # 기본 365일·지우지 않음: 100일 된 기록 삭제는 위변조
            self.assertFalse(r["ok"], cfg)

    def test_edited_audit_row_is_caught_even_when_old(self):
        ch = self.chain({"retention_days": 90, "auth": {"audit_retention_days": 30}})
        self.audit(self.now - 40 * self.DAY, "old")
        ch.sweep()
        self.conn.execute("UPDATE audit_log SET action='위조'")
        self.assertFalse(ch.verify()["ok"])

    def test_anchor_older_than_retention_is_reported_as_uncheckable(self):
        ch = self.chain({"retention_days": 90})
        for i in range(5):
            self.alert(self.now - 200 * self.DAY + i, f"old{i}")
        ch.sweep()
        old = ch.head()                                                     # 옛 메일에 적힌 확인값
        self.now += 150 * self.DAY
        for i in range(5):
            self.alert(self.now - 10 + i, f"new{i}")
        ch.sweep()
        new = ch.head()
        self.conn.execute("DELETE FROM alerts WHERE title LIKE 'old%'")     # 보관 기간 정리
        self.assertEqual(ch.prune(self.now - 90 * self.DAY), 5)
        r = ch.verify(old["seq"], old["digest"])
        self.assertTrue(r["ok"], r)                                         # 다르다고 하지 않는다
        self.assertIsNone(r["anchor_ok"])                                   # 맞다고도 하지 않는다
        self.assertIn("보관 기간이 지나", r["anchor_note"])
        self.assertIn("확인할 수 없습니다", r["anchor_note"])
        # 남아 있는 구간의 확인값은 그대로 대조한다
        r = ch.verify(new["seq"], new["digest"])
        self.assertTrue(r["ok"] and r["anchor_ok"] is True and r["anchor_note"] is None, r)
        r = ch.verify(new["seq"], "0" * 64)
        self.assertTrue(r["ok"] is False and r["anchor_ok"] is False)
        r = ch.verify(new["seq"] + 99, new["digest"])                       # 아직 없는 번호는 여전히 문제
        self.assertFalse(r["ok"])
        self.assertIn("사슬에 없음", r["problems"][0]["problem"])


# ====================================================================== 8번
class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


class TestTotpSessions(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.store = AuthStore(cfg={}, iterations=1000, clock=self.clock)
        self.store.create_user("admin", PW, "admin", must_change_pw=False)
        self.app = FastAPI()
        self.app.state.auth_store = self.store
        self.app.middleware("http")(page_guard(self.store))
        self.app.include_router(make_router(self.store, {}))
        self.c = self.client()
        self.h = self.login(self.c)

    def client(self):
        return TestClient(self.app)

    def login(self, c, code=None):
        body = {"username": "admin", "password": PW}
        if code:
            body["totp"] = code
        r = c.post("/api/auth/login", json=body)
        self.assertEqual(r.status_code, 200, r.text)
        return {"X-CSRF-Token": r.json()["csrf"]}

    def enable(self):
        secret = self.c.post("/api/auth/totp/setup", json={"password": PW}, headers=self.h).json()["secret"]
        r = self.c.post("/api/auth/totp/enable", json={"code": totp(secret, self.clock())}, headers=self.h)
        self.assertEqual(r.status_code, 200, r.text)
        # 3차 점검: 2단계 인증을 켜면 지금 세션도 새 토큰·새 CSRF 값으로 바뀐다. 응답의 값을 이어 쓴다.
        self.h = {"X-CSRF-Token": r.json()["csrf"]}
        return secret

    def audits(self, action):
        return [(r["ok"], r["detail"]) for r in self.store.list_audit(limit=100)["items"] if r["action"] == action]

    def test_enable_revokes_other_sessions_but_keeps_this_one(self):
        stolen = self.client()
        self.login(stolen)                                                  # 2단계 인증을 켜기 전에 열린 다른 세션
        self.assertEqual(stolen.get("/api/auth/me").status_code, 200)
        self.enable()
        self.assertEqual(stolen.get("/api/auth/me").status_code, 401)       # 끊긴다
        self.assertEqual(self.c.get("/api/auth/me").status_code, 200)       # 지금 세션은 남는다
        self.assertIn((True, {"other_sessions_revoked": 1}), self.audits("totp.enable"))

    def test_disable_revokes_other_sessions(self):
        secret = self.enable()
        self.clock.t += 60
        other = self.client()
        self.login(other, totp(secret, self.clock()))
        self.assertEqual(other.get("/api/auth/me").status_code, 200)
        self.clock.t += 60
        r = self.c.post("/api/auth/totp/disable", json={"password": PW, "code": totp(secret, self.clock())},
                        headers=self.h)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(other.get("/api/auth/me").status_code, 401)
        self.assertEqual(self.c.get("/api/auth/me").status_code, 200)
        self.assertIn((True, {"other_sessions_revoked": 1}), self.audits("totp.disable"))

    def test_wrong_enable_codes_are_counted_and_lock(self):
        secret = self.c.post("/api/auth/totp/setup", json={"password": PW}, headers=self.h).json()["secret"]
        good = totp(secret, self.clock())
        bad = "000000" if good != "000000" else "111111"
        for _ in range(5):
            self.assertEqual(self.c.post("/api/auth/totp/enable", json={"code": bad}, headers=self.h).status_code, 400)
        r = self.c.post("/api/auth/totp/enable", json={"code": good}, headers=self.h)   # 맞는 코드도 잠김
        self.assertEqual(r.status_code, 429)
        self.assertFalse(self.c.get("/api/auth/me").json()["totp_enabled"])
        self.clock.t += 16 * 60                                             # 잠금이 풀리면 다시 된다
        r = self.c.post("/api/auth/totp/enable", json={"code": totp(secret, self.clock())}, headers=self.h)
        self.assertEqual(r.status_code, 200, r.text)

    def test_success_clears_the_failure_count(self):
        secret = self.c.post("/api/auth/totp/setup", json={"password": PW}, headers=self.h).json()["secret"]
        for _ in range(4):
            self.c.post("/api/auth/totp/enable", json={"code": "12"}, headers=self.h)
        r = self.c.post("/api/auth/totp/enable", json={"code": totp(secret, self.clock())}, headers=self.h)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertFalse(self.store.is_locked("testclient", "admin", reauth=True))
        self.assertEqual([k for k, v in self.store._fails.items() if k.startswith("re:") and v], [])


# ====================================================================== 3·4번
class TestIsolationApprovalNeedsAdmin(unittest.TestCase):
    ADMIN_PW = "Init-Pass-1234!"

    def setUp(self):
        import yaml

        import run
        self.tmp = tempfile.mkdtemp()
        with open(os.path.join(ROOT, "config.example.yaml"), encoding="utf-8") as f:
            cfg = yaml.safe_load(f)
        cfg["server"]["password"] = self.ADMIN_PW
        cfg["database"] = os.path.join(self.tmp, "t.db")
        cfg["llm"]["enabled"] = False
        cfg["sources"] = []
        cfg["ips"]["mode"] = "approval"
        cfg["ips"]["backend"] = "dryrun"
        cfg["canary"]["dirs"] = [os.path.join(self.tmp, "none")]
        self.app, self.ctx = run.build(cfg, start_threads=False)
        self.store, self.storage = self.ctx["auth"], self.ctx["storage"]
        self.reg = self.ctx["extras"]["agents"]
        self.store.create_user("ana", PW, "analyst", must_change_pw=False)
        self.store.create_user("boss", PW, "admin", must_change_pw=False)
        a = self.reg.enroll(self.reg.create_enroll_token()["token"], "file-server-1")
        self.aid = a["agent_id"]
        self.reg.touch(self.aid, info={"response": {"isolate": True, "kill": False}})

    def login(self, user):
        c = TestClient(self.app)
        r = c.post("/api/auth/login", json={"username": user, "password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        return c, {"X-CSRF-Token": r.json()["csrf"]}

    def test_analyst_cannot_approve_isolation_but_can_approve_ip_block(self):
        iso = self.storage.add_pending(ISOLATE_PREFIX + self.aid, "랜섬웨어 미끼 파일 변조", None, 4, 90)
        blk = self.storage.add_pending("203.0.113.61", "ssh 대입", None, 3)
        c, h = self.login("ana")
        r = c.post(f"/api/pending/{iso}/approve", headers=h)
        self.assertEqual(r.status_code, 403)
        self.assertIn("관리자만", r.json()["detail"])
        self.assertEqual(self.storage.get_pending(iso)["status"], "pending")   # 그대로 남아 관리자가 처리할 수 있다
        self.assertEqual(self.reg.list_commands(), [])
        r = c.post(f"/api/pending/{blk}/approve", headers=h)                   # IP 차단은 분석가도 승인
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.storage.get_pending(blk)["status"], "approved")
        # 관리자는 승인할 수 있고, 저장해 둔 90분이 쓰인다
        c2, h2 = self.login("boss")
        r = c2.post(f"/api/pending/{iso}/approve", headers=h2)
        self.assertEqual(r.status_code, 200, r.text)
        cmds = [(x["type"], x["agent_id"], x["minutes"]) for x in self.reg.list_commands()
                if x["type"] == "isolate_host"]
        self.assertEqual(cmds, [("isolate_host", self.aid, 90)])
        audit = [x for x in self.store.list_audit(limit=50)["items"] if x["action"] == "ips.approve"]
        self.assertTrue(any(x["username"] == "ana" and not x["ok"] for x in audit))

    def test_pending_list_gives_host_name_and_kind(self):
        self.storage.add_pending(ISOLATE_PREFIX + self.aid, "r", None, 4)
        self.storage.add_pending(ISOLATE_PREFIX + "ag-gone", "r", None, 4)
        self.storage.add_pending("203.0.113.62", "r", None, 3)
        c, _ = self.login("ana")
        rows = {p["ip"]: p for p in c.get("/api/pending").json()}
        self.assertEqual((rows[ISOLATE_PREFIX + self.aid]["kind"], rows[ISOLATE_PREFIX + self.aid]["hostname"]),
                         ("isolate", "file-server-1"))
        self.assertEqual((rows[ISOLATE_PREFIX + "ag-gone"]["kind"], rows[ISOLATE_PREFIX + "ag-gone"]["hostname"]),
                         ("isolate", None))
        self.assertEqual((rows["203.0.113.62"]["kind"], rows["203.0.113.62"]["hostname"]), ("block", None))


# ====================================================================== 4·9번: 화면 (정적 파일 확인)
class TestStaticUi(unittest.TestCase):
    def read(self, name):
        with open(os.path.join(STATIC, name), encoding="utf-8") as f:
            return f.read()

    def test_pending_rows_label_isolation_and_limit_to_admin(self):
        js = self.read("app.js")
        body = js[js.index("async function loadPending()"):js.index("async function decide(")]
        self.assertIn("승인(격리)", body)
        self.assertIn("승인(차단)", body)
        self.assertIn("p.hostname", body)
        self.assertIn('can("admin")', body)
        self.assertIn("격리 승인은 관리자만", body)
        self.assertNotIn("innerHTML", body)
        self.assertNotIn("style=", body)

    def test_enter_in_totp_fields_presses_the_button(self):
        js = self.read("account.js")
        self.assertRegex(js, r'\["totp-pw", "totp-setup-btn"\]')
        self.assertRegex(js, r'\["totp-code", "totp-enable-btn"\]')
        self.assertIn('"keydown"', js)
        self.assertIn('e.key !== "Enter"', js)
        html = self.read("account.html")
        for i in ("totp-pw", "totp-setup-btn", "totp-code", "totp-enable-btn", "totp-off", "totp-setup"):
            self.assertEqual(len(re.findall(f'id="{i}"', html)), 1, i)      # id 는 그대로
        self.assertIsNone(re.search(r"\son\w+=", html))                     # 인라인 코드 없음
        self.assertNotIn("style=", html)


if __name__ == "__main__":
    unittest.main()
