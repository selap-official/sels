"""3차 점검 수정 확인 (대응·무결성·인증).

1. 한글 등 영문이 아닌 서버 이름에서도 관제 서버 자신을 자동으로 격리하지 않는다
2. 사슬을 통째로 지우거나 '정리한 것처럼' 꾸민 삭제를 찾아낸다. 대조하지 못한 확인값은 '이상 없음'이 아니다
3. 사슬은 작업 기록 보관 기간까지 지킨다
4. 비밀번호·2단계 인증을 바꾸면 지금 세션도 새로 발급한다. 2단계 해제는 그 사용자의 로그인을 끊는다
5. 화면에서 바꾼 IPS 모드는 다시 시작해도 유지된다
6. 승인 대기 항목은 한 번만 처리된다 (동시 승인, 승인 중 거부)
7. 방화벽 규칙이 밖에서 지워지면 다시 건다

실제 방화벽 명령은 실행하지 않는다 (dryrun 백엔드와 가짜 백엔드만 쓴다).
"""
import os
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from sels import canary, integrity  # noqa: E402
from sels import responder as rm  # noqa: E402
from sels.agent_api import AgentRegistry, _clean_hostname  # noqa: E402
from sels.auth import AuthStore, make_router, page_guard, totp  # noqa: E402
from sels.responder import ISOLATE_PREFIX, Responder  # noqa: E402
from sels.storage import Storage  # noqa: E402

PW = "Str0ng!Passphrase-2026"
PW2 = "An0ther!Passphrase-2027"
DAY = 86400.0
STATIC = os.path.join(ROOT, "sels", "static")


def read_static(name):
    with open(os.path.join(STATIC, name), encoding="utf-8") as f:
        return f.read()


class FakeNotifier:
    active, dashboard_url = True, ""

    def __init__(self):
        self.sent, self.pending = [], []

    def send(self, subject, text, html_body, severity=None):
        self.sent.append((subject, text, severity))
        return True, "ok"

    def on_pending(self, pid, ip, reason, severity):
        self.pending.append((pid, ip, reason))

    def wait(self, n=1, timeout=3.0):
        end = time.time() + timeout
        while len(self.sent) < n and time.time() < end:
            time.sleep(0.01)
        return self.sent


class FakeEngine:
    def __init__(self):
        self.alerts = []

    def raise_alert(self, a):
        self.alerts.append(a)
        return 7


class RespBase(unittest.TestCase):
    MODE = "auto"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.share = os.path.join(self.tmp.name, "share")
        os.makedirs(self.share)
        self.cfg = {"ips": {"mode": self.MODE, "backend": "dryrun", "protect_self": False},
                    "canary": {"dirs": [self.share], "isolate_minutes": 90}}
        self.storage = Storage(os.path.join(self.tmp.name, "t.db"))
        self.addCleanup(self.storage.db.close)
        self.responder = Responder(self.cfg, self.storage)
        self.registry = AgentRegistry(self.storage.db, self.storage.lock, self.responder, self.cfg)
        self.notifier = FakeNotifier()
        self.responder.on_pending = self.notifier.on_pending
        self.responder.isolate_agent = self.registry.isolate

    def enroll(self, hostname, ip=None, stored_as=None):
        a = self.registry.enroll(self.registry.create_enroll_token()["token"], hostname, ip=ip)
        self.registry.touch(a["agent_id"], info={"response": {"isolate": True, "kill": False}})
        if stored_as is not None:  # 예전 버전이 저장해 둔 모양을 그대로 만든다
            self.storage.db.execute("UPDATE agents SET hostname=? WHERE id=?", (stored_as, a["agent_id"]))
            self.storage.db.commit()
        return a["agent_id"]

    def trip(self):
        mon = canary.CanaryMonitor(self.cfg, self.storage.db, self.storage.lock, FakeEngine(), hider=lambda p: None,
                                   on_trigger=canary.make_trigger(self.cfg, self.notifier, self.registry,
                                                                  self.responder))
        mon.deploy()
        with open(os.path.join(self.share, sorted(canary.DEFAULT_FILES)[0]), "ab") as f:
            f.write(b"ENCRYPTED")
        hits = mon.check()
        self.notifier.wait()
        return hits

    def commands(self):
        return [(c["type"], c["agent_id"]) for c in self.registry.list_commands()]


# ====================================================================== 1번
class TestHostnameNormalising(unittest.TestCase):
    def test_non_ascii_names_stay_distinct(self):
        self.assertEqual(_clean_hostname("관제서버-1"), "관제서버-1")
        self.assertNotEqual(_clean_hostname("관제서버-1"), _clean_hostname("영업서버-1"))
        self.assertEqual(_clean_hostname("sóc-1.corp.example"), "sóc-1.corp.example")
        self.assertEqual(_clean_hostname("SOC-Server_2.corp"), "SOC-Server_2.corp")     # 영문 이름은 예전과 같다

    def test_unsafe_characters_are_still_replaced_and_length_bounded(self):
        got = _clean_hostname(" 서버\t1\n<b>/..\\x\x00‮​ ")
        for bad in ("\t", "\n", "<", ">", "/", "\\", "\x00", "‮", "​", " "):
            self.assertNotIn(bad, got)
        self.assertTrue(got.startswith("서버_1_"))
        self.assertEqual(len(_clean_hostname("가" * 200)), 64)
        self.assertEqual(_clean_hostname(""), "unknown")
        self.assertEqual(_clean_hostname(None), "unknown")
        self.assertEqual(_clean_hostname("my host"), "my_host")

    def test_is_local_host_uses_same_normaliser_on_both_sides(self):
        with mock.patch.object(socket, "gethostname", return_value="관제서버-1"):
            self.assertTrue(rm.is_local_host("관제서버-1"))
            self.assertTrue(rm.is_local_host("관제서버-1.corp.local"))
            self.assertTrue(rm.is_local_host("____-1"))            # 예전에 뭉개져 저장된 이름도 자신일 수 있다
            self.assertEqual(rm.local_name_match("____-1"), "legacy")
            self.assertFalse(rm.is_local_host("영업서버-1"))
            self.assertFalse(rm.is_local_host(""))
        with mock.patch.object(socket, "gethostname", return_value="my host"):
            self.assertTrue(rm.is_local_host("my_host"))           # 빈칸이 '_' 로 바뀌어 저장된 이름
        with mock.patch.object(socket, "gethostname", return_value="SOC-Server"):
            self.assertEqual(rm.local_name_match("soc-server.corp.example"), "exact")
            self.assertFalse(rm.is_local_host("soc_server"))


class TestSelfIsolationGuard(RespBase):
    def test_hangul_soc_server_is_not_auto_isolated(self):
        with mock.patch.object(socket, "gethostname", return_value="관제서버-1"):
            aid = self.enroll("관제서버-1")
            self.assertEqual(self.registry.get_agent(aid)["hostname"], "관제서버-1")
            self.assertEqual(len(self.trip()), 1)
        self.assertEqual(self.commands(), [])                               # auto 여도 스스로를 끊지 않는다
        pend = self.storage.list_pending()
        self.assertEqual([p["ip"] for p in pend], [ISOLATE_PREFIX + aid])
        self.assertIn("관제 서버 자신", pend[0]["reason"])

    def test_legacy_mangled_registration_goes_to_approval_as_uncertain(self):
        with mock.patch.object(socket, "gethostname", return_value="관제서버-1"):
            aid = self.enroll("관제서버-1", stored_as="____-1")             # 예전 버전에서 등록된 관제 서버 자신
            found = self.registry.find_by_hostname("관제서버-1")
            self.assertEqual(found["id"], aid)
            self.assertTrue(found["name_uncertain"])
            self.trip()
        self.assertEqual(self.commands(), [])
        pend = self.storage.list_pending()
        self.assertEqual(len(pend), 1)
        self.assertIn("서버 이름 확인 필요", pend[0]["reason"])
        text = self.notifier.sent[0][1]
        self.assertIn("확실하지 않아 자동으로 격리하지 않습니다", text)
        self.assertNotIn("귀사", text)

    def test_lookalike_server_is_never_auto_isolated(self):
        # 관제 서버(관제서버-1)에는 에이전트가 없고, 예전에 등록된 '영업서버-1' 이 같은 '____-1' 로 저장돼 있다
        with mock.patch.object(socket, "gethostname", return_value="관제서버-1"):
            self.enroll("영업서버-1", ip="203.0.113.9", stored_as="____-1")
            self.trip()
        self.assertEqual(self.commands(), [])                               # 엉뚱한 서버를 자동으로 끊지 않는다
        self.assertEqual(len(self.storage.list_pending()), 1)               # 사람이 보고 정한다

    def test_two_legacy_candidates_are_ambiguous(self):
        with mock.patch.object(socket, "gethostname", return_value="관제서버-1"):
            self.enroll("관제서버-1", stored_as="____-1")
            self.enroll("영업서버-1", stored_as="____-1")
            self.assertIsNone(self.registry.find_by_hostname("관제서버-1"))
            self.trip()
        self.assertEqual(self.commands(), [])
        self.assertEqual(self.storage.list_pending(), [])
        self.assertIn("하나로 정할 수 없습니다", self.notifier.sent[0][1])

    def test_new_registrations_with_different_hangul_names_do_not_collide(self):
        a = self.enroll("관제서버-1")
        b = self.enroll("영업서버-1")
        self.assertEqual(self.registry.find_by_hostname("영업서버-1")["id"], b)
        self.assertEqual(self.registry.find_by_hostname("관제서버-1.corp")["id"], a)
        self.assertFalse(self.registry.find_by_hostname("관제서버-1")["name_uncertain"])
        self.assertIsNone(self.registry.find_by_hostname("총무서버-1"))

    def test_exact_match_next_to_a_legacy_candidate_is_uncertain(self):
        a = self.enroll("관제서버-1")
        self.enroll("영업서버-1", stored_as="____-1")
        found = self.registry.find_by_hostname("관제서버-1")
        self.assertEqual(found["id"], a)
        self.assertTrue(found["name_uncertain"])

    def test_agent_address_on_this_machine_counts_as_local(self):
        calls = []
        self.responder.isolate_agent = lambda a, reason, minutes: (calls.append(a), (True, "ok"))[1]
        with mock.patch.object(rm, "interface_addresses", return_value={"10.0.0.5"}):
            cases = [("127.0.0.1", "pending"), ("::1", "pending"), ("::ffff:127.0.0.1", "pending"),
                     ("10.0.0.5", "pending"),                      # 이 PC 의 주소
                     ("https://agent.internal:8788", "pending"),   # 풀 모드: 이름이라 확인할 수 없다 → 사람에게
                     ("https://127.0.0.1:8788", "pending"),
                     ("https://203.0.113.7:8788", "isolated"),
                     ("10.0.0.1", "isolated"),                     # 게이트웨이·DNS 는 '이 PC' 가 아니다
                     ("203.0.113.9", "isolated"), (None, "isolated")]
            for i, (addr, want) in enumerate(cases):
                kind, _ = self.responder.request_isolation(f"ag-{i:016x}", "other-server", "r", None, 4, 30,
                                                           addresses=[addr])
                self.assertEqual(kind, want, addr)
        self.assertEqual(len(calls), 4)
        self.assertTrue(all("관제 서버 자신" in p["reason"] for p in self.storage.list_pending()))

    def test_interface_addresses_exclude_gateway_and_dns(self):
        rm._iface_cache.update(at=0.0, found=None)
        self.addCleanup(lambda: rm._iface_cache.update(at=0.0, found=None))
        with mock.patch.object(rm, "_resolv_servers", return_value=["198.51.100.53"]), \
                mock.patch.object(rm, "_windows_net_addresses", return_value=["198.51.100.1"]):
            got = rm.interface_addresses()
        self.assertNotIn("198.51.100.53", got)
        self.assertNotIn("198.51.100.1", got)
        self.assertFalse(any(a.startswith("127.") for a in got))

    def test_canary_passes_loopback_address_of_matched_agent(self):
        seen = {}
        real = self.responder.request_isolation

        def spy(*a, **kw):
            seen.update(kw)
            return real(*a, **kw)
        self.responder.request_isolation = spy
        self.enroll(socket.gethostname(), ip="127.0.0.1")
        self.trip()
        self.assertEqual(seen.get("addresses"), ["127.0.0.1"])
        self.assertEqual(self.commands(), [])


# ====================================================================== 2·3번
SCHEMA = """
CREATE TABLE alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, last_ts REAL, rule_id TEXT, title TEXT,
  severity INTEGER, category TEXT, mitre TEXT, src_ip TEXT, user TEXT, host TEXT, source TEXT, description TEXT,
  count INTEGER, status TEXT DEFAULT 'open');
CREATE TABLE audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, username TEXT, ip TEXT, action TEXT,
  target TEXT, detail TEXT, ok INTEGER);
"""


class ChainBase(unittest.TestCase):
    CFG = {"retention_days": 90}

    def setUp(self):
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.addCleanup(self.conn.close)
        self.conn.executescript(SCHEMA)
        self.now = 1_800_000_000.0
        self.engine = FakeEngine()
        self.ch = integrity.IntegrityChain(dict(self.CFG), self.conn, threading.RLock(), self.engine,
                                           clock=lambda: self.now)

    def alert(self, ts, title):
        self.conn.execute("INSERT INTO alerts(ts,last_ts,rule_id,title,severity,category,host,source,count) "
                          "VALUES(?,?,?,?,?,?,?,?,1)", (ts, ts, "r", title, 2, "c", "h", "s"))

    def audit(self, ts, action):
        self.conn.execute("INSERT INTO audit_log(ts,username,ip,action,target,detail,ok) VALUES(?,?,?,?,?,?,1)",
                          (ts, "admin", "127.0.0.1", action, "", "{}"))

    def fill(self, n=10):
        for i in range(n):
            self.alert(self.now + i, f"a{i}")
            self.audit(self.now + i + .5, f"act{i}")
        self.now += n
        self.ch.sweep()

    def problems(self, r):
        return " / ".join(p["problem"] for p in r["problems"])

    def fake_prune(self, upto):
        """공격자가 '보관 기간이 지나 정리된 것'처럼 꾸민다: 앞부분을 지우고 시작점을 맞춰 놓는다."""
        prev = self.conn.execute("SELECT prev FROM chain WHERE seq=?", (upto + 1,)).fetchone()[0]
        for kind, table in (("alert", "alerts"), ("audit", "audit_log")):
            self.conn.execute(f"DELETE FROM {table} WHERE id IN (SELECT ref_id FROM chain WHERE kind=? AND seq<=?)",
                              (kind, upto))
        self.conn.execute("DELETE FROM chain WHERE seq<=?", (upto,))
        for k, v in (("start_seq", str(upto)), ("start_prev", prev)):
            self.conn.execute("INSERT INTO chain_meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))


class TestChainWipe(ChainBase):
    def test_fresh_install_is_ok(self):
        r = self.ch.verify()
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["state"], "ok")

    def test_wiped_chain_with_raised_start_seq_is_tampering(self):
        self.fill()
        self.assertEqual(self.ch.verify()["state"], "ok")
        self.conn.execute("DELETE FROM alerts WHERE id<=8")
        self.conn.execute("DELETE FROM audit_log")
        self.conn.execute("DELETE FROM chain")
        self.conn.execute("INSERT INTO chain_meta(k,v) VALUES('start_seq','999999') "
                          "ON CONFLICT(k) DO UPDATE SET v='999999'")
        r = self.ch.verify()                                                # 정기 검사 (확인값 없이)
        self.assertFalse(r["ok"], r)
        self.assertEqual(r["state"], "tampered")
        self.assertIn("통째로 지워짐", self.problems(r))
        self.assertEqual([a.rule_id for a in self.engine.alerts], ["soc.integrity"])

    def test_wiped_chain_and_all_rows_is_still_tampering(self):
        self.fill()
        for t in ("alerts", "audit_log", "chain"):
            self.conn.execute(f"DELETE FROM {t}")
        self.assertFalse(self.ch.verify()["ok"])                            # 사슬을 쓴 흔적(번호)이 남아 있다

    def test_wiped_chain_without_touching_meta_is_tampering(self):
        self.fill()
        self.conn.execute("DELETE FROM chain")
        self.assertIn("통째로 지워짐", self.problems(self.ch.verify()))

    def test_new_rows_numbered_below_start_seq_are_tampering(self):
        self.fill()
        self.conn.execute("DELETE FROM chain")
        self.conn.execute("INSERT INTO chain_meta(k,v) VALUES('start_seq','999999') "
                          "ON CONFLICT(k) DO UPDATE SET v='999999'")
        self.alert(self.now, "new-after-wipe")
        self.ch.sweep()                                                     # 새 기록은 1번부터 다시 붙는다
        r = self.ch.verify()
        self.assertFalse(r["ok"], r)
        self.assertIn("시작 번호", self.problems(r))

    def test_start_seq_inside_remaining_rows_is_tampering(self):
        self.fill()
        self.conn.execute("INSERT INTO chain_meta(k,v) VALUES('start_seq','5')")
        r = self.ch.verify()
        self.assertFalse(r["ok"])
        self.assertIn("시작 번호(5)보다 앞선 사슬 기록", self.problems(r))

    def test_legitimate_prune_keeps_a_row_and_raises_no_alarm(self):
        self.fill()
        self.now += 100 * DAY
        self.alert(self.now, "recent")
        self.ch.sweep()
        self.conn.execute("DELETE FROM alerts WHERE title!='recent'")       # 보관 기간 정리
        self.conn.execute("DELETE FROM audit_log")
        self.assertEqual(self.ch.prune(self.now - 90 * DAY), 20)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM chain").fetchone()[0], 1)
        r = self.ch.verify()
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["state"], r["checked"]), ("ok", 1))
        self.assertEqual(self.engine.alerts, [])
        # 남길 기록이 하나도 없으면 아무것도 지우지 않는다 (사슬이 비는 일은 없다)
        self.assertEqual(self.ch.prune(self.now + DAY), 0)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM chain").fetchone()[0], 1)
        self.assertEqual(self.ch.status()["last_prune"]["removed"], 20)


class TestFakePrune(ChainBase):
    def anchor(self):
        """메일에 남는 값: (번호, 확인값, 기록 시각, 시작 번호)."""
        h = self.ch.head()
        return h["seq"], h["digest"], h["ts"], int(self.ch._meta("start_seq", 0))

    def test_recent_anchor_missing_from_chain_is_tampering(self):
        self.fill()
        seq, digest, head_ts, start = self.anchor()                         # 5일 전 메일
        self.now += 5 * DAY
        self.fill(3)
        self.fake_prune(seq + 2)
        self.assertTrue(self.ch.verify()["ok"])                             # 확인값 없이는 가려낼 수 없다
        r = self.ch.verify(seq, digest)                                     # 기록 시각 없이: 맞다고도 틀리다고도 못 한다
        self.assertTrue(r["ok"])
        self.assertEqual(r["state"], "unverified")
        self.assertIn("기록 시각", r["anchor_note"])
        r = self.ch.verify(seq, digest, head_ts, start)                     # 메일의 기록 시각을 넣으면 드러난다
        self.assertFalse(r["ok"], r)
        self.assertEqual(r["state"], "tampered")
        self.assertIn("정리한 것처럼 꾸민 삭제", self.problems(r))
        self.assertEqual([a.rule_id for a in self.engine.alerts], ["soc.integrity"])

    def test_truly_old_anchor_stays_uncheckable_not_an_alarm(self):
        self.fill()
        seq, digest, head_ts, start = self.anchor()
        self.now += 150 * DAY
        self.alert(self.now, "recent")
        self.ch.sweep()
        self.conn.execute("DELETE FROM alerts WHERE title!='recent'")
        self.conn.execute("DELETE FROM audit_log")
        self.assertEqual(self.ch.prune(self.now - 90 * DAY), 20)            # 예전 규칙(경보 보관 기간)의 정상 정리
        r = self.ch.verify(seq, digest, head_ts, start)
        self.assertTrue(r["ok"], r)
        self.assertIsNone(r["anchor_ok"])
        self.assertEqual(r["state"], "unverified")
        self.assertIn("확인할 수 없습니다", r["anchor_note"])
        self.assertEqual(self.engine.alerts, [])

    def test_anchor_just_inside_retention_is_tampering_just_outside_is_not(self):
        self.fill()
        seq, digest, head_ts, start = self.anchor()
        self.now = head_ts + 89 * DAY
        self.fill(2)
        self.fake_prune(seq + 1)
        self.assertEqual(self.ch.verify(seq, digest, head_ts)["state"], "tampered")
        self.now = head_ts + 91 * DAY
        self.assertEqual(self.ch.verify(seq, digest, head_ts)["state"], "unverified")

    def test_new_rule_protects_anchors_up_to_audit_retention(self):
        # 긴 쪽 보관 기간(작업 기록 365일)으로 정리하기 시작한 뒤에 붙은 기록은 365일 안에는 지워질 수 없다
        self.ch.prune_expired()                                             # 새 규칙을 쓰기 시작한 시각이 적힌다
        self.fill()
        seq, digest, head_ts, _ = self.anchor()
        self.now += 200 * DAY
        self.fill(2)
        self.fake_prune(seq + 1)
        self.assertEqual(self.ch.verify(seq, digest, head_ts)["state"], "tampered")
        # 그 표시를 공격자가 지워도, 경보 보관 기간(90일) 안의 확인값은 여전히 가려낸다
        self.conn.execute("DELETE FROM chain_meta WHERE k='prune_rule_since'")
        self.assertEqual(self.ch.verify(seq, digest, head_ts)["state"], "unverified")
        self.now = head_ts + 30 * DAY
        self.assertEqual(self.ch.verify(seq, digest, head_ts)["state"], "tampered")

    def test_start_seq_lower_than_the_mailed_one_is_tampering(self):
        self.fill()
        self.now += 100 * DAY
        self.alert(self.now, "recent")
        self.ch.sweep()
        self.conn.execute("DELETE FROM alerts WHERE title!='recent'")
        self.conn.execute("DELETE FROM audit_log")
        self.ch.prune(self.now - 90 * DAY)
        seq, digest, head_ts, start = self.anchor()
        self.assertEqual(start, 20)
        r = self.ch.verify(seq, digest, head_ts, start)
        self.assertEqual((r["state"], r["anchor_ok"]), ("ok", True))
        self.conn.execute("UPDATE chain_meta SET v='3' WHERE k='start_seq'")
        r = self.ch.verify(seq, digest, head_ts, start)
        self.assertIn("메일에 적힌 시작 번호", self.problems(r))

    def test_anchor_text_carries_head_time_and_start_seq(self):
        self.fill()
        head = self.ch.head()
        self.now += 3 * DAY                                                 # 메일을 보내는 시각은 기록 시각보다 뒤다
        text = self.ch.anchor_text()
        self.assertIn(head["digest"], text)
        self.assertIn(f"번호 {head['seq']})", text)
        self.assertIn("기록 시각 " + datetime.fromtimestamp(head["ts"]).strftime("%Y-%m-%d %H:%M:%S"), text)
        self.assertIn("시작 번호 0", text)
        self.assertNotIn("귀사", text)
        # 메일에 적힌 시각을 다시 읽으면 같은 시각이 된다
        self.assertEqual(integrity.parse_time(datetime.fromtimestamp(head["ts"]).strftime("%Y-%m-%d %H:%M:%S")),
                         float(int(head["ts"])))

    def test_parse_time(self):
        self.assertIsNone(integrity.parse_time(None))
        self.assertIsNone(integrity.parse_time("  "))
        self.assertEqual(integrity.parse_time(1800000000), 1800000000.0)
        self.assertEqual(integrity.parse_time("1800000000.5"), 1800000000.5)
        self.assertEqual(integrity.parse_time("2026-01-31"), datetime(2026, 1, 31).timestamp())
        self.assertEqual(integrity.parse_time("2026-01-31 09:10"), datetime(2026, 1, 31, 9, 10).timestamp())
        with self.assertRaises(ValueError):
            integrity.parse_time("어제")


class TestIntegrityApi(ChainBase):
    def setUp(self):
        super().setUp()
        self.audits = []
        app = FastAPI()
        integrity.register(app, self.ch, {"V": [], "AD": [], "audit": lambda *a, **k: self.audits.append(a)})
        self.c = TestClient(app)

    def test_unconfirmed_anchor_is_reported_as_a_distinct_state(self):
        self.fill()
        h = self.ch.head()
        head_at = datetime.fromtimestamp(h["ts"]).strftime("%Y-%m-%d %H:%M:%S")
        r = self.c.post("/api/integrity/verify", json={"seq": h["seq"], "digest": h["digest"]}).json()
        self.assertEqual((r["ok"], r["state"], r["anchor_ok"]), (True, "ok", True))
        self.assertEqual(self.c.post("/api/integrity/verify", json={}).json()["state"], "ok")
        self.assertEqual(self.c.post("/api/integrity/verify").json()["state"], "ok")
        self.now += 5 * DAY
        self.fill(3)
        self.fake_prune(h["seq"] + 2)
        r = self.c.post("/api/integrity/verify", json={"seq": h["seq"], "digest": h["digest"]}).json()
        self.assertEqual((r["ok"], r["state"]), (True, "unverified"))       # '이상 없음'으로 내보내지 않는다
        self.assertEqual(self.c.get("/api/integrity").json()["last_verify"]["state"], "unverified")
        r = self.c.post("/api/integrity/verify", json={"seq": h["seq"], "digest": h["digest"], "head_time": head_at,
                                                       "start_seq": 0}).json()
        self.assertEqual((r["ok"], r["state"]), (False, "tampered"))
        self.assertEqual(self.audits[-1][3]["state"], "tampered")

    def test_bad_head_time_is_rejected(self):
        r = self.c.post("/api/integrity/verify", json={"seq": 1, "digest": "0" * 64, "head_time": "어제쯤"})
        self.assertEqual(r.status_code, 400)

    def test_ops_page_shows_uncheckable_as_warning(self):
        js = read_static("ops.js")
        self.assertIn('r.state === "unverified"', js)
        self.assertIn("대조 불가", js)
        self.assertIn('"warn small"', js)
        self.assertIn("head_time", js)
        self.assertNotIn("innerHTML", js.split('$("integ-form")')[1][:1500])


class TestChainRetention(ChainBase):
    """3번: 사슬은 작업 기록 보관 기간(기본 365일)까지 남아, 91~365일 된 작업 기록도 지킨다."""

    def old_audit_scenario(self):
        self.audit(self.now, "user.create evil-admin")
        self.alert(self.now + 1, "old-alert")
        self.ch.sweep()
        self.now += 100 * DAY
        self.audit(self.now, "recent")
        self.ch.sweep()
        self.conn.execute("DELETE FROM alerts")                             # 경보는 90일 보관이라 지워진다

    def test_audit_rows_between_general_and_audit_retention_stay_protected(self):
        self.assertEqual(self.ch.chain_keep_days, 365)
        self.old_audit_scenario()
        self.assertEqual(self.ch.prune_expired(), 0)                        # 100일 된 사슬은 아직 지우지 않는다
        r = self.ch.verify()
        self.assertTrue(r["ok"], r)                                         # 지워진 옛 경보는 정상 삭제로 본다
        self.conn.execute("UPDATE audit_log SET action='user.create nobody' WHERE id=1")
        self.assertIn("작업 기록 #1 내용이 고쳐짐", self.problems(self.ch.verify()))
        self.conn.execute("DELETE FROM audit_log WHERE id=1")
        self.assertIn("작업 기록 #1 가 지워짐", self.problems(self.ch.verify()))

    def test_chain_is_pruned_after_the_longer_retention(self):
        self.old_audit_scenario()
        self.now += 300 * DAY                                               # 처음 기록이 400일 지났다
        self.audit(self.now, "today")
        self.ch.sweep()
        self.conn.execute("DELETE FROM audit_log WHERE id=1")               # 작업 기록 보관 기간(365일) 정리
        self.assertEqual(self.ch.prune_expired(), 2)
        r = self.ch.verify()
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["checked"], 2)

    def test_never_pruned_when_audit_log_is_kept_forever(self):
        ch = integrity.IntegrityChain({"retention_days": 90, "auth": {"audit_retention_days": 0}}, self.conn,
                                      threading.RLock(), self.engine, clock=lambda: self.now)
        self.assertEqual(ch.chain_keep_days, 0)
        self.audit(self.now, "old")
        ch.sweep()
        self.now += 2000 * DAY
        self.audit(self.now, "new")
        ch.sweep()
        self.assertEqual(ch.prune_expired(), 0)
        self.conn.execute("DELETE FROM audit_log WHERE id=1")
        self.assertFalse(ch.verify()["ok"])

    def test_shorter_audit_retention_still_uses_general_retention(self):
        ch = integrity.IntegrityChain({"retention_days": 90, "auth": {"audit_retention_days": 30}}, self.conn,
                                      threading.RLock(), self.engine, clock=lambda: self.now)
        self.assertEqual(ch.chain_keep_days, 90)

    def test_run_build_prunes_through_the_chain_rule(self):
        import yaml

        import run
        tmp = tempfile.mkdtemp()
        with open(os.path.join(ROOT, "config.example.yaml"), encoding="utf-8") as f:
            cfg = yaml.safe_load(f)
        cfg["server"]["password"] = "Init-Pass-1234!"
        cfg["database"] = os.path.join(tmp, "t.db")
        cfg["llm"]["enabled"] = False
        cfg["sources"] = []
        cfg["ips"]["backend"] = "dryrun"
        cfg["canary"]["dirs"] = [os.path.join(tmp, "none")]
        _, ctx = run.build(cfg, start_threads=False)
        self.addCleanup(ctx["storage"].db.close)
        chain = ctx["extras"]["integrity"]
        calls = []
        chain.prune_expired = lambda *a: calls.append("expired") or 0
        chain.prune = lambda *a: calls.append("prune") or 0
        ctx["storage"].purge(90)
        self.assertEqual(calls, ["expired"])                                # 경보 보관 기간으로 직접 자르지 않는다
        self.assertTrue(callable(ctx["responder"].on_fw_restored))          # 7번: 복구 알림이 연결돼 있다


# ====================================================================== 4번
class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


class TestSessionRotation(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.store = AuthStore(cfg={}, iterations=1000, clock=self.clock)
        self.store.create_user("admin", PW, "admin", must_change_pw=False)
        self.app = FastAPI()
        self.app.state.auth_store = self.store
        self.app.middleware("http")(page_guard(self.store))
        self.app.include_router(make_router(self.store, {}))
        self.c = TestClient(self.app)
        self.h = self.login(self.c)

    def login(self, c, user="admin", pw=PW, code=None):
        body = {"username": user, "password": pw}
        if code:
            body["totp"] = code
        r = c.post("/api/auth/login", json=body)
        self.assertEqual(r.status_code, 200, r.text)
        return {"X-CSRF-Token": r.json()["csrf"]}

    def cookie(self, c=None):
        return (c or self.c).cookies.get("sels_session") or next(iter((c or self.c).cookies.values()))

    def with_old_cookie(self, token):
        """바꾸기 전에 새어 나간 쿠키를 든 공격자."""
        c = TestClient(self.app)
        name = next(iter(self.c.cookies.keys()))
        c.cookies.set(name, token)
        return c

    def check_rotated(self, r, old_token, old_h):
        self.assertEqual(r.status_code, 200, r.text)
        new_csrf = r.json()["csrf"]
        self.assertNotEqual(new_csrf, old_h["X-CSRF-Token"])
        self.assertNotEqual(self.cookie(), old_token)                       # 새 세션 쿠키가 내려왔다
        self.assertIn("httponly", r.headers["set-cookie"].lower())
        self.assertIn("samesite=strict", r.headers["set-cookie"].lower())
        self.assertEqual(self.with_old_cookie(old_token).get("/api/auth/me").status_code, 401)  # 옛 토큰은 죽었다
        me = self.c.get("/api/auth/me")
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["csrf"], new_csrf)
        self.assertEqual(self.c.post("/api/auth/totp/setup", json={"password": "x"}, headers=old_h).status_code, 403)
        self.h = {"X-CSRF-Token": new_csrf}
        self.assertEqual(self.store._q("SELECT COUNT(*) AS n FROM sessions")[0]["n"], 1)

    def test_password_change_rotates_own_session(self):
        other = TestClient(self.app)
        self.login(other)
        old_token, old_h = self.cookie(), dict(self.h)
        expires = self.c.get("/api/auth/me").json()["expires"]
        self.clock.t += 600
        r = self.c.post("/api/auth/password", json={"current": PW, "new": PW2}, headers=self.h)
        self.check_rotated(r, old_token, old_h)
        self.assertEqual(other.get("/api/auth/me").status_code, 401)        # 다른 로그인도 끊긴다
        self.assertEqual(self.c.get("/api/auth/me").json()["expires"], expires)   # 최대 유지 시간은 늘지 않는다
        # 새 CSRF 값으로 화면이 이어서 동작한다
        r = self.c.post("/api/auth/password", json={"current": PW2, "new": PW}, headers=self.h)
        self.assertEqual(r.status_code, 200, r.text)

    def test_failed_password_change_does_not_rotate(self):
        old_token = self.cookie()
        r = self.c.post("/api/auth/password", json={"current": "wrong-password", "new": PW2}, headers=self.h)
        self.assertEqual(r.status_code, 400)
        self.assertEqual(self.cookie(), old_token)
        self.assertEqual(self.c.get("/api/auth/me").status_code, 200)

    def test_totp_enable_and_disable_rotate_own_session(self):
        secret = self.c.post("/api/auth/totp/setup", json={"password": PW}, headers=self.h).json()["secret"]
        old_token, old_h = self.cookie(), dict(self.h)
        r = self.c.post("/api/auth/totp/enable", json={"code": totp(secret, self.clock())}, headers=self.h)
        self.assertEqual(len(r.json()["recovery_codes"]), len(set(r.json()["recovery_codes"])))
        self.assertTrue(r.json()["recovery_codes"])
        self.check_rotated(r, old_token, old_h)
        self.clock.t += 60
        old_token, old_h = self.cookie(), dict(self.h)
        r = self.c.post("/api/auth/totp/disable", json={"password": PW, "code": totp(secret, self.clock())},
                        headers=self.h)
        self.check_rotated(r, old_token, old_h)
        self.assertFalse(self.c.get("/api/auth/me").json()["totp_enabled"])

    def test_admin_totp_reset_revokes_that_users_sessions(self):
        self.store.create_user("ana", PW, "analyst", must_change_pw=False)
        uid = next(u["id"] for u in self.store.list_users() if u["username"] == "ana")
        ana = TestClient(self.app)
        ah = self.login(ana, "ana")
        secret = ana.post("/api/auth/totp/setup", json={"password": PW}, headers=ah).json()["secret"]
        r = ana.post("/api/auth/totp/enable", json={"code": totp(secret, self.clock())}, headers=ah)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(ana.get("/api/auth/me").status_code, 200)
        r = self.c.patch(f"/api/users/{uid}", json={"totp_reset": True}, headers=self.h)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(ana.get("/api/auth/me").status_code, 401)          # 2단계가 풀린 계정의 로그인은 끊긴다
        self.assertEqual(self.c.get("/api/auth/me").status_code, 200)       # 관리자 자신의 세션은 그대로
        detail = [a["detail"] for a in self.store.list_audit(limit=20)["items"] if a["action"] == "user.update"][0]
        self.assertEqual(detail, {"sessions_revoked": 1, "totp_reset": True})

    def test_account_page_keeps_new_csrf(self):
        js = read_static("account.js")
        self.assertIn("me.csrf = data.csrf", js)
        for name in ("app.js", "ops.js"):
            self.assertIn("ME.csrf = m.csrf", read_static(name))            # 다른 탭도 새 값을 받아 한 번 다시 보낸다


# ====================================================================== 5번
class TestModePersistence(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "t.db")
        self.cfg = {"ips": {"mode": "auto", "backend": "dryrun", "protect_self": False}}
        self.storage = Storage(self.path)
        self.addCleanup(self.storage.db.close)

    def test_ui_choice_survives_restart_until_changed_or_cleared(self):
        r = Responder(self.cfg, self.storage)
        self.assertEqual((r.mode, r.config_mode, r.mode_override), ("auto", "auto", False))
        self.assertTrue(r.set_mode("approval"))                             # 사고 중에 auto → approval
        info = r.info()
        self.assertEqual((info["mode"], info["config_mode"], info["mode_override"]), ("approval", "auto", True))
        with self.assertLogs("sels.ips", level="WARNING") as lg:
            r2 = Responder(self.cfg, self.storage)                          # 다시 시작
        self.assertEqual((r2.mode, r2.config_mode, r2.mode_override), ("approval", "auto", True))
        self.assertTrue(any("화면에서 바꾼 값 'approval'" in m for m in lg.output))
        # 설정 파일을 바꿔도 화면에서 마지막으로 고른 값이 앞선다
        r3 = Responder({"ips": {**self.cfg["ips"], "mode": "manual"}}, self.storage)
        self.assertEqual((r3.mode, r3.config_mode), ("approval", "manual"))
        r3.set_mode("off")
        self.assertEqual(Responder(self.cfg, self.storage).mode, "off")
        self.assertEqual(r3.clear_mode_override(), "manual")
        r4 = Responder(self.cfg, self.storage)
        self.assertEqual((r4.mode, r4.mode_override), ("auto", False))

    def test_bad_values_are_refused_and_garbage_in_db_is_ignored(self):
        r = Responder(self.cfg, self.storage)
        with self.assertRaises(ValueError):
            r.set_mode("everything")
        self.assertEqual(r.mode, "auto")
        self.storage.set_kv(rm.MODE_KV, "everything")
        r2 = Responder(self.cfg, self.storage)
        self.assertEqual((r2.mode, r2.mode_override), ("auto", False))

    def test_pending_isolation_uses_the_persisted_mode(self):
        Responder(self.cfg, self.storage).set_mode("approval")
        r = Responder(self.cfg, self.storage)
        calls = []
        r.isolate_agent = lambda a, reason, minutes: (calls.append(a), (True, "ok"))[1]
        self.assertEqual(r.request_isolation("ag-0000000000000001", "file-server", "r")[0], "pending")
        self.assertEqual(calls, [])


class AppBase(unittest.TestCase):
    """run.build() 로 만든 실제 앱 (스레드는 시작하지 않는다, 방화벽은 dryrun)."""
    MODE = "approval"

    def setUp(self):
        import yaml

        import run
        self.tmp = tempfile.mkdtemp()
        with open(os.path.join(ROOT, "config.example.yaml"), encoding="utf-8") as f:
            cfg = yaml.safe_load(f)
        cfg["server"]["password"] = "Init-Pass-1234!"
        cfg["database"] = os.path.join(self.tmp, "t.db")
        cfg["llm"]["enabled"] = False
        cfg["sources"] = []
        cfg["ips"]["mode"] = self.MODE
        cfg["ips"]["backend"] = "dryrun"
        cfg["canary"]["dirs"] = [os.path.join(self.tmp, "none")]
        self.cfg, self.run = cfg, run
        self.app, self.ctx = run.build(cfg, start_threads=False)
        self.addCleanup(self.ctx["storage"].db.close)
        self.ctx["auth"].create_user("boss", PW, "admin", must_change_pw=False)
        self.ctx["auth"].create_user("ana", PW, "analyst", must_change_pw=False)
        self.admin, self.ah = self.client("boss")
        self.ana, self.nh = self.client("ana")

    def client(self, user, app=None):
        c = TestClient(app or self.app)
        r = c.post("/api/auth/login", json={"username": user, "password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        return c, {"X-CSRF-Token": r.json()["csrf"]}


class TestModeApi(AppBase):
    def test_api_reports_config_running_and_override_and_persists(self):
        ips = self.admin.get("/api/summary").json()["ips"]
        self.assertEqual((ips["mode"], ips["config_mode"], ips["mode_override"]), ("approval", "approval", False))
        r = self.admin.post("/api/ips/mode", json={"mode": "manual"}, headers=self.ah).json()
        self.assertEqual((r["mode"], r["config_mode"], r["override"], r["saved"]), ("manual", "approval", True, True))
        ips = self.admin.get("/api/summary").json()["ips"]
        self.assertEqual((ips["mode"], ips["config_mode"], ips["mode_override"]), ("manual", "approval", True))
        # 다시 시작 (같은 DB 로 새로 만든다)
        self.ctx["storage"].db.close()
        app2, ctx2 = self.run.build(self.cfg, start_threads=False)
        self.addCleanup(ctx2["storage"].db.close)
        self.assertEqual((ctx2["responder"].mode, ctx2["responder"].config_mode), ("manual", "approval"))
        c2, h2 = self.client("boss", app2)
        r = c2.post("/api/ips/mode", json={"clear": True}, headers=h2).json()
        self.assertEqual((r["mode"], r["override"]), ("approval", False))
        self.assertEqual(c2.post("/api/ips/mode", json={"mode": "nope"}, headers=h2).status_code, 400)
        self.assertEqual(c2.post("/api/ips/mode", json={}, headers=h2).status_code, 400)
        audits = [a for a in ctx2["auth"].list_audit(limit=20)["items"] if a["action"] == "ips.mode"]
        self.assertTrue(any(a["detail"].get("cleared") for a in audits))

    def test_only_admin_changes_mode_and_ui_shows_note(self):
        self.assertEqual(self.ana.post("/api/ips/mode", json={"mode": "off"}, headers=self.nh).status_code, 403)
        js = read_static("app.js")
        self.assertIn("s.ips.mode_override", js)
        self.assertIn("s.ips.config_mode", js)


# ====================================================================== 6번
class TestPendingClaim(RespBase):
    MODE = "approval"

    def slow_isolate(self, calls, started, release):
        def fn(agent_id, reason, minutes):
            calls.append(agent_id)
            started.set()
            release.wait(5)
            return True, "격리 명령을 보냈습니다"
        return fn

    def test_two_concurrent_approvals_send_one_isolate_command(self):
        calls, started, release = [], threading.Event(), threading.Event()
        self.responder.isolate_agent = self.slow_isolate(calls, started, release)
        self.assertEqual(self.responder.request_isolation("ag-0000000000000001", "file-server", "r")[0], "pending")
        pid = self.storage.list_pending()[0]["id"]
        # 두 요청이 모두 '대기 중'인 것을 읽은 다음에 나아가게 한다 (가장 나쁜 겹침)
        both_read, real_get = threading.Barrier(2, timeout=5), self.storage.get_pending

        def get_then_wait(p):
            row = real_get(p)
            both_read.wait()
            return row
        self.storage.get_pending = get_then_wait
        out = []
        ts = [threading.Thread(target=lambda n=n: out.append(self.responder.approve(pid, n))) for n in ("a", "b")]
        for t in ts:
            t.start()
        self.assertTrue(started.wait(5))
        time.sleep(0.1)                                                     # 두 번째 요청도 들어올 시간을 준다
        release.set()
        for t in ts:
            t.join(5)
        self.assertEqual(len(calls), 1)                                     # 격리 명령은 한 번만
        self.assertEqual(sorted(ok for ok, _ in out), [False, True])
        self.assertIn("이미 다른 사람이 처리", next(m for ok, m in out if not ok))
        self.assertEqual(real_get(pid)["status"], "approved")

    def test_reject_during_approval_does_not_overwrite_result(self):
        calls, started, release = [], threading.Event(), threading.Event()
        self.responder.isolate_agent = self.slow_isolate(calls, started, release)
        self.responder.request_isolation("ag-0000000000000001", "file-server", "r")
        pid = self.storage.list_pending()[0]["id"]
        out = []
        t = threading.Thread(target=lambda: out.append(self.responder.approve(pid, "admin")))
        t.start()
        self.assertTrue(started.wait(5))
        self.assertEqual(self.storage.get_pending(pid)["status"], "processing")
        self.assertFalse(self.responder.reject(pid, "other")[0])            # 처리 중인 것은 거부할 수 없다
        release.set()
        t.join(5)
        p = self.storage.get_pending(pid)
        self.assertEqual((p["status"], p["decided_by"]), ("approved", "admin"))   # 격리가 나갔으면 기록도 '승인'
        self.assertTrue(out[0][0])

    def test_two_concurrent_ip_block_approvals_block_once(self):
        pid = self.storage.add_pending("203.0.113.50", "의심", None, 3)
        started, release, n = threading.Event(), threading.Event(), []
        real = self.responder.block

        def slow_block(*a, **kw):
            n.append(1)
            started.set()
            release.wait(5)
            return real(*a, **kw)
        self.responder.block = slow_block
        out = []
        ts = [threading.Thread(target=lambda u=u: out.append(self.responder.approve(pid, u))) for u in ("a", "b")]
        for t in ts:
            t.start()
        self.assertTrue(started.wait(5))
        time.sleep(0.1)
        release.set()
        for t in ts:
            t.join(5)
        self.assertEqual(len(n), 1)
        self.assertEqual(sorted(ok for ok, _ in out), [False, True])
        self.assertEqual(len(self.storage.active_blocks()), 1)

    def test_failed_action_is_recorded_as_failed_not_back_to_pending(self):
        def boom(agent_id, reason, minutes):
            raise RuntimeError("연결 끊김")
        self.responder.isolate_agent = boom
        self.responder.request_isolation("ag-0000000000000001", "file-server", "r")
        pid = self.storage.list_pending()[0]["id"]
        ok, msg = self.responder.approve(pid, "admin")
        self.assertFalse(ok)
        p = self.storage.get_pending(pid)
        self.assertEqual(p["status"], "failed")
        self.assertIn("연결 끊김", p["result"])
        self.assertFalse(self.responder.approve(pid, "admin")[0])           # 다시 승인되지 않는다
        self.assertEqual(self.storage.list_pending(), [])

    def test_interrupted_processing_is_closed_as_failed(self):
        pid = self.storage.add_pending("203.0.113.51", "의심", None, 3)
        self.assertTrue(self.storage.claim_pending(pid, "admin"))
        self.assertFalse(self.storage.claim_pending(pid, "other"))          # 한 번만 잡힌다
        self.responder.expire_once()
        self.assertEqual(self.storage.get_pending(pid)["status"], "processing")   # 방금 잡은 것은 그대로
        self.storage.db.execute("UPDATE pending_blocks SET decided_ts=? WHERE id=?", (time.time() - 3600, pid))
        self.storage.db.commit()
        with self.assertLogs("sels.ips", level="WARNING"):
            self.responder.expire_once()
        p = self.storage.get_pending(pid)
        self.assertEqual(p["status"], "failed")
        self.assertIn("중단", p["result"])


class TestPendingApi(AppBase):
    def test_rejecting_isolation_needs_admin(self):
        st = self.ctx["storage"]
        iso = st.add_pending(ISOLATE_PREFIX + "ag-0000000000000001", "랜섬웨어 미끼", None, 4, 30)
        blk = st.add_pending("203.0.113.60", "의심", None, 3)
        r = self.ana.post(f"/api/pending/{iso}/reject", headers=self.nh)
        self.assertEqual(r.status_code, 403)
        self.assertEqual(st.get_pending(iso)["status"], "pending")          # 분석가는 격리 요청을 없애지 못한다
        self.assertEqual(self.ana.post(f"/api/pending/{iso}/approve", headers=self.nh).status_code, 403)
        self.assertEqual(self.ana.post(f"/api/pending/{blk}/reject", headers=self.nh).status_code, 200)
        self.assertEqual(self.admin.post(f"/api/pending/{iso}/reject", headers=self.ah).status_code, 200)
        self.assertEqual(st.get_pending(iso)["status"], "rejected")
        self.assertEqual(self.admin.post(f"/api/pending/{iso}/approve", headers=self.ah).status_code, 400)
        fails = [a for a in self.ctx["auth"].list_audit(limit=30)["items"] if a["action"] == "ips.reject" and not a["ok"]]
        self.assertEqual(len(fails), 1)

    def test_ui_locks_buttons_and_asks_twice_for_isolation(self):
        js = read_static("app.js")
        body = js.split("async function loadPending()")[1].split("async function closeIncident")[0]
        self.assertIn("한 번 더 누르면 격리", body)
        self.assertIn("if (deciding) return;", body)
        self.assertIn("b.disabled = true", body)
        self.assertIn("armedIso !== id", body)
        self.assertNotIn("confirm(", body)
        self.assertNotIn("innerHTML", body)


# ====================================================================== 7번
class FakeFw:
    """밖에서 규칙이 지워진 것을 verify() 때 알아채는 방화벽 (실제 명령은 실행하지 않는다)."""
    name, persistent, outbound, forward = "fake", False, False, False

    def __init__(self):
        self.rules, self.lost, self.verified, self.restored, self.on_reset = set(), False, 0, [], None

    def block(self, ip):
        self.rules.add(ip)
        return True, "ok"

    def unblock(self, ip):
        self.rules.discard(ip)
        return True, "ok"

    def restore(self, ips):
        self.restored.append(list(ips))
        self.rules.update(ips)
        return len(list(ips)), []

    def verify(self):
        self.verified += 1
        if self.lost:
            self.lost = False
            self.rules.clear()
            if callable(self.on_reset):
                self.on_reset()
        return True


class TestFirewallSelfHealing(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.storage = Storage(os.path.join(self.tmp.name, "t.db"))
        self.addCleanup(self.storage.db.close)
        self.r = Responder({"ips": {"mode": "manual", "backend": "dryrun", "protect_self": False}}, self.storage)
        self.assertEqual(self.r.fw.on_reset, self.r._on_fw_reset)           # 실제 백엔드에 복구 함수가 연결된다
        self.fw = FakeFw()
        self.r.fw = self.fw
        self.fw.on_reset = self.r._on_fw_reset
        self.notes = []
        self.done = threading.Event()
        self.r.on_fw_restored = lambda n, failed: (self.notes.append((n, failed)), self.done.set())

    def test_no_active_blocks_means_nothing_to_verify(self):
        self.assertTrue(self.r.verify_firewall())
        self.assertEqual(self.fw.verified, 0)

    def test_lost_rules_are_restored_from_storage_with_one_notification(self):
        for ip in ("203.0.113.1", "203.0.113.2"):
            self.assertTrue(self.r.block(ip, "t")[0])
        self.assertTrue(self.r.verify_firewall())
        self.assertEqual((self.fw.verified, self.fw.restored, self.notes), (1, [], []))   # 그대로면 아무 일도 없다
        self.fw.lost = True                                                 # nft flush ruleset 같은 일이 생겼다
        with self.assertLogs("sels.ips", level="WARNING") as lg:
            self.assertTrue(self.r.verify_firewall())
        self.assertTrue(any("다시 걸었습니다" in m for m in lg.output))
        self.assertEqual(sorted(self.fw.restored[0]), ["203.0.113.1", "203.0.113.2"])
        self.assertEqual(self.fw.rules, {"203.0.113.1", "203.0.113.2"})
        self.assertTrue(self.done.wait(3))
        self.assertEqual(self.notes, [(2, 0)])
        self.fw.lost = True                                                 # 곧바로 또 지워져도 알림은 한 번
        self.r.verify_firewall()
        time.sleep(0.1)
        self.assertEqual(len(self.fw.restored), 2)
        self.assertEqual(len(self.notes), 1)

    def test_expiry_loop_calls_verify(self):
        self.r.block("203.0.113.3", "t")
        with mock.patch.object(rm.time, "sleep", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.r._expiry_loop()
        self.assertEqual(self.fw.verified, 1)
        with mock.patch.object(rm.time, "sleep", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.r._expiry_loop()
        self.assertEqual(self.fw.verified, 1)                               # 60초가 지나기 전에는 다시 보지 않는다

    def test_broken_or_missing_verify_does_not_stop_the_loop(self):
        self.r.block("203.0.113.4", "t")
        self.fw.verify = mock.Mock(side_effect=RuntimeError("nft 없음"))
        with self.assertLogs("sels.ips", level="WARNING"):
            self.assertFalse(self.r.verify_firewall())
        self.assertFalse(self.r.verify_firewall())                          # 같은 경고를 되풀이하지 않는다
        del self.fw.verify
        FakeFw.verify, saved = None, FakeFw.verify
        self.addCleanup(setattr, FakeFw, "verify", saved)
        self.assertTrue(self.r.verify_firewall())                           # 확인 기능이 없는 백엔드

    def test_on_reset_during_block_does_not_deadlock(self):
        self.r.block("203.0.113.5", "t")
        real_block = self.fw.block

        def block_and_notice_reset(ip):
            if ip == "203.0.113.6":
                self.fw.on_reset()                                          # 차단 도중에 백엔드가 복구를 알린다
            return real_block(ip)
        self.fw.block = block_and_notice_reset
        t = threading.Thread(target=lambda: self.r.block("203.0.113.6", "t"), daemon=True)
        t.start()
        t.join(5)
        self.assertFalse(t.is_alive())
        self.assertEqual(self.fw.restored, [["203.0.113.5"]])


if __name__ == "__main__":
    unittest.main()
