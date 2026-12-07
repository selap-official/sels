"""점검 지적 수정 확인 (서버): 요청 출처 비교(스킴·호스트·포트), 2단계 인증 설정 시 비밀번호 확인,
차단·승인 대기·nonce 색인과 정리, 기록 위변조 검사의 묶음 처리, 에이전트 정리 작업 등록, 미끼 파일 자동 대응.

python -m unittest tests/test_audit_resp_server.py
"""
import os
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from fastapi import Depends, FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from sels import canary, integrity  # noqa: E402
from sels.agent_api import AgentRegistry  # noqa: E402
from sels.auth import AuthStore, make_router, page_guard, require, totp  # noqa: E402
from sels.responder import ISOLATE_PREFIX, Responder  # noqa: E402
from sels.storage import Storage  # noqa: E402

PW = "Str0ng!Passphrase-2026"


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def make_app(cfg=None, base_url="http://testserver", clock=None):
    store = AuthStore(cfg=cfg or {}, iterations=1000, clock=clock or Clock())
    store.create_user("admin", PW, "admin", must_change_pw=False)
    app = FastAPI()
    app.state.auth_store = store
    app.middleware("http")(page_guard(store))
    app.include_router(make_router(store, cfg or {}))

    @app.post("/api/act", dependencies=[Depends(require("analyst"))])
    def act():
        return {"ok": 1}

    return store, TestClient(app, base_url=base_url)


def login(c, **headers):
    return c.post("/api/auth/login", json={"username": "admin", "password": PW}, headers=headers)


def csrf(c):
    return {"X-CSRF-Token": c.get("/api/auth/me").json()["csrf"]}


# ====================================================================== 7번: 요청 출처
class TestSameOrigin(unittest.TestCase):
    def act(self, c, origin):
        return c.post("/api/act", headers={**csrf(c), "Origin": origin}).status_code

    def test_http_app(self):
        _, c = make_app()
        self.assertEqual(login(c).status_code, 200)
        self.assertEqual(self.act(c, "http://testserver"), 200)
        self.assertEqual(self.act(c, "http://TESTSERVER:80"), 200)        # 기본 포트를 적어도 같은 출처
        self.assertEqual(self.act(c, "https://testserver"), 403)          # 스킴이 다르다
        self.assertEqual(self.act(c, "http://testserver:8080"), 403)      # 포트가 다르다
        self.assertEqual(self.act(c, "http://evil.example"), 403)
        self.assertEqual(self.act(c, "http://testserver.evil.example"), 403)
        self.assertEqual(self.act(c, "null"), 403)
        self.assertEqual(self.act(c, "testserver"), 403)                  # 스킴 없는 값
        self.assertEqual(self.act(c, "ftp://testserver"), 403)
        self.assertEqual(self.act(c, "http://testserver:99999"), 403)     # 해석할 수 없는 포트
        self.assertEqual(c.post("/api/act", headers=csrf(c)).status_code, 200)  # Origin 없는 요청은 그대로

    def test_https_app_rejects_http_page_on_same_host(self):
        _, c = make_app(base_url="https://testserver")
        self.assertEqual(login(c).status_code, 200)
        self.assertEqual(self.act(c, "https://testserver"), 200)
        self.assertEqual(self.act(c, "https://testserver:443"), 200)
        self.assertEqual(self.act(c, "http://testserver"), 403)           # 같은 이름의 http 페이지 (이전에는 통과)
        self.assertEqual(self.act(c, "https://testserver:8443"), 403)

    def test_login_checks_scheme_too(self):
        _, c = make_app(base_url="https://testserver")
        self.assertEqual(login(c, Origin="http://testserver").status_code, 403)
        self.assertEqual(login(c, Origin="https://testserver").status_code, 200)

    def test_port_in_host_header(self):
        _, c = make_app(base_url="https://soc.local:8787")
        self.assertEqual(login(c, Origin="https://soc.local:8787").status_code, 200)
        self.assertEqual(self.act(c, "https://soc.local:8787"), 200)
        self.assertEqual(self.act(c, "https://soc.local"), 403)
        self.assertEqual(self.act(c, "http://soc.local:8787"), 403)

    def test_reverse_proxy_with_public_url(self):
        # 프록시가 TLS 를 끝내고 이 서버는 http 로 받는다. 접속 주소는 server.public_url 에 적는다.
        _, c = make_app(cfg={"server": {"public_url": "https://soc.example.co.kr/"}})
        self.assertEqual(login(c).status_code, 200)
        self.assertEqual(self.act(c, "https://soc.example.co.kr"), 200)
        self.assertEqual(self.act(c, "http://soc.example.co.kr"), 403)    # public_url 도 스킴까지 본다
        self.assertEqual(self.act(c, "https://soc.example.co.kr:8443"), 403)
        self.assertEqual(self.act(c, "http://testserver"), 200)

    def test_public_url_without_scheme_means_https(self):
        _, c = make_app(cfg={"server": {"public_url": "soc.example.co.kr"}})
        login(c)
        self.assertEqual(self.act(c, "https://soc.example.co.kr"), 200)
        self.assertEqual(self.act(c, "http://soc.example.co.kr"), 403)

    def test_https_proxy_declared_by_secure_cookie(self):
        # auth.secure_cookie: true = HTTPS 프록시 뒤에서 http 로 받는다고 밝힌 설정. Host 가 그대로면 https 출처를 받는다.
        _, c = make_app(cfg={"auth": {"secure_cookie": True}})
        # 쿠키가 Secure 라 http 테스트 클라이언트는 다시 보내지 않으므로 직접 싣는다
        r = login(c, Origin="https://testserver")
        self.assertEqual(r.status_code, 200)
        cookie = r.headers["set-cookie"].split(";", 1)[0]
        h = {"Cookie": cookie, "X-CSRF-Token": r.json()["csrf"]}
        self.assertEqual(c.post("/api/act", headers={**h, "Origin": "https://testserver"}).status_code, 200)
        self.assertEqual(c.post("/api/act", headers={**h, "Origin": "https://other.example"}).status_code, 403)
        self.assertEqual(c.post("/api/act", headers={**h, "Origin": "https://testserver:8443"}).status_code, 403)

    def test_without_that_setting_https_origin_is_not_assumed(self):
        _, c = make_app()
        self.assertEqual(login(c, Origin="https://testserver").status_code, 403)


# ====================================================================== 7번: 2단계 인증 설정
class TestTotpSetupNeedsPassword(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.store, self.c = make_app(clock=self.clock)
        login(self.c)
        self.h = csrf(self.c)

    def audits(self, action):
        return [(r["ok"], r["detail"]) for r in self.store.list_audit(limit=100)["items"] if r["action"] == action]

    def test_session_alone_cannot_enrol(self):
        self.assertEqual(self.c.post("/api/auth/totp/setup", headers=self.h).status_code, 422)
        self.assertEqual(self.c.post("/api/auth/totp/setup", json={}, headers=self.h).status_code, 422)
        r = self.c.post("/api/auth/totp/setup", json={"password": "wrong-Password1"}, headers=self.h)
        self.assertEqual(r.status_code, 400)
        self.assertNotIn("secret", r.json())
        u = self.store._one("SELECT totp_pending, totp_enabled FROM users WHERE username='admin'")
        self.assertIsNone(u["totp_pending"])                         # 비밀키가 만들어지지도 않는다
        self.assertEqual(self.audits("totp.setup"), [(False, {"reason": "bad_current"})])
        # 대기 중인 비밀키가 없으니 켜기도 실패
        self.assertEqual(self.c.post("/api/auth/totp/enable", json={"code": "123456"}, headers=self.h).status_code, 400)

    def test_correct_password_works(self):
        r = self.c.post("/api/auth/totp/setup", json={"password": PW}, headers=self.h)
        self.assertEqual(r.status_code, 200)
        secret = r.json()["secret"]
        r = self.c.post("/api/auth/totp/enable", json={"code": totp(secret, self.clock())}, headers=self.h)
        self.assertEqual(r.status_code, 200)
        self.assertTrue(self.c.get("/api/auth/me").json()["totp_enabled"])
        self.assertEqual(self.audits("totp.setup"), [(True, {})])

    def test_failures_lock_like_other_reauth(self):
        for _ in range(5):
            self.assertEqual(self.c.post("/api/auth/totp/setup", json={"password": "wrong-Password1"},
                                         headers=self.h).status_code, 400)
        r = self.c.post("/api/auth/totp/setup", json={"password": PW}, headers=self.h)   # 맞는 비밀번호도 잠김
        self.assertEqual(r.status_code, 429)
        # 같은 잠금이 비밀번호 변경에도 걸린다 (재확인 실패를 같은 방식으로 센다)
        r = self.c.post("/api/auth/password", json={"current": PW, "new": "An0ther!Passphrase-2027"}, headers=self.h)
        self.assertEqual(r.status_code, 429)
        self.clock.t += 16 * 60
        self.h = csrf(self.c)
        self.assertEqual(self.c.post("/api/auth/totp/setup", json={"password": PW}, headers=self.h).status_code, 200)

    def test_csrf_still_required(self):
        self.assertEqual(self.c.post("/api/auth/totp/setup", json={"password": PW}).status_code, 403)

    def test_account_page_asks_for_password(self):
        static = os.path.join(ROOT, "sels", "static")
        with open(os.path.join(static, "account.html"), encoding="utf-8") as f:
            html = f.read()
        with open(os.path.join(static, "account.js"), encoding="utf-8") as f:
            js = f.read()
        self.assertIn('id="totp-pw" type="password"', html)
        self.assertIn('api("/api/auth/totp/setup", { method: "POST", body: { password: $("totp-pw").value } })', js)
        self.assertNotIn("style=", html.split('id="totp-off"', 1)[1].split('id="totp-codes"', 1)[0])  # 인라인 스타일 없음


# ====================================================================== 8번: 색인·정리
def index_cols(db, table):
    out = {}
    for row in db.execute(f"PRAGMA index_list({table})").fetchall():
        out[row[1]] = [r[2] for r in db.execute(f"PRAGMA index_info({row[1]})").fetchall()]
    return out


def plan(db, sql, args=()):
    return " | ".join(str(r[-1]) for r in db.execute("EXPLAIN QUERY PLAN " + sql, args).fetchall())


class TestStorageIndexes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "t.db")

    def open(self):
        s = Storage(self.path)
        self.addCleanup(s.db.close)
        return s

    def test_indexes_exist_and_are_used(self):
        s = self.open()
        self.assertEqual(index_cols(s.db, "blocks"), {"idx_blocks_ip_active": ["ip", "active"],
                                                     "idx_blocks_active_ts": ["active", "ts"],
                                                     "idx_blocks_ts": ["ts"]})
        self.assertEqual(index_cols(s.db, "pending_blocks"), {"idx_pending_ip_status": ["ip", "status"],
                                                             "idx_pending_status_ts": ["status", "ts"],
                                                             "idx_pending_ts": ["ts"]})
        # 실제로 도는 조회가 전체 훑기(SCAN)가 아니라 색인으로 찾는지
        for sql, args, idx in (
                ("SELECT 1 FROM blocks WHERE ip=? AND active=1 LIMIT 1", ("1.2.3.4",), "idx_blocks_ip_active"),
                ("SELECT * FROM blocks WHERE active=1 ORDER BY ts DESC", (), "idx_blocks_active_ts"),
                ("SELECT * FROM blocks ORDER BY ts DESC LIMIT ?", (100,), "idx_blocks_ts"),
                ("DELETE FROM blocks WHERE active=0 AND ts<?", (1.0,), "idx_blocks_active_ts"),
                ("SELECT 1 FROM pending_blocks WHERE ip=? AND status='pending'", ("1.2.3.4",), "idx_pending_ip_status"),
                ("SELECT * FROM pending_blocks WHERE status=? ORDER BY ts DESC LIMIT ?", ("pending", 200),
                 "idx_pending_status_ts"),
                ("SELECT * FROM pending_blocks ORDER BY ts DESC LIMIT ?", (200,), "idx_pending_ts"),
                ("UPDATE pending_blocks SET status='expired', decided_ts=? WHERE status='pending' AND ts<?", (1.0, 1.0),
                 "idx_pending_status_ts")):
            p = plan(s.db, sql, args)
            self.assertIn(idx, p, sql)
            self.assertNotIn("SCAN", p.replace("USING INDEX", "").replace("SCAN blocks USING", ""), sql) \
                if "USING INDEX" not in p else None

    def test_existing_database_is_upgraded_in_place(self):
        db = sqlite3.connect(self.path)
        db.executescript("""
CREATE TABLE blocks(id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT, ts REAL, expires REAL, reason TEXT,
  alert_id INTEGER, by TEXT, backend TEXT, active INTEGER DEFAULT 1, result TEXT);
CREATE TABLE pending_blocks(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, ip TEXT, reason TEXT, alert_id INTEGER,
  severity INTEGER, status TEXT DEFAULT 'pending', decided_by TEXT, decided_ts REAL, result TEXT);
INSERT INTO blocks(ip,ts,active,result) VALUES('203.0.113.9', 1.0, 1, 'x');
""")
        db.commit()
        db.close()
        s = self.open()
        self.assertIn("idx_blocks_ip_active", index_cols(s.db, "blocks"))
        self.assertIn("idx_pending_status_ts", index_cols(s.db, "pending_blocks"))
        self.assertTrue(s.is_blocked("203.0.113.9"))                 # 기존 데이터는 그대로
        s2 = Storage(self.path)                                      # 다시 열어도 오류 없음
        s2.db.close()

    def test_resolved_pending_rows_are_purged(self):
        s = self.open()
        now = time.time()
        old, recent = now - 100 * 86400, now - 86400
        rows = [("198.51.100.1", "approved", old, old + 60), ("198.51.100.2", "rejected", old, old + 60),
                ("198.51.100.3", "expired", old, old + 86400), ("198.51.100.4", "failed", old, old),
                ("198.51.100.5", "pending", old, None),              # 아직 대기 중: 남긴다
                ("198.51.100.6", "approved", recent, recent),        # 보관 기간 안: 남긴다
                ("198.51.100.7", "approved", old, recent)]           # 요청은 오래됐지만 처리가 최근: 남긴다
        for ip, st, ts, dts in rows:
            s.db.execute("INSERT INTO pending_blocks(ts,ip,reason,status,decided_ts) VALUES(?,?,?,?,?)",
                         (ts, ip, "r", st, dts))
        s.db.commit()
        s.purge(90)
        left = sorted(r["ip"] for r in s.list_pending("all"))
        self.assertEqual(left, ["198.51.100.5", "198.51.100.6", "198.51.100.7"])
        s.purge(90)
        self.assertEqual(len(s.list_pending("all")), 3)


class TestAgentRegistryPurge(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.addCleanup(self.db.close)
        self.reg = AgentRegistry(self.db, threading.RLock(), None, {})

    def test_nonce_index(self):
        self.assertEqual(index_cols(self.db, "agent_nonces").get("idx_agent_nonces_ts"), ["ts"])
        self.assertIn("idx_agent_nonces_ts", plan(self.db, "DELETE FROM agent_nonces WHERE ts<?", (1.0,)))
        # 등록·삭제 조회는 기본 키(agent_id, nonce)로 찾는다
        self.assertNotIn("SCAN", plan(self.db, "DELETE FROM agent_nonces WHERE agent_id=?", ("ag-1",)))

    def test_purge_removes_finished_commands_and_old_tokens(self):
        now = time.time()
        old = now - 40 * 86400
        ins = "INSERT INTO agent_commands(agent_id,type,payload,created,expires,status,updated) VALUES(?,?,?,?,?,?,?)"
        for status, created, expires in (("done", old, old + 3600), ("failed", old, old + 3600),
                                         ("expired", old, old + 3600),
                                         ("sent", old, old + 3600),        # 가져가지 않은 채 기한이 지남 → 만료 후 삭제
                                         ("done", now - 3600, now),        # 최근 것은 남긴다
                                         ("pending", now, now + 3600)):    # 아직 유효한 명령은 남긴다
            self.db.execute(ins, ("ag-1", "block_ip", "{}", created, expires, status, created))
        self.reg.create_enroll_token()
        self.db.execute("INSERT INTO agent_enroll_tokens(token_hash,created,expires) VALUES('h1',?,?)", (old, old + 60))
        self.db.commit()
        self.reg.purge(30)
        left = sorted(r[0] for r in self.db.execute("SELECT status FROM agent_commands").fetchall())
        self.assertEqual(left, ["done", "pending"])
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM agent_enroll_tokens").fetchone()[0], 1)

    def test_secret_storage_is_documented(self):
        with open(os.path.join(ROOT, "sels", "agent_api.py"), encoding="utf-8") as f:
            head = f.read().split('SCHEMA = """', 1)[0]
        self.assertIn("agents.secret", head)
        self.assertIn("백업", head)


# ====================================================================== 9번: 위변조 검사 묶음 처리
class CountingLock:
    """RLock 과 같이 동작하면서, 잡혀 있는지와 잡은 횟수를 센다."""

    def __init__(self):
        self._l, self.depth, self.acquired = threading.RLock(), 0, 0

    def __enter__(self):
        self._l.acquire()
        self.depth += 1
        self.acquired += 1
        return self

    def __exit__(self, *a):
        self.depth -= 1
        self._l.release()
        return False


class FakeEngine:
    def __init__(self):
        self.alerts = []

    def raise_alert(self, a):
        self.alerts.append(a)


class TestIntegrityBatches(unittest.TestCase):
    N = 23

    def setUp(self):
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.addCleanup(self.conn.close)
        self.lock = CountingLock()
        self.conn.executescript("""
CREATE TABLE alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, last_ts REAL, rule_id TEXT, title TEXT, severity INTEGER,
  category TEXT, mitre TEXT, src_ip TEXT, user TEXT, host TEXT, source TEXT, description TEXT, count INTEGER,
  status TEXT DEFAULT 'open');
CREATE TABLE audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, username TEXT, ip TEXT, action TEXT,
  target TEXT, detail TEXT, ok INTEGER);
""")
        self.now = 1_800_000_000.0
        self.engine = FakeEngine()
        self.ch = integrity.IntegrityChain({"retention_days": 90}, self.conn, self.lock, self.engine,
                                           clock=lambda: self.now)
        self.ch.VERIFY_BATCH = 5
        for i in range(self.N):
            (self.alert if i % 2 else self.audit)(self.now - 1000 + i, f"x{i}")
        self.ch.sweep()

    def alert(self, ts, title):
        self.conn.execute("INSERT INTO alerts(ts,last_ts,rule_id,title,severity,category,host,source,count) "
                          "VALUES(?,?,?,?,?,?,?,?,1)", (ts, ts, "r", title, 2, "c", "h", "s"))

    def audit(self, ts, action):
        self.conn.execute("INSERT INTO audit_log(ts,username,ip,action,target,detail,ok) VALUES(?,?,?,?,?,?,1)",
                          (ts, "admin", "127.0.0.1", action, "", "{}"))

    def between_batches(self, at, fn):
        """at 번째 묶음을 읽기 직전(잠금이 풀려 있던 사이)에 fn 을 한 번 실행한다."""
        # 실제로는 다른 스레드가 잠금이 풀린 사이에 끼어든다. 여기서는 묶음마다 맨 먼저 하는
        # 시작점 읽기 직전에 실행해 같은 순서를 만든다.
        orig, n = self.ch._meta, {"i": 0}

        def wrapped(k, default=None):
            if k == "start_prev":
                n["i"] += 1
                if n["i"] == at:
                    fn()
            return orig(k, default)
        self.ch._meta = wrapped

    def test_same_result_as_before_across_batches(self):
        r = self.ch.verify()
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["checked"], self.N)
        self.conn.execute("UPDATE alerts SET title='숨김' WHERE id=2")       # 2번째 묶음 이후의 행들을 고친다
        self.conn.execute("DELETE FROM audit_log WHERE id=9")
        self.conn.execute("DELETE FROM chain WHERE seq=18")
        r = self.ch.verify()
        txt = " / ".join(p["problem"] for p in r["problems"])
        self.assertIn("경보 #2 내용이 고쳐짐", txt)
        self.assertIn("작업 기록 #9 가 지워짐", txt)
        self.assertIn("사슬 기록 18~18 번이 지워짐", txt)
        self.assertIn("사슬 연결이 끊김", txt)
        self.assertEqual(len(self.engine.alerts), 1)

    def test_lock_is_released_between_batches_and_while_hashing(self):
        held_while_hashing, orig_link = [], integrity.link

        def link(*a):
            held_while_hashing.append(self.lock.depth)
            return orig_link(*a)
        integrity.link = link
        self.addCleanup(setattr, integrity, "link", orig_link)
        before = self.lock.acquired
        r = self.ch.verify()
        self.assertEqual(r["checked"], self.N)
        self.assertEqual(set(held_while_hashing), {0})                      # 해시 계산은 잠금 밖에서
        self.assertEqual(len(held_while_hashing), self.N)
        self.assertGreaterEqual(self.lock.acquired - before, self.N // 5 + 1)  # 묶음마다 잡았다 놓는다

    def test_one_query_per_batch_not_per_row(self):
        self.ch.sweep()
        seen = []
        self.conn.set_trace_callback(seen.append)
        r = self.ch.verify()
        self.conn.set_trace_callback(None)
        self.assertTrue(r["ok"])
        per_row = [s for s in seen if "WHERE id=?" in s or "WHERE id=" in s and "chain" not in s]
        self.assertEqual(per_row, [])                                       # 행마다 따로 묻는 조회가 없다
        joins = [s for s in seen if "LEFT JOIN alerts" in s and "LEFT JOIN audit_log" in s]
        self.assertEqual(len(joins), self.N // 5 + 2)                       # 묶음 5개(23건) + 끝 확인 1번

    def test_rows_added_during_verify_are_not_reported(self):
        def add():
            for i in range(7):
                self.alert(self.now + i, f"new{i}")
                self.audit(self.now + i, f"newa{i}")
            self.ch.sweep()
        self.between_batches(3, add)
        r = self.ch.verify()
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["checked"], self.N + 14)
        self.assertEqual(self.engine.alerts, [])

    def test_unchained_rows_added_during_verify_are_ignored(self):
        self.between_batches(2, lambda: [self.alert(self.now + 1, "아직 사슬에 없음") for _ in range(3)])
        r = self.ch.verify()
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["checked"], self.N)

    def test_prune_during_verify_is_not_tampering(self):
        def prune():
            self.now += 10
            self.alert(self.now, "최근")
            self.ch.sweep()
            self.assertGreater(self.ch.prune(self.now), 0)                  # 읽던 자리보다 뒤까지 지워진다
        self.between_batches(2, prune)
        r = self.ch.verify()
        self.assertTrue(r["ok"], r)
        self.assertEqual(self.engine.alerts, [])

    def test_retention_purge_during_verify_is_not_tampering(self):
        old = self.now - 89.9 * 86400                                        # 검사 시작 때는 보관 기간 안
        self.alert(old, "곧 지워질 경보")
        self.ch.sweep()

        def purge():
            self.now += 86400                                                # 검사 도중 보관 기간이 지나 정리됨
            self.conn.execute("DELETE FROM alerts WHERE title='곧 지워질 경보'")
        self.between_batches(2, purge)
        r = self.ch.verify()
        self.assertTrue(r["ok"], r)

    def test_real_deletion_during_verify_is_still_caught(self):
        self.between_batches(2, lambda: self.conn.execute("DELETE FROM alerts WHERE id=10"))
        r = self.ch.verify()
        self.assertFalse(r["ok"])
        self.assertIn("경보 #10 가 지워짐", " ".join(p["problem"] for p in r["problems"]))

    def test_anchor_and_problem_cap(self):
        h = self.ch.head()
        self.assertTrue(self.ch.verify(h["seq"], h["digest"])["ok"])
        self.assertFalse(self.ch.verify(h["seq"], "0" * 64)["ok"])
        self.assertFalse(self.ch.verify(h["seq"] + 99, h["digest"])["ok"])
        for i in range(60):
            self.audit(self.now + i, f"b{i}")
        self.ch.sweep()
        self.conn.execute("UPDATE audit_log SET action='위조'")
        r = self.ch.verify()
        self.assertEqual(len(r["problems"]), 50)                             # 50건에서 멈춘다

    def test_missing_audit_table(self):
        conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.addCleanup(conn.close)
        conn.execute("CREATE TABLE alerts(id INTEGER PRIMARY KEY, ts REAL, rule_id TEXT, title TEXT, severity INTEGER, "
                     "category TEXT, mitre TEXT, src_ip TEXT, user TEXT, host TEXT, source TEXT)")
        conn.execute("INSERT INTO alerts(ts,rule_id,title) VALUES(1.0,'r','t')")
        ch = integrity.IntegrityChain({}, conn, threading.RLock(), None, clock=lambda: 100.0)
        r = ch.verify()
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["checked"], 1)


# ====================================================================== 10·11번: 정리 작업 등록, 미끼 자동 대응
class FakeNotifier:
    active, dashboard_url = True, "https://soc.example"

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


class CanaryBase(unittest.TestCase):
    MODE = "manual"
    AGENT_ISOLATE = True
    CANARY = {}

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
        self.responder.isolate_agent = self.registry.isolate            # run.py 와 같은 연결
        self.enroll(socket.gethostname(), self.AGENT_ISOLATE)
        self.mon = canary.CanaryMonitor(self.cfg, self.storage.db, self.storage.lock, None, hider=lambda p: None,
                                        on_trigger=canary.make_trigger(self.cfg, self.notifier, self.registry,
                                                                       self.responder))
        self.mon.deploy()

    def enroll(self, hostname, isolate=True):
        a = self.registry.enroll(self.registry.create_enroll_token()["token"], hostname)
        self.registry.touch(a["agent_id"], info={"response": {"isolate": isolate, "kill": False}})
        self.aid = a["agent_id"]
        return a["agent_id"]

    def trip(self):
        p = os.path.join(self.share, sorted(canary.DEFAULT_FILES)[0])
        with open(p, "ab") as f:
            f.write(b"ENCRYPTED")
        return self.mon.check()

    def commands(self):
        return [(c["type"], c["agent_id"], c["status"]) for c in self.registry.list_commands()]


class TestCanaryManual(CanaryBase):
    def test_never_auto_isolates_creates_pending_approval(self):
        self.assertEqual(len(self.trip()), 1)
        self.assertEqual(self.commands(), [])                               # manual: 사람 승인 없이는 격리하지 않는다
        pend = self.storage.list_pending()
        self.assertEqual([p["ip"] for p in pend], [ISOLATE_PREFIX + self.aid])
        self.assertIn("랜섬웨어", pend[0]["reason"])
        self.assertEqual(len(self.notifier.pending), 1)                     # 승인 요청 알림
        sent = self.notifier.wait()
        self.assertEqual(len(sent), 1)                                      # 긴급 알림
        self.assertIn("긴급", sent[0][0])
        self.assertIn("승인 대기", sent[0][1])
        self.assertEqual(sent[0][2], 4)
        self.assertNotIn("귀사", sent[0][1])
        # 담당자가 기존 승인 경로로 승인하면 그때 서명된 격리 명령이 나간다
        ok, msg = self.responder.approve(pend[0]["id"], "admin")
        self.assertTrue(ok, msg)
        self.assertEqual(self.commands(), [("isolate_host", self.aid, "pending")])
        self.assertEqual(self.storage.get_pending(pend[0]["id"])["status"], "approved")
        self.assertEqual(self.storage.active_blocks(), [])                  # IP 차단으로 처리되지 않는다
        self.assertFalse(self.responder.approve(pend[0]["id"], "admin")[0])  # 두 번 승인 안 됨

    def test_reject_sends_nothing(self):
        self.trip()
        pid = self.storage.list_pending()[0]["id"]
        self.assertTrue(self.responder.reject(pid, "admin")[0])
        self.assertEqual(self.commands(), [])

    def test_duplicate_trip_does_not_stack_requests(self):
        self.trip()
        kind, _ = self.responder.request_isolation(self.aid, "h", "again")
        self.assertEqual(kind, "duplicate")
        self.assertEqual(len(self.storage.list_pending()), 1)

    def test_approve_fails_cleanly_when_agent_gone(self):
        self.trip()
        self.registry.delete_agent(self.aid)
        pid = self.storage.list_pending()[0]["id"]
        ok, msg = self.responder.approve(pid, "admin")
        self.assertFalse(ok)
        self.assertEqual(self.storage.get_pending(pid)["status"], "failed")


class TestCanaryApproval(CanaryBase):
    MODE = "approval"

    def test_pending_not_isolated(self):
        self.trip()
        self.assertEqual(self.commands(), [])
        self.assertEqual(len(self.storage.list_pending()), 1)


class TestCanaryAuto(CanaryBase):
    MODE = "auto"
    CANARY = {"isolate_minutes": 90}

    def test_auto_mode_isolates_through_signed_command(self):
        # 미끼는 관제 서버 자신의 폴더를 본다. 관제 서버 자신은 auto 여도 바로 격리하지 않고 승인 대기로 올린다
        # (2차 점검 수정). 다른 서버의 auto 격리는 아래에서 request_isolation 으로 확인한다.
        self.trip()
        self.assertEqual(self.commands(), [])
        pend = self.storage.list_pending()
        self.assertEqual([(p["ip"], p["minutes"]) for p in pend], [(ISOLATE_PREFIX + self.aid, 90)])
        self.assertIn("관제 서버 자신", self.notifier.wait()[0][1])
        other = self.enroll("other-file-server")
        kind, _ = self.responder.request_isolation(other, "other-file-server", "랜섬웨어 미끼 파일 변조", None, 4, 90)
        self.assertEqual(kind, "isolated")
        cmds = self.registry.list_commands()
        self.assertEqual([(c["type"], c["agent_id"], c["minutes"]) for c in cmds], [("isolate_host", other, 90)])

    def test_learning_period_holds_auto(self):
        self.responder.hold_auto = lambda: True
        self.trip()
        self.assertEqual(self.commands(), [])
        self.assertEqual(len(self.storage.list_pending()), 1)


class TestCanaryOff(CanaryBase):
    MODE = "off"

    def test_off_only_notifies(self):
        self.trip()
        self.assertEqual(self.commands(), [])
        self.assertEqual(self.storage.list_pending(), [])
        self.assertEqual(len(self.notifier.wait()), 1)

    def test_approve_refused_when_off(self):
        pid = self.storage.add_pending(ISOLATE_PREFIX + self.aid, "r", None, 4)
        self.assertFalse(self.responder.approve(pid, "admin")[0])
        self.assertEqual(self.commands(), [])


class TestCanaryAgentWithoutIsolation(CanaryBase):
    MODE = "auto"
    AGENT_ISOLATE = False

    def test_agent_isolation_disabled(self):
        self.trip()
        self.assertEqual(self.commands(), [])
        self.assertEqual(self.storage.list_pending(), [])
        self.assertIn("격리 기능이 꺼져", self.notifier.wait()[0][1])


class TestCanaryIsolateDisabledByConfig(CanaryBase):
    MODE = "auto"
    CANARY = {"isolate": False}

    def test_config_off(self):
        self.trip()
        self.assertEqual(self.commands(), [])
        self.assertEqual(len(self.notifier.wait()), 1)


class TestCanaryNoAgent(unittest.TestCase):
    def test_no_agent_for_host_and_no_modules(self):
        n = FakeNotifier()
        from sels.models import Alert
        a = Alert(rule_id="canary.ransomware", title="랜섬웨어 의심: 미끼 파일 변조", severity=4, category="impact",
                  mitre="T1486", src_ip=None, user=None, host="no-such-host", source="canary", description="d")
        db = sqlite3.connect(":memory:", check_same_thread=False)
        self.addCleanup(db.close)
        reg = AgentRegistry(db, threading.RLock(), None, {})
        self.assertIsNone(reg.find_by_hostname("no-such-host"))
        self.assertIsNone(reg.find_by_hostname(""))
        canary.make_trigger({}, n, reg, None)(a)
        canary.make_trigger({}, n, None, None)(a)
        canary.make_trigger({}, None, None, None)(a)                        # 알림·에이전트가 없어도 오류 없음
        self.assertEqual(len(n.wait(2)), 2)

    def test_hostname_match_ignores_case_and_domain(self):
        db = sqlite3.connect(":memory:", check_same_thread=False)
        self.addCleanup(db.close)
        reg = AgentRegistry(db, threading.RLock(), None, {})
        a = reg.enroll(reg.create_enroll_token()["token"], "FileSrv.corp.example")
        self.assertEqual(reg.find_by_hostname("filesrv")["id"], a["agent_id"])
        self.assertEqual(reg.find_by_hostname("FILESRV.other")["id"], a["agent_id"])
        self.assertIsNone(reg.find_by_hostname("filesrv2"))
        reg.set_disabled(a["agent_id"], True)
        self.assertIsNone(reg.find_by_hostname("filesrv"))


class TestRunWiring(unittest.TestCase):
    """run.build() 가 실제로 연결하는지 (스레드는 시작하지 않는다)."""

    def test_build_wires_purge_canary_and_isolation(self):
        import yaml

        import run
        tmp = tempfile.mkdtemp()
        cfg = yaml.safe_load(open(os.path.join(ROOT, "config.example.yaml"), encoding="utf-8"))
        cfg["server"]["password"] = "Init-Pass-1234!"
        cfg["database"] = os.path.join(tmp, "t.db")
        cfg["llm"]["enabled"] = False
        cfg["sources"] = []
        self.assertFalse(cfg["canary"]["enabled"])       # 사용자 폴더에 파일을 만드는 기능이라 예시 설정은 꺼 둔다
        cfg["canary"]["enabled"] = True
        cfg["canary"]["dirs"] = [os.path.join(tmp, "none")]
        _, ctx = run.build(cfg, start_threads=False)
        reg, engine, resp = ctx["extras"]["agents"], ctx["engine"], ctx["responder"]
        self.assertIsNotNone(ctx["extras"]["canary"].on_trigger)
        self.assertEqual(resp.isolate_agent, reg.isolate)
        # 정리 작업에 에이전트 정리가 들어 있다: 끝난 옛 명령이 실제로 지워진다
        old = time.time() - 400 * 86400
        reg.db.execute("INSERT INTO agent_commands(agent_id,type,payload,created,expires,status,updated) "
                       "VALUES('ag-1','block_ip','{}',?,?,'done',?)", (old, old + 60, old))
        reg.db.commit()
        for hook in engine.purge_hooks:
            hook()
        self.assertEqual(reg.db.execute("SELECT COUNT(*) FROM agent_commands").fetchone()[0], 0)
        self.assertIn("ipv6_block_64", cfg["ips"])                           # 예제 설정에 새 옵션이 적혀 있다
        self.assertTrue(resp.ipv6_block_64)


if __name__ == "__main__":
    unittest.main()
