"""원격 에이전트 서버 API + 에이전트 단위 테스트.  python -m unittest tests/test_agent.py"""
import gzip
import importlib.util
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import uuid
from unittest import mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from sels.agent_api import AgentRegistry, install_responder_hook, make_admin_router, make_router  # noqa: E402
from sels.responder import Responder  # noqa: E402

_spec = importlib.util.spec_from_file_location("sels_agent", os.path.join(ROOT, "agent", "sels_agent.py"))
ag = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ag)

WEB = '203.0.113.10 - - [02/Dec/2026:10:00:00 +0900] "GET /index.php?id=1 HTTP/1.1" 200 123 "-" "curl/8"'
AUTH = "Dec  2 10:00:00 evilname sshd[123]: Failed password for root from 203.0.113.5 port 22 ssh2"
FW = "Dec  2 10:00:00 gw kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.7 DST=10.0.0.1 PROTO=TCP DPT=22"
SURI = json.dumps({"event_type": "alert", "src_ip": "198.51.100.9", "host": "fake",
                   "alert": {"signature": "ET SCAN", "severity": 2}})
WINREC = {"Channel": "Security", "Id": 4625, "RecordId": 10, "Host": "SPOOFED", "Provider": "x",
          "Data": {"IpAddress": "203.0.113.77", "TargetUserName": "admin"}, "Msg": "logon failed"}


class FakeEngine:
    def __init__(self):
        self.events = []

    def ingest(self, parser, line, host=None):
        ev = parser(line, host)
        if ev is not None:
            self.ingest_event(ev)

    def ingest_event(self, ev):
        self.events.append(ev)


class FakeStorage:
    def __init__(self):
        self.blocked = set()

    def is_blocked(self, ip):
        return ip in self.blocked

    def add_block(self, ip, *a):
        self.blocked.add(ip)

    def deactivate_block(self, ip, r):
        self.blocked.discard(ip)


class Base(unittest.TestCase):
    CFG = {"agents": {"max_batch_events": 50, "max_line_bytes": 2000, "rate_limit_requests_per_min": 1000},
           "ips": {"mode": "manual", "backend": "dryrun", "whitelist": ["10.0.0.0/8"]}}

    def setUp(self):
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.lock = threading.RLock()
        self.engine = FakeEngine()
        self.responder = Responder(self.CFG, FakeStorage())
        self.reg = AgentRegistry(self.conn, self.lock, cfg=self.CFG)
        app = FastAPI()
        app.include_router(make_router(self.reg, self.engine, self.responder, self.CFG))
        self.client = TestClient(app)

    def enroll(self, hostname="web01"):
        tok = self.reg.create_enroll_token(3600)["token"]
        r = self.client.post("/api/agent/enroll", json={"enroll_token": tok, "hostname": hostname, "os": "Linux"})
        self.assertEqual(r.status_code, 200, r.text)
        d = r.json()
        return d["agent_id"], d["secret"]

    def call(self, method, path, body=b"", aid=None, secret=None, ts=None, nonce=None, gz=False, sig=None):
        ts = int(time.time()) if ts is None else ts
        nonce = nonce or uuid.uuid4().hex
        h = {"X-Agent-Id": aid, "X-Timestamp": str(ts), "X-Nonce": nonce,
             "X-Signature": sig or ag.sign_request(secret, method, path, ts, nonce, body),
             "Content-Type": "application/json"}
        if gz:
            h["Content-Encoding"] = "gzip"
        return self.client.request(method, path, content=body if method != "GET" else None, headers=h)

    def ingest(self, aid, secret, events, gz=True):
        raw = json.dumps({"events": events}).encode()
        body = gzip.compress(raw) if gz else raw
        return self.call("POST", "/api/agent/ingest", body, aid, secret, gz=gz)


class TestEnroll(Base):
    def test_single_use(self):
        tok = self.reg.create_enroll_token(3600)["token"]
        r1 = self.client.post("/api/agent/enroll", json={"enroll_token": tok, "hostname": "db 01!"})
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.json()["hostname"], "db_01_")
        r2 = self.client.post("/api/agent/enroll", json={"enroll_token": tok, "hostname": "x"})
        self.assertEqual(r2.status_code, 401)
        self.assertEqual(len(self.reg.list_agents()), 1)
        self.assertNotIn("secret", self.reg.list_agents()[0])
        self.assertEqual(self.reg.list_enroll_tokens()[0]["state"], "used")

    def test_expired_and_revoked(self):
        t = self.reg.create_enroll_token(3600)
        self.conn.execute("UPDATE agent_enroll_tokens SET expires=? WHERE id=?", (time.time() - 1, t["id"]))
        self.assertEqual(self.client.post("/api/agent/enroll", json={"enroll_token": t["token"]}).status_code, 401)
        t2 = self.reg.create_enroll_token(3600)
        self.assertTrue(self.reg.revoke_enroll_token(t2["id"]))
        self.assertEqual(self.client.post("/api/agent/enroll", json={"enroll_token": t2["token"]}).status_code, 401)
        self.assertEqual(self.client.post("/api/agent/enroll", json={"enroll_token": "nope"}).status_code, 401)

    def test_token_stored_hashed(self):
        t = self.reg.create_enroll_token(3600)
        rows = self.conn.execute("SELECT token_hash FROM agent_enroll_tokens").fetchall()
        self.assertNotIn(t["token"], [r[0] for r in rows])

    def test_bruteforce_lock(self):
        for _ in range(10):
            self.client.post("/api/agent/enroll", json={"enroll_token": "bad"})
        self.assertEqual(self.client.post("/api/agent/enroll", json={"enroll_token": "bad"}).status_code, 429)


class TestSignature(Base):
    def setUp(self):
        super().setUp()
        self.aid, self.secret = self.enroll()
        self.hb = json.dumps({"version": "1.0.0", "uptime": 5, "hostname": "evil"}).encode()

    def test_good(self):
        r = self.call("POST", "/api/agent/heartbeat", self.hb, self.aid, self.secret)
        self.assertEqual(r.status_code, 200, r.text)
        a = self.reg.list_agents()[0]
        self.assertEqual(a["version"], "1.0.0")
        self.assertEqual(a["hostname"], "web01")  # 보고된 hostname 으로 바뀌지 않는다
        self.assertTrue(a["online"])

    def test_bad_signature(self):
        r = self.call("POST", "/api/agent/heartbeat", self.hb, self.aid, "wrong-secret")
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "bad_signature")
        # 본문 변조
        ts, nonce = int(time.time()), uuid.uuid4().hex
        sig = ag.sign_request(self.secret, "POST", "/api/agent/heartbeat", ts, nonce, self.hb)
        r = self.call("POST", "/api/agent/heartbeat", self.hb + b" ", self.aid, ts=ts, nonce=nonce, sig=sig)
        self.assertEqual(r.json()["error"], "bad_signature")

    def test_old_timestamp(self):
        r = self.call("POST", "/api/agent/heartbeat", self.hb, self.aid, self.secret, ts=int(time.time()) - 1000)
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "bad_timestamp")
        self.assertIn("server_time", r.json())

    def test_replay(self):
        nonce, ts = uuid.uuid4().hex, int(time.time())
        r1 = self.call("POST", "/api/agent/heartbeat", self.hb, self.aid, self.secret, ts=ts, nonce=nonce)
        r2 = self.call("POST", "/api/agent/heartbeat", self.hb, self.aid, self.secret, ts=ts, nonce=nonce)
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r2.status_code, 401)
        self.assertEqual(r2.json()["error"], "replay")

    def test_unknown_and_disabled(self):
        r = self.call("POST", "/api/agent/heartbeat", self.hb, "ag-0000000000000000", self.secret)
        self.assertEqual(r.status_code, 401)
        self.reg.set_disabled(self.aid, True)
        r = self.call("POST", "/api/agent/heartbeat", self.hb, self.aid, self.secret)
        self.assertEqual(r.status_code, 403)
        self.reg.delete_agent(self.aid)
        r = self.call("POST", "/api/agent/heartbeat", self.hb, self.aid, self.secret)
        self.assertEqual(r.status_code, 401)

    def test_missing_headers(self):
        self.assertEqual(self.client.post("/api/agent/heartbeat", content=self.hb).status_code, 401)

    def test_rate_limit(self):
        cfg = {"agents": {"rate_limit_requests_per_min": 3}}
        app = FastAPI()
        app.include_router(make_router(self.reg, self.engine, self.responder, cfg))
        self.client = TestClient(app)
        codes = [self.call("POST", "/api/agent/heartbeat", self.hb, self.aid, self.secret).status_code
                 for _ in range(5)]
        self.assertEqual(codes, [200, 200, 200, 429, 429])


class TestIngest(Base):
    def setUp(self):
        super().setUp()
        self.aid, self.secret = self.enroll("web01")

    def test_all_kinds_gzip(self):
        events = [{"kind": "web", "line": WEB, "host": "spoof"}, {"kind": "auth", "line": AUTH},
                  {"kind": "firewall", "line": FW}, {"kind": "suricata", "line": SURI},
                  {"kind": "winevent", "record": WINREC, "host": "SPOOFED"}]
        r = self.ingest(self.aid, self.secret, events)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["accepted"], 5)
        evs = self.engine.events
        self.assertEqual([e.source for e in evs], ["web", "auth", "firewall", "suricata", "winevent"])
        self.assertTrue(all(e.host == "web01" for e in evs))  # 등록된 이름만 사용
        self.assertTrue(all(e.fields["agent_id"] == self.aid for e in evs))
        self.assertEqual(evs[0].fields["reported_host"], "spoof")
        self.assertEqual(evs[1].src_ip, "203.0.113.5")
        self.assertEqual(evs[4].src_ip, "203.0.113.77")
        self.assertEqual(evs[4].fields["reported_host"], "SPOOFED")

    def test_plain_json_and_auto(self):
        r = self.ingest(self.aid, self.secret, [{"kind": "auto", "line": FW}], gz=False)
        self.assertEqual(r.json()["accepted"], 1)
        self.assertEqual(self.engine.events[0].source, "firewall")

    def test_rejects(self):
        events = [{"kind": "bogus", "line": "x"}, {"kind": "auth", "line": "A" * 3000},
                  {"kind": "winevent", "record": "notdict"}, "str", {"kind": "auth", "line": 5},
                  {"kind": "winevent", "record": {"Id": "abc"}}, {"kind": "auth", "line": AUTH}]
        r = self.ingest(self.aid, self.secret, events)
        self.assertEqual(r.status_code, 200)
        self.assertEqual((r.json()["accepted"], r.json()["rejected"]), (1, 6))

    def test_batch_limit(self):
        r = self.ingest(self.aid, self.secret, [{"kind": "auth", "line": AUTH}] * 51)
        self.assertEqual(r.status_code, 413)
        self.assertEqual(self.engine.events, [])

    def test_bad_gzip_and_json(self):
        r = self.call("POST", "/api/agent/ingest", b"\x1f\x8bgarbage", self.aid, self.secret, gz=True)
        self.assertEqual(r.status_code, 400)
        r = self.call("POST", "/api/agent/ingest", b'{"events": 1}', self.aid, self.secret)
        self.assertEqual(r.status_code, 400)

    def test_gzip_bomb(self):
        cfg = {"agents": {"max_decompressed_bytes": 1000}}
        app = FastAPI()
        app.include_router(make_router(self.reg, self.engine, self.responder, cfg))
        self.client = TestClient(app)
        body = gzip.compress(json.dumps({"events": [], "pad": "x" * 100000}).encode())
        r = self.call("POST", "/api/agent/ingest", body, self.aid, self.secret, gz=True)
        self.assertEqual(r.status_code, 413)

    def test_body_too_large(self):
        cfg = {"agents": {"max_body_bytes": 100}}
        app = FastAPI()
        app.include_router(make_router(self.reg, self.engine, self.responder, cfg))
        self.client = TestClient(app)
        r = self.call("POST", "/api/agent/ingest", b"x" * 500, self.aid, self.secret)
        self.assertEqual(r.status_code, 413)

    def test_event_rate_limit(self):
        cfg = {"agents": {"rate_limit_events_per_min": 3}}
        app = FastAPI()
        app.include_router(make_router(self.reg, self.engine, self.responder, cfg))
        self.client = TestClient(app)
        self.assertEqual(self.ingest(self.aid, self.secret, [{"kind": "auth", "line": AUTH}] * 3).status_code, 200)
        self.assertEqual(self.ingest(self.aid, self.secret, [{"kind": "auth", "line": AUTH}]).status_code, 429)

    def test_signed_with_agent_path_prefix(self):
        # 리버스 프록시가 /soc 접두사를 붙여도 논리 경로(/api/agent/...)로 서명 검증
        from sels.agent_api import _logical_path
        self.assertEqual(_logical_path("/soc/api/agent/ingest"), "/api/agent/ingest")


class TestCommands(Base):
    def setUp(self):
        super().setUp()
        self.aid, self.secret = self.enroll("web01")

    def test_validation(self):
        for typ, ip in (("block_ip", "not-an-ip"), ("block_ip", "10.1.2.3"), ("block_ip", "127.0.0.1"),
                        ("block_ip", "169.254.1.1"), ("block_ip", "224.0.0.1"), ("block_ip", "1.2.3.0/24"),
                        ("run_shell", "1.2.3.4"), ("exec", "1.2.3.4")):
            with self.assertRaises(ValueError, msg=(typ, ip)):
                self.reg.queue_command(self.aid, typ, {"ip": ip})
        with self.assertRaises(ValueError):
            self.reg.queue_command("ag-ffffffffffffffff", "block_ip", {"ip": "1.2.3.4"})
        self.reg.set_disabled(self.aid, True)
        with self.assertRaises(ValueError):
            self.reg.queue_command(self.aid, "block_ip", {"ip": "1.2.3.4"})

    def test_roundtrip_and_agent_verify(self):
        q = self.reg.queue_command(self.aid, "block_ip", {"ip": "203.0.113.9", "minutes": 30, "reason": "테스트"})
        r = self.call("GET", "/api/agent/commands", b"", self.aid, self.secret)
        self.assertEqual(r.status_code, 200, r.text)
        items = r.json()["commands"]
        self.assertEqual(len(items), 1)
        item = items[0]
        now = time.time()
        ok, why, cmd = ag.verify_command(self.secret, item, self.aid, now, {})
        self.assertTrue(ok, why)
        self.assertEqual((cmd["id"], cmd["ip"], cmd["minutes"]), (q["id"], "203.0.113.9", 30))
        # 변조/다른 키/다른 에이전트/만료/재전송
        bad = json.loads(json.dumps(item))
        bad["cmd"]["ip"] = "8.8.8.8"
        self.assertFalse(ag.verify_command(self.secret, bad, self.aid, now, {})[0])
        self.assertFalse(ag.verify_command("other", item, self.aid, now, {})[0])
        self.assertFalse(ag.verify_command(self.secret, {"cmd": item["cmd"]}, self.aid, now, {})[0])
        self.assertFalse(ag.verify_command(self.secret, item, "ag-1111111111111111", now, {})[0])
        self.assertFalse(ag.verify_command(self.secret, item, self.aid, now + 7200, {})[0])
        self.assertFalse(ag.verify_command(self.secret, item, self.aid, now, {str(cmd["id"]): 0})[0])
        # 결과 보고
        body = json.dumps({"ok": True, "message": "dryrun"}).encode()
        r = self.call("POST", "/api/agent/commands/%d/result" % cmd["id"], body, self.aid, self.secret)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.reg.list_commands()[0]["status"], "done")
        # 다른 에이전트는 남의 명령 결과를 보고할 수 없다
        aid2, sec2 = self.enroll("web02")
        q2 = self.reg.queue_command(self.aid, "unblock_ip", {"ip": "203.0.113.9"})
        r = self.call("POST", "/api/agent/commands/%d/result" % q2["id"], body, aid2, sec2)
        self.assertEqual(r.status_code, 404)

    def test_expired_not_delivered(self):
        self.reg.queue_command(self.aid, "block_ip", {"ip": "203.0.113.9"}, ttl=-1)
        r = self.call("GET", "/api/agent/commands", b"", self.aid, self.secret)
        self.assertEqual(r.json()["commands"], [])
        self.assertEqual(self.reg.list_commands()[0]["status"], "expired")

    def test_remote_block_all_enabled(self):
        aid2, _ = self.enroll("web02")
        aid3, _ = self.enroll("web03")
        self.reg.set_disabled(aid3, True)
        res = self.reg.remote_block("198.51.100.20", "SSH 무차별 대입", 60)
        self.assertEqual(res["queued"], 2)
        self.assertEqual(sorted(res["agents"]), ["web01", "web02"])
        res = self.reg.remote_block("10.9.9.9", "whitelisted")  # 화이트리스트 -> 모두 거부
        self.assertEqual(res["queued"], 0)
        self.assertEqual(len(res["errors"]), 2)

    def test_responder_hook(self):
        install_responder_hook(self.responder, self.reg)
        ok, msg = self.responder.block("198.51.100.30", "test", minutes=10)
        self.assertTrue(ok)
        self.assertIn("에이전트 1대", msg)
        ok, msg = self.responder.unblock("198.51.100.30")
        types = [c["type"] for c in self.reg.list_commands()]
        self.assertEqual(sorted(types), ["block_ip", "unblock_ip"])
        # 화이트리스트 IP 는 로컬도 원격도 차단하지 않는다
        ok, msg = self.responder.block("10.0.0.5", "test")
        self.assertFalse(ok)
        self.assertEqual(len(self.reg.list_commands()), 2)

    def test_admin_router_requires_deps(self):
        with self.assertRaises(ValueError):
            make_admin_router(self.reg)
        from fastapi import Depends, HTTPException, Request

        def need(request: Request):
            if request.headers.get("x-admin") != "1":
                raise HTTPException(401)
        app = FastAPI()
        app.include_router(make_admin_router(self.reg, [Depends(need)], [Depends(need)]))
        c = TestClient(app)
        self.assertEqual(c.get("/api/agents").status_code, 401)
        self.assertEqual(c.get("/api/agents", headers={"x-admin": "1"}).json()[0]["hostname"], "web01")
        r = c.post("/api/agents/tokens", json={"ttl_hours": 1}, headers={"x-admin": "1"})
        self.assertTrue(r.json()["token"].startswith("lse_"))
        r = c.post("/api/agents/%s/commands" % self.aid, json={"type": "block_ip", "ip": "10.0.0.1"},
                   headers={"x-admin": "1"})
        self.assertEqual(r.status_code, 400)
        r = c.post("/api/agents/remote-block", json={"ip": "198.51.100.1"}, headers={"x-admin": "1"})
        self.assertEqual(r.json()["queued"], 1)


class TestAgentSide(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_spool_order_and_bound(self):
        d = os.path.join(self.tmp, "spool")
        for i in range(5):
            ag.spool_write(d, ("batch%d" % i).encode() * 10, 10 ** 6)
        self.assertEqual([ag.spool_read(p) for p in ag.spool_files(d)],
                         [("batch%d" % i).encode() * 10 for i in range(5)])
        # 용량 제한: 오래된 것부터 삭제
        ag.spool_write(d, b"x" * 300, 400)
        files = ag.spool_files(d)
        self.assertLessEqual(ag.spool_size(d), 400)
        self.assertEqual(ag.spool_read(files[-1]), b"x" * 300)
        names = [os.path.basename(p) for p in files]
        self.assertEqual(names, sorted(names))

    def test_flush_spool_in_order(self):
        cfg = {"server_url": "https://127.0.0.1:1", "state_dir": self.tmp, "agent_id": "ag-0", "secret": "s"}
        a = ag.Agent(cfg, os.path.join(self.tmp, "agent.json"))
        for i in range(3):
            ag.spool_write(a.spool_dir, b"b%d" % i, 10 ** 6)
        sent = []
        results = iter(["ok", "ok", "retry"])
        a.send_body = lambda body: (sent.append(body), next(results))[1]
        self.assertFalse(a.flush_spool())
        self.assertEqual(sent, [b"b0", b"b1", b"b2"])
        self.assertEqual([ag.spool_read(p) for p in ag.spool_files(a.spool_dir)], [b"b2"])
        # 스풀이 남아 있으면 새 배치도 순서를 지키기 위해 스풀 뒤에 붙는다
        a.send_body = lambda body: "retry"
        a.deliver(b"new")
        self.assertEqual([ag.spool_read(p) for p in ag.spool_files(a.spool_dir)], [b"b2", b"new"])

    def test_validate_ip(self):
        prot = ag.parse_networks(["10.0.0.0/8", "garbage"])
        self.assertEqual(ag.validate_target_ip("203.0.113.5", prot), "203.0.113.5")
        self.assertEqual(ag.validate_target_ip("::ffff:203.0.113.5", prot), "203.0.113.5")
        self.assertEqual(ag.validate_target_ip("2001:db8::1", prot), "2001:db8::1")
        for bad in ("127.0.0.1", "::1", "0.0.0.0", "169.254.3.3", "fe80::1", "224.0.0.5", "ff02::1",
                    "10.2.3.4", "1.2.3.0/24", "1.2.3.4; rm -rf /", "", None, 5, "::ffff:127.0.0.1"):
            with self.assertRaises((ValueError, TypeError), msg=bad):
                ag.validate_target_ip(bad, prot)

    def test_build_argv(self):
        self.assertEqual(ag.build_argv("windows", "1.2.3.4", True),
                         [["netsh", "advfirewall", "firewall", "add", "rule", "name=SelS_Block_1.2.3.4",
                           "dir=in", "action=block", "remoteip=1.2.3.4", "enable=yes"]])
        self.assertEqual(ag.build_argv("windows", "1.2.3.4", False)[0][-1], "name=SelS_Block_1.2.3.4")
        # iptables 는 잠금 대기(-w)가 붙고, nft 테이블은 서버와 겹치지 않게 sels_agent 를 쓴다
        self.assertEqual(ag.build_argv("iptables", "2001:db8::1", True)[0][:6],
                         ["ip6tables", "-w", "-I", "INPUT", "-s", "2001:db8::1"])
        self.assertEqual(ag.build_argv("iptables", "1.2.3.4", False)[0][:3], ["iptables", "-w", "-D"])
        self.assertEqual(ag.build_argv("nft", "1.2.3.4", True)[0],
                         ["nft", "add", "element", "inet", "sels_agent", "block4", "{", "1.2.3.4", "}"])
        self.assertEqual(ag.build_argv("nft", "2001:db8::1", False)[0][1:7],
                         ["delete", "element", "inet", "sels_agent", "block6", "{"])
        self.assertEqual(ag.build_argv("dryrun", "1.2.3.4", True), [])
        with self.assertRaises(ValueError):
            ag.build_argv("iptables", "1.2.3.4 -j ACCEPT", True)

    def test_firewall_apply_no_shell(self):
        calls = []

        def fake_run(argv, **kw):
            calls.append((argv, kw))
            return mock.Mock(returncode=1 if "-C" in argv else 0, stdout=b"", stderr=b"")
        with mock.patch.object(ag.subprocess, "run", side_effect=fake_run):
            ok, _ = ag.Firewall("iptables").apply("1.2.3.4", True)
            self.assertTrue(ok)
            ok, _ = ag.Firewall("windows").apply("1.2.3.4", False)
            self.assertTrue(ok)
            fw = ag.Firewall("nft")
            ok, _ = fw.apply("1.2.3.4", True)
            self.assertTrue(ok)
        self.assertTrue(all(isinstance(a, list) and kw.get("shell") is False for a, kw in calls))
        self.assertEqual(calls[0][0][1:3], ["-w", "-C"])
        self.assertEqual(calls[1][0][1:3], ["-w", "-I"])
        self.assertEqual(next(c[0][0] for c in calls if c[0][0] not in ("iptables", "ip6tables")), "netsh")
        self.assertIn(["nft", "add", "element", "inet", "sels_agent", "block4", "{", "1.2.3.4", "}"],
                      [c[0] for c in calls])
        self.assertTrue(any(c[0][:3] == ["nft", "add", "rule"] for c in calls))
        with mock.patch.object(ag.subprocess, "run") as m:
            ok, msg = ag.Firewall("dryrun").apply("1.2.3.4", True)
            self.assertTrue(ok)
            m.assert_not_called()

    def test_execute_command(self):
        cfg = {"server_url": "https://127.0.0.1:1", "state_dir": self.tmp, "agent_id": "ag-0", "secret": "s",
               "ips": {"enabled": True, "backend": "dryrun", "whitelist": ["192.168.0.0/16"]}}
        a = ag.Agent(cfg, os.path.join(self.tmp, "agent.json"))
        ok, _ = a.execute_command({"type": "block_ip", "ip": "203.0.113.4", "minutes": 1})
        self.assertTrue(ok)
        self.assertIn("203.0.113.4", a.state.get("blocks"))
        self.assertFalse(a.execute_command({"type": "block_ip", "ip": "192.168.1.1", "minutes": 1})[0])
        self.assertFalse(a.execute_command({"type": "block_ip", "ip": "127.0.0.1", "minutes": 1})[0])
        ok, _ = a.execute_command({"type": "unblock_ip", "ip": "203.0.113.4"})
        self.assertTrue(ok)
        self.assertEqual(a.state.get("blocks"), {})
        a.ips_enabled = False
        self.assertFalse(a.execute_command({"type": "block_ip", "ip": "203.0.113.4"})[0])
        if os.name != "nt":
            self.assertEqual(os.stat(a.state.path).st_mode & 0o777, 0o600)

    def test_poll_commands_end_to_end(self):
        """서버 큐 -> 에이전트 검증/실행 -> 결과 보고 (네트워크는 TestClient 로 대체)."""
        base = Base("setUp")
        base.setUp()
        aid, secret = base.enroll("web09")
        cfg = {"server_url": "https://127.0.0.1:1", "state_dir": self.tmp,
               "ips": {"enabled": True, "backend": "dryrun"}}
        a = ag.Agent(cfg, os.path.join(self.tmp, "agent.json"))
        a.state.update(agent_id=aid, secret=secret)

        def fake_request(method, path, body=b"", gz=False, signed=True, timeout=30):
            r = base.call(method, path, body, aid, secret, gz=gz)
            return r.status_code, r.json()
        a.request = fake_request
        base.reg.queue_command(aid, "block_ip", {"ip": "198.51.100.44", "minutes": 5})
        a.poll_commands()
        self.assertIn("198.51.100.44", a.state.get("blocks"))
        self.assertEqual(base.reg.list_commands()[0]["status"], "done")
        a.poll_commands()  # 같은 명령이 다시 와도(이미 완료라 안 옴) 문제 없음
        # 직접 위조 명령 주입 -> 거부
        forged = {"cmd": {"id": 999, "agent_id": aid, "type": "block_ip", "ip": "1.1.1.1", "minutes": 1,
                          "reason": "", "created": int(time.time()), "expires": int(time.time()) + 60},
                  "sig": "00" * 32}
        a.request = lambda *x, **k: (200, {"commands": [forged]})
        a.poll_commands()
        self.assertNotIn("1.1.1.1", a.state.get("blocks"))

    def test_journal_line(self):
        d = {"MESSAGE": "Failed password for root from 203.0.113.5 port 22 ssh2", "_HOSTNAME": "h1",
             "SYSLOG_IDENTIFIER": "sshd", "_PID": "77", "__REALTIME_TIMESTAMP": "1764637200000000",
             "__CURSOR": "c1"}
        kind, line = ag.journal_to_line(d)
        self.assertEqual(kind, "auth")
        from sels.parsers import parse_syslog
        ev = parse_syslog(line, "srv")
        self.assertEqual((ev.fields["action"], ev.src_ip), ("ssh_fail", "203.0.113.5"))
        d["MESSAGE"] = list(b"[UFW BLOCK] IN=eth0 SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP DPT=22")
        d["SYSLOG_IDENTIFIER"] = "kernel"
        self.assertEqual(ag.journal_to_line(d)[0], "firewall")
        self.assertIsNone(ag.journal_to_line({"MESSAGE": ""}))
        src = ag.JournaldSource(ag.Sink(), ag.State(os.path.join(self.tmp, "s.json")), ["sshd"])
        # sshd 를 적으면 OpenSSH 9.8 이후의 이름(sshd-session, sshd-auth)도 함께 따라간다
        self.assertEqual(src.argv(), ["journalctl", "-f", "-o", "json", "--no-pager", "-n", "0", "-t", "sshd",
                                      "-t", "sshd-auth", "-t", "sshd-session"])
        src.cursor = "abc"
        self.assertIn("--after-cursor", src.argv())

    def test_file_source_checkpoint(self):
        p = os.path.join(self.tmp, "auth.log")
        with open(p, "wb") as f:
            f.write(b"line1\nline2\npartial")
        st = ag.State(os.path.join(self.tmp, "st.json"))
        sink = ag.Sink()
        src = ag.FileSource(p, "auth", sink, st, from_start=True, interval=0.05)
        src.start()
        got = [sink.q.get(timeout=3) for _ in range(2)]
        self.assertEqual([g[0]["line"] for g in got], ["line1", "line2"])
        self.assertIsNone(got[0][1])
        self.assertEqual(got[1][1][1]["pos"], 12)
        with self.assertRaises(ValueError):
            ag.FileSource(p, "evil", sink, st)

    def test_http_refused_without_flag(self):
        with self.assertRaises(SystemExit):
            ag.Agent({"server_url": "http://x:1", "state_dir": self.tmp}, os.path.join(self.tmp, "a.json"))
        a = ag.Agent({"server_url": "https://x:1", "state_dir": self.tmp, "insecure_skip_verify": True},
                     os.path.join(self.tmp, "a.json"))
        self.assertFalse(a.ctx.check_hostname)

    def test_service_text_only_prints(self):
        with mock.patch.object(ag.subprocess, "run") as m, mock.patch.object(ag.subprocess, "Popen") as p:
            t = ag.service_text("agent.json", "linux")
            w = ag.service_text("agent.json", "windows")
            m.assert_not_called()
            p.assert_not_called()
        self.assertIn("[Service]", t)
        self.assertIn("Register-ScheduledTask", w)


if __name__ == "__main__":
    unittest.main()
