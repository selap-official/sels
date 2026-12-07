import io
import json
import os
import sqlite3
import sys
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sels.models import Alert, Event  # noqa: E402
from sels.threatintel import IPMatcher, ThreatIntel, parse_feed  # noqa: E402

PLAIN = "# comment\n1.2.3.4\n5.6.7.0/24 # inline\n\nbogus\n2001:db8::/32\n0.0.0.0/0\n"
DROP = "; Spamhaus DROP List\n; Last-Modified: x\n1.10.16.0/20 ; SBL256894\n2.56.192.0/22 ; SBL459831\n"
DROP_JSON = '{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}\n{"type":"metadata","records":1}\n'
FEODO = ('#####\n# abuse.ch Feodo Tracker\n# "first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"\n'
         '"2021-01-17 07:44:46","51.178.161.32","4643","online","2026-12-01","Dridex"\n'
         '"2021-01-17 07:44:46","45.79.98.14","443","offline","2026-12-01","QakBot"\n')
CSV_HDR = "ip,score\n9.9.9.9,10\n8.8.4.4,20\n"


class FakeResp:
    def __init__(self, body: bytes, headers=None, url="https://x"):
        self.f = io.BytesIO(body)
        self.headers = headers or {}
        self.url = url

    def read(self, n=-1):
        return self.f.read(n)

    def geturl(self):
        return self.url

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeNet:
    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def __call__(self, req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else req
        self.calls.append((url, dict(req.header_items()) if hasattr(req, "header_items") else {}))
        r = self.routes[url.split("?")[0]]
        if callable(r):
            r = r(req)
        if isinstance(r, Exception):
            raise r
        return r


def forbid_network(*a, **k):
    raise AssertionError("네트워크 호출이 일어나면 안 됩니다")


def ev(ip):
    return Event(source="web", host="h", message="GET /", raw="raw line", src_ip=ip)


class TestParsing(unittest.TestCase):
    def test_formats(self):
        nets = [str(n) for n in parse_feed(PLAIN, "plain")]
        self.assertEqual(nets, ["1.2.3.4/32", "5.6.7.0/24", "2001:db8::/32"])  # 0.0.0.0/0 은 무시
        self.assertEqual([str(n) for n in parse_feed(PLAIN, "cidr")], nets)
        self.assertEqual([str(n) for n in parse_feed(DROP, "spamhaus_drop")], ["1.10.16.0/20", "2.56.192.0/22"])
        self.assertEqual([str(n) for n in parse_feed(DROP_JSON, "spamhaus_drop")], ["1.10.16.0/20"])
        self.assertEqual([str(n) for n in parse_feed(FEODO, "csv", 1)], ["51.178.161.32/32", "45.79.98.14/32"])
        self.assertEqual([str(n) for n in parse_feed(CSV_HDR, "csv", "ip")], ["9.9.9.9/32", "8.8.4.4/32"])

    def test_matcher(self):
        m = IPMatcher(["10.0.0.0/8", "10.1.0.0/16", "192.0.2.5", "192.0.2.6", "2001:db8::/32", "bad"])
        self.assertIn("10.200.3.4", m)
        self.assertIn("192.0.2.5", m)
        self.assertIn("192.0.2.6", m)
        self.assertNotIn("192.0.2.7", m)
        self.assertNotIn("11.0.0.0", m)
        self.assertNotIn("9.255.255.255", m)
        self.assertIn("2001:db8:ffff::1", m)
        self.assertNotIn("2001:db9::1", m)
        self.assertIn("::ffff:10.0.0.1", m)  # IPv4-mapped
        self.assertNotIn("garbage", m)
        self.assertNotIn(None, m)
        big = IPMatcher([f"100.{i // 256}.{i % 256}.0/24" for i in range(20000)])
        self.assertIn("100.50.3.9", big)
        self.assertNotIn("101.0.0.1", big)


class TestThreatIntel(unittest.TestCase):
    def setUp(self):
        self.conn, self.lock = sqlite3.connect(":memory:"), threading.RLock()

    def ti(self, **kw):
        c = {"enabled": True, "feeds": [{"name": "drop", "url": "https://feeds.example/drop.txt",
                                         "format": "spamhaus_drop"},
                                        {"name": "feodo", "url": "https://feeds.example/feodo.csv",
                                         "format": "csv", "column": 1, "severity": "critical", "block": True}]}
        c.update(kw)
        return ThreatIntel(self.conn, self.lock, {"threat_intel": c}, clock=lambda: 1000.0)

    def test_disabled_by_default_no_calls(self):
        with mock.patch.object(urllib.request, "urlopen", forbid_network):
            t = ThreatIntel(self.conn, self.lock, {"threat_intel": {
                "feeds": [{"name": "x", "url": "https://a/b"}], "deny": ["1.2.3.4"],
                "abuseipdb": {"enabled": True}}})
            self.assertFalse(t.enabled)
            t.start()
            self.assertEqual(t._threads, [])
            self.assertEqual(t.refresh_all(force=True), [])
            self.assertEqual(t.process(ev("1.2.3.4")), [])
            self.assertEqual(t.enrich("8.8.8.8")["error"], "disabled")
            t.on_alert(Alert("r", "t", 4, "c", "", "8.8.8.8", None, "h", "web"), 1)
            self.assertTrue(t._q.empty())
            self.assertEqual(ThreatIntel(self.conn, self.lock, {}).enabled, False)

    def test_fetch_match_and_cache(self):
        net = FakeNet({"https://feeds.example/drop.txt": FakeResp(DROP.encode(), {"ETag": '"e1"'}),
                       "https://feeds.example/feodo.csv": FakeResp(FEODO.encode(),
                                                                   {"Last-Modified": "Mon, 01 Dec 2026"})})
        t = self.ti()
        with mock.patch.object(urllib.request, "urlopen", net):
            res = {r["name"]: r for r in t.refresh_all()}
        self.assertEqual((res["drop"]["status"], res["drop"]["count"]), ("ok", 2))
        self.assertEqual(res["feodo"]["count"], 2)
        a = t.process(ev("1.10.20.30"))
        self.assertEqual([x.rule_id for x in a], ["ti.drop"])
        self.assertEqual((a[0].severity, a[0].block, a[0].title), (3, False, "위협 정보 목록에 있는 IP 접근"))
        b = t.process(ev("51.178.161.32"))
        self.assertEqual((b[0].rule_id, b[0].severity, b[0].block), ("ti.feodo", 4, True))
        self.assertEqual(t.process(ev("192.168.0.1")), [])
        self.assertEqual(t.process(Event(source="web", host="h", message="", raw="")), [])
        # 새 인스턴스(재시작)는 네트워크 없이 DB 캐시로 대조
        with mock.patch.object(urllib.request, "urlopen", forbid_network):
            t2 = self.ti()
            self.assertEqual(len(t2.process(ev("1.10.20.30"))), 1)
            self.assertEqual(t2.refresh_all(), [])  # 갱신 주기 전이라 요청 없음
        # 조건부 요청 + 304
        def not_modified(req):
            return urllib.error.HTTPError(req.full_url, 304, "Not Modified", {}, None)
        net2 = FakeNet({"https://feeds.example/drop.txt": not_modified,
                        "https://feeds.example/feodo.csv": not_modified})
        with mock.patch.object(urllib.request, "urlopen", net2):
            res = {r["name"]: r for r in t2.refresh_all(force=True)}
        self.assertEqual(res["drop"]["status"], "not-modified")
        hdrs = {k.lower(): v for k, v in net2.calls[0][1].items()}
        self.assertEqual(hdrs.get("if-none-match"), '"e1"')
        hdrs = {k.lower(): v for k, v in net2.calls[1][1].items()}
        self.assertEqual(hdrs.get("if-modified-since"), "Mon, 01 Dec 2026")
        self.assertEqual(len(t2.process(ev("1.10.20.30"))), 1)
        st = {s["name"]: s for s in t2.feed_status()}
        self.assertEqual(st["drop"]["count"], 2)

    def test_https_enforced(self):
        t = ThreatIntel(self.conn, self.lock, {"threat_intel": {"enabled": True, "feeds": [
            {"name": "h", "url": "http://feeds.example/x.txt"}, {"name": "f", "url": "file:///etc/passwd"}]}})
        with mock.patch.object(urllib.request, "urlopen", forbid_network):
            res = t.refresh_all()
        self.assertTrue(all(r["status"] == "error" and "https" in r["error"] for r in res))
        # allow_http 이면 허용
        t2 = ThreatIntel(sqlite3.connect(":memory:"), self.lock, {"threat_intel": {
            "enabled": True, "allow_http": True, "feeds": [{"name": "h", "url": "http://feeds.example/x.txt"}]}})
        with mock.patch.object(urllib.request, "urlopen",
                               FakeNet({"http://feeds.example/x.txt": FakeResp(b"7.7.7.7\n")})):
            self.assertEqual(t2.refresh_all()[0]["status"], "ok")
        # https → http 리다이렉트는 거부
        t3 = ThreatIntel(sqlite3.connect(":memory:"), self.lock, {"threat_intel": {
            "enabled": True, "feeds": [{"name": "r", "url": "https://feeds.example/r.txt"}]}})
        with mock.patch.object(urllib.request, "urlopen", FakeNet({"https://feeds.example/r.txt": FakeResp(
                b"7.7.7.7\n", url="http://evil.example/r.txt")})):
            self.assertEqual(t3.refresh_all()[0]["status"], "error")
        self.assertEqual(t3.process(ev("7.7.7.7")), [])

    def test_size_cap_keeps_old_data(self):
        t = self.ti(max_bytes=1000)
        ok = FakeNet({"https://feeds.example/drop.txt": FakeResp(DROP.encode()),
                      "https://feeds.example/feodo.csv": FakeResp(FEODO.encode())})
        with mock.patch.object(urllib.request, "urlopen", ok):
            t.refresh_all()
        big = FakeNet({"https://feeds.example/drop.txt": FakeResp(b"1.1.1.1\n" * 500),
                       "https://feeds.example/feodo.csv": FakeResp(b"x", {"Content-Length": "999999999"})})
        with mock.patch.object(urllib.request, "urlopen", big):
            res = t.refresh_all(force=True)
        self.assertTrue(all(r["status"] == "error" and "상한" in r["error"] for r in res), res)
        self.assertEqual(len(t.process(ev("1.10.20.30"))), 1)  # 이전 목록 유지

    def test_network_error_and_empty_feed(self):
        t = self.ti()
        net = FakeNet({"https://feeds.example/drop.txt": urllib.error.URLError("timed out"),
                       "https://feeds.example/feodo.csv": FakeResp(b"<html>not a list</html>")})
        with mock.patch.object(urllib.request, "urlopen", net):
            res = t.refresh_all()
        self.assertEqual([r["status"] for r in res], ["error", "error"])

    def test_manual_lists(self):
        t = self.ti(feeds=[], allow=["1.10.0.0/16"], deny=["1.10.20.0/24", "203.0.113.9"])
        with mock.patch.object(urllib.request, "urlopen", forbid_network):
            self.assertEqual(t.process(ev("1.10.20.30")), [])  # 허용 목록 우선
            a = t.process(ev("203.0.113.9"))
        self.assertEqual((a[0].rule_id, a[0].severity, a[0].block), ("ti.manual_deny", 3, False))

    def test_abuseipdb(self):
        body = json.dumps({"data": {"ipAddress": "45.33.32.156", "abuseConfidenceScore": 87, "totalReports": 12,
                                    "countryCode": "US", "isp": "Example", "usageType": "Data Center"}}).encode()
        net = FakeNet({"https://api.abuseipdb.com/api/v2/check": lambda req: FakeResp(body)})
        clock = [1000.0]
        t = ThreatIntel(self.conn, self.lock, {"threat_intel": {"enabled": True, "abuseipdb": {
            "enabled": True, "max_per_day": 2, "min_interval": 1}}}, clock=lambda: clock[0])
        with mock.patch.dict(os.environ, {"SELS_ABUSEIPDB_KEY": "k123"}), \
                mock.patch.object(urllib.request, "urlopen", net):
            self.assertEqual(t.enrich("192.168.1.1")["error"], "not-public")
            self.assertEqual(t.enrich("nope")["error"], "invalid")
            self.assertEqual(net.calls, [])
            r = t.enrich("45.33.32.156")
            self.assertEqual((r["score"], r["country"], r["cached"]), (87, "US", False))
            hdrs = {k.lower(): v for k, v in net.calls[0][1].items()}
            self.assertEqual(hdrs["key"], "k123")
            self.assertIn("ipAddress=45.33.32.156", net.calls[0][0])
            self.assertTrue(t.enrich("45.33.32.156")["cached"])  # 캐시
            self.assertEqual(len(net.calls), 1)
            self.assertEqual(t.enrich("45.33.32.157")["error"], "rate-limited")  # 최소 간격
            clock[0] += 5
            self.assertEqual(t.enrich("45.33.32.157")["score"], 87)
            clock[0] += 5
            self.assertEqual(t.enrich("45.33.32.158")["error"], "rate-limited")  # 일일 상한
            clock[0] += 25 * 3600
            self.assertTrue(t.enrich("45.33.32.156")["score"] == 87)  # 캐시 만료 후 재조회(새 날)
            # 경보 훅: 심각도/사설 IP 조건
            t.on_alert(Alert("r", "t", 1, "c", "", "45.33.32.1", None, "h", "web"), 1)
            self.assertTrue(t._q.empty())
            t.on_alert(Alert("r", "t", 3, "c", "", "45.33.32.1", None, "h", "web"), 1)
            self.assertEqual(t._q.get_nowait(), "45.33.32.1")
        with mock.patch.dict(os.environ, {}, clear=True):
            t.ab_cache = 0
            self.assertEqual(t.enrich("45.33.32.200")["error"], "no-api-key")


if __name__ == "__main__":
    unittest.main()
