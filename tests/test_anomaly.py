import os
import sqlite3
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sels.anomaly import AnomalyDetector, is_external, subnet_of  # noqa: E402
from sels.models import Event  # noqa: E402
from sels.parsers import parse_syslog, parse_winevent  # noqa: E402

DAY = 86400
# 2026-11-02(월) 10:00 현지 시각
T0 = time.mktime((2026, 11, 2, 10, 0, 0, 0, 0, -1))


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


def ssh_ok(user, ip, ts):
    ev = parse_syslog(f"Dec  2 10:00:00 web01 sshd[1]: Accepted password for {user} from {ip} port 5000 ssh2")
    ev.ts = ts
    return ev


def win_logon(user, ip, ts, lt=10):
    ev = parse_winevent({"Id": 4624, "Channel": "Security", "Data": {"TargetUserName": user, "IpAddress": ip,
                                                                       "LogonType": str(lt),
                                                                       "TargetDomainName": "PC"}})
    ev.ts = ts
    return ev


def rids(alerts):
    return [a.rule_id for a in alerts]


class TestAnomaly(unittest.TestCase):
    def setUp(self):
        self.conn, self.lock = sqlite3.connect(":memory:"), threading.RLock()
        self.clock = Clock(T0)

    def det(self, **kw):
        cfg = {"anomaly": {"learning_days": 7, "save_interval": 1e9, **kw}}
        return AnomalyDetector(self.conn, self.lock, cfg, clock=self.clock)

    def test_helpers(self):
        self.assertEqual(subnet_of("203.0.113.77"), "203.0.113.0/24")
        self.assertEqual(subnet_of("2001:db8:1:2:3::9"), "2001:db8:1:2::/64")
        self.assertIsNone(subnet_of("bad"))
        self.assertTrue(is_external("8.8.8.8"))
        self.assertFalse(is_external("192.168.0.5"))
        self.assertFalse(is_external(None))

    def test_learning_then_new_source(self):
        d = self.det()
        # 학습 기간: 평일 10시에 사무실 IP 에서 로그인
        for i in range(25):
            self.assertEqual(d.process(ssh_ok("alice", "10.0.0.5", T0 + i * 3600 * 24 // 4)), [])
        self.assertEqual(d.process(ssh_ok("alice", "198.51.100.9", T0 + 3600)), [])  # 학습 중엔 조용
        self.assertTrue(d.status()["learning"])
        self.clock.t = T0 + 8 * DAY
        self.assertFalse(d.status()["learning"])
        self.assertEqual(d.process(ssh_ok("alice", "10.0.0.77", T0 + 7 * DAY)), [])  # 같은 /24
        self.assertEqual(d.process(ssh_ok("alice", "198.51.100.200", T0 + 7 * DAY)), [])  # 학습한 /24
        a = d.process(ssh_ok("alice", "203.0.113.5", T0 + 7 * DAY))
        self.assertEqual(rids(a), ["anomaly.new_source"])
        self.assertEqual(a[0].severity, 2)
        self.assertFalse(a[0].block)
        self.assertEqual(a[0].user, "alice")
        # 경보를 낸 출발지는 바로 배우지 않는다: 같은 곳에서 다시 들어와도 경보 (서로 다른 날 3번 본 뒤에 배움)
        self.assertEqual(rids(d.process(ssh_ok("alice", "203.0.113.6", T0 + 7 * DAY))), ["anomaly.new_source"])
        self.assertEqual(rids(d.process(ssh_ok("alice", "203.0.113.6", T0 + 8 * DAY))), ["anomaly.new_source"])
        self.assertEqual(rids(d.process(ssh_ok("alice", "203.0.113.6", T0 + 9 * DAY))), ["anomaly.new_source"])
        self.assertEqual(d.process(ssh_ok("alice", "203.0.113.7", T0 + 10 * DAY)), [])  # 사흘 되풀이 → 이제 아는 곳

    def test_unusual_hour(self):
        d = self.det(hour_min_logins=20)
        for w in range(4):           # 4주 x 평일 5일, 매일 10시
            for day in range(5):
                d.process(win_logon("bob", "10.1.1.1", T0 + w * 7 * DAY + day * DAY))
        self.clock.t = T0 + 30 * DAY
        self.assertEqual(d.process(win_logon("bob", "10.1.1.1", T0 + 35 * DAY + 600)), [])  # 월 10시
        sun_3am = T0 + 34 * DAY - 7 * 3600  # 일요일 03시
        a = d.process(win_logon("bob", "10.1.1.1", sun_3am))
        self.assertEqual(rids(a), ["anomaly.unusual_hour"])
        self.assertEqual(a[0].severity, 1)
        self.assertIn("일요일", a[0].description)

    def test_win_filters(self):
        d = self.det(learning_days=0)
        self.assertEqual(d.process(win_logon("PC$", "8.8.8.8", T0, 3)), [])
        self.assertEqual(d.process(win_logon("carol", "8.8.8.8", T0, 5)), [])  # 서비스 로그온 제외
        self.assertEqual(rids(d.process(win_logon("carol", "8.8.8.8", T0, 3))), ["anomaly.new_source"])

    def test_admin_external_during_learning(self):
        d = self.det()
        self.assertTrue(d.learning)
        self.assertEqual(d.process(ssh_ok("root", "192.168.1.10", T0)), [])  # 내부 IP
        a = d.process(ssh_ok("root", "45.33.32.10", T0))
        self.assertEqual(rids(a), ["anomaly.admin_external"])
        self.assertEqual(a[0].severity, 3)
        # 경보를 낸 주소 대역을 바로 '아는 곳'으로 만들지 않는다 (두 번째 침입이 조용해지지 않게)
        self.assertEqual(rids(d.process(ssh_ok("root", "45.33.32.11", T0))), ["anomaly.admin_external"])
        d2 = AnomalyDetector(sqlite3.connect(":memory:"), threading.RLock(),
                             {"anomaly": {"admin_during_learning": False}}, clock=self.clock)
        self.assertEqual(d2.process(win_logon("Administrator", "45.33.32.10", T0)), [])

    def test_rate_spike(self):
        d = self.det(rate_warmup_minutes=30, rate_min_events=50, rate_z=4, rate_cooldown=600)
        base = 600000 * 60.0
        out = []
        for m in range(60):           # 평소 분당 5건
            for k in range(5):
                out += d.process(Event(source="web", host="h", message="x", raw="x", ts=base + m * 60 + k))
        self.assertEqual(out, [])
        for k in range(200):          # 급증
            out += d.process(Event(source="web", host="h", message="x", raw="x", ts=base + 60 * 60 + k * 0.1))
        self.assertEqual(rids(out), ["anomaly.rate_spike"])  # 쿨다운으로 1건만
        self.assertEqual(out[0].severity, 2)
        self.assertFalse(out[0].block)
        # 다른 소스는 별도
        self.assertEqual(d.process(Event(source="auth", host="h", message="x", raw="x", ts=base)), [])

    def test_persistence_round_trip(self):
        d = self.det()
        for i in range(3):
            d.process(ssh_ok("alice", "10.0.0.5", T0 + i))
        for m in range(5):
            d.process(Event(source="web", host="h", message="x", raw="x", ts=T0 + m * 60))
        d.save()
        d2 = self.det()
        self.assertEqual(d2.learn_start, d.learn_start)
        self.assertEqual(d2.users["alice"]["n"], 3)
        self.assertIn("10.0.0.0/24", d2.users["alice"]["sources"])
        self.assertEqual(d2.rate["web"]["n"], d.rate["web"]["n"])
        self.clock.t = T0 + 8 * DAY
        self.assertEqual(d2.process(ssh_ok("alice", "10.0.0.9", T0 + 8 * DAY)), [])
        self.assertEqual(rids(d2.process(ssh_ok("alice", "10.9.0.9", T0 + 8 * DAY))), ["anomaly.new_source"])
        d2.reset_learning()
        self.assertTrue(d2.learning)
        self.assertEqual(d2.users, {})

    def test_periodic_save_and_bounds(self):
        d = self.det(save_interval=10, max_users=3, max_sources_per_user=2)
        for i in range(5):
            d.process(ssh_ok(f"u{i}", "10.0.0.1", T0 + i))
        self.assertEqual(len(d.users), 3)
        for i in range(4):
            d.process(ssh_ok("u4", f"10.{i}.0.1", T0 + 10 + i))
        self.assertEqual(len(d.users["u4"]["sources"]), 2)
        self.clock.t = T0 + 100
        d.process(ssh_ok("u4", "10.0.0.1", T0 + 100))
        with self.lock:
            n = self.conn.execute("SELECT COUNT(*) FROM anomaly_profiles").fetchone()[0]
        self.assertEqual(n, 3)

    def test_disabled(self):
        d = AnomalyDetector(self.conn, self.lock, {"anomaly": {"enabled": False}}, clock=self.clock)
        self.assertEqual(d.process(ssh_ok("root", "45.33.32.10", T0)), [])


if __name__ == "__main__":
    unittest.main()
