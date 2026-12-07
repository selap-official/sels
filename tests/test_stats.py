"""보안 현황 통계(sels/stats.py) 시험."""
import os
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sels import stats  # noqa: E402
from sels.models import Alert  # noqa: E402
from sels.storage import Storage  # noqa: E402

NOW = 1_800_000_000.0  # 고정 시각


def alert(rule, sev, ip=None, host="web01", user=None, ts=NOW - 600, category="web-attack", title=None):
    return Alert(rule_id=rule, title=title or rule, severity=sev, category=category, mitre="", src_ip=ip,
                 user=user, host=host, source="web", ts=ts)


class TestStats(unittest.TestCase):
    def setUp(self):
        self.s = Storage(os.path.join(tempfile.mkdtemp(), "t.db"))

    def levels(self, d):
        return [(i["level"], i["title"]) for i in d["issues"]]

    def test_empty_is_ok(self):
        d = stats.build(self.s, 24, now=NOW)
        self.assertEqual(d["summary"]["alerts"], 0)
        self.assertEqual(len(d["trend"]), 24)
        self.assertEqual(d["issues"][0]["level"], "ok")

    def test_issues_and_aggregates(self):
        s = self.s
        # 이전 기간: 경보 5건 (오래된 규칙)
        for i in range(5):
            s.insert_alert(alert("old.rule", 2, ip="198.51.100.9", ts=NOW - 86400 - 3600 * (i + 1)))
        # 이번 기간: 심각 1, 높음 2 (새 규칙), 보통 10 → 이전 대비 2배 이상
        s.insert_alert(alert("ransom", 4, ip="203.0.113.5", host="db01", category="impact", title="섀도 복사본 삭제"))
        s.insert_alert(alert("newweb", 3, ip="203.0.113.5", host="web01", title="웹셸 업로드"))
        s.insert_alert(alert("newweb", 3, ip="203.0.113.7", host="web01", title="웹셸 업로드"))
        for i in range(10):
            s.insert_alert(alert("old.rule", 2, ip="198.51.100.9", ts=NOW - 60 * (i + 1)))
        closed = s.insert_alert(alert("ransom", 4, ip="203.0.113.5", host="db01", category="impact"))
        s.set_status(closed, "closed")
        s.add_block("198.51.100.9", NOW + 3600, "test", None, "auto", "dryrun", True, "ok")
        s.add_pending("203.0.113.7", "웹셸", None, 3)
        # 로그 수집: web 은 계속, auth 는 3시간 전에 끊김
        s.flush_stats({(int(NOW // 60) - 1, "web"): 50, (int(NOW // 60) - 180, "auth"): 20})

        d = stats.build(s, 24, now=NOW)
        sm = d["summary"]
        self.assertEqual(sm["alerts"], 14)
        self.assertEqual(sm["prev_alerts"], 5)
        self.assertEqual(sm["open_high"], 3)          # 심각 1(미처리) + 높음 2, 종결된 1건 제외
        self.assertEqual(sm["blocks_active"], 1)
        self.assertEqual(sm["pending"], 1)
        self.assertEqual(sm["attackers"], 3)
        self.assertEqual(sum(sum(b["s"]) for b in d["trend"]), 14)

        top = {r["rule_id"]: r for r in d["top_rules"]}
        self.assertTrue(top["newweb"]["new"])
        self.assertFalse(top["old.rule"]["new"])
        self.assertEqual(d["top_rules"][0]["rule_id"], "ransom")  # 위험한 순
        ip5 = next(r for r in d["top_ips"] if r["ip"] == "203.0.113.5")
        self.assertEqual((ip5["hosts"], ip5["blocked"]), (2, False))
        self.assertTrue(next(r for r in d["top_ips"] if r["ip"] == "198.51.100.9")["blocked"])
        self.assertTrue(next(r for r in d["top_ips"] if r["ip"] == "203.0.113.7")["pending"])
        src = {x["source"]: x for x in d["sources"]}
        self.assertTrue(src["auth"]["silent"])
        self.assertFalse(src["web"]["silent"])
        cats = {c["label"]: c["n"] for c in d["by_category"]}
        self.assertEqual(cats["피해"], 2)

        lv = self.levels(d)
        titles = " | ".join(t for _, t in lv)
        self.assertEqual(lv[0][0], "critical")
        self.assertIn("'심각' 경보 1건", titles)
        self.assertIn("리눅스 인증/syslog 로그가 3시간째 안 들어옴", titles)
        self.assertIn("'높음' 경보 2건", titles)
        self.assertIn("평소의 2.8배", titles)
        self.assertIn("처음 보는 공격 유형", titles)
        self.assertIn("여러 서버를 동시에 노리는 IP 1개", titles)
        self.assertIn("승인을 기다리는 차단 1건", titles)
        order = [x for x, _ in lv]
        self.assertEqual(order, sorted(order, key=["critical", "high", "medium", "info", "ok"].index))

    def test_ranges(self):
        self.assertEqual(len(stats.build(self.s, 168, now=NOW)["trend"]), 7)
        self.assertEqual(len(stats.build(self.s, 720, now=NOW)["trend"]), 30)
        self.assertEqual(stats.build(self.s, 99999, now=NOW)["hours"], 720)


if __name__ == "__main__":
    unittest.main()
