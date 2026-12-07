import email
import os
import sys
import tempfile
import time
import unittest
from email import policy

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from fake_smtp import FakeSMTP  # noqa: E402

from sels.models import Alert  # noqa: E402
from sels.notify import EmailNotifier  # noqa: E402
from sels.storage import Storage  # noqa: E402


def cfg(port, **kw):
    e = {"enabled": True, "smtp_host": "127.0.0.1", "smtp_port": port, "security": "none",
         "from": "soc@test.local", "to": ["admin@test.local"], "batch_seconds": 60,
         "critical_batch_seconds": 10, "daily_report_time": ""}
    e.update(kw)
    return {"notify": {"email": e}, "server": {"host": "127.0.0.1", "port": 8787}}


def mk(title="SSH 무차별 대입 공격", sev=3, ip="198.51.100.23", sample="Failed password"):
    return Alert(rule_id="t", title=title, severity=sev, category="c", mitre="T1110", src_ip=ip, user=None,
                 host="web01", source="auth", description="60초 동안 실패 8회", samples=[sample])


class TestEmail(unittest.TestCase):
    def setUp(self):
        self.smtp = FakeSMTP().start()
        self.port = self.smtp.server_address[1]
        self.st = Storage(os.path.join(tempfile.mkdtemp(), "t.db"))

    def tearDown(self):
        self.smtp.shutdown()
        self.smtp.server_close()

    def parse(self, i=-1):
        return email.message_from_bytes(self.smtp.messages[i][2], policy=policy.default)

    def add(self, n, a):
        aid = self.st.insert_alert(a)
        n.on_alert(aid, a.severity)
        return aid

    def test_batch_and_xss_escape(self):
        n = EmailNotifier(cfg(self.port), self.st)
        self.add(n, mk())
        self.add(n, mk("웹셸 접근", 4, "203.0.113.10", sample='GET /x?q=<script>alert(1)</script> "<img src=x onerror=1>"'))
        self.add(n, mk("낮은 등급", 2))  # min_severity(high) 미만 -> 제외
        n._maybe_flush()
        self.assertEqual(len(self.smtp.messages), 0)  # 아직 묶는 시간
        n.pending = [(i, s, t - 30) for i, s, t in n.pending]  # 심각 포함 -> 10초 후 발송
        n._maybe_flush()
        self.assertEqual(len(self.smtp.messages), 1)
        m = self.parse()
        self.assertIn("[심각] 보안 경보 2건", m["Subject"])
        body = m.get_body(("html",)).get_content()
        self.assertNotIn("<script>", body)
        self.assertNotIn("<img src=x", body)
        self.assertIn("&lt;script&gt;", body)
        self.assertIn("198.51.100.23", m.get_body(("plain",)).get_content())

    def test_rate_limit_keeps_alerts(self):
        n = EmailNotifier(cfg(self.port, max_per_hour=1, batch_seconds=0), self.st)
        self.add(n, mk())
        n._maybe_flush()
        self.add(n, mk("두번째", 3, "203.0.113.2"))
        n._maybe_flush()
        self.assertEqual(len(self.smtp.messages), 1)  # 상한 도달
        self.assertEqual(len(n.pending), 1)          # 버리지 않고 보관
        n.sent.clear()
        n._maybe_flush()
        self.assertEqual(len(self.smtp.messages), 2)

    def test_header_injection(self):
        n = EmailNotifier(cfg(self.port, batch_seconds=0), self.st)
        self.add(n, mk("제목\r\nBcc: victim@evil.example", 3))
        n._maybe_flush()
        m = self.parse()
        self.assertIsNone(m["Bcc"])
        self.assertEqual(self.smtp.messages[-1][1], ["<admin@test.local>"])

    def test_failure_requeues(self):
        n = EmailNotifier(cfg(1, batch_seconds=0), self.st)  # 닫힌 포트
        self.add(n, mk())
        n._maybe_flush()
        self.assertEqual(len(n.pending), 1)
        self.assertTrue(n.state["last_error"])

    def test_daily_and_test_mail(self):
        n = EmailNotifier(cfg(self.port), self.st)
        self.st.insert_alert(mk("무차별 대입 후 SSH 로그인 성공", 4))
        self.assertTrue(n.send_test()[0])
        ok, _ = n.send_daily()
        self.assertTrue(ok)
        self.assertIn("위험", self.parse()["Subject"])

    def test_daily_schedule_once(self):
        n = EmailNotifier(cfg(self.port, daily_report_time="00:00"), self.st)
        n._maybe_daily()  # 첫 실행: 오늘 분은 건너뛰고 기준만 기록
        self.assertEqual(len(self.smtp.messages), 0)
        self.st.set_kv("daily_report_sent", "2000-01-01")
        n._maybe_daily()
        n._maybe_daily()
        self.assertEqual(len(self.smtp.messages), 1)

    def test_refuses_plaintext_password(self):
        n = EmailNotifier(cfg(self.port, smtp_host="smtp.example.com", username="u", password="p"), self.st)
        self.assertFalse(n.enabled)
        self.assertIn("암호화", n.config_error)


if __name__ == "__main__":
    unittest.main()
