import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sels.engine import Engine  # noqa: E402
from sels.incidents import IncidentTracker  # noqa: E402
from sels.models import Alert  # noqa: E402
from sels.storage import Storage  # noqa: E402


class _Null:
    enabled = False

    def submit(self, *a, **k):
        pass

    def on_alert(self, *a, **k):
        pass


def alert(title, cat, sev=2, ip="203.0.113.9", rid=None):
    return Alert(rule_id=rid or title, title=title, severity=sev, category=cat, mitre="", src_ip=ip, user=None,
                 host="web01", source="web")


class TestIncidents(unittest.TestCase):
    def setUp(self):
        self.st = Storage(os.path.join(tempfile.mkdtemp(), "t.db"))
        self.eng = Engine({}, self.st, _Null(), _Null())
        self.inc = IncidentTracker(self.st.db, self.st.lock, self.eng)
        self.eng.alert_hooks.append(self.inc.hook)

    def test_grouping_and_escalation(self):
        for a in [alert("스캐너", "recon"), alert("SQL 인젝션", "web-attack", 3), alert("웹셸", "execution", 4),
                  alert("다른 IP", "recon", ip="198.51.100.1")]:
            self.eng.raise_alert(a)
        incs = self.inc.list()
        main = [i for i in incs if i["src_ip"] == "203.0.113.9"][0]
        self.assertEqual(main["stages"], ["정찰", "초기 침투", "실행"])
        self.assertEqual((main["escalated"], main["severity"]), (1, 4))
        self.assertEqual(len(incs), 2)
        rules = [a["rule_id"] for a in self.st.list_alerts()]
        self.assertEqual(rules.count("incident.multistage"), 1)  # 격상 경보는 한 번만
        self.eng.raise_alert(alert("또 다른 공격", "persistence"))
        self.assertEqual([a["rule_id"] for a in self.st.list_alerts()].count("incident.multistage"), 1)
        detail = self.inc.get(main["id"])
        self.assertGreaterEqual(len(detail["alert_ids"]), 5)

    def test_no_subject_not_grouped(self):
        a = alert("설정 점검 실패", "recon", ip=None)
        self.eng.raise_alert(a)
        self.assertEqual(self.inc.list(), [])

    def test_closed_starts_new(self):
        self.eng.raise_alert(alert("a", "recon"))
        first = self.inc.list()[0]["id"]
        self.inc.set_status(first, "closed")
        self.eng.raise_alert(alert("b", "web-attack"))
        self.assertNotEqual(self.inc.list()[0]["id"], first)


if __name__ == "__main__":
    unittest.main()
