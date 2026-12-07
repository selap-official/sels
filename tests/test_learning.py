"""익히는 기간(learning)과 LLM 모델 단계(llm_models) 테스트. 실제 방화벽·외부 통신 없음."""
import os
import sys
import tempfile
import time
import unittest

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

from sels import llm_models  # noqa: E402
from sels.learning import LearningPeriod  # noqa: E402
from sels.llm import Analyzer  # noqa: E402
from sels.models import Alert  # noqa: E402
from sels.responder import Responder  # noqa: E402
from sels.storage import Storage  # noqa: E402

DAY = 86400


def alert(rule="web.sqli", ip="203.0.113.7", sev=2, ts=None, user=None, host="web01", block=False):
    return Alert(rule_id=rule, title="제목 " + rule, severity=sev, category="web-attack", mitre="", src_ip=ip,
                 user=user, host=host, source="web", description="d", block=block, ts=ts or time.time())


class Clock:
    def __init__(self, t=None):
        self.t = t or time.time()

    def __call__(self):
        return self.t


class Hooks:
    rule_filter = hold_auto = gate = site_notes = None


class TestModelCases(unittest.TestCase):
    def setUp(self):
        self.cs = llm_models.cases({})

    def test_default_cases_ordered(self):
        self.assertEqual([c["key"] for c in self.cs], ["light", "standard", "high"])

    def test_recommend_by_ram_and_vram(self):
        rec = lambda ram, vram=0: (llm_models.recommend({"ram_gb": ram, "vram_gb": vram}, self.cs) or {}).get("key")  # noqa: E731
        self.assertIsNone(rec(4))
        self.assertEqual(rec(8), "light")
        self.assertEqual(rec(15.9), "standard")   # 16GB PC 는 15.9 로 보인다
        self.assertEqual(rec(31.8), "high")
        self.assertEqual(rec(8, 12), "high")      # 메모리는 작아도 그래픽 메모리가 크면
        self.assertEqual(rec(4, 6), "standard")

    def test_pick_installed(self):
        std = self.cs[1]
        pick = lambda names, rec=std: (llm_models.pick_installed(names, self.cs, rec) or {}).get("model")  # noqa: E731
        self.assertIsNone(pick([]))
        self.assertIsNone(pick(["llama3:8b"]))
        self.assertEqual(pick(["qwen3:4b"]), "qwen3:4b")                       # 권장보다 낮은 것만 있으면 그것
        self.assertEqual(pick(["qwen3:4b", "qwen2.5:7b"]), "qwen2.5:7b")       # 권장 이하에서 가장 높은 것
        self.assertEqual(pick(["qwen3:4b", "qwen2.5:14b"]), "qwen3:4b")        # 사양을 넘는 것은 뒤로
        self.assertEqual(pick(["qwen2.5:14b"]), "qwen2.5:14b")                 # 그것뿐이면 쓴다
        self.assertEqual(pick(["qwen3:4b"], None), "qwen3:4b")

    def test_custom_cases_and_bad_entries(self):
        cs = llm_models.cases({"models": [{"model": "big:1", "min_ram_gb": 64}, {"model": ""}, "x",
                                          {"model": "small:1", "min_ram_gb": "4"}, {"model": "bad", "min_ram_gb": "많이"}]})
        self.assertEqual([c["model"] for c in cs], ["small:1", "big:1"])

    def test_info_shape(self):
        d = llm_models.info({}, ["qwen2.5:7b"])
        self.assertEqual(len(d["cases"]), 3)
        self.assertTrue(next(c for c in d["cases"] if c["key"] == "standard")["installed"])
        self.assertIn("ram_gb", d["hardware"])

    def test_analyzer_auto_switches_to_installed_model(self):
        old = llm_models.hardware
        llm_models.hardware = lambda refresh=False: {"ram_gb": 16.0, "vram_gb": 0.0, "cpus": 4}
        try:
            st = Storage(os.path.join(tempfile.mkdtemp(), "t.db"))
            an = Analyzer({"llm": {"model": "auto", "base_url": "http://127.0.0.1:9"}}, st)
            self.assertTrue(an.auto_model)
            self.assertEqual(an.model, "qwen2.5:7b")
            an.client.models = lambda: ["qwen3:4b"]
            s = an.status(force=True)
            self.assertEqual(s["model"], "qwen3:4b")
            self.assertTrue(s["model_ready"])
            self.assertEqual(an.model_info()["current"], "qwen3:4b")
        finally:
            llm_models.hardware = old

    def test_analyzer_explicit_model_untouched(self):
        st = Storage(os.path.join(tempfile.mkdtemp(), "t.db"))
        an = Analyzer({"llm": {"model": "qwen2.5:14b", "base_url": "http://127.0.0.1:9"}}, st)
        an.client.models = lambda: ["qwen3:4b"]
        s = an.status(force=True)
        self.assertEqual(s["model"], "qwen2.5:14b")
        self.assertFalse(s["model_ready"])

    def test_low_spec_marks_status(self):
        old = llm_models.hardware
        llm_models.hardware = lambda refresh=False: {"ram_gb": 4.0, "vram_gb": 0.0, "cpus": 2}
        try:
            an = Analyzer({"llm": {"model": "auto"}}, Storage(os.path.join(tempfile.mkdtemp(), "t.db")))
            self.assertTrue(an.low_spec)
        finally:
            llm_models.hardware = old


class TestLearning(unittest.TestCase):
    def setUp(self):
        self.st = Storage(os.path.join(tempfile.mkdtemp(), "t.db"))
        self.clock = Clock()
        self.eng, self.resp, self.noti, self.an = Hooks(), Hooks(), Hooks(), Hooks()

    def lp(self, **c):
        return LearningPeriod({"learning": c}, self.st, self.eng, self.resp, self.noti, self.an, now=self.clock)

    def seed(self, rule="web.sqli", ip="203.0.113.7", days=3, status="false_positive", sev=2, per_day=1):
        ids = []
        for d in range(days):
            for _ in range(per_day):
                i = self.st.insert_alert(alert(rule, ip, sev, ts=self.clock.t + d * DAY + 60))
                if status:
                    self.st.set_status(i, status)
                ids.append(i)
        return ids

    def test_new_install_starts_active_and_ends(self):
        lp = self.lp(days=14)
        self.assertTrue(lp.active())
        self.assertEqual(lp.status()["day"], 1)
        self.clock.t += 13.5 * DAY
        self.assertTrue(lp.active())
        self.assertEqual(lp.status()["day"], 14)
        self.clock.t += DAY
        self.assertFalse(lp.active())
        self.assertFalse(self.lp(days=14).active())  # 다시 시작해도 상태가 유지된다

    def test_days_clamped(self):
        self.assertEqual(self.lp(days=1).days, 3)
        self.assertEqual(self.lp(days=999).days, 30)
        self.assertEqual(self.lp(days="x").days, 14)

    def test_existing_install_is_skipped(self):
        self.st.insert_alert(alert(ts=self.clock.t - 10 * DAY))
        lp = self.lp()
        self.assertFalse(lp.active())
        self.assertTrue(lp.status()["skipped"])
        lp.restart(7)
        self.assertTrue(lp.active())
        self.assertEqual(lp.status()["days"], 7)

    def test_disabled_installs_no_hooks(self):
        lp = self.lp(enabled=False)
        self.assertIsNone(self.eng.rule_filter)
        self.assertIsNone(self.resp.hold_auto)
        self.assertEqual(lp.status(), {"enabled": False})

    def test_mail_only_critical_during_learning(self):
        lp = self.lp()
        self.assertFalse(lp.allow_mail(3))
        self.assertTrue(lp.allow_mail(4))
        lp.finish()
        self.assertTrue(lp.allow_mail(2))

    def test_suggest_needs_human_false_positive_marks(self):
        lp = self.lp()
        self.seed(status=None, per_day=5)                      # 아무도 확인하지 않음
        self.clock.t += 4 * DAY
        s = lp.suggestions()
        self.assertEqual(s["hide"], [])
        self.assertEqual(len(s["review"]), 1)

    def test_suggest_and_apply(self):
        lp = self.lp()
        self.seed()                                            # 3일, 오탐 3건
        self.seed(rule="auth.x", ip="198.51.100.1", days=2)   # 이틀뿐
        ids = self.seed(rule="web.rce", ip="198.51.100.2")
        self.st.set_status(ids[0], "ack")                      # 한 번이라도 실제 대응이면 제안하지 않음
        self.seed(rule="web.crit", ip="198.51.100.3", sev=4)   # 심각 등급
        self.seed(rule="canary.touched", ip="198.51.100.4")    # 관제 자체의 경보
        self.clock.t += 4 * DAY
        keys = [s["key"] for s in lp.suggestions()["hide"]]
        self.assertEqual(keys, ["web.sqli|203.0.113.7"])
        self.assertEqual(lp.apply(["web.rce|198.51.100.2", "web.crit|198.51.100.3", "없는|키"], "admin"), [])
        self.assertEqual(lp.apply(keys, "admin"), keys)
        self.assertEqual(lp.suggestions()["hide"], [])
        self.assertTrue(self.eng.rule_filter(alert()))
        self.assertFalse(self.eng.rule_filter(alert(ip="203.0.113.8")))          # 다른 출발지는 그대로 울린다
        self.assertFalse(self.eng.rule_filter(alert(rule="web.xss")))
        self.assertFalse(self.eng.rule_filter(alert(sev=4)))                     # 심각은 숨기지 않는다
        st = lp.status()
        self.assertEqual(st["hidden"][0]["hidden_hits"], 1)
        self.assertEqual(st["hidden"][0]["by"], "admin")
        # 다시 시작해도 숨김이 유지된다
        self.assertTrue(self.lp().should_hide(alert()))

    def test_hidden_expires_and_restore(self):
        lp = self.lp(hide_days=30)
        self.seed()
        self.clock.t += 4 * DAY
        lp.apply(["web.sqli|203.0.113.7"])
        self.assertTrue(lp.restore("web.sqli|203.0.113.7"))
        self.assertFalse(lp.restore("web.sqli|203.0.113.7"))
        self.assertFalse(lp.should_hide(alert()))
        lp.apply(["web.sqli|203.0.113.7"])
        self.clock.t += 31 * DAY
        self.assertFalse(lp.should_hide(alert()))
        self.assertEqual(lp.status()["hidden"], [])

    def test_subject_falls_back_to_user_then_host(self):
        lp = self.lp()
        for d in range(3):
            i = self.st.insert_alert(alert("auth.sudo", None, 2, ts=self.clock.t + d * DAY + 5, user="backup"))
            self.st.set_status(i, "false_positive")
        self.clock.t += 4 * DAY
        self.assertEqual(lp.apply(["auth.sudo|backup"]), ["auth.sudo|backup"])
        self.assertTrue(lp.should_hide(alert("auth.sudo", None, user="backup")))
        self.assertFalse(lp.should_hide(alert("auth.sudo", None, user="root")))

    def test_notes_for_llm_are_numbers_only(self):
        lp = self.lp()
        ids = self.seed()
        a = self.st.get_alert(ids[-1])
        notes = lp.notes_for(a)
        self.assertTrue(any("오탐 2건" in n for n in notes), notes)   # 자기 자신은 뺀다
        self.assertTrue(any("익히는 기간" in n for n in notes))
        self.assertFalse(any("203.0.113.7" in n or "제목" in n for n in notes))
        self.assertEqual(lp.notes_for({"rule_id": "x"}), [])

    def test_auto_block_is_held_as_pending(self):
        resp = Responder({"ips": {"mode": "auto", "backend": "dryrun", "min_severity": "medium"}}, self.st)
        lp = LearningPeriod({"learning": {}}, self.st, self.eng, resp, self.noti, self.an, now=self.clock)
        a = alert(sev=3, block=True)
        resp.on_alert(a, self.st.insert_alert(a))
        self.assertEqual(len(self.st.list_pending()), 1)
        self.assertEqual(self.st.active_blocks(), [])
        self.assertEqual(lp.status()["pending_blocks"], 1)
        lp.finish()
        b = alert(ip="203.0.113.99", sev=3, block=True)
        resp.on_alert(b, self.st.insert_alert(b))
        for _ in range(50):
            if self.st.active_blocks():
                break
            time.sleep(0.05)
        self.assertEqual([x["ip"] for x in self.st.active_blocks()], ["203.0.113.99"])

    def test_manual_mode_not_changed(self):
        resp = Responder({"ips": {"mode": "manual", "backend": "dryrun"}}, self.st)
        LearningPeriod({"learning": {}}, self.st, self.eng, resp, self.noti, self.an, now=self.clock)
        a = alert(sev=3, block=True)
        resp.on_alert(a, self.st.insert_alert(a))
        self.assertEqual(self.st.list_pending(), [])


class TestWiring(unittest.TestCase):
    def test_build_wires_learning_and_engine_skips_hidden(self):
        import run
        tmp = tempfile.mkdtemp()
        cfg = {"server": {"host": "127.0.0.1", "port": 0, "password": "Test-Password-1"}, "database": os.path.join(tmp, "t.db"),
               "llm": {"enabled": False, "model": "auto"}, "ips": {"mode": "manual", "backend": "dryrun"},
               "sigma": {"enabled": False}, "fim": {"enabled": False}, "sca": {"enabled": False},
               "anomaly": {"enabled": False}, "agents": {"enabled": False}, "health": {"enabled": False},
               "backup": {"enabled": False}, "canary": {"enabled": False}, "patches": {"enabled": False},
               "integrity": {"enabled": False}, "event_log": {"enabled": False}, "incidents": {"enabled": False}}
        app, ctx = run.build(cfg, start_threads=False)
        lp, eng, st = ctx["extras"]["learning"], ctx["engine"], ctx["storage"]
        self.assertTrue(lp.active())
        self.assertIs(eng.rule_filter.__self__, lp)
        lp.state["hidden"]["web.sqli|203.0.113.7"] = {"rule_id": "web.sqli", "subject": "203.0.113.7",
                                                      "until": time.time() + 1000}
        self.assertIsNone(eng.raise_alert(alert()))
        self.assertIsNotNone(eng.raise_alert(alert(ip="203.0.113.8")))
        self.assertEqual(len(st.list_alerts()), 1)
        paths = {getattr(r, "path", "") for r in app.routes}
        for p in ("/api/learning", "/api/learning/apply", "/api/learning/restore", "/api/llm/models"):
            self.assertIn(p, paths)


if __name__ == "__main__":
    unittest.main()
