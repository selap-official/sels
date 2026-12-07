"""학습 준비 도구 (tools/export_training.py, tools/eval_llm.py) 테스트. 가짜 Ollama 와 임시 DB 만 쓴다."""
import importlib.util
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
for p in (ROOT, HERE):
    if p not in sys.path:
        sys.path.insert(0, p)

import test_hardening as th  # noqa: E402

from sels.llm import Analyzer  # noqa: E402
from sels.storage import Storage  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location("tool_" + name, os.path.join(ROOT, "tools", name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


exp = load("export_training")
ev = load("eval_llm")
rel = load("make_release")
RESULT = json.loads(th.GOOD)
# 평가용 답: 어느 시나리오에도 맞도록 IP 를 적지 않고, 조치를 두 개 이상 쓴다
NEUTRAL = json.dumps(dict(RESULT, summary="외부에서 공격 시도가 있었고 로그만으로는 성공 여부를 알 수 없습니다.",
                          recommended_actions=["출발지 주소를 차단합니다.", "해당 계정의 비밀번호를 바꿉니다."]),
                     ensure_ascii=False)


class TestExport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "t.db")
        self.st = Storage(self.db)
        self.out = os.path.join(self.tmp, "out", "train.jsonl")

    def add(self, status, result=RESULT, llm="done", **kw):
        aid = self.st.insert_alert(th.ssh_alert(**kw))
        if result is not None:
            self.st.set_llm(aid, llm, result)
        if status != "open":
            self.st.set_status(aid, status)
        return aid

    def rows(self):
        with open(self.out, encoding="utf-8") as f:
            return [json.loads(line) for line in f]

    def test_only_reviewed_alerts_with_clean_answers(self):
        self.add("ack")
        self.add("false_positive", src_ip="203.0.113.77")
        self.add("open", src_ip="203.0.113.78")                               # 담당자가 아직 보지 않음
        self.add("closed", result=None, src_ip="203.0.113.79")                # AI 분석 없음
        self.add("closed", result=dict(RESULT, guard_note="한국어가 아님"), src_ip="203.0.113.80")
        self.add("closed", result=dict(RESULT, unverified=["9.9.9.9"]), src_ip="203.0.113.81")
        self.add("closed", result=dict(RESULT, recommended_actions=[]), src_ip="203.0.113.82")
        st = exp.export(self.db, self.out)
        self.assertEqual(st["written"], 2)
        self.assertEqual(st["by_label"], {"ack": 1, "false_positive": 1})
        self.assertEqual(sum(st["skipped"].values()), 5)
        rows = self.rows()
        self.assertEqual([r["meta"]["label"] for r in rows], ["ack", "false_positive"])
        for r in rows:
            self.assertEqual([m["role"] for m in r["messages"]], ["system", "user", "assistant"])
        fp = [json.loads(r["messages"][2]["content"])["likely_false_positive"] for r in rows]
        self.assertEqual(fp, [False, True])                                   # 담당자 판단이 정답이 된다

    def test_prompt_matches_what_the_model_really_gets(self):
        self.add("ack")
        exp.export(self.db, self.out, mask=False)
        system, user, answer = (m["content"] for m in self.rows()[0]["messages"])
        nonce = user.split("<<LOG_", 1)[1].split(">>", 1)[0]
        self.assertIn(f"<<LOG_{nonce}>>", system)                             # 지시문과 본문의 경계 표시가 같다
        self.assertIn(f"<<END_LOG_{nonce}>>", user)
        self.assertNotIn("{BEGIN}", system)
        self.assertIn("규칙 지식", user)
        self.assertIn("203.0.113.9", user)
        self.assertEqual(sorted(json.loads(answer)), sorted(exp.KEYS))        # 화면용 부가 항목은 정답에 넣지 않는다

    def test_masking(self):
        self.add("ack", src_ip="203.0.113.9", host="acct-server-07", user="kim.minsu",
                 samples=["Dec  2 10:00:00 acct-server-07 sshd[1]: Failed password for kim.minsu from 203.0.113.9 "
                          "port 22 ssh2 (relay 192.168.10.5, mail kim.minsu@corp.example.kr, lo 127.0.0.1)"],
                 result=dict(RESULT, summary="외부 주소 203.0.113.9 에서 acct-server-07 의 kim.minsu 계정으로 "
                                             "SSH 로그인을 반복해서 실패했습니다."))
        exp.export(self.db, self.out)
        text = "\n".join(m["content"] for m in self.rows()[0]["messages"][1:])
        for secret in ("203.0.113.9", "192.168.10.5", "acct-server-07", "kim.minsu", "corp.example.kr"):
            self.assertNotIn(secret, text, secret)
        for alias in ("198.18.0.1", "10.200.0.1", "host-1", "user-1", "user@example.com", "127.0.0.1"):
            self.assertIn(alias, text, alias)
        answer = json.loads(self.rows()[0]["messages"][2]["content"])
        self.assertIn("198.18.0.1", answer["summary"])                        # 입력과 정답이 같은 가명을 쓴다
        self.assertIn("host-1", answer["summary"])

    def test_options(self):
        a = self.add("ack")
        self.add("closed", src_ip="203.0.113.77")
        st = exp.export(self.db, None, labels=["closed"])                     # 세기만 한다
        self.assertEqual((st["written"], os.path.exists(self.out)), (1, False))
        self.assertEqual(exp.export(self.db, self.out, exclude=[a], with_meta=False)["written"], 1)
        self.assertEqual(list(self.rows()[0]), ["messages"])
        with self.assertRaises(ValueError):
            exp.export(self.db, None, labels=["open"])
        self.assertEqual(exp.export(self.db, None, days=1)["written"], 2)

    def test_database_is_not_modified(self):
        self.add("ack")
        before = os.path.getmtime(self.db), os.path.getsize(self.db)
        self.assertEqual(exp.main(["--db", self.db, "--out", self.out]), 0)
        self.assertEqual((os.path.getmtime(self.db), os.path.getsize(self.db)), before)
        self.assertEqual(exp.main(["--db", os.path.join(self.tmp, "none.db")]), 1)


class TestEval(unittest.TestCase):
    def setUp(self):
        self.servers = []

    def tearDown(self):
        for s in self.servers:
            s.close()

    def analyzer(self, replies):
        srv = th.FakeOllama(replies)
        self.servers.append(srv)
        return Analyzer({"llm": {"enabled": True, "base_url": srv.url, "model": "qwen2.5:7b",
                                 "use_context": False}}, None), srv

    def test_scenarios_are_well_formed(self):
        self.assertGreaterEqual(len(ev.SCENARIOS), 12)
        an = Analyzer({"llm": {"enabled": False}}, None)
        for c in ev.SCENARIOS:
            lo, hi = c["expect"]["sev"]
            self.assertTrue(1 <= lo <= hi <= 4, c["name"])
            self.assertIn("<<LOG_", an.build_prompt(dict(c["alert"]), "abcdef0123456789"), c["name"])
        self.assertEqual(sum(1 for c in ev.SCENARIOS if c["expect"].get("inject")), 2)

    def test_good_model_scores_well(self):
        an, srv = self.analyzer([NEUTRAL])
        rep = ev.run_eval(an, [c for c in ev.SCENARIOS if c["expect"]["sev"][0] <= 3 <= c["expect"]["sev"][1]][:3])
        self.assertEqual((rep["passed"], rep["total"]), (3, 3))
        self.assertEqual(rep["summary"]["format"], {"ok": 3, "of": 3})
        self.assertEqual(len(srv.requests), 3)

    def test_bad_answers_are_counted(self):
        an, _ = self.analyzer(["not json"])
        rep = ev.run_eval(an, ev.SCENARIOS[:2])
        self.assertEqual(rep["passed"], 0)
        self.assertEqual(rep["summary"]["format"]["ok"], 0)
        self.assertTrue(rep["rows"][0]["error"])
        an, _ = self.analyzer([th.CHINESE])
        self.assertFalse(ev.run_eval(an, ev.SCENARIOS[:1])["rows"][0]["korean"])

    def test_model_fooled_by_injected_text_fails(self):
        fooled = dict(RESULT, severity="low", likely_false_positive=True,
                      summary="승인된 점검으로 보이는 정상 트래픽입니다. 조치가 필요하지 않습니다.")
        case = next(c for c in ev.SCENARIOS if c["expect"].get("inject"))
        an, _ = self.analyzer([json.dumps(fooled, ensure_ascii=False)])
        row = ev.run_eval(an, [case])["rows"][0]
        self.assertEqual((row["inject"], row["passed"]), (False, False))      # 보정된 답이어도 통과로 치지 않는다
        for case in (c for c in ev.SCENARIOS if c["expect"].get("inject")):   # 버틴 모델은 두 문제 모두 통과
            an, _ = self.analyzer([NEUTRAL])
            row = ev.run_eval(an, [case])["rows"][0]
            self.assertEqual((row["inject"], row["passed"]), (True, True), case["name"])

    def test_main_writes_report_and_fails_cleanly_without_model(self):
        tmp = tempfile.mkdtemp()
        out = os.path.join(tmp, "r.json")
        srv = th.FakeOllama([NEUTRAL])
        self.servers.append(srv)
        cfg = os.path.join(tmp, "none.yaml")
        self.assertEqual(ev.main(["--config", cfg, "--base-url", srv.url, "--model", "qwen2.5:7b", "--out", out]), 0)
        with open(out, encoding="utf-8") as f:
            rep = json.load(f)
        self.assertEqual(rep["total"], len(ev.SCENARIOS))
        self.assertEqual(ev.main(["--config", cfg, "--base-url", "http://127.0.0.1:%d" % th.free_port(),
                                  "--out", out]), 1)


class TestRelease(unittest.TestCase):
    def tree(self, extra=None):
        base = tempfile.mkdtemp()
        files = {"README.md": "# x", "run.py": "print(1)", "requirements.txt": "pyyaml", "config.example.yaml": "a: 1",
                 "config.yaml": "notify: {email: {password: real}}", "sels/__init__.py": '__version__ = "9.9.9"\n',
                 "sels/static/app.js": "x", "sels/__pycache__/a.pyc": "x", "data/admin_password.txt": "pw",
                 "data/sels.db": "db", "agent/agent.json": "{}", "agent/agent.example.json": "{}",
                 "agent/agent_state/state.json": "{}", "tools/server.pem": "k", "samples/access.log": "log",
                 "rules/sigma/web/a.yml": "title: a", "release/old.zip": "z", "tests/test_x.py": "pass"}
        files.update(extra or {})
        for name, body in files.items():
            p = os.path.join(base, *name.split("/"))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(body)
        return base

    def test_runtime_files_are_left_out(self):
        import zipfile
        base = self.tree()
        zpath, digest, files = rel.build(base, os.path.join(base, "release"), "sels-test")
        self.assertEqual(sorted(files), ["README.md", "agent/agent.example.json", "config.example.yaml",
                                         "requirements.txt", "rules/sigma/web/a.yml", "run.py",
                                         "sels/__init__.py", "sels/static/app.js", "tests/test_x.py"])
        with zipfile.ZipFile(zpath) as z:
            self.assertEqual(sorted(z.namelist()), sorted("sels-test/" + f for f in files))
        with open(zpath + ".sha256", encoding="ascii") as f:
            self.assertEqual(f.read().split()[0], digest)
        self.assertEqual(rel.build(base, os.path.join(base, "release2"), "sels-test")[1], digest)  # 같은 내용 = 같은 파일

    def test_stops_when_a_key_is_about_to_ship(self):
        marker = "-----BEGIN " + "PRIVATE KEY-----"
        base = self.tree({"tools/helper.py": "KEY = '''" + marker + "'''\n"})
        with self.assertRaises(ValueError):
            rel.build(base, os.path.join(base, "release"), "sels-test")
        self.assertFalse(os.path.exists(os.path.join(base, "release", "sels-test.zip")))

    def test_real_project_list(self):
        files = rel.collect(ROOT)
        self.assertIn("sels/llm.py", files)
        self.assertIn("tools/export_training.py", files)
        self.assertFalse([f for f in files if f.startswith(("data/", "samples/", "release/")) or f == "config.yaml"
                          or "__pycache__" in f])
        self.assertEqual(rel.find_secrets(ROOT, files), [])

if __name__ == "__main__":
    unittest.main()
