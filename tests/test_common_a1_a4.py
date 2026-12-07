import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from datetime import date

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sels import assets, canary, integrity, patches  # noqa: E402


class FakeEngine:
    def __init__(self):
        self.alerts = []

    def raise_alert(self, a):
        self.alerts.append(a)
        return len(self.alerts)


def mem():
    return sqlite3.connect(":memory:", check_same_thread=False), threading.RLock()


# ====================================================================== A1 미끼 파일
class TestCanary(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.share = os.path.join(self.d, "share")
        os.makedirs(self.share)
        self.conn, self.lock = mem()
        self.engine = FakeEngine()
        self.triggered = []
        self.hidden = []
        self.mon = canary.CanaryMonitor({"canary": {"dirs": [self.share]}}, self.conn, self.lock, self.engine,
                                        on_trigger=self.triggered.append, system="windows",
                                        hider=self.hidden.append)

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_deploy_and_quiet(self):
        made = self.mon.deploy()
        self.assertEqual(len(made), len(canary.DEFAULT_FILES))
        self.assertEqual(sorted(self.hidden), sorted(made))
        self.assertEqual(self.mon.check(), [])
        self.assertEqual(self.mon.deploy(), [])  # 두 번째는 아무것도 안 만듦
        self.assertEqual(self.engine.alerts, [])

    def test_xlsx_is_valid_zip(self):
        import zipfile
        self.mon.deploy()
        p = os.path.join(self.share, "_0000_급여대장_2026.xlsx")
        with zipfile.ZipFile(p) as z:
            self.assertIn("xl/workbook.xml", z.namelist())

    def test_modify_triggers_once(self):
        made = self.mon.deploy()
        with open(made[0], "wb") as f:
            f.write(os.urandom(64))
        hits = self.mon.check()
        self.assertEqual(len(hits), 1)
        self.assertIn("암호화", hits[0]["reason"])
        self.assertEqual(len(self.engine.alerts), 1)
        a = self.engine.alerts[0]
        self.assertEqual((a.rule_id, a.severity, a.mitre), ("canary.ransomware", 4, "T1486"))
        self.assertEqual(len(self.triggered), 1)
        self.assertEqual(self.mon.check(), [])  # 다시 울리지 않음
        self.assertEqual(self.mon.status()["tripped"], 1)

    def test_rename_and_delete(self):
        made = self.mon.deploy()
        os.rename(made[0], made[0] + ".locked")
        os.remove(made[1])
        hits = {os.path.basename(h["path"]): h["reason"] for h in self.mon.check()}
        self.assertIn(".locked", hits[os.path.basename(made[0])])
        self.assertEqual(hits[os.path.basename(made[1])], "삭제됨")
        self.assertEqual(len(self.engine.alerts), 1)  # 한 번에 묶어서 경보 1건

    def test_rearm(self):
        made = self.mon.deploy()
        with open(made[0], "ab") as f:
            f.write(b"x")
        self.mon.check()
        again = self.mon.rearm()
        self.assertEqual(again, [made[0]])
        self.assertEqual(self.mon.status()["tripped"], 0)
        self.assertEqual(self.mon.check(), [])

    def test_never_overwrites_user_file(self):
        name = next(iter(canary.DEFAULT_FILES))
        p = os.path.join(self.share, name)
        with open(p, "w", encoding="utf-8") as f:
            f.write("진짜 사용자 파일")
        made = self.mon.deploy()
        self.assertNotIn(p, made)
        with open(p, encoding="utf-8") as f:
            self.assertEqual(f.read(), "진짜 사용자 파일")

    def test_missing_dir_and_disabled(self):
        conn, lock = mem()
        m = canary.CanaryMonitor({"canary": {"dirs": [os.path.join(self.d, "nope")], "enabled": False}}, conn, lock)
        self.assertEqual(m.deploy(), [])
        m.start()  # enabled False -> 아무것도 안 함
        self.assertFalse(m.enabled)


# ====================================================================== A4 해시 체인
class TestIntegrity(unittest.TestCase):
    def setUp(self):
        self.conn, self.lock = mem()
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
        for i in range(5):
            self.alert(self.now - 100 + i, f"t{i}")
            self.audit(self.now - 50 + i, f"a{i}")

    def alert(self, ts, title):
        self.conn.execute("INSERT INTO alerts(ts,last_ts,rule_id,title,severity,category,host,source,count) "
                          "VALUES(?,?,?,?,?,?,?,?,1)", (ts, ts, "r", title, 2, "c", "h", "s"))

    def audit(self, ts, action):
        self.conn.execute("INSERT INTO audit_log(ts,username,ip,action,target,detail,ok) VALUES(?,?,?,?,?,?,1)",
                          (ts, "admin", "127.0.0.1", action, "", "{}"))

    def test_clean_chain(self):
        self.assertEqual(self.ch.sweep(), 10)
        self.assertEqual(self.ch.sweep(), 0)
        r = self.ch.verify()
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["checked"], 10)
        # 바뀌어도 되는 칸(상태·횟수)은 문제 아님
        self.conn.execute("UPDATE alerts SET status='closed', count=9, last_ts=? WHERE id=1", (self.now,))
        self.assertTrue(self.ch.verify()["ok"])
        self.assertEqual(self.engine.alerts, [])

    def test_tamper_detected(self):
        self.ch.sweep()
        self.conn.execute("UPDATE alerts SET title='숨김' WHERE id=2")
        self.conn.execute("DELETE FROM audit_log WHERE id=3")
        r = self.ch.verify()
        self.assertFalse(r["ok"])
        txt = " ".join(p["problem"] for p in r["problems"])
        self.assertIn("경보 #2 내용이 고쳐짐", txt)
        self.assertIn("작업 기록 #3 가 지워짐", txt)
        self.assertEqual(len(self.engine.alerts), 1)
        self.assertEqual(self.engine.alerts[0].rule_id, "soc.integrity")
        self.ch.verify()
        self.assertEqual(len(self.engine.alerts), 1)  # 같은 문제로 반복 경보 없음

    def test_chain_row_tamper(self):
        self.ch.sweep()
        self.conn.execute("DELETE FROM chain WHERE seq=4")
        r = self.ch.verify()
        self.assertFalse(r["ok"])
        self.assertTrue(any("지워짐" in p["problem"] and "사슬" in p["problem"] for p in r["problems"]))

    def test_anchor(self):
        self.ch.sweep()
        h = self.ch.head()
        self.assertIn(h["digest"], self.ch.anchor_text())
        self.assertTrue(self.ch.verify(h["seq"], h["digest"].upper())["ok"])
        # 사슬을 통째로 다시 만든 경우: 원본 행을 고치고 사슬 재생성
        self.conn.execute("UPDATE alerts SET title='위조' WHERE id=1")
        self.conn.execute("DELETE FROM chain")
        self.conn.execute("DELETE FROM chain_meta")
        r = self.ch.verify(h["seq"], h["digest"])
        self.assertTrue(r["ok"] is False and r["anchor_ok"] is False)

    def test_retention_delete_is_ok(self):
        self.alert(self.now - 100 * 86400, "old")
        self.ch.sweep()
        self.conn.execute("DELETE FROM alerts WHERE title='old'")
        self.assertTrue(self.ch.verify()["ok"])

    def test_prune(self):
        self.ch.sweep()
        self.now += 10
        self.alert(self.now, "new")
        self.ch.sweep()
        self.assertEqual(self.ch.prune(self.now), 10)
        r = self.ch.verify()
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["checked"], 1)


# ====================================================================== A3 자산
class FakeRegistry:
    def list_agents(self):
        return [{"id": "a1", "hostname": "WEB01", "os": "Linux", "last_seen": 1000.0, "last_ip": "10.0.0.5",
                 "disabled": False, "online": True},
                {"id": "a2", "hostname": "FILESRV", "os": "Windows", "last_seen": 500.0, "last_ip": "10.0.0.6",
                 "disabled": False, "online": False}]


class FakeEventLog:
    def __init__(self):
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.lock = threading.RLock()
        self.db.execute("CREATE TABLE events(id INTEGER PRIMARY KEY, ts REAL, source TEXT, host TEXT, src_ip TEXT, "
                        "user TEXT, message TEXT, raw TEXT)")
        rows = [(900, "syslog", "web01", "10.0.0.20"), (950, "syslog", "web01", "10.0.0.20"),
                (960, "wineventlog", "FILESRV", "192.168.1.30"), (970, "syslog", "router1", "8.8.8.8"),
                (980, "m365", "m365", "10.0.0.99"), (990, "syslog", "web01", "10.0.0.6")]
        for ts, s, h, ip in rows:
            self.db.execute("INSERT INTO events(ts,source,host,src_ip) VALUES(?,?,?,?)", (ts, s, h, ip))


class TestAssets(unittest.TestCase):
    def setUp(self):
        self.conn, self.lock = mem()
        self.inv = assets.AssetInventory({}, self.conn, self.lock, FakeRegistry(), FakeEventLog(),
                                         hostname="SOC", local_addrs={"127.0.0.1", "10.0.0.1"}, clock=lambda: 1000.0)

    def test_build(self):
        r = self.inv.build(1)
        by = {a["key"]: a for a in r["assets"]}
        self.assertEqual(by["host:soc"]["state"], "monitored")
        self.assertEqual(by["host:web01"]["state"], "monitored")
        self.assertIn("에이전트", by["host:web01"]["via"])
        self.assertEqual(by["host:filesrv"]["state"], "offline")
        self.assertIn("host:router1", by)
        self.assertNotIn("host:m365", by)
        self.assertEqual(by["ip:10.0.0.20"]["state"], "unmonitored")
        self.assertEqual(by["ip:192.168.1.30"]["seen_on"], ["FILESRV"])
        self.assertNotIn("ip:8.8.8.8", by)  # 외부 IP 제외
        self.assertNotIn("ip:10.0.0.6", by)  # 에이전트 IP 는 이미 아는 장비
        self.assertEqual(r["summary"]["offline"], 1)
        titles = [i["title"] for i in r["issues"]]
        self.assertTrue(any("감시되지 않는 내부 장비 3대" in t for t in titles), titles)  # .20, .30, .99
        self.assertEqual(r["assets"][0]["state"], "offline")

    def test_meta_ignore(self):
        self.inv.set_meta("ip:10.0.0.20", name="회계 PC", owner="김", importance="high")
        self.inv.set_meta("ip:10.0.0.20", ignored=True)
        self.inv.set_meta("ip:192.168.1.30", ignored=True)
        self.inv.set_meta("ip:10.0.0.99", ignored=True)
        r = self.inv.build(1)
        a = next(x for x in r["assets"] if x["key"] == "ip:10.0.0.20")
        self.assertEqual((a["name"], a["importance"], a["ignored"]), ("회계 PC", "high", True))
        self.assertEqual(r["summary"]["unmonitored"], 0)
        self.assertEqual(r["summary"]["ignored"], 3)
        with self.assertRaises(ValueError):
            self.inv.set_meta("ip:1", importance="bogus")

    def test_no_eventlog(self):
        inv = assets.AssetInventory({}, *mem(), registry=None, eventlog=None, hostname="x", local_addrs=set())
        r = inv.build()
        self.assertEqual(r["summary"]["total"], 1)


# ====================================================================== A2 패치
def fake_runner(table):
    def run(argv, timeout):
        key = " ".join(argv)
        for k, v in table.items():
            if key.startswith(k) or (argv[0] == "powershell" and k in argv[-1]):
                return v
        return None, ""
    return run


class TestPatches(unittest.TestCase):
    TODAY = date(2026, 12, 4)

    def test_vtuple(self):
        self.assertLess(patches.vtuple("8.9p1"), patches.vtuple("9.8p1"))
        self.assertLess(patches.vtuple("1.0.1f"), patches.vtuple("1.0.1g"))
        self.assertEqual(patches.vtuple("2.4.49"), (2, 4, 49, 0))
        self.assertGreater(patches.vtuple("1.9.5p2"), patches.vtuple("1.9.5"))

    def test_win_eos(self):
        r = patches.win_eos({"CurrentBuild": "19045", "UBR": 1, "ProductName": "Windows 10 Pro"}, self.TODAY)
        self.assertEqual((r["status"], r["severity"]), ("fail", 4))
        self.assertIn("ESU", r["remediation"])
        r = patches.win_eos({"CurrentBuild": "26200", "ProductName": "Windows 11 Pro"}, self.TODAY)
        self.assertEqual(r["status"], "pass")
        r = patches.win_eos({"CurrentBuild": "20348", "ProductName": "Windows Server 2022 Standard",
                             "InstallationType": "Server"}, self.TODAY)
        self.assertEqual(r["status"], "pass")
        r = patches.win_eos({"CurrentBuild": "9600", "ProductName": "Windows Server 2012 R2"}, self.TODAY)
        self.assertEqual(r["status"], "fail")
        self.assertEqual(patches.win_eos({}, self.TODAY)["status"], "na")

    def test_linux_eos(self):
        f = lambda t: patches.linux_eos(patches.parse_os_release(t), self.TODAY)  # noqa: E731
        self.assertEqual(f('ID=ubuntu\nVERSION_ID="20.04"\n')["status"], "fail")
        self.assertEqual(f('ID=ubuntu\nVERSION_ID="24.04"\n')["status"], "pass")
        self.assertEqual(f('ID=centos\nVERSION_ID="7"\n')["severity"], 4)
        self.assertEqual(f('ID="rocky"\nVERSION_ID="9.4"\n')["status"], "pass")
        self.assertEqual(f('ID=debian\nVERSION_ID="11"\n')["status"], "fail")
        self.assertEqual(f('ID=ubuntu\nVERSION_ID="25.04"\n')["status"], "fail")  # 비 LTS 9개월
        self.assertEqual(f('ID=weird\nVERSION_ID="1"\n')["status"], "na")

    def test_win_pending(self):
        r = patches.win_pending('{"n":2,"u":[{"t":"2026-11 누적 보안 업데이트","s":"Critical","c":"Security Updates"},'
                                '{"t":"Defender","s":"","c":"Definition Updates"}]}')
        self.assertEqual((r["status"], r["severity"]), ("fail", 4))
        self.assertEqual(patches.win_pending('{"n":0,"u":[]}')["status"], "pass")
        self.assertEqual(patches.win_pending("garbage")["status"], "na")
        self.assertEqual(patches.age_finding(date(2026, 8, 1), self.TODAY)["status"], "fail")
        self.assertEqual(patches.age_finding(date(2026, 11, 20), self.TODAY)["status"], "pass")

    def test_software(self):
        ctx = patches.Ctx(runner=fake_runner({
            "ssh -V": (0, "OpenSSH_9.6p1, OpenSSL 3.0.13 30 Jan 2024"),
            "sudo -V": (0, "Sudo version 1.9.15p5\nSudoers policy plugin version 1.9.15p5"),
            "apache2 -v": (0, "Server version: Apache/2.4.49 (Unix)"),
            "openssl version": (0, "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)"),
            "php -v": (0, "PHP 8.3.6 (cli)"),
        }), exists=lambda p: False, system="linux", today=self.TODAY)
        res = {r["id"]: r for r in patches.software_checks(ctx)}
        self.assertEqual(res["openssh_regresshion"]["status"], "fail")
        self.assertEqual(res["sudo_chroot"]["status"], "fail")
        self.assertEqual(res["sudo_baron"]["status"], "pass")
        self.assertEqual(res["apache_traversal"]["status"], "fail")
        self.assertEqual(res["openssl_eol"]["status"], "fail")
        self.assertNotIn("php_cgi_windows", res)  # 리눅스에선 해당 없음
        self.assertEqual(res["php_eol"]["status"], "pass")
        self.assertNotIn("nginx_resolver", res)  # 설치 안 됨

    def test_distro_build_is_review(self):
        ctx = patches.Ctx(runner=fake_runner({"ssh -V": (0, "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13")}),
                          exists=lambda p: False, system="linux")
        r = next(x for x in patches.software_checks(ctx) if x["id"] == "openssh_regresshion")
        self.assertEqual(r["status"], "review")

    def test_log4j(self):
        def walker(root):
            yield root, ["app", ".git"], []
            yield os.path.join(root, "app"), [], ["log4j-core-2.14.1.jar", "log4j-core-2.16.0.jar",
                                                  "log4j-core-2.17.2.jar", "log4j-1.2.17.jar", "log4j-core-2.12.2.jar"]
        ctx = patches.Ctx(exists=lambda p: p == "/opt", walker=walker, system="linux")
        ids = sorted(r["id"] for r in patches.log4j_checks(ctx))
        self.assertEqual(ids, ["log4j1", "log4j_old", "log4shell"])

    def test_linux_pending_and_reboot(self):
        apt = ("Listing...\nopenssl/noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]\n"
               "vim/noble-updates 2:9.1 amd64 [upgradable from: 2:9.0]\n")
        ctx = patches.Ctx(runner=fake_runner({"apt list": (0, apt), "uname -r": (0, "6.8.0-45-generic\n")}),
                          exists=lambda p: p in ("/usr/bin/apt", "/run/reboot-required"), system="linux")
        r = patches.linux_pending(ctx)
        self.assertEqual(r["status"], "fail")
        self.assertIn("보안 1개", r["evidence"])
        self.assertEqual(patches.linux_reboot(ctx)["status"], "fail")
        dnf = "openssl.x86_64   1:3.0.7-28.el9   baseos\nkernel.x86_64  5.14.0-500.el9  baseos\n"
        ctx2 = patches.Ctx(runner=fake_runner({"dnf -q check-update": (100, dnf),
                                               "dnf -q updateinfo": (0, "RLSA-2026:1 Important/Sec. openssl\n")}),
                           exists=lambda p: p == "/usr/bin/dnf", system="linux")
        r2 = patches.linux_pending(ctx2)
        self.assertIn("업그레이드 대기 2개 (보안 1개)", r2["evidence"])

    def test_checker_run_alerts_once_per_day(self):
        conn, lock = mem()
        eng = FakeEngine()
        ctx = patches.Ctx(runner=fake_runner({"ssh -V": (0, "OpenSSH_9.6p1"), "uname -r": (0, "6.1\n")}),
                          reader=lambda p: 'ID=ubuntu\nVERSION_ID="18.04"\n', exists=lambda p: False,
                          system="linux", today=self.TODAY)
        pc = patches.PatchChecker({"patches": {"scan_log4j": False}}, conn, lock, eng, ctx=ctx,
                                  clock=lambda: 1_796_000_000.0)
        r = pc.run()
        self.assertTrue(r["ok"])
        self.assertEqual(r["summary"]["critical"], 2)  # OS 지원 종료 + OpenSSH
        self.assertEqual(sorted(a.rule_id for a in eng.alerts), ["patch.openssh_regresshion", "patch.os_eos"])
        pc.run()
        self.assertEqual(len(eng.alerts), 2)
        last = pc.latest()
        self.assertEqual(last["platform"], "linux")
        self.assertTrue(any(x["id"] == "pending_updates" for x in last["results"]))

    def test_windows_collect(self):
        conn, lock = mem()
        ctx = patches.Ctx(runner=fake_runner({
            "CurrentVersion": (0, '{"ProductName":"Windows 10 Pro","CurrentBuild":"19045","UBR":5000}'),
            "QueryHistory": (0, '{"d":"2026-11-15","Title":"x"}'),
            "IsInstalled=0": (0, '{"n":0,"u":[]}'),
        }), exists=lambda p: False, system="windows", today=self.TODAY)
        pc = patches.PatchChecker({"patches": {"scan_log4j": False}}, conn, lock, None, ctx=ctx)
        res = {r["id"]: r["status"] for r in pc.collect()}
        self.assertEqual(res, {"os_eos": "fail", "update_age": "pass", "pending_updates": "pass"})


# ====================================================================== API 등록
class TestRoutes(unittest.TestCase):
    def test_register(self):
        try:
            from fastapi import FastAPI
            from fastapi.testclient import TestClient
        except ImportError:
            self.skipTest("fastapi 없음")
        app = FastAPI()
        audits = []
        deps = {"V": [], "AN": [], "AD": [], "audit": lambda *a, **k: audits.append(a)}
        d = tempfile.mkdtemp()
        try:
            c1, l1 = mem()
            mon = canary.CanaryMonitor({"canary": {"dirs": [d]}}, c1, l1, hider=lambda p: None)
            canary.register(app, mon, deps)
            c2, l2 = mem()
            c2.execute("CREATE TABLE alerts(id INTEGER PRIMARY KEY, ts REAL, rule_id TEXT, title TEXT, severity INT, "
                       "category TEXT, mitre TEXT, src_ip TEXT, user TEXT, host TEXT, source TEXT)")
            ch = integrity.IntegrityChain({}, c2, l2)
            integrity.register(app, ch, deps)
            c3, l3 = mem()
            assets.register(app, assets.AssetInventory({}, c3, l3, hostname="h", local_addrs=set()), deps)
            c4, l4 = mem()
            ctx = patches.Ctx(runner=lambda a, t: (None, ""), reader=lambda p: "", exists=lambda p: False,
                              system="linux")
            patches.register(app, patches.PatchChecker({}, c4, l4, ctx=ctx), deps)
            cl = TestClient(app)
            self.assertTrue(cl.post("/api/canary/rearm").json()["ok"])
            self.assertEqual(len(cl.get("/api/canary").json()["files"]), len(canary.DEFAULT_FILES))
            self.assertTrue(cl.post("/api/integrity/verify", json={}).json()["ok"])
            self.assertEqual(cl.get("/api/integrity").json()["head"]["seq"], 0)
            self.assertEqual(cl.get("/api/assets").json()["summary"]["total"], 1)
            self.assertEqual(cl.post("/api/assets/ip:10.0.0.9", json={"ignored": True}).json(), {"ok": True})
            self.assertEqual(cl.post("/api/assets/bad", json={}).status_code, 400)
            self.assertTrue(cl.post("/api/patches/run").json()["ok"])
            for _ in range(50):
                if cl.get("/api/patches/latest").json().get("ts"):
                    break
                time.sleep(0.05)
            self.assertIn("results", cl.get("/api/patches/latest").json())
            self.assertGreaterEqual(len(audits), 4)
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
