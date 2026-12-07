import os
import shutil
import sqlite3
import stat
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sels.fim import DEFAULT_PATHS_LINUX, DEFAULT_PATHS_WINDOWS, FIMMonitor  # noqa: E402


class FakeEngine:
    def __init__(self):
        self.alerts = []

    def raise_alert(self, a):
        self.alerts.append(a)


def write(p, data):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(data)


class TestFIM(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.watch = os.path.join(self.d, "watch")
        write(os.path.join(self.watch, "a.txt"), "hello")
        write(os.path.join(self.watch, "sub", "b.conf"), "x=1")
        write(os.path.join(self.watch, "skip.tmp"), "tmp")
        write(os.path.join(self.watch, "crit", "authorized_keys"), "ssh-ed25519 AAA")
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.lock = threading.RLock()
        self.engine = FakeEngine()

    def tearDown(self):
        for root, dirs, files in os.walk(self.d):
            for f in files:
                try:
                    os.chmod(os.path.join(root, f), stat.S_IWRITE | stat.S_IREAD)
                except OSError:
                    pass
        shutil.rmtree(self.d, ignore_errors=True)

    def mon(self, **kw):
        cfg = {"fim": {"paths": [self.watch], "exclude": ["*.tmp"], "interval": 60,
                       "critical_patterns": ["*/crit/*"], **kw}}
        return FIMMonitor(cfg, self.conn, self.lock, self.engine)

    def test_baseline_then_changes(self):
        m = self.mon()
        self.assertEqual(m.scan_once(), [])          # 기준선 생성: 경보 없음
        self.assertEqual(self.engine.alerts, [])
        self.assertEqual(m.status()["baseline_files"], 3)  # skip.tmp 제외
        self.assertEqual(m.scan_once(), [])          # 변화 없음

        write(os.path.join(self.watch, "a.txt"), "hello world")
        write(os.path.join(self.watch, "new.txt"), "new")
        os.remove(os.path.join(self.watch, "sub", "b.conf"))
        write(os.path.join(self.watch, "crit", "authorized_keys"), "ssh-ed25519 EVIL")
        write(os.path.join(self.watch, "other.tmp"), "ignored")
        ch = {(c["kind"], os.path.basename(c["path"])): c for c in m.scan_once()}
        self.assertEqual(set(ch), {("modified", "a.txt"), ("added", "new.txt"), ("deleted", "b.conf"),
                                   ("modified", "authorized_keys")})
        self.assertEqual(ch[("modified", "authorized_keys")]["severity"], 3)
        self.assertEqual(ch[("modified", "a.txt")]["severity"], 2)
        rules = sorted(a.rule_id for a in self.engine.alerts)
        self.assertEqual(rules, ["fim.added", "fim.deleted", "fim.modified", "fim.modified"])
        mod = [a for a in self.engine.alerts if "a.txt" in a.samples[0]["path"]][0]
        s = mod.samples[0]
        self.assertNotEqual(s["old_hash"], s["new_hash"])
        self.assertEqual((s["old_size"], s["new_size"]), (5, 11))
        self.assertIn("new_mtime", s)
        self.assertTrue(any(a.severity == 3 and a.title.startswith("중요") for a in self.engine.alerts))
        self.assertEqual(len(m.list_changes()), 4)
        self.assertEqual(m.scan_once(), [])

    def test_same_size_same_mtime_rehash_option(self):
        m = self.mon(always_hash=True)
        m.scan_once()
        p = os.path.join(self.watch, "a.txt")
        st = os.stat(p)
        write(p, "HELLO")  # 같은 크기
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertEqual([c["kind"] for c in m.scan_once()], ["modified"])

    def test_chmod(self):
        m = self.mon()
        m.scan_once()
        p = os.path.join(self.watch, "a.txt")
        os.chmod(p, stat.S_IREAD)  # Windows 에서도 읽기 전용 비트로 mode 가 바뀐다
        ch = m.scan_once()
        self.assertEqual(len(ch), 1)
        self.assertEqual(ch[0]["changed"], ["mode"])
        self.assertEqual(self.engine.alerts[0].title, "파일 권한/소유자 변경")
        self.assertIn("new_mode", self.engine.alerts[0].samples[0])

    def test_rate_limit_summary(self):
        m = self.mon(max_alerts_per_scan=3)
        m.scan_once()
        for i in range(10):
            write(os.path.join(self.watch, f"n{i}.txt"), str(i))
        self.assertEqual(len(m.scan_once()), 10)
        self.assertEqual(len(self.engine.alerts), 1)
        self.assertEqual(self.engine.alerts[0].rule_id, "fim.bulk")
        self.assertEqual(self.engine.alerts[0].count, 10)

    def test_max_size_and_max_files(self):
        m = self.mon(max_size_mb=0.000001)  # ~1바이트
        m.scan_once()
        with self.lock:
            hashes = [r[0] for r in self.conn.execute("SELECT sha256 FROM fim_baseline")]
        self.assertTrue(all(h == "skipped:size" for h in hashes))
        m2 = FIMMonitor({"fim": {"paths": [self.watch], "max_files": 1}}, sqlite3.connect(":memory:"),
                        threading.RLock(), self.engine)
        m2.scan_once()
        self.assertTrue(m2.last_scan["truncated"])
        self.assertEqual(m2.last_scan["files"], 1)
        self.assertEqual(m2.scan_once(), [])  # 잘린 검사는 삭제로 오인하지 않음

    def test_baseline_reset_and_persistence(self):
        m = self.mon()
        m.scan_once()
        m2 = self.mon()  # 같은 DB 로 재시작
        write(os.path.join(self.watch, "z.txt"), "z")
        self.assertEqual([c["kind"] for c in m2.scan_once()], ["added"])
        m2.baseline_reset()
        write(os.path.join(self.watch, "y.txt"), "y")
        self.assertEqual(m2.scan_once(), [])

    def test_webshell_and_single_file_path(self):
        www = os.path.join(self.d, "www")
        write(os.path.join(www, "index.html"), "hi")
        m = FIMMonitor({"fim": {"paths": [www], "webroot_patterns": ["*/www/*"]}}, self.conn, self.lock,
                       self.engine)
        m.scan_once()
        write(os.path.join(www, "up", "x.php"), "<?php system($_GET['c']); ?>")
        ch = m.scan_once()
        self.assertEqual(ch[0]["severity"], 4)
        self.assertIn("웹셸", self.engine.alerts[0].title)

    def test_missing_path_and_defaults(self):
        m = FIMMonitor({"paths": [os.path.join(self.d, "nope"), os.path.join(self.watch, "a.txt")]},
                       self.conn, self.lock, self.engine)
        m.scan_once()
        os.remove(os.path.join(self.watch, "a.txt"))
        self.assertEqual([c["kind"] for c in m.scan_once()], ["deleted"])
        self.assertIn("/etc/shadow", DEFAULT_PATHS_LINUX)
        self.assertTrue(any("hosts" in p for p in DEFAULT_PATHS_WINDOWS))


if __name__ == "__main__":
    unittest.main()
