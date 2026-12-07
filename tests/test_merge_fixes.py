"""회사판을 합치면서 손본 부분의 테스트: 느린 정규식 차단, 복원 파일 이름 제한, 인증서 설정, 명령 결과 재전송."""
import json
import os
import re
import sys
import tempfile
import time
import unittest
import zipfile

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)
sys.path.insert(0, os.path.join(BASE, "agent"))

from sels import sigma, tlscert  # noqa: E402
from sels.backup import restore  # noqa: E402
from sels.parsers import WebParser  # noqa: E402

WEB = '10.0.0.5 - - [04/Dec/2026:10:00:00 +0900] "GET {p} HTTP/1.1" {s} 512 "-" "Mozilla/5.0"'


class TestSlowRegex(unittest.TestCase):
    def test_quadratic_regex_gets_short_limit(self):
        rx = re.compile(r"(\w+|:)\s*\(\)\s*\{")  # 긴 단어에서 제곱으로 느려지는 모양
        self.assertEqual(sigma._re_limit(rx), sigma.RE_SLOW_INPUT)
        self.assertEqual(sigma._re_limit(re.compile(r"(?i)union\s+select")), sigma.RE_MAX_INPUT)

    def test_shipped_rules_stay_fast_on_long_lines(self):
        eng = sigma.SigmaEngine([os.path.join(BASE, "rules", "sigma")], min_level="low")
        eng.load()
        worst = 0.0
        for path in ("/" + "db" * 4000, "/" + "a.-" * 2600, "/?q=" + "a " * 3900, "/" + "../" * 2600):
            ev = WebParser()(WEB.format(p=path, s=404))
            best = 9.0
            for _ in range(3):  # 다른 일로 잠깐 느려진 것은 빼려고 가장 빠른 값을 쓴다
                t0 = time.perf_counter()
                eng.process(ev)
                best = min(best, time.perf_counter() - t0)
            worst = max(worst, best)
        self.assertLess(worst, 0.15, "긴 로그 한 줄에 규칙 전체가 0.15초 넘게 걸림")

    def test_fixed_rules_still_match(self):
        eng = sigma.SigmaEngine([os.path.join(BASE, "rules", "sigma")], min_level="low")
        eng.load()
        hit = [a.title for a in eng.process(WebParser()(WEB.format(p="/backup/site.sql.gz", s=200)))]
        self.assertTrue(hit, "DB 덤프 파일 노출 규칙이 더 이상 걸리지 않음")
        self.assertFalse(eng.process(WebParser()(WEB.format(p="/index.html", s=200))))


class TestRestoreNames(unittest.TestCase):
    def _zip(self, d, files):
        p = os.path.join(d, "b.zip")
        import hashlib
        with zipfile.ZipFile(p, "w") as z:
            man = {"files": {}}
            for name, data in files.items():
                z.writestr(name, data)
                man["files"][name] = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
            z.writestr("manifest.json", json.dumps(man))
        return p

    def test_unknown_names_refused(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "live", "sels.db")
            os.makedirs(os.path.dirname(db))
            for bad in ("run.py", "..\\run.py", "../x", "sub/sels.db", "sels.db-wal"):
                with self.assertRaises((ValueError, KeyError), msg=bad):
                    restore(self._zip(d, {bad: b"x"}), db)
            self.assertEqual(os.listdir(os.path.dirname(db)), [])

    def test_known_names_restored(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "live", "sels.db")
            os.makedirs(os.path.dirname(db))
            done = restore(self._zip(d, {"sels.db": b"data"}), db)
            self.assertEqual(done, [db])
            with open(db, "rb") as f:
                self.assertEqual(f.read(), b"data")


class TestTlsConfig(unittest.TestCase):
    def test_off(self):
        cfg = {"server": {"https": "off"}}
        self.assertIsNone(tlscert.prepare(cfg, BASE))
        self.assertEqual(cfg["server"]["scheme"], "http")

    def test_one_of_pair_is_error(self):
        for srv in ({"cert_file": "a.pem"}, {"ssl_keyfile": "k.pem"}):
            with self.assertRaises(SystemExit):
                tlscert.prepare({"server": dict(srv)}, BASE)

    def test_missing_file_is_error(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(SystemExit):
                tlscert.prepare({"server": {"ssl_certfile": "no.pem", "ssl_keyfile": "no.key"}}, d)

    def test_old_names_accepted(self):
        with tempfile.TemporaryDirectory() as d:
            info = tlscert.ensure_cert(os.path.join(d, "tls"), ["localhost"], bits=1024)
            cfg = {"server": {"ssl_certfile": info["cert"], "ssl_keyfile": info["key"]}}
            got = tlscert.prepare(cfg, d)
            self.assertEqual(got["fingerprint"], info["fingerprint"])
            self.assertFalse(got["self_signed"])
            self.assertEqual(cfg["server"]["scheme"], "https")


class TestLateFile(unittest.TestCase):
    """시작할 때 없던 로그 파일이 나중에 생기면 첫 줄부터 읽어야 한다 (설치 직후·로그 회전 직후에 놓치지 않게)."""

    class _Eng:
        def __init__(self):
            self.lines = []

        def ingest(self, parser, line, host=None):
            self.lines.append(line)

    def _tail(self, path, eng):
        from sels.collectors import FileTailer
        return FileTailer(path, "auth", eng, interval=0.01, state=None)

    def test_file_created_later_is_read_from_start(self):
        with tempfile.TemporaryDirectory() as d:
            p, eng = os.path.join(d, "late.log"), self._Eng()
            t = self._tail(p, eng)
            self.assertFalse(t.step())  # 아직 없음
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                f.write("first\nsecond\n")
            t.step()
            self.assertEqual(eng.lines, ["first", "second"])

    def test_existing_file_is_read_from_end(self):
        with tempfile.TemporaryDirectory() as d:
            p, eng = os.path.join(d, "old.log"), self._Eng()
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                f.write("old1\nold2\n")
            t = self._tail(p, eng)
            t.step()
            with open(p, "a", encoding="utf-8", newline="\n") as f:
                f.write("new\n")
            t.step()
            self.assertEqual(eng.lines, ["new"])


if __name__ == "__main__":
    unittest.main()