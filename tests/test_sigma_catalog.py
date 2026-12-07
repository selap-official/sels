"""자체 Sigma 규칙 카탈로그(rules/catalog) 전체 검증.

tools/sigma_build.py 의 build(check=True) 를 그대로 돌린다: 형식·컴파일·match/nomatch·묶음 시험,
그리고 정상 로그 모음(tests/data/benign) 전체에서 오탐 0건. 카탈로그에 규칙이 없으면 건너뛴다.
    python -m unittest tests/test_sigma_catalog.py
"""
import glob
import os
import sys
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from tools import sigma_build  # noqa: E402


def _has_rules() -> bool:
    return any(os.path.getsize(p) > 0 for p in glob.glob(os.path.join(sigma_build.CATALOG, "**", "*.yml"), recursive=True))


class TestSigmaCatalog(unittest.TestCase):
    def test_benign_corpus_parses(self):
        if not os.path.isdir(sigma_build.BENIGN):
            self.skipTest("정상 로그 모음 없음")
        events = sigma_build.load_benign()  # 해석 못 하는 이벤트가 있으면 SystemExit
        self.assertGreater(len(events), 1000)

    def test_catalog_builds_clean(self):
        if not _has_rules():
            self.skipTest("rules/catalog 에 규칙이 아직 없음")
        res = sigma_build.build(check=True, quiet=True)
        lines = [f"{k}: {m}" for k, msgs in sorted(res["problems"].items()) for m in msgs]
        self.assertEqual(res["failed"], 0, f"문제 {res['failed']}개 규칙:\n" + "\n".join(lines[:40])
                         + (f"\n... 외 {len(lines) - 40}건" if len(lines) > 40 else ""))
        self.assertGreater(res["passed"], 0)


if __name__ == "__main__":
    unittest.main()
