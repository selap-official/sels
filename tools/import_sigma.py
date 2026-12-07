"""로컬에 내려받은 Sigma 규칙 저장소(예: SigmaHQ 체크아웃)에서 SelS 가 실행할 수 있는 규칙만 골라 복사한다.

사용법:
    python tools/import_sigma.py <원본 폴더> [--dest rules/sigma/imported] [--clean] [--dry-run]
                                 [--min-level low] [--no-experimental]

- 네트워크에 접속하지 않는다. 사용자가 직접 내려받은 폴더만 읽는다.
- 규칙 파일은 수정 없이 그대로 복사하므로 author/license/references 등 저작자 표시가 보존된다.
- 결과 보고서: <dest>/_import_report.json
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time
from collections import Counter

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sels.sigma import (LEVEL_RANK, SigmaError, SigmaRule, SigmaUnsupported,  # noqa: E402
                            iter_rule_docs)

DRL_NOTE = ("※ 안내: SigmaHQ 규칙은 Detection Rule License(DRL) 1.1 을 따릅니다. 규칙을 사용·재배포할 때 "
            "원 저작자 표시(author, 출처)를 반드시 유지해야 합니다. 가져온 파일은 수정 없이 복사되었습니다.")
ALLOWED_PRODUCTS = {"windows", "linux"}
ALLOWED_CATEGORIES = {"webserver", "process_creation", "ps_script"}
SKIP_DIRS = {".git", ".github", "deprecated", "unsupported", "tests", "rules-placeholder", "rules-compliance",
             "rules-dfir", "regression_data"}
LICENSE_NAMES = ("LICENSE", "LICENSE.md", "LICENSE.txt", "LICENSE.Detection.Rules.md", "DRL", "DRL.md")


def classify(path: str, min_level: str = "informational", allow_experimental: bool = True):
    """파일 하나를 검사해 (가져올지 여부, 이유) 를 돌려준다."""
    try:
        with open(path, encoding="utf-8-sig") as fh:
            docs = list(yaml.safe_load_all(fh))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return False, "YAML 오류"
    docs = [d for d in iter_rule_docs(docs)]
    if not docs:
        return False, "빈 파일"
    for d in docs:
        if not isinstance(d, dict):
            return False, "형식 오류"
        if "correlation" in d:
            return False, "상관(correlation) 규칙"
        if "detection" not in d:
            return False, "detection 없음"
        status = str(d.get("status") or "").lower()
        if status in ("deprecated", "unsupported"):
            return False, f"status: {status}"
        if not allow_experimental and status == "experimental":
            return False, "status: experimental"
        lvl = str(d.get("level") or "medium").lower()
        if LEVEL_RANK.get(lvl, 2) < LEVEL_RANK.get(min_level, 0):
            return False, "수준 미달"
        ls = d.get("logsource") or {}
        if not isinstance(ls, dict):
            return False, "logsource 오류"
        prod = str(ls.get("product") or "").lower()
        cat = str(ls.get("category") or "").lower()
        if prod not in ALLOWED_PRODUCTS and cat not in ALLOWED_CATEGORIES:
            return False, "대상 외 logsource"
        if prod and prod not in ALLOWED_PRODUCTS:
            return False, "대상 외 logsource"
        try:
            SigmaRule(d, path)
        except SigmaUnsupported as e:
            msg = str(e)
            if msg.startswith("집계"):
                return False, "집계 조건"
            if msg.startswith("지원하지 않는"):
                return False, "엔진 미지원 logsource"
            if "수정자" in msg:
                return False, "미지원 수정자"
            return False, "엔진 미지원 기능"
        except SigmaError:
            return False, "규칙 해석 오류"
        except Exception:  # noqa: BLE001
            return False, "규칙 해석 오류"
    return True, "가져옴"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="로컬 Sigma 규칙 폴더에서 SelS 지원 규칙만 가져오기 (네트워크 미사용)")
    ap.add_argument("src", help="규칙이 들어 있는 로컬 폴더 (예: 내려받은 SigmaHQ 저장소)")
    ap.add_argument("--dest", default=os.path.join(ROOT, "rules", "sigma", "imported"), help="복사할 위치")
    ap.add_argument("--clean", action="store_true", help="복사 전에 대상 폴더의 기존 규칙을 지움")
    ap.add_argument("--dry-run", action="store_true", help="복사하지 않고 집계만 출력")
    ap.add_argument("--min-level", default="informational", choices=list(LEVEL_RANK), help="가져올 최소 수준")
    ap.add_argument("--no-experimental", action="store_true", help="status: experimental 규칙 제외")
    args = ap.parse_args(argv)

    src = os.path.abspath(args.src)
    dest = os.path.abspath(args.dest)
    if not os.path.isdir(src):
        print(f"원본 폴더가 없습니다: {src}", file=sys.stderr)
        return 2
    if dest == src or dest.startswith(src + os.sep):
        print("대상 폴더가 원본 폴더 안에 있으면 안 됩니다.", file=sys.stderr)
        return 2

    if args.clean and not args.dry_run and os.path.isdir(dest):
        for root, _dirs, files in os.walk(dest):
            for fn in files:
                if fn.lower().endswith((".yml", ".yaml")):
                    os.remove(os.path.join(root, fn))

    reasons: Counter = Counter()
    imported, skipped = [], []
    for root, dirs, files in os.walk(src):
        dirs[:] = sorted(d for d in dirs if d.lower() not in SKIP_DIRS and not d.startswith("."))
        for fn in sorted(files):
            if not fn.lower().endswith((".yml", ".yaml")):
                continue
            path = os.path.join(root, fn)
            rel = os.path.relpath(path, src)
            ok, why = classify(path, args.min_level, not args.no_experimental)
            reasons[why] += 1
            if not ok:
                skipped.append({"file": rel, "reason": why})
                continue
            imported.append(rel)
            if not args.dry_run:
                out = os.path.join(dest, rel)
                os.makedirs(os.path.dirname(out), exist_ok=True)
                shutil.copyfile(path, out)  # 내용 그대로 복사 (저작자/라이선스 표시 보존)

    copied_licenses = []
    if not args.dry_run:
        os.makedirs(dest, exist_ok=True)
        for name in LICENSE_NAMES:
            p = os.path.join(src, name)
            if os.path.isfile(p):
                shutil.copyfile(p, os.path.join(dest, name))
                copied_licenses.append(name)
        with open(os.path.join(dest, "NOTICE.txt"), "w", encoding="utf-8") as fh:
            fh.write(DRL_NOTE + "\n\n원본 폴더: " + src + "\n가져온 시각: "
                     + time.strftime("%Y-%m-%d %H:%M:%S") + "\n")
        report = {"source": src, "dest": dest, "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                  "imported": len(imported), "skipped": len(skipped), "by_reason": dict(reasons),
                  "licenses_copied": copied_licenses, "imported_files": imported, "skipped_files": skipped}
        with open(os.path.join(dest, "_import_report.json"), "w", encoding="utf-8") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2)

    print(f"검사한 규칙 파일: {len(imported) + len(skipped)}개")
    print(f"가져온 규칙: {len(imported)}개" + (" (dry-run: 복사하지 않음)" if args.dry_run else f" -> {dest}"))
    print("사유별 집계:")
    for why, n in reasons.most_common():
        print(f"  {why}: {n}")
    if copied_licenses:
        print("라이선스 파일 복사: " + ", ".join(copied_licenses))
    print()
    print(DRL_NOTE)
    return 0


if __name__ == "__main__":
    sys.exit(main())
