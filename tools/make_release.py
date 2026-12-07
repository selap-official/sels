#!/usr/bin/env python3
"""배포용 압축 파일 만들기.

    python tools/make_release.py            # release/sels-<버전>.zip 과 .sha256
    python tools/make_release.py --list     # 만들지 않고 들어갈 파일만 본다

운영하면서 생긴 파일이 배포본에 섞이지 않게 하는 것이 목적이다. 아래는 절대 넣지 않는다.
  data/ (DB, 관리자 비밀번호, 인증서)   config.yaml (메일 비밀번호 등 실제 설정)
  agent 의 agent.json · agent_state/     samples/ 의 로그   release/   __pycache__
  인증서·키 파일(*.pem, *.key, *.pfx …), DB 파일, 로그 파일
넣을 파일에 비밀번호·키처럼 보이는 줄이 있으면 만들지 않고 멈춘다.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
import zipfile

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOP_FILES = ["README.md", "LICENSE", "LICENSE.txt", "NOTICE", "TERMS.md", "THIRD_PARTY.md", "CHANGELOG.md", "requirements.txt", "run.py",
             "config.example.yaml", ".gitignore"]
TOP_DIRS = ["sels", "agent", "rules", "tools", "tests", "docs"]
SKIP_DIRS = {"__pycache__", "agent_state", "data", "release", ".git", ".venv", "venv", ".idea", ".vscode"}
SKIP_NAMES = {"config.yaml", "agent.json", "state.json", "admin_password.txt"}
SKIP_EXT = {".pyc", ".pyo", ".db", ".db-shm", ".db-wal", ".sqlite", ".log", ".pem", ".key", ".pfx", ".p12", ".crt",
            ".cer", ".jsonl", ".zip", ".bak", ".tmp", ".swp", ".cursor"}
TEXT_EXT = {".py", ".md", ".yaml", ".yml", ".json", ".txt", ".sh", ".ps1", ".js", ".css", ".html", ".example", ""}
# 실제 값이 들어간 것으로 보이는 줄 (예시 파일의 빈 값·설명은 걸리지 않는다)
SECRET_RES = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:xox[abp]-[A-Za-z0-9-]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9_-]{30,})"),
    re.compile(r"hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{16,}"),
    re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{30,}"),                      # 텔레그램 봇 토큰
]


def version() -> str:
    with open(os.path.join(BASE, "sels", "__init__.py"), encoding="utf-8") as f:
        m = re.search(r'__version__\s*=\s*"([^"]+)"', f.read())
    return m.group(1) if m else "0.0.0"


def wanted(name: str) -> bool:
    low = name.lower()
    return low not in SKIP_NAMES and not any(low.endswith(e) for e in SKIP_EXT)


def collect(base: str = BASE) -> list[str]:
    """배포본에 넣을 파일 (base 기준 상대 경로, / 구분)."""
    out = [n for n in TOP_FILES if os.path.isfile(os.path.join(base, n))]
    for top in TOP_DIRS:
        for root, dirs, files in os.walk(os.path.join(base, top)):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(root, d)))
            for n in sorted(files):
                p = os.path.join(root, n)
                if wanted(n) and os.path.isfile(p) and not os.path.islink(p):
                    out.append(os.path.relpath(p, base).replace(os.sep, "/"))
    return out


def find_secrets(base: str, files: list[str]) -> list[str]:
    hits = []
    for rel in files:
        if os.path.splitext(rel)[1].lower() not in TEXT_EXT or rel.startswith("tests/") or rel == "tools/make_release.py":
            continue
        try:
            with open(os.path.join(base, rel), encoding="utf-8", errors="replace") as f:
                for i, line in enumerate(f, 1):
                    if any(rx.search(line) for rx in SECRET_RES):
                        hits.append(f"{rel}:{i}")
        except OSError as e:
            hits.append(f"{rel}: 읽을 수 없음 ({e})")
    return hits


def build(base: str, out_dir: str, name: str | None = None) -> tuple[str, str, list[str]]:
    files = collect(base)
    hits = find_secrets(base, files)
    if hits:
        raise ValueError("비밀번호·키처럼 보이는 내용이 있어 멈췄습니다: " + ", ".join(hits[:10]))
    name = name or f"sels-{version()}"
    os.makedirs(out_dir, exist_ok=True)
    zpath = os.path.join(out_dir, name + ".zip")
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for rel in files:
            # 날짜를 고정해서, 같은 내용이면 언제 만들어도 같은 파일(같은 SHA-256)이 나오게 한다
            info = zipfile.ZipInfo(f"{name}/{rel}", date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o755 if rel.endswith((".sh", "run.py", "sels_agent.py")) else 0o644) << 16
            with open(os.path.join(base, rel), "rb") as f:
                z.writestr(info, f.read(), compresslevel=9)
    with open(zpath, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    with open(zpath + ".sha256", "w", encoding="ascii", newline="\n") as f:
        f.write(f"{digest}  {os.path.basename(zpath)}\n")
    return zpath, digest, files


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="SelS 배포용 압축 파일 만들기")
    ap.add_argument("--out-dir", default=os.path.join(BASE, "release"))
    ap.add_argument("--list", action="store_true", help="만들지 않고 들어갈 파일만 본다")
    args = ap.parse_args(argv)
    if args.list:
        for rel in collect(BASE):
            print(rel)
        return 0
    try:
        zpath, digest, files = build(BASE, args.out_dir)
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 1
    print(f"{zpath}  ({len(files)}개 파일, {os.path.getsize(zpath) / 1024:.0f} KB)")
    print(f"SHA-256: {digest}")
    if not any(f.upper().startswith(("LICENSE", "NOTICE")) for f in files):
        print("! LICENSE 파일이 없습니다. 무료 배포라도 이용 조건(라이선스)을 정해 넣는 것이 좋습니다.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
