"""나라 정보(IP 대역 → 나라) 목록을 받아 data/geo/ip-country.csv 로 저장한다.

    python tools/update_geoip.py            # 인터넷 주소 관리 기관 5곳의 공개 할당 현황 파일을 내려받음
    python tools/update_geoip.py --out 경로

이 도구를 실행할 때만 외부 통신을 한다(관제 화면의 '나라 정보 받기'와 같은 일). 폐쇄망이면 인터넷이 되는 PC 에서
실행해 만든 ip-country.csv 를 data/geo/ 에 복사하면 된다. 한 달에 한 번쯤 다시 받으면 충분하다.
"""
from __future__ import annotations

import argparse
import os
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

from sels.geo import GeoIP, SOURCES  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="SelS 나라 정보 받기")
    ap.add_argument("--out", default=os.path.join(BASE, "data", "geo", "ip-country.csv"))
    args = ap.parse_args()
    print("다음 주소에서 공개 할당 현황 파일을 받습니다:")
    for u in SOURCES.values():
        print("  " + u)
    r = GeoIP(args.out, enabled=False).update()
    print(r["message"])
    if r["ok"]:
        print("저장: " + args.out)
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
