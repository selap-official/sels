"""IP 주소가 어느 나라에 할당됐는지 찾는다 (PC 안에 받아 둔 목록만 사용, 조회할 때 외부 통신 없음).

목록은 인터넷 주소 관리 기관 5곳(APNIC·ARIN·RIPE·LACNIC·AFRINIC)이 공개하는 할당 현황 파일로 만든다.
  - 받는 방법: 관제 화면의 '나라 정보 받기' 또는 python tools/update_geoip.py  (그때만 외부 통신)
  - 저장 위치: data/geo/ip-country.csv  (시작주소,끝주소,나라코드 - 정수)
표시되는 나라는 '그 주소 대역을 등록한 나라'다. VPN·클라우드·프록시를 쓰면 실제 공격자의 위치와 다를 수 있다.
목록이 없으면 사내/외부만 구분하고 나라는 '확인 안 됨'으로 표시한다.
"""
from __future__ import annotations

import bisect
import ipaddress
import logging
import os
import threading
import time
import urllib.request

log = logging.getLogger("sels.geo")

SOURCES = {
    "apnic": "https://ftp.apnic.net/stats/apnic/delegated-apnic-latest",
    "arin": "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
    "ripencc": "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest",
    "lacnic": "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-latest",
    "afrinic": "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-latest",
}
MAX_BYTES = 40 * 1024 * 1024  # 파일 하나의 상한
# 사내로 보는 대역 (사설·루프백·링크로컬). 파이썬의 is_private 은 문서용 예시 대역까지 포함해서 쓰지 않는다.
INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                                              "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10")]
NAMES = {
    "KR": "대한민국", "US": "미국", "CN": "중국", "JP": "일본", "RU": "러시아", "DE": "독일", "FR": "프랑스", "GB": "영국",
    "NL": "네덜란드", "IN": "인도", "BR": "브라질", "VN": "베트남", "ID": "인도네시아", "TH": "태국", "SG": "싱가포르",
    "HK": "홍콩", "TW": "대만", "UA": "우크라이나", "TR": "튀르키예", "IR": "이란", "KP": "북한", "CA": "캐나다",
    "AU": "호주", "IT": "이탈리아", "ES": "스페인", "PL": "폴란드", "RO": "루마니아", "BG": "불가리아", "SE": "스웨덴",
    "CH": "스위스", "MX": "멕시코", "AR": "아르헨티나", "ZA": "남아프리카공화국", "EG": "이집트", "PK": "파키스탄",
    "BD": "방글라데시", "PH": "필리핀", "MY": "말레이시아", "KZ": "카자흐스탄", "IL": "이스라엘", "SA": "사우디아라비아",
    "AE": "아랍에미리트", "FI": "핀란드", "NO": "노르웨이", "DK": "덴마크", "IE": "아일랜드", "BE": "벨기에",
    "AT": "오스트리아", "CZ": "체코", "HU": "헝가리", "PT": "포르투갈", "GR": "그리스", "LT": "리투아니아",
    "LV": "라트비아", "EE": "에스토니아", "MD": "몰도바", "BY": "벨라루스", "RS": "세르비아", "CL": "칠레",
    "CO": "콜롬비아", "PE": "페루", "NG": "나이지리아", "KE": "케냐", "MA": "모로코", "NZ": "뉴질랜드",
    "SC": "세이셸", "PA": "파나마", "LU": "룩셈부르크", "IS": "아이슬란드", "MN": "몽골", "KH": "캄보디아",
}


def parse_ip(ip):
    """주소 문자열을 주소 객체로 (형식이 틀리면 None). IPv4 를 IPv6 로 감싼 주소(::ffff:192.168.1.10)는
    안의 IPv4 주소로 바꾼다. 사내 판정·나라 조회·관제 화면이 같은 주소를 같게 보도록 여기 한곳에서 한다."""
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a


def is_internal(ip) -> bool:
    """사내로 보는 대역(INTERNAL)의 주소인지. 감싼 주소는 안의 IPv4 로 본다."""
    a = parse_ip(ip)
    return a is not None and any(a.version == n.version and a in n for n in INTERNAL)


def parse_delegated(text: str) -> list[tuple[int, int, str]]:
    """할당 현황 파일 한 개 → [(시작, 끝, 나라코드)] (IPv4 만). 형식: 기관|KR|ipv4|1.11.0.0|65536|날짜|allocated"""
    out = []
    for line in text.splitlines():
        if not line or line[0] == "#":
            continue
        p = line.split("|")
        if len(p) < 7 or p[2] != "ipv4" or p[6] not in ("allocated", "assigned"):
            continue
        cc = p[1].strip().upper()
        if len(cc) != 2 or not cc.isalpha():
            continue
        try:
            start = int(ipaddress.IPv4Address(p[3]))
            n = int(p[4])
        except (ValueError, ipaddress.AddressValueError):
            continue
        if 0 < n <= 2 ** 24:
            out.append((start, start + n - 1, cc))
    return out


def merge(ranges: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """정렬하고, 이어지는 같은 나라 대역을 합친다."""
    out: list[list] = []
    for s, e, cc in sorted(ranges):
        if out and out[-1][2] == cc and s <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], e)
        elif out and s <= out[-1][1]:
            continue  # 겹치는 항목은 먼저 온 것을 쓴다
        else:
            out.append([s, e, cc])
    return [(s, e, cc) for s, e, cc in out]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _fetch(url: str, timeout: float = 60) -> str:
    if not url.startswith("https://"):
        raise ValueError("https 주소만 받습니다")
    op = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": "sels-geo"})
    with op.open(req, timeout=timeout) as r:
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("파일이 너무 큽니다")
    return data.decode("ascii", "replace")


class GeoIP:
    def __init__(self, path: str, enabled: bool = True):
        self.path, self.enabled = path, enabled
        self.lock = threading.Lock()
        self.starts: list[int] = []
        self.ends: list[int] = []
        self.codes: list[str] = []
        self.loaded = 0.0
        self.updating = False
        self.last_error = ""
        if enabled:
            self.load()

    def load(self) -> int:
        starts, ends, codes = [], [], []
        try:
            with open(self.path, encoding="ascii") as f:
                for line in f:
                    p = line.strip().split(",")
                    if len(p) == 3 and p[0].isdigit() and p[1].isdigit() and len(p[2]) == 2:
                        starts.append(int(p[0]))
                        ends.append(int(p[1]))
                        codes.append(p[2])
            mtime = os.path.getmtime(self.path)
        except OSError:
            mtime = 0.0
        with self.lock:
            self.starts, self.ends, self.codes, self.loaded = starts, ends, codes, mtime
        return len(starts)

    def lookup(self, ip) -> dict:
        """{'code': 'KR', 'name': '대한민국', 'kind': 'external'|'internal'|'unknown'}"""
        a = parse_ip(ip)
        if a is None:
            return {"code": "", "name": "주소 형식 오류", "kind": "unknown"}
        if any(a.version == n.version and a in n for n in INTERNAL):
            return {"code": "", "name": "사내", "kind": "internal"}
        if a.is_multicast or a.is_reserved or a.is_unspecified:
            return {"code": "", "name": "특수 주소", "kind": "unknown"}
        if isinstance(a, ipaddress.IPv4Address) and self.starts:
            n = int(a)
            i = bisect.bisect_right(self.starts, n) - 1
            if i >= 0 and n <= self.ends[i]:
                cc = self.codes[i]
                return {"code": cc, "name": NAMES.get(cc, cc), "kind": "external"}
        return {"code": "", "name": "확인 안 됨", "kind": "external"}

    def status(self) -> dict:
        return {"enabled": self.enabled, "ready": bool(self.starts), "ranges": len(self.starts),
                "updated": self.loaded or None, "updating": self.updating, "error": self.last_error,
                "note": "주소 대역을 등록한 나라입니다. VPN·클라우드를 거치면 실제 위치와 다를 수 있습니다."}

    def update(self, fetch=_fetch) -> dict:
        """공개 할당 현황 파일을 받아 목록을 새로 만든다 (이때만 외부 통신). 일부 기관만 받아도 저장한다."""
        if self.updating:
            return {"ok": False, "message": "이미 받는 중입니다"}
        self.updating = True
        try:
            ranges, failed = [], []
            for name, url in SOURCES.items():
                try:
                    got = parse_delegated(fetch(url))
                    if not got:
                        raise ValueError("내용이 비어 있음")
                    ranges += got
                except Exception as e:  # noqa: BLE001
                    failed.append(name)
                    log.warning("나라 정보 받기 실패 (%s): %s", name, e)
            if not ranges:
                self.last_error = "받지 못했습니다 (인터넷 연결 확인)"
                return {"ok": False, "message": self.last_error}
            merged = merge(ranges)
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="ascii", newline="\n") as f:
                for s, e, cc in merged:
                    f.write(f"{s},{e},{cc}\n")
            os.replace(tmp, self.path)
            n = self.load()
            self.last_error = ("일부 기관은 받지 못함: " + ", ".join(failed)) if failed else ""
            return {"ok": True, "ranges": n, "failed": failed,
                    "message": f"나라 정보 {n:,}개 대역을 받았습니다" + (f" (받지 못한 기관: {', '.join(failed)})" if failed else "")}
        finally:
            self.updating = False

    def update_async(self):
        threading.Thread(target=self.update, name="geo-update", daemon=True).start()


def from_config(cfg: dict, data_dir: str, base_dir: str | None = None) -> GeoIP:
    c = cfg.get("geoip") or {}
    p = c.get("path")
    if not p:
        p = os.path.join(data_dir, "geo", "ip-country.csv")
    elif not os.path.isabs(p):
        p = os.path.join(base_dir or os.path.dirname(data_dir), p)
    return GeoIP(p, bool(c.get("enabled", True)))


def age_days(g: GeoIP) -> float | None:
    return (time.time() - g.loaded) / 86400 if g.loaded else None
