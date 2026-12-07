"""위협 정보(Threat Intelligence) — 선택 기능, 기본 꺼짐.

개인정보 보호: threat_intel.enabled 가 true 가 아니면 어떤 네트워크 요청도 하지 않고 IP 를 외부로 보내지 않는다.

(a) 차단 목록 피드: 설정한 URL 에서 IP/CIDR 목록을 주기적으로 내려받아(https 만, 20MB 상한,
    ETag/Last-Modified 캐시) SQLite 에 저장하고, 정렬된 구간 + 이진 탐색으로 빠르게 대조한다.
    수동 허용(allow)/거부(deny) 목록도 지원한다.
(b) AbuseIPDB 조회(선택): 환경 변수 SELS_ABUSEIPDB_KEY 가 있고 abuseipdb.enabled 일 때만.
    공인 IP 만, 24시간 캐시, 하루 호출 수 제한. enrich(ip) 또는 경보 훅(on_alert)으로 사용.
(c) 엔진 플러그인 process(ev): 출발지 IP 가 피드에 있으면 경보 'ti.<피드이름>'.
"""
from __future__ import annotations

import bisect
import csv
import io
import ipaddress
import json
import logging
import os
import queue
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .models import Alert, Event, sev_value
from .playbook import is_internal

log = logging.getLogger("sels.threatintel")

MAX_BYTES = 20 * 1024 * 1024
FORMATS = ("plain", "cidr", "spamhaus_drop", "csv")
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
USER_AGENT = "SelS-ThreatIntel/1.0"
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS ti_feeds(
  name TEXT PRIMARY KEY, url TEXT, etag TEXT, last_modified TEXT, fetched_ts REAL, ok_ts REAL,
  status TEXT, count INTEGER, body TEXT);
CREATE TABLE IF NOT EXISTS ti_cache(ip TEXT PRIMARY KEY, ts REAL, data TEXT);
CREATE TABLE IF NOT EXISTS ti_meta(k TEXT PRIMARY KEY, v TEXT);
"""


class FeedError(Exception):
    pass


# ================================================================ IP/CIDR 대조기
class IPMatcher:
    """IPv4/IPv6 네트워크 목록을 정렬·병합된 정수 구간으로 저장하고 bisect 로 찾는다."""

    def __init__(self, nets=()):
        self._iv: dict[int, tuple[list[int], list[int]]] = {4: ([], []), 6: ([], [])}
        self.count = 0
        self.build(nets)

    def build(self, nets):
        raw: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
        for n in nets:
            if not isinstance(n, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                n = parse_net(str(n))
                if n is None:
                    continue
            raw[n.version].append((int(n.network_address), int(n.broadcast_address)))
        self.count = len(raw[4]) + len(raw[6])
        for v, items in raw.items():
            items.sort()
            starts, ends = [], []
            for s, e in items:
                if ends and s <= ends[-1] + 1:
                    if e > ends[-1]:
                        ends[-1] = e
                else:
                    starts.append(s)
                    ends.append(e)
            self._iv[v] = (starts, ends)
        return self

    def __contains__(self, ip) -> bool:
        try:
            a = ip if isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            return False
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        starts, ends = self._iv[a.version]
        x = int(a)
        i = bisect.bisect_right(starts, x) - 1
        return i >= 0 and x <= ends[i]

    def __len__(self):
        return self.count


def parse_net(tok: str):
    tok = tok.strip().strip('"').strip("'")
    if not tok:
        return None
    try:
        n = ipaddress.ip_network(tok, strict=False)
    except ValueError:
        return None
    # 너무 넓은 범위(실수/악의적 피드)는 무시: IPv4 /8 미만, IPv6 /16 미만
    if (n.version == 4 and n.prefixlen < 8) or (n.version == 6 and n.prefixlen < 16):
        return None
    return n


def parse_feed(text: str, fmt: str = "plain", column=0) -> list:
    """피드 본문을 네트워크 목록으로. fmt: plain | cidr | spamhaus_drop | csv"""
    fmt = (fmt or "plain").lower()
    out = []
    if fmt == "csv":
        lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith(("#", ";"))]
        rows = csv.reader(io.StringIO("\n".join(lines)))
        col = column
        for row in rows:
            if not row:
                continue
            if not isinstance(col, int):
                try:
                    col = int(col)
                except (TypeError, ValueError):
                    names = [c.strip().strip('"').lower() for c in row]
                    if str(col).lower() in names:  # 머리글 줄
                        col = names.index(str(col).lower())
                        continue
                    continue
            if col < len(row):
                n = parse_net(row[col])
                if n is not None:
                    out.append(n)
        return out
    for line in text.splitlines():
        s = line.strip()
        if not s or s[0] in "#;":
            continue
        if fmt == "spamhaus_drop" and s.startswith("{"):
            try:
                d = json.loads(s)
            except ValueError:
                continue
            n = parse_net(str(d.get("cidr") or "")) if isinstance(d, dict) else None
        else:
            s = re.split(r"[#;]", s, maxsplit=1)[0].strip()
            tok = s.split()[0] if s.split() else ""
            tok = tok.split(",")[0]
            n = parse_net(tok)
        if n is not None:
            out.append(n)
    return out


# ================================================================ 본체
class ThreatIntel:
    def __init__(self, conn, lock, cfg: dict | None = None, engine=None, clock=time.time):
        cfg = cfg or {}
        c = cfg.get("threat_intel") if isinstance(cfg.get("threat_intel"), dict) else cfg
        self.enabled = bool(c.get("enabled", False))
        self.refresh = max(0.25, float(c.get("refresh_hours", 12))) * 3600
        self.max_bytes = int(c.get("max_bytes", MAX_BYTES))
        self.allow_http = bool(c.get("allow_http", False))
        self.timeout = float(c.get("timeout", 30))
        self.manual_sev = sev_value(c.get("manual_deny_severity", 3), 3)
        self.manual_block = bool(c.get("manual_deny_block", False))
        self.feeds = []
        for f in c.get("feeds") or []:
            if not isinstance(f, dict) or f.get("enabled") is False:
                continue
            name, url = str(f.get("name") or ""), str(f.get("url") or "")
            if not NAME_RE.match(name) or not url:
                log.warning("위협 정보 피드 설정 무시 (name/url 확인): %r", f)
                continue
            fmt = str(f.get("format") or "plain").lower()
            if fmt not in FORMATS:
                log.warning("피드 %s: 알 수 없는 형식 %s → plain", name, fmt)
                fmt = "plain"
            self.feeds.append({"name": name, "url": url, "format": fmt, "column": f.get("column", 0),
                               "severity": sev_value(f.get("severity", 3), 3), "block": bool(f.get("block", False)),
                               "allow_http": bool(f.get("allow_http", self.allow_http))})
        self._by_name = {f["name"]: f for f in self.feeds}
        self.allow = IPMatcher(c.get("allow") or [])
        self.deny = IPMatcher(c.get("deny") or [])
        ab = c.get("abuseipdb") or {}
        self.ab_enabled = bool(ab.get("enabled", False))
        self.ab_min_sev = sev_value(ab.get("min_severity", 2), 2)
        self.ab_cache = float(ab.get("cache_hours", 24)) * 3600
        self.ab_max_day = int(ab.get("max_per_day", 900))
        self.ab_min_interval = float(ab.get("min_interval", 1.0))
        self.ab_max_age = int(ab.get("max_age_days", 90))
        self._ab_last = 0.0
        self._ab_day = (None, 0)
        self.conn, self.lock, self.engine, self.clock = conn, lock, engine, clock
        self.matchers: dict[str, IPMatcher] = {}
        self._stop = threading.Event()
        self._q: queue.Queue = queue.Queue(maxsize=500)
        self._threads: list = []
        with self.lock:
            self.conn.executescript(SCHEMA)
            self.conn.commit()
        if self.enabled:
            self.load_cached()

    # ------------------------------------------------------------ 피드
    def load_cached(self):
        """DB 에 저장된 피드 본문으로 대조기를 만든다 (네트워크 없음)."""
        for f in self.feeds:
            with self.lock:
                r = self.conn.execute("SELECT body FROM ti_feeds WHERE name=?", (f["name"],)).fetchone()
            if r and r[0]:
                self.matchers[f["name"]] = IPMatcher(parse_feed(r[0], f["format"], f["column"]))

    def _check_url(self, url: str, allow_http: bool):
        scheme = urllib.parse.urlsplit(url).scheme.lower()
        if scheme == "https" or (scheme == "http" and allow_http):
            return
        raise FeedError(f"허용되지 않는 URL 스킴: {scheme or '(없음)'}. https 만 사용할 수 있습니다 "
                        f"(http 는 allow_http: true 필요)")

    def fetch_feed(self, f: dict) -> dict:
        """피드 하나를 내려받아 저장하고 대조기를 갱신한다. 결과 상태 dict 를 돌려준다."""
        if not self.enabled:
            return {"name": f["name"], "status": "disabled"}
        name = f["name"]
        with self.lock:
            r = self.conn.execute("SELECT etag,last_modified FROM ti_feeds WHERE name=?", (name,)).fetchone()
        etag, lm = (r[0], r[1]) if r else (None, None)
        now = self.clock()
        try:
            self._check_url(f["url"], f["allow_http"])
            headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
            if etag:
                headers["If-None-Match"] = etag
            if lm:
                headers["If-Modified-Since"] = lm
            req = urllib.request.Request(f["url"], headers=headers)
            try:
                resp = urllib.request.urlopen(req, timeout=self.timeout)
            except urllib.error.HTTPError as e:
                if e.code == 304:
                    self._save_status(name, f["url"], now, "not-modified", ok=True)
                    if name not in self.matchers:
                        self.load_cached()
                    return {"name": name, "status": "not-modified", "count": len(self.matchers.get(name, ()))}
                raise FeedError(f"HTTP {e.code}") from None
            with resp:
                final = getattr(resp, "geturl", lambda: f["url"])() or f["url"]
                self._check_url(final, f["allow_http"])
                clen = resp.headers.get("Content-Length") if getattr(resp, "headers", None) else None
                if clen and clen.isdigit() and int(clen) > self.max_bytes:
                    raise FeedError(f"크기 상한 초과 ({int(clen)} 바이트 > {self.max_bytes})")
                chunks, total = [], 0
                while True:
                    b = resp.read(65536)
                    if not b:
                        break
                    total += len(b)
                    if total > self.max_bytes:
                        raise FeedError(f"크기 상한 초과 (> {self.max_bytes} 바이트)")
                    chunks.append(b)
                new_etag = resp.headers.get("ETag") if getattr(resp, "headers", None) else None
                new_lm = resp.headers.get("Last-Modified") if getattr(resp, "headers", None) else None
            body = b"".join(chunks).decode("utf-8", "replace")
            nets = parse_feed(body, f["format"], f["column"])
            if not nets:
                raise FeedError("목록에서 IP/CIDR 을 하나도 찾지 못했습니다 (형식 설정 확인)")
            m = IPMatcher(nets)
            self.matchers[name] = m
            with self.lock:
                self.conn.execute(
                    "INSERT OR REPLACE INTO ti_feeds(name,url,etag,last_modified,fetched_ts,ok_ts,status,count,body) "
                    "VALUES(?,?,?,?,?,?,?,?,?)", (name, f["url"], new_etag, new_lm, now, now, "ok", len(m), body))
                self.conn.commit()
            log.info("위협 정보 피드 %s: %d개 항목", name, len(m))
            return {"name": name, "status": "ok", "count": len(m)}
        except (FeedError, urllib.error.URLError, OSError, ValueError) as e:
            msg = str(e.reason) if isinstance(e, urllib.error.URLError) else str(e)
            log.warning("위협 정보 피드 %s 갱신 실패: %s", name, msg)
            self._save_status(name, f["url"], now, "error: " + msg[:200], ok=False)
            return {"name": name, "status": "error", "error": msg}

    def _save_status(self, name, url, now, status, ok):
        with self.lock:
            self.conn.execute("INSERT OR IGNORE INTO ti_feeds(name,url,count) VALUES(?,?,0)", (name, url))
            if ok:
                self.conn.execute("UPDATE ti_feeds SET fetched_ts=?, ok_ts=?, status=? WHERE name=?",
                                  (now, now, status, name))
            else:
                self.conn.execute("UPDATE ti_feeds SET fetched_ts=?, status=? WHERE name=?", (now, status, name))
            self.conn.commit()

    def refresh_all(self, force: bool = False) -> list[dict]:
        if not self.enabled:
            return []
        out = []
        now = self.clock()
        for f in self.feeds:
            with self.lock:
                r = self.conn.execute("SELECT fetched_ts FROM ti_feeds WHERE name=?", (f["name"],)).fetchone()
            if not force and r and r[0] and now - r[0] < self.refresh:
                continue
            out.append(self.fetch_feed(f))
        return out

    def feed_status(self) -> list[dict]:
        with self.lock:
            rows = self.conn.execute("SELECT name,url,fetched_ts,ok_ts,status,count FROM ti_feeds").fetchall()
        known = {r[0]: r for r in rows}
        out = []
        for f in self.feeds:
            r = known.get(f["name"])
            out.append({"name": f["name"], "url": f["url"], "format": f["format"], "severity": f["severity"],
                        "block": f["block"], "fetched_ts": r[2] if r else None, "ok_ts": r[3] if r else None,
                        "status": r[4] if r else "never", "count": len(self.matchers.get(f["name"], ()))})
        return out

    def status(self) -> dict:
        return {"enabled": self.enabled, "feeds": self.feed_status() if self.enabled else [],
                "abuseipdb": self.ab_enabled and bool(os.environ.get("SELS_ABUSEIPDB_KEY")),
                "allow": len(self.allow), "deny": len(self.deny)}

    # ------------------------------------------------------------ 스레드
    def start(self):
        if not self.enabled or self._threads:
            return
        t = threading.Thread(target=self._loop, name="threatintel", daemon=True)
        t.start()
        self._threads.append(t)
        if self.ab_enabled:
            t2 = threading.Thread(target=self._enrich_worker, name="threatintel-enrich", daemon=True)
            t2.start()
            self._threads.append(t2)

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.is_set():
            try:
                self.refresh_all()
            except Exception as e:  # noqa: BLE001
                log.exception("위협 정보 갱신 오류: %s", e)
            self._stop.wait(min(self.refresh, 3600))

    # ------------------------------------------------------------ 대조
    def match(self, ip: str | None) -> list[str]:
        """ip 가 들어 있는 피드 이름 목록 ('manual' 은 수동 거부 목록). 허용 목록이면 빈 목록."""
        if not self.enabled or not ip:
            return []
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return []
        mapped = getattr(a, "ipv4_mapped", None)
        if mapped is not None:  # ::ffff:1.2.3.4 는 1.2.3.4 로 본다
            a = mapped
        if a in self.allow:
            return []
        hits = ["manual"] if a in self.deny else []
        # 내려받은 피드는 공인 주소에만 적용한다. firehol_level1 같은 목록에는 10.0.0.0/8, 192.168.0.0/16,
        # 127.0.0.0/8 같은 '인터넷에 없어야 할 대역'이 들어 있어, 그대로 쓰면 사내 PC 가 모두 악성으로 표시된다.
        # (직접 적은 수동 거부 목록은 내부 주소에도 적용한다.)
        if not is_internal(str(a)):
            hits += [n for n, m in list(self.matchers.items()) if a in m]
        return hits

    def process(self, ev: Event) -> list[Alert]:
        if not self.enabled or not ev.src_ip:
            return []
        out = []
        feeds = self._by_name
        for name in self.match(ev.src_ip):
            if name == "manual":
                sev, block, rid, src = self.manual_sev, self.manual_block, "ti.manual_deny", "수동 거부 목록"
            else:
                f = feeds.get(name) or {"severity": 3, "block": False}
                sev, block, rid, src = f["severity"], f["block"], f"ti.{name}", f"'{name}' 피드"
            out.append(Alert(
                rule_id=rid, title="위협 정보 목록에 있는 IP 접근", severity=sev, category="threat-intel",
                mitre="", src_ip=ev.src_ip, user=ev.user, host=ev.host, source=ev.source,
                description=(f"{ev.src_ip} 은(는) {src} 에 악성/차단 대상으로 등록된 주소입니다. "
                             f"이 주소의 접속 기록을 확인하고 필요하면 차단하세요."),
                samples=[(ev.raw or ev.message)[:500]], block=block))
        return out

    # ------------------------------------------------------------ AbuseIPDB
    def _ab_key(self) -> str | None:
        return os.environ.get("SELS_ABUSEIPDB_KEY") or None

    def cached(self, ip: str) -> dict | None:
        with self.lock:
            r = self.conn.execute("SELECT ts,data FROM ti_cache WHERE ip=?", (ip,)).fetchone()
        if r and self.clock() - r[0] < self.ab_cache:
            d = json.loads(r[1])
            d["cached"] = True
            return d
        return None

    def enrich(self, ip: str) -> dict:
        """AbuseIPDB 로 IP 평판 조회. 꺼져 있거나 사설 IP 면 네트워크 요청 없이 이유를 돌려준다."""
        if not (self.enabled and self.ab_enabled):
            return {"ip": ip, "error": "disabled"}
        try:
            a = ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            return {"ip": ip, "error": "invalid"}
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        if not a.is_global:
            return {"ip": ip, "error": "not-public"}
        ip = str(a)
        hit = self.cached(ip)
        if hit:
            return hit
        key = self._ab_key()
        if not key:
            return {"ip": ip, "error": "no-api-key"}
        now = self.clock()
        day = time.strftime("%Y-%m-%d", time.localtime(now))
        if self._ab_day[0] != day:
            v = None
            with self.lock:
                r = self.conn.execute("SELECT v FROM ti_meta WHERE k='abuseipdb_day'").fetchone()
            if r:
                try:
                    v = json.loads(r[0])
                except ValueError:
                    v = None
            self._ab_day = (day, v[1]) if v and v[0] == day else (day, 0)
        if self._ab_day[1] >= self.ab_max_day:
            return {"ip": ip, "error": "rate-limited"}
        if now - self._ab_last < self.ab_min_interval:
            return {"ip": ip, "error": "rate-limited"}
        self._ab_last = now
        self._ab_day = (day, self._ab_day[1] + 1)
        with self.lock:
            self.conn.execute("INSERT OR REPLACE INTO ti_meta(k,v) VALUES('abuseipdb_day',?)",
                              (json.dumps(list(self._ab_day)),))
            self.conn.commit()
        url = ABUSEIPDB_URL + "?" + urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": self.ab_max_age})
        req = urllib.request.Request(url, headers={"Key": key, "Accept": "application/json",
                                                   "User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read(1024 * 1024)
            d = (json.loads(raw.decode("utf-8")) or {}).get("data") or {}
        except urllib.error.HTTPError as e:
            return {"ip": ip, "error": f"HTTP {e.code}"}
        except (urllib.error.URLError, OSError, ValueError) as e:
            return {"ip": ip, "error": f"조회 실패: {e}"}
        out = {"ip": ip, "source": "abuseipdb", "score": d.get("abuseConfidenceScore"),
               "reports": d.get("totalReports"), "country": d.get("countryCode"), "isp": d.get("isp"),
               "usage": d.get("usageType"), "domain": d.get("domain"), "last_reported": d.get("lastReportedAt"),
               "ts": now, "cached": False}
        with self.lock:
            self.conn.execute("INSERT OR REPLACE INTO ti_cache(ip,ts,data) VALUES(?,?,?)",
                              (ip, now, json.dumps(out, ensure_ascii=False)))
            self.conn.execute("DELETE FROM ti_cache WHERE ts<?", (now - 7 * 86400,))
            self.conn.commit()
        return out

    def on_alert(self, alert, alert_id):
        """engine.alert_hooks 용: 심각도 조건을 만족하는 공인 IP 를 백그라운드 조회 큐에 넣는다 (블로킹 없음)."""
        if not (self.enabled and self.ab_enabled) or not alert.src_ip or alert.severity < self.ab_min_sev:
            return
        try:
            self._q.put_nowait(alert.src_ip)
        except queue.Full:
            pass

    def _enrich_worker(self):
        while not self._stop.is_set():
            try:
                ip = self._q.get(timeout=1)
            except queue.Empty:
                continue
            try:
                self.enrich(ip)
            except Exception as e:  # noqa: BLE001
                log.warning("AbuseIPDB 조회 오류: %s", e)
            self._stop.wait(self.ab_min_interval)
