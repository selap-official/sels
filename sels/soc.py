"""관제 화면(/soc): 공격 출발지별로 무엇을 했는지, 어느 나라인지, 뚫렸는지를 한눈에 보고 차단을 지시한다.

  - 출발지 목록: 위험도 순 (등급 · 노출 판단 · 경보 수)
  - 출발지 상세: 접속한 페이지, 시간순 행동, 사용한 도구, 노출 판단 근거, 차단 이력
  - 노출 판단: 규칙으로만 한다 (AI 가 정하지 않는다). 근거를 함께 보여 준다.
  - 브리핑: 정한 시각마다 그동안의 상황을 정리해 화면에 남기고, 원하면 메일로 보낸다.

노출 판단은 '로그에 남은 응답'을 근거로 한 추정이다. "노출 의심"은 사람이 확인해야 한다는 뜻이고,
"시도만"이 안전을 보장하지는 않는다 (로그에 남지 않는 경로가 있을 수 있다).
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time
from collections import Counter
from datetime import datetime

from fastapi import Request
from pydantic import BaseModel, Field

from .models import SEV_KO

log = logging.getLogger("sels.soc")

LEVELS = {"exposed": (3, "노출·침입 의심"), "possible": (2, "확인 필요"), "attempt": (1, "시도만"),
          "blocked": (0, "막힘"), "none": (0, "판단 근거 없음")}
WEB_MSG = re.compile(r"^(?P<method>[A-Z]{3,10}) (?P<path>\S.*) -> (?P<status>\d{3})$")
SENSITIVE = re.compile(
    r"(?i)(/\.env(\.|$|\?)|/\.git/|/\.svn/|/\.aws/|/\.ssh/|id_rsa|wp-config\.php\.(bak|old|txt|save)|/config\.(php|yml|yaml|json)\.(bak|old)"
    r"|\.(sql|sql\.gz|sql\.zip|dump|bak|mdb|sqlite3?)(\?|$)|/backup[^/]*\.(zip|tar|tar\.gz|tgz|7z|rar)(\?|$)"
    r"|/phpinfo\.php|/server-status|/actuator/(env|heapdump|configprops)|/web\.config(\?|$))")
ATTACK = re.compile(
    r"(?i)(union[\s+%20/*]+select|select.+from|sleep\(|benchmark\(|or\s+1=1|'--|%27|<script|%3cscript|onerror=|javascript:"
    r"|\.\./|%2e%2e|/etc/passwd|\$\{jndi:|;\s*(cat|id|wget|curl|bash|sh)\b|\|\s*(cat|id|wget|curl|bash|sh)\b|cmd=|exec=|/bin/(ba)?sh"
    r"|base64_decode|eval\(|/cgi-bin/.*\.(sh|cgi)|wp-login\.php|xmlrpc\.php|/phpmyadmin|/manager/html)")
SCANNER_UA = re.compile(r"(?i)(sqlmap|nikto|nmap|masscan|zgrab|nuclei|acunetix|nessus|openvas|wpscan|dirbuster|gobuster|ffuf|"
                        r"feroxbuster|wfuzz|hydra|medusa|burp|zaproxy|python-requests|curl/|wget/|go-http-client|libwww)")
UA_RE = re.compile(r'"[^"]*" "([^"]{0,300})"\s*$')
LOGIN_OK = re.compile(r"(?i)(Accepted (password|publickey|keyboard-interactive)|session opened for user|logon success|로그온 성공)")
LOGIN_FAIL = re.compile(r"(?i)(Failed password|authentication failure|Invalid user|logon failure|로그온 실패)")
FW_DROP = re.compile(r"(?i)\b(DROP|DENY|BLOCK|REJECT)\b")


POST_STAGES = ("execution", "persistence", "privilege-escalation", "exfiltration", "impact", "command-and-control",
               "lateral-movement")
CLOSED_STATUSES = ("closed", "false_positive")   # 종결로 세는 상태 (종결, 오탐 처리)


def is_internal(ip) -> bool:
    """사내 주소인지. IPv4 를 IPv6 로 감싼 주소(::ffff:192.168.1.10)는 안의 IPv4 로 본다 (나라 조회와 같은 기준)."""
    from .geo import is_internal as _geo_internal
    return _geo_internal(ip)


def alert_counts(storage, since: float) -> dict:
    """기간 안의 경보를 한 가지 기준으로 센다. 브리핑·관제 화면·일일 보고 메일이 같은 숫자를 쓰게 하기 위해서다.

    - total(전체): 처리 상태와 상관없이 그 기간에 난 경보 전부. 출발지 목록도 이 기준이다.
    - open(미처리): 아직 아무도 보지 않은 것.  ack(확인함): 담당자가 보고 있는 것.
    - active(처리 중) = 미처리 + 확인함.  closed(종결) = 종결 + 오탐 처리.  false_positive 는 그중 오탐.
    - by_sev: 등급별 전체,  by_sev_active: 등급별 처리 중."""
    rows = storage._q("SELECT severity, COALESCE(status,'open') AS status, COUNT(*) AS c FROM alerts WHERE last_ts>=? "
                      "GROUP BY severity, COALESCE(status,'open')", (since,))
    out = {"total": 0, "open": 0, "ack": 0, "active": 0, "closed": 0, "false_positive": 0,
           "by_sev": {str(k): 0 for k in (1, 2, 3, 4)}, "by_sev_active": {str(k): 0 for k in (1, 2, 3, 4)}}
    for r in rows:
        n, st, sev = int(r["c"] or 0), str(r["status"] or "open"), str(r["severity"])
        out["total"] += n
        out["by_sev"][sev] = out["by_sev"].get(sev, 0) + n
        if st in CLOSED_STATUSES:
            out["closed"] += n
            if st == "false_positive":
                out["false_positive"] += n
        else:
            out["active"] += n
            out["by_sev_active"][sev] = out["by_sev_active"].get(sev, 0) + n
            out["ack" if st == "ack" else "open"] += n     # 모르는 상태 값은 미처리로 센다
    return out


def sensitive_path(path: str) -> bool:
    """요청한 '파일 경로'가 민감한 파일인가. 물음표 뒤(질의)에 든 글자는 보지 않는다 (그건 공격 구문 쪽에서 본다)."""
    return bool(SENSITIVE.search(path.split("?", 1)[0]))


def _web(ev: dict) -> dict | None:
    m = WEB_MSG.match(ev.get("message") or "")
    if not m:
        return None
    ua = UA_RE.search(ev.get("raw") or "")
    return {"method": m["method"], "path": m["path"], "status": int(m["status"]), "ua": ua.group(1) if ua else ""}


def judge(alerts: list[dict], events: list[dict], blocked: bool = False, internal: bool = False) -> dict:
    """노출 여부 판단. {'level', 'label', 'reasons': [...], 'checks': [사람이 확인할 것]}"""
    reasons, checks = [], []
    facts: list[str] = []  # reasons 에서 로그에서 온 글자(경로·제목)를 뺀 것. AI 에 '판정 요약'으로 넘길 때 쓴다
    level = "none"

    def up(lv: str):
        nonlocal level
        if LEVELS[lv][0] > LEVELS[level][0] or level == "none":
            level = lv

    web = [(e, w) for e in events for w in [_web(e)] if w]
    leaked = [(e, w) for e, w in web if sensitive_path(w["path"]) and w["status"] in (200, 206)]
    if leaked:
        up("exposed")
        paths = list(dict.fromkeys(w["path"][:120] for _, w in leaked))[:5]
        reasons.append(f"민감한 파일 요청에 정상 응답(200)이 나갔습니다 ({len(leaked)}건): " + ", ".join(paths))
        facts.append(f"민감한 파일 요청에 정상 응답(200)이 나갔습니다 ({len(leaked)}건)")
        checks.append("해당 파일이 실제로 있는지, 안에 비밀번호·키·개인정보가 있는지 확인하고 있으면 즉시 지우고 값을 바꾸세요")
    atk = [(e, w) for e, w in web if ATTACK.search(w["path"])]
    atk_ok = [(e, w) for e, w in atk if w["status"] in (200, 201, 204, 206, 301, 302)]
    atk_err = [(e, w) for e, w in atk if w["status"] >= 500]
    if atk_ok:
        up("possible")
        reasons.append(f"공격 구문이 든 요청 {len(atk_ok)}건에 서버가 정상 응답했습니다 (성공 여부는 응답 내용을 봐야 압니다)")
        checks.append("그 주소를 직접 열어 공격 구문이 그대로 처리되는지, 같은 시각의 DB·응용 프로그램 로그에 이상이 없는지 확인하세요")
    if atk_err:
        up("possible")
        reasons.append(f"공격 구문이 든 요청 {len(atk_err)}건에서 서버 오류(5xx)가 났습니다 (입력값이 그대로 처리됐을 수 있습니다)")
    if atk and not atk_ok and not atk_err:
        up("attempt")
        reasons.append(f"공격 요청 {len(atk)}건이 모두 거부·없음(4xx)으로 끝났습니다")
    ok_login = [e for e in events if e.get("source") != "web" and LOGIN_OK.search(e.get("raw") or e.get("message") or "")]
    fail_login = [e for e in events if e.get("source") != "web" and LOGIN_FAIL.search(e.get("raw") or e.get("message") or "")]
    success_rule = [a for a in alerts if "success" in str(a.get("rule_id") or "") or "성공" in str(a.get("title") or "")]
    if success_rule or (ok_login and len(fail_login) >= 5):
        up("exposed")
        reasons.append(f"로그인 실패 {len(fail_login)}회 뒤 로그인에 성공했습니다" if ok_login
                       else "대입 공격 뒤 로그인 성공 경보가 있습니다")
        checks.append("그 계정의 비밀번호를 바꾸고, 로그인 뒤 실행한 명령과 만든 계정·예약 작업을 확인하세요")
    elif fail_login:
        up("attempt")
        reasons.append(f"로그인 시도 {len(fail_login)}회가 모두 실패했습니다")
    elif ok_login and any(a.get("severity", 0) >= 3 for a in alerts):
        up("possible")
        reasons.append("이 주소에서 로그인에 성공한 기록이 있습니다")
        checks.append("아는 사람의 접속인지 확인하세요")
    post = [a for a in alerts if str(a.get("category") or "") in POST_STAGES]
    if post:
        names = ", ".join(list(dict.fromkeys(str(a["title"])[:60] for a in post))[:3])
        if internal:
            # 사내 주소가 출발지: 우리 PC·서버가 그 행동을 한 것 → 감염됐을 수 있다
            up("exposed" if any(a.get("severity", 0) >= 3 for a in post) else "possible")
            reasons.append("사내 장비에서 침입 이후 단계의 행동이 탐지됐습니다 (감염 의심): " + names)
            facts.append(f"사내 장비에서 침입 이후 단계의 행동이 탐지됐습니다 (감염 의심, 경보 {len(post)}건)")
            checks.append("그 장비를 네트워크에서 떼고, 실행 중인 프로그램과 새로 생긴 파일·계정·예약 작업을 확인하세요")
        else:
            # 외부 주소가 출발지: 침입을 '시도'한 것이지 성공했다는 뜻은 아니다
            up("possible")
            reasons.append("침입·권한 탈취를 노린 공격이 탐지됐습니다 (성공 여부는 대상 서버를 봐야 압니다): " + names)
            facts.append(f"침입·권한 탈취를 노린 공격이 탐지됐습니다 (성공 여부는 대상 서버를 봐야 압니다, 경보 {len(post)}건)")
            checks.append("공격받은 서버에 그 취약점 패치가 되어 있는지, 같은 시각에 새 프로세스·계정이 생기지 않았는지 확인하세요")
    fw = [e for e in events if e.get("source") == "firewall"]
    if fw and level in ("none", "attempt") and all(FW_DROP.search(e.get("raw") or "") for e in fw) and not web:
        level = "blocked"
        reasons.append(f"방화벽이 {len(fw)}건을 모두 막았습니다")
    if level == "none" and alerts:
        level = "attempt"
        reasons.append("경보는 있지만 성공을 뜻하는 기록은 찾지 못했습니다")
    if blocked and level != "exposed":
        reasons.append("지금 이 주소는 차단되어 있습니다")
    # 로그에서 온 글자가 붙는 근거 셋은 위에서 따로 적었다. 나머지 근거는 고정 문장과 숫자뿐이라 그대로 쓴다.
    tails = ("민감한 파일 요청에 정상 응답", "사내 장비에서 침입 이후 단계", "침입·권한 탈취를 노린 공격")
    facts += [r for r in reasons if not r.startswith(tails)]
    return {"level": level, "label": LEVELS[level][1], "rank": LEVELS[level][0], "reasons": reasons, "checks": checks,
            "facts": facts}


CACHE_TTL = 10   # 출발지 목록을 기억하는 시간(초)
CACHE_MAX = 8    # 기억하는 조회 조건(기간, 개수) 수


class SocConsole:
    def __init__(self, cfg: dict, storage, analyzer=None, notifier=None, responder=None, eventlog=None, geo=None,
                 now=time.time):
        self.cfg, self.storage, self.analyzer, self.notifier = cfg, storage, analyzer, notifier
        self.responder, self.eventlog, self.geo, self.now = responder, eventlog, geo, now
        self.lock = threading.Lock()
        self._cache: dict = {}   # (기간, 개수) -> (만든 시각, 출발지 목록)
        # 일일 보고 메일의 AI 의견도 브리핑과 같은 판정 요약을 받도록, 알림 모듈에 요약 함수를 알려 준다
        if notifier is not None and hasattr(notifier, "report_facts") and notifier.report_facts is None:
            notifier.report_facts = self.report_facts
        c = cfg.get("soc") or {}
        self.default_times = self.clean_times(c.get("briefing_times", ["09:00"])) or ["09:00"]
        self.default_mail = bool(c.get("briefing_mail", True))
        self.keep = max(10, int(c.get("briefing_keep", 200)))
        storage._x("CREATE TABLE IF NOT EXISTS briefings(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, since REAL, "
                   "slot TEXT, engine TEXT, by TEXT, mailed TEXT, summary TEXT, text TEXT)")

    # ---------------------------------------------------------------- 출발지
    def _country(self, ip: str) -> dict:
        return self.geo.lookup(ip) if self.geo is not None else {"code": "", "name": "확인 안 됨", "kind": "unknown"}

    def _events(self, ip: str, since: float, limit: int = 400) -> list[dict]:
        if self.eventlog is None:
            return []
        try:
            return self.eventlog.search(ip=ip, since=since, limit=limit, time_budget=1.5)["rows"]
        except Exception as e:  # noqa: BLE001
            log.debug("이벤트 조회 실패 %s: %s", ip, e)
            return []

    def _alerts_of(self, ip: str, since: float, limit: int = 300) -> list[dict]:
        return self.storage._q(
            "SELECT id, ts, last_ts, rule_id, title, severity, category, mitre, user, host, source, description, count, "
            "status, llm_status FROM alerts WHERE src_ip=? AND last_ts>=? ORDER BY last_ts DESC LIMIT ?", (ip, since, limit))

    def actors(self, hours: float = 24, limit: int = 100) -> list[dict]:
        hours = max(0.25, min(float(hours), 24 * 90))
        # 개수를 먼저 범위 안으로 맞춘 뒤 기억할 이름을 만든다 (0, -1, 9999 처럼 같은 결과가 되는 값이 칸을 따로 차지하지 않게)
        try:
            limit = max(1, min(int(limit), 500))
        except (TypeError, ValueError, OverflowError):
            limit = 100
        key = (round(hours, 2), limit)
        hit = self._cache.get(key)
        if hit and self.now() - hit[0] < CACHE_TTL:
            return hit[1]
        since = self.now() - hours * 3600
        rows = self.storage._q(
            "SELECT src_ip AS ip, COUNT(*) AS alerts, SUM(COALESCE(count,1)) AS hits, MAX(severity) AS severity, "
            "MIN(ts) AS first, MAX(last_ts) AS last, GROUP_CONCAT(DISTINCT category) AS categories, "
            "GROUP_CONCAT(DISTINCT host) AS hosts, SUM(CASE WHEN status='open' THEN 1 ELSE 0 END) AS open "
            "FROM alerts WHERE src_ip IS NOT NULL AND src_ip<>'' AND last_ts>=? GROUP BY src_ip "
            "ORDER BY MAX(severity) DESC, SUM(COALESCE(count,1)) DESC LIMIT ?", (since, limit))
        blocked = {b["ip"]: b for b in self.storage.active_blocks()}
        pending = {p["ip"] for p in self.storage.list_pending("pending", 500)}
        out = []
        for i, r in enumerate(rows):
            ip = r["ip"]
            al = self._alerts_of(ip, since, 60)
            ev = self._events(ip, since, 300) if i < 60 else []  # 위쪽 60곳만 로그까지 본다 (나머지는 경보만으로 판단)
            j = judge(al, ev, ip in blocked, is_internal(ip))
            out.append({"ip": ip, "country": self._country(ip), "alerts": int(r["alerts"]), "hits": int(r["hits"] or 0),
                        "severity": int(r["severity"] or 1), "first": r["first"], "last": r["last"], "open": int(r["open"] or 0),
                        "categories": [c for c in (r["categories"] or "").split(",") if c][:6],
                        "hosts": [h for h in (r["hosts"] or "").split(",") if h][:5],
                        "exposure": {"level": j["level"], "label": j["label"], "rank": j["rank"]},
                        "blocked": ip in blocked, "block_expires": (blocked.get(ip) or {}).get("expires"),
                        "pending": ip in pending, "top_title": al[0]["title"] if al else ""})
        out.sort(key=lambda a: (-a["exposure"]["rank"], -a["severity"], -a["hits"]))
        # 화면마다 조회 범위가 다르다 (/overview 는 200곳, /actors 는 100곳). 한 칸만 두면 서로 밀어내서
        # 매번 다시 계산하게 되므로, 조건별로 몇 개를 같은 시간 동안 기억한다.
        now = self.now()
        cache = {k: v for k, v in self._cache.items() if k != key and now - v[0] < CACHE_TTL}
        while len(cache) >= CACHE_MAX:
            cache.pop(min(cache, key=lambda k: cache[k][0]))
        cache[key] = (now, out)
        self._cache = cache
        return out

    def actor(self, ip: str, hours: float = 24) -> dict:
        hours = max(0.25, min(float(hours), 24 * 90))
        since = self.now() - hours * 3600
        alerts = self._alerts_of(ip, since)
        events = self._events(ip, since, 1000)
        blocks = [b for b in self.storage.list_blocks(500) if b["ip"] == ip][:20]
        blocked = any(b["active"] for b in blocks)
        pages: dict = {}
        uas, methods, hosts = Counter(), Counter(), Counter()
        timeline = []
        for e in reversed(events):  # 오래된 것부터
            w = _web(e)
            hosts[e.get("host") or ""] += 1
            if w:
                p = pages.setdefault(w["path"][:300], {"path": w["path"][:300], "count": 0, "statuses": Counter(),
                                                       "first": e["ts"], "last": e["ts"], "flag": ""})
                p["count"] += 1
                p["statuses"][w["status"]] += 1
                p["last"] = e["ts"]
                if sensitive_path(w["path"]):
                    p["flag"] = "민감 파일"
                elif ATTACK.search(w["path"]) and not p["flag"]:
                    p["flag"] = "공격 구문"
                if w["ua"]:
                    uas[w["ua"][:160]] += 1
                methods[w["method"]] += 1
                kind = "web"
                text = f"{w['method']} {w['path'][:200]} → {w['status']}"
                flag = p["flag"]
            else:
                raw = e.get("raw") or e.get("message") or ""
                kind = e.get("source") or "log"
                text = (e.get("message") or raw)[:240]
                flag = "로그인 성공" if LOGIN_OK.search(raw) else "로그인 실패" if LOGIN_FAIL.search(raw) else ""
            timeline.append({"ts": e["ts"], "kind": kind, "host": e.get("host"), "text": text, "flag": flag})
        page_list = sorted(pages.values(), key=lambda p: (not p["flag"], -p["count"]))[:200]
        for p in page_list:
            p["statuses"] = {str(k): v for k, v in sorted(p["statuses"].items())}
        actions = self._actions(alerts, events, pages, uas, methods)
        return {"ip": ip, "country": self._country(ip), "hours": hours, "blocked": blocked, "blocks": blocks,
                "exposure": judge(alerts, events, blocked, is_internal(ip)), "actions": actions, "alerts": alerts[:100],
                "pages": page_list, "timeline": timeline[-300:], "timeline_total": len(timeline),
                "user_agents": [{"ua": u, "count": n, "tool": bool(SCANNER_UA.search(u))} for u, n in uas.most_common(8)],
                "hosts": [h for h, _ in hosts.most_common(6) if h], "first": min([a["ts"] for a in alerts] + [e["ts"] for e in events], default=None),
                "last": max([a["last_ts"] for a in alerts] + [e["ts"] for e in events], default=None),
                "events_stored": self.eventlog is not None}

    @staticmethod
    def _actions(alerts, events, pages, uas, methods) -> list[str]:
        """이 출발지가 한 일을 사람 말로 요약."""
        out = []
        web_n = sum(p["count"] for p in pages.values())
        if web_n:
            nf = sum(n for p in pages.values() for s, n in p["statuses"].items() if s == 404)
            out.append(f"웹 페이지 {len(pages)}곳에 {web_n}번 접속 ({', '.join(f'{m} {n}' for m, n in methods.most_common(3))})")
            if nf >= 20 and nf / web_n > 0.5:
                out.append(f"없는 주소를 {nf}번 두드림 (숨은 페이지·파일 찾기)")
            sens = [p for p in pages.values() if p["flag"] == "민감 파일"]
            if sens:
                out.append(f"설정·백업·키 파일 {len(sens)}곳을 요청")
            atk = [p for p in pages.values() if p["flag"] == "공격 구문"]
            if atk:
                out.append(f"공격 구문이 든 주소 {len(atk)}곳을 요청")
        tools = [u for u in uas if SCANNER_UA.search(u)]
        if tools:
            out.append("자동화 도구 사용: " + ", ".join(sorted({SCANNER_UA.search(u).group(1).rstrip('/') for u in tools})[:5]))
        fails = sum(1 for e in events if e.get("source") != "web" and LOGIN_FAIL.search(e.get("raw") or ""))
        oks = sum(1 for e in events if e.get("source") != "web" and LOGIN_OK.search(e.get("raw") or ""))
        if fails or oks:
            out.append(f"로그인 시도: 실패 {fails}회, 성공 {oks}회")
        fw = sum(1 for e in events if e.get("source") == "firewall")
        if fw:
            out.append(f"방화벽 기록 {fw}건 (포트 접속 시도)")
        cats = Counter(str(a.get("category") or "") for a in alerts)
        if cats:
            out.append("탐지된 유형: " + ", ".join(f"{c} {n}" for c, n in cats.most_common(5) if c))
        return out

    def overview(self, hours: float = 24) -> dict:
        hours = max(0.25, min(float(hours), 24 * 90))
        since = self.now() - hours * 3600
        # 경보 수는 '전체'(처리 상태와 상관없이 그 기간에 난 것)로 센다. 출발지 목록이 종결된 경보까지 세므로,
        # 여기서 종결을 빼면 '경보 2건인데 출발지 5곳' 같은 어긋난 숫자가 나온다. 처리 중·종결은 따로 준다.
        cnt = alert_counts(self.storage, since)
        sev = cnt["by_sev"]
        actors = self.actors(hours, 200)
        countries = Counter()
        for a in actors:
            countries[(a["country"]["code"], a["country"]["name"])] += 1
        step = 3600 if hours <= 48 else 86400
        buckets = self.storage._q(
            "SELECT CAST(ts/? AS INTEGER) AS b, COUNT(*) AS n, MAX(severity) AS s FROM alerts WHERE ts>=? GROUP BY b ORDER BY b",
            (step, since))
        last = self.briefings(1)
        return {"hours": hours, "now": self.now(),
                "alerts": {str(k): int(sev.get(str(k), 0)) for k in (1, 2, 3, 4)}, "alerts_total": cnt["total"],
                "alerts_open": cnt["open"], "alerts_ack": cnt["ack"], "alerts_active": cnt["active"],
                "alerts_closed": cnt["closed"], "alerts_false_positive": cnt["false_positive"],
                "actors": len(actors), "exposed": sum(1 for a in actors if a["exposure"]["level"] == "exposed"),
                "possible": sum(1 for a in actors if a["exposure"]["level"] == "possible"),
                "blocked": len(self.storage.active_blocks()), "pending": len(self.storage.list_pending("pending", 500)),
                "ips_mode": getattr(self.responder, "mode", None),
                "countries": [{"code": c, "name": n, "count": k} for (c, n), k in countries.most_common(12)],
                "timeline": [{"ts": r["b"] * step, "count": r["n"], "severity": r["s"]} for r in buckets], "step": step,
                "geo": self.geo.status() if self.geo is not None else {"enabled": False, "ready": False},
                "briefing": last[0] if last else None, "schedule": self.schedule()}

    # ---------------------------------------------------------------- 브리핑
    @staticmethod
    def clean_times(times) -> list[str]:
        out = []
        for t in times if isinstance(times, (list, tuple)) else []:
            m = re.fullmatch(r"\s*(\d{1,2}):(\d{2})\s*", str(t))
            if m and int(m[1]) < 24 and int(m[2]) < 60:
                out.append(f"{int(m[1]):02d}:{m[2]}")
        return sorted(set(out))[:24]

    def schedule(self) -> dict:
        try:
            s = json.loads(self.storage.get_kv("soc_briefing") or "null") or {}
        except (ValueError, TypeError):
            s = {}
        times = self.clean_times(s.get("times")) if "times" in s else self.default_times
        return {"enabled": bool(s.get("enabled", True)), "times": times, "mail": bool(s.get("mail", self.default_mail)),
                "mail_ready": bool(getattr(self.notifier, "enabled", False)), "done": s.get("done") or {}}

    def set_schedule(self, times, mail: bool, enabled: bool = True) -> dict:
        s = self.schedule()
        old = set(s["times"])
        s.update(times=self.clean_times(times), mail=bool(mail), enabled=bool(enabled))
        # 새로 넣은 시각이 오늘 이미 지났으면 내일부터 낸다 (저장하자마자 브리핑이 나가지 않게)
        now = datetime.fromtimestamp(self.now())
        today, hm = now.strftime("%Y-%m-%d"), now.strftime("%H:%M")
        for t in s["times"]:
            if t not in old and t <= hm:
                s["done"][t] = today
        s["done"] = {t: d for t, d in s["done"].items() if t in s["times"]}
        s.pop("mail_ready", None)
        self.storage.set_kv("soc_briefing", json.dumps(s))
        return self.schedule()

    def due_slots(self, now: datetime | None = None) -> list[str]:
        """오늘 아직 내지 않은 브리핑 시각 가운데 이미 지난 것."""
        s = self.schedule()
        if not s["enabled"]:
            return []
        now = now or datetime.fromtimestamp(self.now())
        today, hm = now.strftime("%Y-%m-%d"), now.strftime("%H:%M")
        return [t for t in s["times"] if t <= hm and (s["done"].get(t) != today)]

    def _mark_done(self, slot: str, now: datetime):
        s = self.schedule()
        s["done"] = {t: d for t, d in s["done"].items() if t in s["times"]}
        s["done"][slot] = now.strftime("%Y-%m-%d")
        s.pop("mail_ready", None)
        self.storage.set_kv("soc_briefing", json.dumps(s))

    @staticmethod
    def window_hours(seconds: float) -> float:
        """브리핑 기간(초)을 시간으로. 브리핑 본문과 AI 보고서가 같은 값을 쓴다 (정수 시간이면 정수로 돌려준다)."""
        h = max(0.25, min(float(seconds) / 3600, 24 * 90))
        return int(h) if h == int(h) else round(h, 4)

    def summary_text(self, since: float) -> tuple[str, dict]:
        text, summary, _ = self._summary(since)
        return text, summary

    def _summary(self, since: float) -> tuple[str, dict, list[str]]:
        """(브리핑 글, 집계, AI 에 넘길 판정 요약). 판정 요약에는 숫자·IP·나라·고정 문장만 넣는다
        (경보 제목이나 요청 경로처럼 공격자가 정할 수 있는 글자는 넣지 않는다)."""
        hours = self.window_hours(self.now() - since)
        ov = self.overview(hours)
        actors = self.actors(hours, 200)
        f = lambda t: datetime.fromtimestamp(t).strftime("%m-%d %H:%M")  # noqa: E731
        # 경보 수는 전체(종결 포함) 기준이고, 처리 중(미처리+확인함)과 종결(종결+오탐 처리)을 함께 적는다
        state = f"처리 중 {ov['alerts_active']}건(미처리 {ov['alerts_open']}건 포함), 종결 {ov['alerts_closed']}건"
        L = [f"[관제 브리핑] {f(since)} ~ {f(self.now())}",
             f"전체 경보 {ov['alerts_total']}건 (" + " / ".join(f"{SEV_KO[k]} {ov['alerts'][str(k)]}" for k in (4, 3, 2, 1))
             + f") · {state}",
             f"공격 출발지 {ov['actors']}곳 · 노출·침입 의심 {ov['exposed']}곳 · 확인 필요 {ov['possible']}곳 · "
             f"차단 중 {ov['blocked']}곳 · 승인 대기 {ov['pending']}건"]
        if ov["countries"]:
            L.append("나라별: " + ", ".join(f"{c['name']} {c['count']}" for c in ov["countries"][:6]))
        facts = [f"전체 경보 {ov['alerts_total']}건 (" + ", ".join(f"{SEV_KO[k]} {ov['alerts'][str(k)]}건" for k in (4, 3, 2, 1))
                 + f"). 이 가운데 {state}",
                 f"공격 출발지 {ov['actors']}곳 가운데 노출·침입 의심 {ov['exposed']}곳, 확인 필요 {ov['possible']}곳",
                 f"지금 차단 중인 주소 {ov['blocked']}곳, 차단 승인 대기 {ov['pending']}건"]
        if not ov["exposed"] and not ov["possible"]:
            facts.append("노출·침입 의심이나 확인 필요로 판정된 출발지는 없습니다 (침입당했다고 쓰지 말 것)")
        hot = [a for a in actors if a["exposure"]["rank"] >= 2]
        if hot:
            L.append("")
            L.append("먼저 볼 곳")
            for a in hot[:8]:
                d = self.actor(a["ip"], hours)
                L.append(f" - {a['ip']} ({a['country']['name']}) [{a['exposure']['label']}] "
                         f"{'차단됨' if a['blocked'] else '차단 안 됨'} · {a['top_title'][:50]}")
                for r in d["exposure"]["reasons"][:2]:
                    L.append(f"     근거: {r[:160]}")
                facts.append(f"{a['ip']} ({a['country']['name']}): 판정 '{a['exposure']['label']}', "
                             f"{'차단됨' if a['blocked'] else '아직 차단 안 됨'}. 근거: "
                             + " / ".join(x[:160] for x in (d["exposure"].get("facts") or [])[:2]))
                for c in d["exposure"]["checks"][:1]:
                    L.append(f"     할 일: {c[:160]}")
        top = [a for a in actors if a["exposure"]["rank"] < 2][:5]
        if top:
            L.append("")
            L.append("그 밖의 주요 출발지")
            for a in top:
                L.append(f" - {a['ip']} ({a['country']['name']}) {SEV_KO.get(a['severity'], '')} · 경보 {a['alerts']}건 · "
                         f"{a['exposure']['label']}{' · 차단됨' if a['blocked'] else ''}")
                facts.append(f"{a['ip']} ({a['country']['name']}): 판정 '{a['exposure']['label']}', 경보 {a['alerts']}건"
                             f"{', 차단됨' if a['blocked'] else ''}")
        if not actors and not ov["alerts_total"]:
            L.append("이 기간에 탐지된 경보가 없습니다.")
        nb = [a for a in hot if not a["blocked"]]
        if nb:
            L.append("")
            L.append(f"권고: 노출·확인 필요 출발지 {len(nb)}곳이 아직 차단되지 않았습니다. 관제 화면에서 확인 후 차단하세요.")
        return "\n".join(L), {"alerts": ov["alerts_total"], "exposed": ov["exposed"], "possible": ov["possible"],
                              "actors": ov["actors"], "critical": ov["alerts"]["4"], "active": ov["alerts_active"],
                              "open": ov["alerts_open"], "closed": ov["alerts_closed"]}, facts

    def run_briefing(self, slot: str = "", by: str = "예약") -> dict:
        """지난 브리핑 이후(최대 48시간, 처음이면 24시간)를 정리해 저장하고, 설정돼 있으면 메일로 보낸다."""
        if not self.lock.acquire(blocking=False):
            raise RuntimeError("이미 브리핑을 만드는 중입니다")
        try:
            now = self.now()
            prev = self.storage._q("SELECT MAX(ts) AS t FROM briefings")[0]["t"]
            since = max(float(prev), now - 48 * 3600) if prev else now - 24 * 3600
            text, summary, facts = self._summary(since)
            engine = "rule"
            # AI 보고서에도 브리핑이 본 것과 같은 기간을 넘긴다. 시간 단위로 올림·반올림하면 10분짜리 브리핑에
            # 1시간치, 91분짜리에 2시간치 집계가 붙는다. (_summary 와 같이 15분보다 짧은 기간은 15분으로 본다)
            hours = self.window_hours(now - since)
            if self.analyzer is not None and summary["alerts"]:
                try:
                    # 규칙으로 한 노출 판정을 함께 넘겨, AI 의견이 위의 규칙 기반 내용과 어긋나지 않게 한다
                    rep = self._ai_report(hours, facts)
                    if rep.get("engine") == "llm" and rep.get("text"):
                        text += "\n\n[AI 분석가 의견]\n" + str(rep["text"])[:6000]
                        engine = "llm"
                except Exception as e:  # noqa: BLE001
                    log.info("브리핑의 AI 의견 생략: %s", e)
            mailed = ""
            sch = self.schedule()
            if sch["mail"] and self.notifier is not None and getattr(self.notifier, "enabled", False):
                import html
                level = "노출 의심 있음" if summary["exposed"] else "확인 필요" if summary["possible"] else "특이 사항 없음"
                try:
                    ok, msg = self.notifier.send(f"[SelS] 관제 브리핑 - {level}", text,
                                                 "<pre style=\"font-family:inherit;white-space:pre-wrap\">" + html.escape(text) + "</pre>")
                    mailed = "보냄" if ok else f"실패: {msg}"[:200]
                except Exception as e:  # noqa: BLE001
                    mailed = f"실패: {e}"[:200]
            cur = self.storage._x("INSERT INTO briefings(ts,since,slot,engine,by,mailed,summary,text) VALUES(?,?,?,?,?,?,?,?)",
                                  (now, since, slot, engine, str(by)[:60], mailed, json.dumps(summary), text))
            self.storage._x("DELETE FROM briefings WHERE id <= ?", (cur.lastrowid - self.keep,))
            return {"id": cur.lastrowid, "ts": now, "since": since, "slot": slot, "engine": engine, "by": by,
                    "mailed": mailed, "summary": summary, "text": text}
        finally:
            self.lock.release()

    def _ai_report(self, hours: float, facts: list[str]) -> dict:
        """analyzer.report 에 판정 요약을 넘긴다. facts 를 받지 않는 분석기(옛 것·대체품)면 예전처럼 부른다."""
        from .llm import call_report
        return call_report(self.analyzer, hours, facts)

    def report_facts(self, hours: float = 24) -> list[str]:
        """최근 hours 시간에 대해 규칙으로 판정한 요약 문장 (숫자·IP·나라·고정 문장만).

        브리핑이 AI 에 넘기는 것과 같은 내용이다. 일일 보고 메일과 '보고서 생성' 화면도 이것을 analyzer.report 의
        facts 로 넘기면 AI 가 노출 판정과 어긋나는 말을 쓰지 않는다. 실패하면 빈 목록을 돌려준다 (보고서는 그대로 나간다)."""
        try:
            hours = max(0.25, min(float(hours), 24 * 90))
            return list(self._summary(self.now() - hours * 3600)[2])
        except Exception as e:  # noqa: BLE001
            log.info("판정 요약을 만들지 못함: %s", e)
            return []

    def briefings(self, limit: int = 30) -> list[dict]:
        rows = self.storage._q("SELECT * FROM briefings ORDER BY id DESC LIMIT ?", (max(1, min(int(limit), 200)),))
        for r in rows:
            try:
                r["summary"] = json.loads(r["summary"] or "{}")
            except ValueError:
                r["summary"] = {}
        return rows

    def start(self):
        threading.Thread(target=self._loop, name="soc-briefing", daemon=True).start()

    def _loop(self):
        while True:
            time.sleep(30)
            try:
                now = datetime.fromtimestamp(self.now())
                due = self.due_slots(now)
                if due:  # 꺼져 있던 동안 밀린 시각이 여럿이면 한 번만 낸다
                    for t in due:
                        self._mark_done(t, now)
                    self.run_briefing(due[-1])
            except Exception as e:  # noqa: BLE001
                log.exception("브리핑 예약 오류: %s", e)


class _ScheduleBody(BaseModel):
    times: list[str] = Field(max_length=24)
    mail: bool = True
    enabled: bool = True


def register(app, soc: SocConsole, deps: dict, static_dir=None):
    from fastapi.responses import FileResponse, JSONResponse
    V, AN, AD, audit, who = deps["V"], deps["AN"], deps["AD"], deps["audit"], deps["who"]

    if static_dir is not None:
        @app.get("/soc", dependencies=V)
        def soc_page():
            return FileResponse(static_dir / "soc.html", media_type="text/html")

        @app.get("/soc/wall", dependencies=V)
        def soc_wall():
            return FileResponse(static_dir / "wall.html", media_type="text/html")

    @app.get("/api/soc/overview", dependencies=V)
    def soc_overview(hours: float = 24):
        return soc.overview(hours)

    @app.get("/api/soc/actors", dependencies=V)
    def soc_actors(hours: float = 24, limit: int = 100):
        return soc.actors(hours, limit)

    @app.get("/api/soc/actor", dependencies=V)
    def soc_actor(ip: str, hours: float = 24):
        import ipaddress
        try:
            ip = str(ipaddress.ip_address(ip.strip()))
        except ValueError:
            return JSONResponse({"ok": False, "message": "IP 주소 형식이 아닙니다"}, status_code=400)
        return soc.actor(ip, hours)

    @app.get("/api/soc/briefings", dependencies=V)
    def soc_briefings(limit: int = 30):
        return soc.briefings(limit)

    @app.get("/api/soc/schedule", dependencies=V)
    def soc_schedule():
        return soc.schedule()

    @app.post("/api/soc/schedule", dependencies=AD)
    def soc_set_schedule(body: _ScheduleBody, request: Request):
        times = soc.clean_times(body.times)
        if len(times) != len(set(str(t).strip() for t in body.times)):
            return JSONResponse({"ok": False, "message": "시각은 00:00~23:59 형식으로 적어 주세요"}, status_code=400)
        s = soc.set_schedule(times, body.mail, body.enabled)
        audit(request, "soc.schedule", "", {"times": s["times"], "mail": s["mail"], "enabled": s["enabled"]}, True)
        return {"ok": True, "message": "브리핑 시각을 저장했습니다" if s["times"] else "브리핑 시각이 없어 예약 브리핑을 하지 않습니다", **s}

    @app.post("/api/soc/briefing/run", dependencies=AN)
    def soc_run(request: Request):
        try:
            b = soc.run_briefing("", who(request))
        except RuntimeError as e:
            return JSONResponse({"ok": False, "message": str(e)}, status_code=409)
        audit(request, "soc.briefing", b["id"], {"engine": b["engine"], "mailed": b["mailed"]}, True)
        return {"ok": True, "message": "브리핑을 만들었습니다", **b}

    @app.post("/api/soc/geo/update", dependencies=AD)
    def soc_geo_update(request: Request):
        if soc.geo is None or not soc.geo.enabled:
            return JSONResponse({"ok": False, "message": "나라 표시가 꺼져 있습니다 (config.yaml 의 geoip.enabled)"}, status_code=400)
        audit(request, "soc.geo_update", "", None, True)
        soc.geo.update_async()
        return {"ok": True, "message": "나라 정보를 받는 중입니다 (공개 할당 현황 파일 5개, 1~2분). 끝나면 화면에 반영됩니다"}
