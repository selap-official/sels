"""사건(인시던트) 묶기와 다단계 공격 상관 분석.

같은 공격 주체(출발지 IP, 없으면 계정@호스트)의 경보를 시간 창 안에서 하나의 사건으로 묶는다.
서로 다른 공격 단계(정찰 -> 초기 침투 -> 계정 탈취 -> 실행 -> 지속성 ...)가 일정 수 이상 보이면
'다단계 공격 의심' 경보(심각)를 추가로 올린다.

침입 뒤의 행위 잇기: 어떤 주소에서 계정 U 로 서버 H 에 로그인이 성공하면 그 사실을 잠시 기억해 둔다.
그 뒤 주소 없이 'U@H' 로만 올라오는 경보(권한 상승, 실행, 흔적 삭제 등)는, 그 주소의 사건이 열려 있으면
거기에 합친다. 그래야 '바깥에서 들어와 안에서 한 일'이 사건 하나로 보인다.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import threading
import time
from collections import OrderedDict

from .models import SEV_KO, Alert

log = logging.getLogger("sels.incidents")

# 경보 분류(category) -> 공격 단계. 내장 룰의 분류와 Sigma·클라우드 룰이 쓰는 ATT&CK 전술 이름을 모두 싣는다.
# (anomaly, threat-intel, container, cloud, misconfiguration, monitoring, sigma 는 단계가 아니라서 세지 않는다.)
STAGES = {
    "recon": "정찰", "reconnaissance": "정찰", "resource-development": "정찰",
    "web-attack": "초기 침투", "network-ids": "초기 침투", "initial-access": "초기 침투",
    "credential-access": "계정 탈취", "execution": "실행", "persistence": "지속성",
    "privilege-escalation": "권한 상승", "defense-evasion": "방어 회피",
    "discovery": "내부 탐색", "lateral-movement": "내부 이동", "collection": "자료 수집",
    "command-and-control": "외부 통신", "exfiltration": "유출",
    "integrity": "변조", "impact": "피해",
}
STAGE_ORDER = ["정찰", "초기 침투", "계정 탈취", "실행", "권한 상승", "지속성", "방어 회피", "내부 탐색",
               "내부 이동", "자료 수집", "외부 통신", "유출", "변조", "피해"]

LINK_MAX = 5000                 # 기억하는 '로그인 성공(계정@서버 -> 주소)' 수
WIN_REMOTE_LOGON = {3, 10}      # 네트워크, 원격 데스크톱 (주소가 남는 원격 로그온)

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents(
  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT, first_ts REAL, last_ts REAL, title TEXT,
  severity INTEGER, status TEXT DEFAULT 'open', stages TEXT, alert_count INTEGER DEFAULT 0,
  src_ip TEXT, hosts TEXT, escalated INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_inc_key ON incidents(key, last_ts);
CREATE TABLE IF NOT EXISTS incident_alerts(incident_id INTEGER, alert_id INTEGER, PRIMARY KEY(incident_id, alert_id));
"""


def norm_user(user) -> str:
    """계정 이름을 한 가지 꼴로: 'CORP\\kim', 'kim@corp.local', 'KIM' -> 'kim'.

    Windows 로그인 이벤트(4624)는 계정만('kim'), Sysmon·프로세스 경보는 도메인까지('CORP\\kim') 적는다.
    둘을 같은 사람으로 봐야 '어느 주소에서 들어와 무엇을 했는지'가 이어진다.
    """
    u = str(user or "").strip()
    if "\\" in u:
        u = u.rsplit("\\", 1)[1]
    elif "/" in u:                       # 'CORP/kim' 로 적는 도구도 있다
        u = u.rsplit("/", 1)[1]
    if "@" in u:
        u = u.split("@", 1)[0]
    return u.strip().lower()


def norm_host(host) -> str:
    """서버 이름을 짧은 이름 소문자로: 'PC1.corp.local' -> 'pc1'. 주소(IP)로 적힌 것은 그대로 둔다."""
    h = str(host or "").strip().strip(".").lower()
    if not h:
        return ""
    try:
        ipaddress.ip_address(h.strip("[]"))
        return h
    except ValueError:
        return h.split(".", 1)[0]


# 사람이 아닌 계정. 이런 계정의 '로그인'을 (계정 -> 주소)로 기억하면, 그 뒤 같은 서버에서 그 계정 이름으로
# 나는 주소 없는 경보가 전부 그 외부 주소의 사건에 합쳐진다. 예: 익명 네트워크 로그온(ANONYMOUS LOGON)은
# 누구나 만들 수 있고, SYSTEM 이름의 경보는 서버마다 늘 있다.
NON_PERSON_USERS = frozenset({
    "", "-", "anonymous logon", "anonymous", "system", "local service", "network service", "localsystem",
    "익명 로그온", "로컬 서비스", "네트워크 서비스",
})
NON_PERSON_PREFIXES = ("dwm-", "umfd-", "font driver host")
# 잘 알려진 SID: 익명(S-1-5-7), SYSTEM(18), LOCAL SERVICE(19), NETWORK SERVICE(20), 창 관리자(90-*), 글꼴 드라이버(96-*)
NON_PERSON_SIDS = frozenset({"s-1-5-7", "s-1-5-18", "s-1-5-19", "s-1-5-20", "s-1-0-0"})
NON_PERSON_SID_PREFIXES = ("s-1-5-90-", "s-1-5-96-")


def is_person_account(user, sid=None) -> bool:
    """사람이 쓰는 계정인가. 익명·시스템·서비스·컴퓨터 계정(끝이 $)이면 False."""
    u = norm_user(user)
    if u in NON_PERSON_USERS or u.endswith("$") or u.startswith(NON_PERSON_PREFIXES):
        return False
    s = str(sid or "").strip().lower()
    if s and (s in NON_PERSON_SIDS or s.startswith(NON_PERSON_SID_PREFIXES)):
        return False
    return True


def login_of(ev):
    """원격 로그인 성공 이벤트면 (계정, 주소, 서버) 를 돌려준다. 아니면 None."""
    f = getattr(ev, "fields", None) or {}
    user, ip = getattr(ev, "user", None), getattr(ev, "src_ip", None)
    if f.get("action") == "ssh_success":
        pass
    elif getattr(ev, "source", "") == "winevent" and f.get("event_id") == 4624:
        d = f.get("data") or {}
        try:
            lt = int(d.get("LogonType") or 0)
        except (TypeError, ValueError):
            return None
        user = d.get("TargetUserName") or user
        if lt not in WIN_REMOTE_LOGON or not user or str(user).endswith("$"):
            return None
        if not is_person_account(user, d.get("TargetUserSid")):
            return None
    else:
        return None
    if not user or not ip or ip.startswith("127.") or ip in ("::1", "0.0.0.0", "::"):
        return None
    if not is_person_account(user):
        return None
    return str(user), ip, ev.host


class IncidentTracker:
    def __init__(self, conn, lock, engine=None, window: float = 3600, escalate_stages: int = 3):
        conn.row_factory = __import__("sqlite3").Row
        self.db, self.lock, self.engine = conn, lock or threading.RLock(), engine
        self.window, self.escalate_stages = window, escalate_stages
        # (계정, 서버) -> (주소, 본 시각). 메모리에만 두고 개수와 시간(window)으로 제한한다.
        self.links: OrderedDict = OrderedDict()
        with self.lock:
            self.db.executescript(SCHEMA)
            self.db.commit()
        hooks = getattr(engine, "event_hooks", None)
        if isinstance(hooks, list):   # 로그인 성공 이벤트를 받아 두려고 엔진에 스스로 등록한다
            hooks.append(self.on_event)

    @staticmethod
    def key_of(a: Alert) -> str | None:
        if a.src_ip:
            return f"ip:{a.src_ip}"
        if a.user:
            return f"user:{a.user}@{a.host}"
        return None  # 주체가 없는 경보(예: 설정 점검)는 사건으로 묶지 않음

    # ---------------------------------------------------------------- 로그인 성공 기억 (침입 -> 내부 행위 잇기)
    def on_event(self, ev):
        """engine.event_hooks 에 등록. 원격 로그인 성공이면 (계정@서버 -> 주소) 를 기억한다."""
        got = login_of(ev)
        if got:
            # 경보 시각(a.ts)이 받은 시각 기준이므로 여기서도 받은 시각으로 적는다
            self.note_login(got[1], got[0], got[2], time.time())

    def note_login(self, ip: str, user: str, host: str, ts: float | None = None):
        if not (ip and user and host):
            return
        k = (norm_user(user), norm_host(host))
        if not (k[0] and k[1]) or not is_person_account(user):
            return
        self.links[k] = (ip, time.time() if ts is None else ts)
        self.links.move_to_end(k)
        while len(self.links) > LINK_MAX:
            self.links.popitem(last=False)

    def _linked_key(self, a: Alert) -> str | None:
        """주소 없는 경보(계정@서버)를 합칠 수 있는, 그 계정으로 로그인한 주소의 열린 사건 키."""
        if a.src_ip or not a.user or not a.host or not is_person_account(a.user):
            return None
        k = (norm_user(a.user), norm_host(a.host))
        link = self.links.get(k)
        if not link:
            return None
        ip, seen = link
        if a.ts - seen > self.window or a.ts < seen - 60:
            if a.ts - seen > self.window:
                self.links.pop(k, None)
            return None
        key = f"ip:{ip}"
        with self.lock:   # 그 주소로 이미 경보가 있어 사건이 열려 있을 때만 합친다
            row = self.db.execute("SELECT id FROM incidents WHERE key=? AND status!='closed' AND last_ts>=? LIMIT 1",
                                  (key, a.ts - self.window)).fetchone()
        return key if row else None

    def hook(self, a: Alert, alert_id: int):
        """engine.alert_hooks 에 등록. 엔진 잠금 안에서 호출된다."""
        key = self.key_of(a)
        linked = self._linked_key(a) if key else None
        if linked:
            log.info("경보 #%s (%s@%s) 를 로그인한 주소의 사건(%s)에 합칩니다", alert_id, a.user, a.host, linked)
            key = linked
        if not key or a.rule_id == "incident.multistage":
            if key and a.rule_id == "incident.multistage":
                self._attach(key, a, alert_id, count_stage=False)
            return
        inc = self._attach(key, a, alert_id)
        if inc and not inc["escalated"] and len(inc["stages"]) >= self.escalate_stages:
            self._escalate(inc, a)

    def _attach(self, key: str, a: Alert, alert_id: int, count_stage: bool = True) -> dict | None:
        stage = STAGES.get(a.category) if count_stage else None
        with self.lock:
            row = self.db.execute("SELECT * FROM incidents WHERE key=? AND status!='closed' AND last_ts>=? "
                                  "ORDER BY last_ts DESC LIMIT 1", (key, a.ts - self.window)).fetchone()
            if row is None:
                stages = [stage] if stage else []
                cur = self.db.execute(
                    "INSERT INTO incidents(key,first_ts,last_ts,title,severity,stages,alert_count,src_ip,hosts) "
                    "VALUES(?,?,?,?,?,?,1,?,?)",
                    (key, a.ts, a.ts, a.title, a.severity, json.dumps(stages, ensure_ascii=False), a.src_ip,
                     json.dumps([a.host], ensure_ascii=False)))
                inc_id = cur.lastrowid
            else:
                r = dict(row)
                inc_id = r["id"]
                stages = json.loads(r["stages"] or "[]")
                if stage and stage not in stages:
                    stages.append(stage)
                stages.sort(key=lambda s: STAGE_ORDER.index(s) if s in STAGE_ORDER else 99)
                hosts = json.loads(r["hosts"] or "[]")
                if a.host not in hosts:
                    hosts.append(a.host)
                sev = max(r["severity"], a.severity)
                title = a.title if a.severity > r["severity"] else r["title"]
                self.db.execute("UPDATE incidents SET last_ts=?, severity=?, title=?, stages=?, "
                                "alert_count=alert_count+1, hosts=? WHERE id=?",
                                (a.ts, sev, title, json.dumps(stages, ensure_ascii=False),
                                 json.dumps(hosts[:20], ensure_ascii=False), inc_id))
            self.db.execute("INSERT OR IGNORE INTO incident_alerts VALUES(?,?)", (inc_id, alert_id))
            self.db.commit()
            r = self.db.execute("SELECT * FROM incidents WHERE id=?", (inc_id,)).fetchone()
        d = dict(r)
        d["stages"] = json.loads(d["stages"] or "[]")
        return d

    def _escalate(self, inc: dict, a: Alert):
        with self.lock:
            self.db.execute("UPDATE incidents SET escalated=1, severity=4 WHERE id=?", (inc["id"],))
            self.db.commit()
        chain = " → ".join(inc["stages"])
        log.warning("다단계 공격 의심: 사건 #%s %s (%s)", inc["id"], inc["key"], chain)
        if self.engine is None:
            return
        # 주소 없는 경보(로그인 뒤의 내부 행위)가 마지막 단계를 채웠으면 사건의 주소를 적어 같은 사건에 붙게 한다.
        # 자동 차단(block)은 지금 경보에 주소가 직접 있을 때만 한다.
        multi = Alert(rule_id="incident.multistage", title="다단계 공격 의심 (여러 공격 단계 연속 관찰)", severity=4,
                      category="impact", mitre="", src_ip=a.src_ip or inc.get("src_ip"), user=a.user, host=a.host,
                      source="correlation",
                      description=f"사건 #{inc['id']}: {chain} / 경보 {inc['alert_count']}건 / 대상 "
                                  + ", ".join(json.loads(inc['hosts']) if isinstance(inc['hosts'], str) else inc['hosts']),
                      samples=[f"incident #{inc['id']} {inc['key']} stages={chain}"],
                      block=bool(a.src_ip))
        # 엔진 잠금을 이미 잡은 상태(훅 안)이므로 _emit 을 직접 호출한다.
        self.engine._emit(multi)

    # ---------------------------------------------------------------- 조회
    def list(self, status: str = "open", limit: int = 100, since: float = 0) -> list[dict]:
        sql, args = "SELECT * FROM incidents WHERE last_ts>=?", [since]
        if status != "all":
            sql += " AND status=?"
            args.append(status)
        sql += " ORDER BY severity DESC, last_ts DESC LIMIT ?"
        args.append(limit)
        with self.lock:
            rows = [dict(r) for r in self.db.execute(sql, args).fetchall()]
        for r in rows:
            r["stages"] = json.loads(r["stages"] or "[]")
            r["hosts"] = json.loads(r["hosts"] or "[]")
            r["severity_ko"] = SEV_KO.get(r["severity"])
        return rows

    def get(self, inc_id: int) -> dict | None:
        with self.lock:
            r = self.db.execute("SELECT * FROM incidents WHERE id=?", (inc_id,)).fetchone()
            if not r:
                return None
            ids = [x[0] for x in self.db.execute(
                "SELECT alert_id FROM incident_alerts WHERE incident_id=? ORDER BY alert_id", (inc_id,)).fetchall()]
        d = dict(r)
        d["stages"] = json.loads(d["stages"] or "[]")
        d["hosts"] = json.loads(d["hosts"] or "[]")
        d["alert_ids"] = ids
        return d

    def incident_for(self, alert) -> dict | None:
        """이 경보가 들어 있는 사건을 돌려준다 (없으면 None). 다른 모듈(LLM 문맥 등)이 쓰는 조회용.

        alert 는 경보 번호(int) 이거나 경보 dict(id, src_ip, user, host, ts 중 있는 것).
        번호가 있으면 실제로 붙은 사건을 찾으므로, 로그인 연결로 다른 주소의 사건에 합쳐진 경보도 찾는다.
        번호가 없으면 hook 과 같은 순서로 찾는다: 주소 -> 로그인 연결(계정@서버 -> 주소) -> 계정@서버.
        돌려주는 dict 는 get() 과 같고 chain("정찰 → 초기 침투 …") 이 더 붙는다.
        """
        aid = None
        d = alert if isinstance(alert, dict) else {}
        if isinstance(alert, int) and not isinstance(alert, bool):
            aid = alert
        elif isinstance(d.get("id"), int) and not isinstance(d.get("id"), bool):
            aid = d["id"]
        inc_id = None
        with self.lock:
            if aid is not None:
                r = self.db.execute("SELECT i.id FROM incident_alerts ia JOIN incidents i ON i.id=ia.incident_id "
                                    "WHERE ia.alert_id=? ORDER BY i.last_ts DESC LIMIT 1", (aid,)).fetchone()
                inc_id = r[0] if r else None
            if inc_id is None and d:
                keys = []
                ip, user, host = d.get("src_ip"), d.get("user"), d.get("host")
                if ip:
                    keys.append(f"ip:{ip}")
                elif user:
                    link = self.links.get((norm_user(user), norm_host(host))) if host else None
                    if link:
                        keys.append(f"ip:{link[0]}")
                    keys.append(f"user:{user}@{host}")
                ts = d.get("ts")
                for key in keys:
                    sql, args = "SELECT id FROM incidents WHERE key=?", [key]
                    if isinstance(ts, (int, float)) and not isinstance(ts, bool):
                        # 그 경보 시각 언저리의 사건만 (오래전에 닫힌 같은 주소의 사건을 잘못 집지 않게)
                        sql += " AND first_ts<=? AND last_ts>=?"
                        args += [ts + self.window, ts - self.window]
                    r = self.db.execute(sql + " ORDER BY (status='closed'), last_ts DESC LIMIT 1", args).fetchone()
                    if r:
                        inc_id = r[0]
                        break
        if inc_id is None:
            return None
        inc = self.get(inc_id)
        if inc is not None:
            inc["chain"] = " → ".join(inc["stages"])
            inc["severity_ko"] = SEV_KO.get(inc["severity"])
        return inc

    def set_status(self, inc_id: int, status: str):
        if status not in ("open", "investigating", "closed"):
            raise ValueError("status 값 오류")
        with self.lock:
            self.db.execute("UPDATE incidents SET status=? WHERE id=?", (status, inc_id))
            self.db.commit()
