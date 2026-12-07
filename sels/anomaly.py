"""가벼운 이상 행위 탐지 (UEBA, 머신러닝 라이브러리 없이 통계만 사용).

엔진 플러그인: engine.add_detector(AnomalyDetector(conn, lock, cfg))

학습 기간(기본 7일) 동안은 계정별 로그인 출발지/시간대와 로그 소스별 분당 이벤트 수만 학습하고
경보를 내지 않는다. 학습이 끝나면:
  (a) anomaly.new_source       계정이 처음 보는 출발지(IPv4 /24, IPv6 /64)에서 로그인 성공      심각도 2
  (b) anomaly.unusual_hour     계정이 평소 로그인하지 않는 요일·시간대에 로그인 성공          심각도 1
  (c) anomaly.rate_spike       로그 소스별 분당 이벤트 수가 최근 평균(EWMA)과 평소 그 시간대(0~23시)
                               평균을 둘 다 z 점수 임계치 넘게 초과                              심각도 2
  (d) anomaly.admin_external   관리자 계정(root/administrator/admin)이 처음 보는 외부(공인) IP 에서
                               로그인 성공 — 학습 기간에도 동작 (admin_during_learning)        심각도 3
  (e) 불가능한 이동(impossible travel)은 GeoIP 데이터베이스가 없어 지원하지 않는다.
차단(block)은 하지 않는다. 계정/출발지 수에 상한을 두어 메모리를 제한한다.
경보를 낸 로그인의 출발지·시간대는 바로 배우지 않고, 서로 다른 날 confirm_days(기본 3)번 되풀이된 뒤에
'평소'로 받아들인다. (a)(d) 는 그때까지 매번 경보하며, 같은 주소의 반복은 엔진의 중복 억제가 한 건으로 묶는다.
(b) 는 로그인이 특정 시간대에 몰려 있는 계정에만 적용한다 (24시간 고르게 로그인하는 계정은 제외).
"""
from __future__ import annotations

import calendar
import ipaddress
import json
import logging
import math
import time

from .models import Alert, Event

log = logging.getLogger("sels.anomaly")

SCHEMA = """
CREATE TABLE IF NOT EXISTS anomaly_profiles(user TEXT PRIMARY KEY, data TEXT, updated REAL);
CREATE TABLE IF NOT EXISTS anomaly_meta(k TEXT PRIMARY KEY, v TEXT);
"""
WIN_LOGON_TYPES = {2, 3, 7, 10, 11}
LOGON_TYPE_KO = {2: "대화형", 3: "네트워크", 7: "잠금 해제", 10: "원격 데스크톱", 11: "캐시된 자격 증명"}
DAY_KO = "월화수목금토일"
DEFAULT_ADMINS = ["root", "administrator", "admin", "관리자"]
RATE_LATE_MINUTES = 5   # 이벤트 시각이 그 소스의 현재 분보다 이만큼 넘게 과거면 '밀린 로그'로 보고 발생량에서 뺀다
CANDIDATE_DAYS = 30     # 낯선 출발지·시간대를 '평소'로 받아들이려면 이 기간(일) 안에 confirm_days 번 보여야 한다
IGNORE_USERS = {"anonymous logon", "system", "local service", "network service", "dwm-1", "umfd-0", "umfd-1"}


def subnet_of(ip: str | None) -> str | None:
    if not ip:
        return None
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    plen = 24 if a.version == 4 else 64
    return str(ipaddress.ip_network(f"{a}/{plen}", strict=False))


def local_day(ts: float) -> int:
    """현지 달력 날짜의 일련번호 (1970-01-01 = 0). UTC 로 나누면 한국에서는 오전 9시에 날이 바뀌어,
    08:59 와 09:01 의 로그인이 '서로 다른 날'로 세어진다."""
    lt = time.localtime(ts)
    return calendar.timegm((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0)) // 86400


def is_external(ip: str | None) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a.is_global


class AnomalyDetector:
    def __init__(self, conn, lock, cfg: dict | None = None, clock=time.time):
        cfg = cfg or {}
        c = cfg.get("anomaly") if isinstance(cfg.get("anomaly"), dict) else cfg
        self.enabled = bool(c.get("enabled", True))
        self.learning_seconds = float(c.get("learning_days", 7)) * 86400
        self.hour_min_logins = int(c.get("hour_min_logins", 20))      # 시간대 판단에 필요한 최소 로그인 수
        self.hour_threshold = float(c.get("hour_threshold", 0.02))    # 주변 ±1시간 포함 비율이 이보다 작으면 이상
        self.hour_concentration = float(c.get("hour_concentration", 0.75))  # 시간대가 이만큼 몰려 있어야 판단
        self.hour_min_span = float(c.get("hour_min_span_days", 7)) * 86400   # 계정을 본 기간이 이만큼 돼야 판단
        # 경보를 낸 출발지·시간대는 서로 다른 날 이 횟수만큼 되풀이된 뒤에야 '평소'로 배운다 (1 이면 즉시)
        self.confirm_days = max(1, int(c.get("confirm_days", 3)))
        self.max_candidates = max(1, int(c.get("max_candidates_per_user", 50)))
        # 후보로 적어 둔 날은 이 기간이 지나면 버린다 (200일 간격으로 세 번 온 주소가 '평소'가 되지 않게)
        self.candidate_days = max(self.confirm_days, int(c.get("candidate_days", CANDIDATE_DAYS)))
        # 시간대별(0~23시) 평소 이벤트량: 아침에 늘어나는 것 같은 하루 주기를 급증으로 보지 않기 위한 기준
        self.rate_hour_alpha = float(c.get("rate_hour_alpha", 0.01))
        self.rate_hour_warmup = int(c.get("rate_hour_warmup_minutes", 120))  # 그 시간대를 이만큼(분) 본 뒤 사용
        self.rate_z = float(c.get("rate_z", 4.0))
        self.rate_min_events = int(c.get("rate_min_events", 60))     # 분당 이 수 미만이면 무시
        self.rate_alpha = float(c.get("rate_alpha", 0.05))
        self.rate_warmup_minutes = int(c.get("rate_warmup_minutes", 120))
        self.rate_cooldown = float(c.get("rate_cooldown", 900))
        # 시작 직후에는 급증 경보를 내지 않는다. 재시작하면 멈춰 있던 동안 쌓인 로그가 한꺼번에 들어와
        # (이어 읽기·journald 커서·이벤트 로그 책갈피) 실제 급증이 아닌데도 급증으로 보인다.
        self.rate_startup_grace = float(c.get("rate_startup_grace", 300))
        self._first_event_ts = None     # 시작한 뒤 처음 본 '지금의' 이벤트 시각
        self._first_backlog_ts = None   # 시작한 뒤 처음 본 '밀린' 이벤트 시각
        self.admin_users = {u.lower() for u in (c.get("admin_users") or DEFAULT_ADMINS)}
        self.admin_during_learning = bool(c.get("admin_during_learning", True))
        self.max_users = int(c.get("max_users", 5000))
        self.max_sources = int(c.get("max_sources_per_user", 200))
        self.max_rate_keys = int(c.get("max_rate_sources", 200))
        self.save_interval = float(c.get("save_interval", 300))
        self.conn, self.lock, self.clock = conn, lock, clock
        self.users: dict[str, dict] = {}
        self.dirty: set[str] = set()
        self.rate: dict[str, dict] = {}
        self._last_save = self._started = clock()
        with self.lock:
            self.conn.executescript(SCHEMA)
            self.conn.commit()
        self.load()

    # ------------------------------------------------------------ 영속화
    def _meta(self, k, default=None):
        with self.lock:
            r = self.conn.execute("SELECT v FROM anomaly_meta WHERE k=?", (k,)).fetchone()
        return r[0] if r else default

    def _set_meta(self, k, v):
        self.conn.execute("INSERT OR REPLACE INTO anomaly_meta(k,v) VALUES(?,?)", (k, v))

    def load(self):
        start = self._meta("learn_start")
        if start is None:
            self.learn_start = self.clock()
            with self.lock:
                self._set_meta("learn_start", str(self.learn_start))
                self.conn.commit()
        else:
            self.learn_start = float(start)
        with self.lock:
            rows = self.conn.execute("SELECT user, data FROM anomaly_profiles").fetchall()
        for u, d in rows:
            try:
                p = json.loads(d)
                if len(p.get("hours", [])) == 168:
                    self.users[u] = p
            except ValueError:
                continue
        try:
            self.rate = json.loads(self._meta("rate", "{}"))
            for r in self.rate.values():
                r["cur"], r["cur_min"], r["alerted"] = 0, None, r.get("alerted", 0)
        except ValueError:
            self.rate = {}

    def save(self):
        with self.lock:
            for u in list(self.dirty):
                p = self.users.get(u)
                if p is None:
                    self.conn.execute("DELETE FROM anomaly_profiles WHERE user=?", (u,))
                else:
                    self.conn.execute("INSERT OR REPLACE INTO anomaly_profiles(user,data,updated) VALUES(?,?,?)",
                                      (u, json.dumps(p, separators=(",", ":")), p.get("last", 0)))
            self._set_meta("rate", json.dumps(self.rate, separators=(",", ":")))
            self.conn.commit()
        self.dirty.clear()
        self._last_save = self.clock()

    def status(self) -> dict:
        now = self.clock()
        left = max(0.0, self.learn_start + self.learning_seconds - now)
        return {"enabled": self.enabled, "learning": left > 0, "learning_left_hours": round(left / 3600, 1),
                "users": len(self.users), "rate_sources": len(self.rate)}

    def reset_learning(self):
        """프로필을 모두 지우고 학습을 다시 시작한다."""
        with self.lock:
            self.conn.execute("DELETE FROM anomaly_profiles")
            self.conn.execute("DELETE FROM anomaly_meta")
            self.conn.commit()
        self.users, self.rate, self.dirty = {}, {}, set()
        self.load()

    @property
    def learning(self) -> bool:
        return self.clock() - self.learn_start < self.learning_seconds

    # ------------------------------------------------------------ 엔진 플러그인
    def process(self, ev: Event) -> list[Alert]:
        if not self.enabled:
            return []
        out: list[Alert] = []
        out += self._rate(ev)
        login = self._login(ev)
        if login:
            out += self._on_login(ev, *login)
        if self.clock() - self._last_save >= self.save_interval:
            try:
                self.save()
            except Exception as e:  # noqa: BLE001
                log.warning("이상행위 프로필 저장 실패: %s", e)
        return out

    @staticmethod
    def _login(ev: Event):
        """로그인 성공 이벤트면 (user, ip, 설명) 을 돌려준다."""
        f = ev.fields or {}
        if f.get("action") == "ssh_success" and ev.user:
            return ev.user, ev.src_ip, "SSH"
        if ev.source == "winevent" and f.get("event_id") == 4624:
            d = f.get("data") or {}
            try:
                lt = int(d.get("LogonType") or 0)
            except (TypeError, ValueError):
                return None
            user = d.get("TargetUserName") or ev.user
            if lt not in WIN_LOGON_TYPES or not user or user.endswith("$") or user.lower() in IGNORE_USERS:
                return None
            dom = d.get("TargetDomainName")
            if dom and str(dom).upper() in ("NT AUTHORITY", "WINDOW MANAGER", "FONT DRIVER HOST"):
                return None
            return user, ev.src_ip, f"Windows 로그온({LOGON_TYPE_KO.get(lt, lt)})"
        return None

    def _mk(self, rid, title, sev, ev, desc, user=None, mitre="T1078") -> Alert:
        return Alert(rule_id=rid, title=title, severity=sev, category="anomaly", mitre=mitre, src_ip=ev.src_ip,
                     user=user if user is not None else ev.user, host=ev.host, source=ev.source,
                     description=desc, samples=[(ev.raw or ev.message)[:500]], block=False)

    def _profile(self, user: str) -> dict | None:
        key = user.lower()
        p = self.users.get(key)
        if p is None:
            if len(self.users) >= self.max_users:
                oldest = min(self.users, key=lambda k: self.users[k].get("last", 0))
                self.users.pop(oldest, None)
                self.dirty.add(oldest)
            p = {"sources": {}, "hours": [0] * 168, "n": 0, "first": self.clock(), "last": 0}
            self.users[key] = p
        return p

    def _on_login(self, ev: Event, user: str, ip: str | None, how: str) -> list[Alert]:
        out = []
        key = user.lower()
        learning = self.learning
        p = self._profile(user)
        net = subnet_of(ip)
        ext = is_external(ip)
        new_net = net is not None and net not in p["sources"]
        lt = time.localtime(ev.ts)
        bucket = lt.tm_wday * 24 + lt.tm_hour
        when = f"{DAY_KO[lt.tm_wday]}요일 {lt.tm_hour}시"

        day = local_day(ev.ts)   # 현지 날짜 (서로 다른 '날'을 셀 때 쓴다)
        src_alert = hour_alert = False

        if new_net and ext and key in self.admin_users and (not learning or self.admin_during_learning):
            src_alert = True
            out.append(self._mk("anomaly.admin_external", "관리자 계정이 처음 보는 외부 IP 에서 로그인", 3, ev,
                                f"관리자 계정 '{user}' 이(가) 지금까지 한 번도 없던 외부(인터넷) 주소 {ip} "
                                f"({net}) 에서 {how} 로그인에 성공했습니다. 본인 접속이 아니라면 즉시 비밀번호를 "
                                f"바꾸고 접속을 차단하세요.", user))
        elif new_net and not learning:
            src_alert = True
            seen = "처음 보는 계정" if p["n"] == 0 else f"기존 출발지 {len(p['sources'])}곳"
            out.append(self._mk("anomaly.new_source", "평소와 다른 위치에서 로그인", 2, ev,
                                f"계정 '{user}' 이(가) 처음 보는 출발지 {ip} ({net}) 에서 {how} 로그인에 "
                                f"성공했습니다 ({seen}). 본인 접속인지 확인하세요.", user))
        # 시간대 습관은 요일까지 보므로, 그 계정을 본 지 hour_min_span_days(기본 7일)가 지나야 판단한다.
        # 그 전에는 '아직 한 번도 오지 않은 요일'이 모두 낯선 시간대로 보인다.
        t0 = p.setdefault("t0", min(ev.ts, p.get("first", ev.ts)))
        if not learning and p["n"] >= self.hour_min_logins and ev.ts - t0 >= self.hour_min_span:
            unusual, near = self._unusual_hour(p, bucket)
            if unusual:
                hour_alert = True
                out.append(self._mk("anomaly.unusual_hour", "평소와 다른 시간대 로그인", 1, ev,
                                    f"계정 '{user}' 이(가) 평소 로그인하지 않는 {when} 에 {how} 로그인했습니다 "
                                    f"(과거 로그인 {p['n']}회 중 이 시간대 ±1시간 {near}회).", user))
        # 학습/갱신.
        # 경보를 낸 로그인은 곧바로 '평소'로 배우지 않는다. 한 번 들어온 침입자의 주소·시간대가 바로 정상으로
        # 등록되면 같은 곳에서 다시 들어올 때 조용해지기 때문이다. 서로 다른 날 confirm_days 번 되풀이된
        # 뒤에야 평소로 받아들인다(그동안은 매번 경보: 같은 주소의 반복은 엔진이 한 건으로 묶는다).
        p["last"] = max(p.get("last") or 0, ev.ts)   # 밀린 옛 로그가 '마지막으로 본 때'를 되돌리지 않게
        if src_alert:
            if self._candidate(p.setdefault("cand", {}), net, day):
                self._learn_source(p, net, ev.ts)
        elif net:
            self._learn_source(p, net, ev.ts)
        if src_alert:
            pass   # 낯선 곳에서 온 로그인으로는 시간대 습관을 배우지 않는다 (시간대 후보로도 세지 않는다)
        elif hour_alert:
            seen_days = self._candidate(p.setdefault("hcand", {}), str(bucket), day)
            if seen_days:
                p["hours"][bucket] += seen_days
                p["n"] += seen_days
        else:
            p["n"] += 1
            p["hours"][bucket] += 1
        if p["n"] > 100000:  # 오래된 분포가 영원히 지배하지 않도록 절반으로 줄임
            p["hours"] = [x // 2 for x in p["hours"]]
            p["n"] = sum(p["hours"])
        self.dirty.add(key)
        return out

    def _learn_source(self, p: dict, net: str, ts: float):
        p["sources"][net] = ts
        if len(p["sources"]) > self.max_sources:
            oldest = min(p["sources"], key=p["sources"].get)
            del p["sources"][oldest]

    def _candidate(self, cands: dict, name: str, day: int) -> int:
        """경보를 낸 값(출발지·시간대)을 본 날을 적는다. 서로 다른 날 confirm_days 번이 되면 그 횟수를 돌려주고
        후보에서 뺀다(이제 평소로 배운다). 아직이면 0. 후보 수는 max_candidates 로 제한한다.

        세는 날은 가장 최근에 본 날로부터 candidate_days 안의 것만이다. 그보다 오래된 날은 버린다.
        몇 달에 한 번씩 보이는 주소는 되풀이되는 '평소'가 아니다.
        """
        keep = self.candidate_days
        days = [d for d in (cands.get(name) or []) if isinstance(d, int)]
        if day not in days:
            days.append(day)
        days.sort()
        days = [d for d in days if days[-1] - d <= keep]
        if len(days) >= self.confirm_days:
            cands.pop(name, None)
            return len(days)
        cands[name] = days[-max(1, self.confirm_days):]
        for k in [k for k, v in cands.items() if not v or day - v[-1] > keep]:   # 기간이 지난 다른 후보
            del cands[k]
        while len(cands) > self.max_candidates:
            del cands[min(cands, key=lambda k: cands[k][-1])]
        return 0

    def _unusual_hour(self, p: dict, bucket: int) -> tuple[bool, int]:
        """이 요일·시간대(±1시간)가 이 계정에게 드문지. (드문지 여부, 그 시간대의 과거 로그인 수)

        두 가지를 모두 만족해야 드문 것으로 본다.
          1) 이 시간대의 비율이 hour_threshold 보다 작다.
          2) 계정의 로그인이 특정 시간대에 몰려 있다. 로그인한 적 있는 시간대(±1시간 포함)의 수가,
             같은 횟수를 일주일에 고르게 흩뿌렸을 때 기대되는 수의 hour_concentration 배보다 적어야 한다.
        2) 가 없으면 24시간 고르게 로그인하는 계정(교대 근무, 자동화 계정)은 어느 시간대든 비율이
        3/168(약 1.8%)이라 1) 의 2% 기준에 늘 걸린다. 그런 계정에는 '평소와 다른 시간대'가 없다.
        """
        h, n = p["hours"], p["n"]
        near = h[bucket] + h[(bucket - 1) % 168] + h[(bucket + 1) % 168]
        if n <= 0 or near / n >= self.hour_threshold:
            return False, near
        active = sum(1 for i in range(168) if h[i] or h[i - 1] or h[(i + 1) % 168])
        expected = 168.0 * (1.0 - (1.0 - 3.0 / 168.0) ** n)
        return active < self.hour_concentration * expected, near

    # ------------------------------------------------------------ 이벤트량 급증 (EWMA)
    def _rate(self, ev: Event) -> list[Alert]:
        src = ev.source or "unknown"
        minute = int(ev.ts // 60)
        # 시작 직후 유예(rate_startup_grace)의 기준. 다시 켜면 밀린 옛 로그가 먼저 들어오는데, 그 시각을
        # 기준으로 삼으면 지금의 이벤트는 처음부터 '유예가 끝난 뒤'가 된다. 그래서 밀린 이벤트와 지금의
        # 이벤트를 따로 잰다: 지금의 이벤트는 처음 본 지금의 이벤트부터, 밀린 것은 처음 본 밀린 것부터.
        backlog = ev.ts < self._started - RATE_LATE_MINUTES * 60
        if backlog:
            if self._first_backlog_ts is None:
                self._first_backlog_ts = ev.ts
        elif self._first_event_ts is None:
            # 조금 지난(몇 분 전) 이벤트가 맨 처음 오면 그 시각부터 재지 않는다. 그러면 유예가 시작하자마자
            # 거의 다 지난 것이 되어, 다시 켠 직후 몰려드는 이벤트가 첫 1분 안에 '급증'으로 잡힌다.
            # 유예는 켜진 시각보다 일찍 시작하지 않는다.
            self._first_event_ts = max(ev.ts, self._started)
        r = self.rate.get(src)
        if r is None:
            if len(self.rate) >= self.max_rate_keys:
                return []
            r = self.rate[src] = {"mean": 0.0, "var": 0.0, "n": 0, "cur": 0, "cur_min": None, "alerted": 0}
        if r["cur_min"] is None:
            r["cur_min"] = minute
        elif minute > r["cur_min"]:
            self._fold(r, r["cur"], r["cur_min"])
            gap = min(minute - r["cur_min"] - 1, 60)   # 이벤트가 없던 분은 0 으로 반영 (최대 60분)
            for i in range(gap):
                self._fold(r, 0, r["cur_min"] + 1 + i)
            r["cur"], r["cur_min"] = 0, minute
        elif minute < r["cur_min"] - RATE_LATE_MINUTES:
            # 한참 지난 이벤트(밀린 로그를 뒤늦게 읽는 중): 지금의 발생량이 아니므로 세지 않는다.
            # 현재 분에 합치면 밀린 로그를 읽는 것만으로 '급증'이 된다.
            return []
        # 조금 늦게 들어온 이벤트(여러 파일을 번갈아 읽을 때의 순서 차이)는 현재 분에 합산한다
        r["cur"] += 1
        x = r["cur"]
        if r["n"] < self.rate_warmup_minutes or x < self.rate_min_events:
            return []
        if ev.ts - (self._first_backlog_ts if backlog else self._first_event_ts) < self.rate_startup_grace:
            return []
        std = math.sqrt(max(r["var"], 1.0))
        z = (x - r["mean"]) / std
        if z < self.rate_z or ev.ts - r["alerted"] < self.rate_cooldown:
            return []
        # 하루 주기 확인: 직전 몇십 분보다 많더라도(아침에 업무가 시작되며 늘어나는 것) 평소 이 시간대의
        # 양과 비슷하면 급증이 아니다. 최근 평균과 이 시간대 평균을 둘 다 크게 넘을 때만 경보한다.
        # 이 시간대를 아직 충분히 보지 못했으면 최근 평균만으로 판단한다(예전과 같음).
        season = ""
        hs = self._hour_slot(r, minute)
        if hs[2] >= self.rate_hour_warmup:
            hstd = math.sqrt(max(hs[1], 1.0))
            hz = (x - hs[0]) / hstd
            if hz < self.rate_z:
                return []
            season = f" 평소 이 시간대 평균 {hs[0]:.1f}건(표준편차 {hstd:.1f}) 대비로도 z={hz:.1f}."
        r["alerted"] = ev.ts
        return [Alert(rule_id="anomaly.rate_spike", title=f"로그 이벤트 급증 ({src})", severity=2,
                      category="anomaly", mitre="T1498", src_ip=None, user=None, host=ev.host, source=src,
                      description=(f"'{src}' 로그가 1분 동안 {x}건 이상 발생했습니다. 평소 분당 평균 "
                                   f"{r['mean']:.1f}건(표준편차 {std:.1f}) 대비 z={z:.1f}.{season} 공격(무차별 대입·"
                                   f"스캔·DoS)이나 장애일 수 있으니 같은 시간대 경보를 확인하세요."),
                      samples=[(ev.raw or ev.message)[:500]], count=x, block=False)]

    @staticmethod
    def _hour_slot(r: dict, minute: int) -> list:
        """그 분이 속한 시간대(현지 0~23시)의 기준값 [평균, 분산, 본 분 수]. 소스마다 24칸만 둔다."""
        h = r.get("h")
        if not isinstance(h, list) or len(h) != 24:
            h = r["h"] = [[0.0, 0.0, 0] for _ in range(24)]
        return h[time.localtime(minute * 60).tm_hour]

    def _fold(self, r: dict, x: float, minute: int | None = None):
        a = self.rate_alpha
        if r["n"] == 0:
            r["mean"], r["var"] = float(x), 0.0
        else:
            d = x - r["mean"]
            r["mean"] += a * d
            r["var"] = (1 - a) * (r["var"] + a * d * d)
        r["n"] += 1
        if minute is None:
            return
        # 시간대별 기준. 급증한 분은 기준을 넘는 만큼 잘라서 반영한다. 그대로 배우면 내일 같은 시각의
        # 급증(같은 시간에 되풀이되는 공격)이 '평소'가 되어 가려진다.
        hs = self._hour_slot(r, minute)
        if hs[2] >= self.rate_hour_warmup:
            x = min(x, hs[0] + self.rate_z * math.sqrt(max(hs[1], 1.0)))
        if hs[2] == 0:
            hs[0], hs[1] = float(x), 0.0
        else:
            ha = max(self.rate_hour_alpha, 1.0 / (hs[2] + 1)) if hs[2] < 60 else self.rate_hour_alpha
            d = x - hs[0]
            hs[0] += ha * d
            hs[1] = (1 - ha) * (hs[1] + ha * d * d)
        hs[2] += 1
