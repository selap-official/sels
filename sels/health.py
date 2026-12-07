"""감시가 멈췄을 때 알리기.

공격자가 가장 먼저 하는 일은 감시를 끄는 것이다(에이전트 종료, 로그 삭제·중지). 그래서 다음을 1분마다 확인해
'높음' 경보로 올린다(경보는 메일/메신저로 나간다). 문제가 풀리면 그 경보를 자동으로 종결한다.

- 서버 에이전트 연락 끊김 (agents.offline_after 초 넘게 연락 없음)
- 로그 수집 끊김: 수집원마다 지난 7일 동안 '평소 가장 길게 쉬던 시간'을 배워서, 그보다 1.5배 넘게 조용하면 끊김으로 본다.
  (밤에 원래 조용한 서버가 매일 밤 오경보를 내지 않게) 최소 silent_minutes(기본 60분), 최대 24시간.
- 관제 서버 디스크 공간 부족 (기본 2GB 미만)
"""
from __future__ import annotations

import json
import logging
import shutil
import socket
import threading
import time

from .models import Alert

log = logging.getLogger("sels.health")
SOURCE_KO = {"web": "웹 서버", "auth": "리눅스 인증/syslog", "winevent": "Windows 이벤트", "firewall": "방화벽",
             "suricata": "Suricata", "auditd": "리눅스 auditd", "agent": "에이전트", "syslog": "syslog",
             "m365": "Microsoft 365", "gws": "Google Workspace", "aws": "AWS", "azure": "Azure", "gcp": "GCP", "k8s": "쿠버네티스", "container": "컨테이너"}
LEARN_DAYS = 7
MIN_ACTIVE_MINUTES = 30   # 7일 동안 이보다 적게 들어온 수집원은 판단하지 않음 (가끔 쓰는 시험용 등)


def _fmt_dur(minutes: float) -> str:
    minutes = int(minutes)
    if minutes < 60:
        return f"{minutes}분"
    if minutes < 1440:
        return f"{minutes // 60}시간 {minutes % 60}분" if minutes % 60 else f"{minutes // 60}시간"
    return f"{minutes // 1440}일 {minutes % 1440 // 60}시간"


def silence_threshold(active_minutes: list[int], now_min: int, floor: int = 60, cap: int = 1440) -> int:
    """평소 가장 긴 공백(분) x 1.5, [floor, cap] 범위. 지금 진행 중인 공백은 빼고 계산한다."""
    gaps = [b - a for a, b in zip(active_minutes, active_minutes[1:])]
    usual = max(gaps) if gaps else 0
    return int(min(cap, max(floor, usual * 1.5)))


class HealthMonitor:
    def __init__(self, cfg: dict, storage, engine, registry=None, data_dir: str = "."):
        c = cfg.get("health") or {}
        self.enabled = bool(c.get("enabled", True))
        self.interval = float(c.get("interval", 60))
        self.silent_floor = int(c.get("silent_minutes", 60))
        self.disk_min_gb = float(c.get("disk_min_gb", 2))
        self.storage, self.engine, self.registry = storage, engine, registry
        self.data_dir = data_dir
        self.host = socket.gethostname()
        try:
            self.state: dict = json.loads(storage.get_kv("health_state") or "{}")
        except ValueError:
            self.state = {}
        self.last: dict = {"checked": None, "problems": []}

    # ---------------------------------------------------------------- 상태 기억 (같은 문제로 반복 경보 방지)
    def _open(self, key: str, title: str, desc: str, sev: int = 3, user: str | None = None, host: str | None = None):
        if key in self.state:
            return
        a = Alert(rule_id="soc." + key.split(":")[0], title=title, severity=sev, category="monitoring", mitre="T1562",
                  src_ip=None, user=user, host=host or self.host, source="soc", description=desc)
        alert_id = self.engine.raise_alert(a)
        self.state[key] = {"since": time.time(), "alert_id": alert_id, "title": title}
        log.warning("감시 문제: %s", title)

    def _close(self, key: str, note: str):
        st = self.state.pop(key, None)
        if not st:
            return
        if st.get("alert_id"):
            self.storage.set_status(st["alert_id"], "closed")
        log.info("감시 문제 해결: %s (%s)", st.get("title"), note)

    # ---------------------------------------------------------------- 점검
    def check(self, now: float | None = None) -> list[str]:
        now = time.time() if now is None else now
        problems: list[str] = []
        problems += self._check_agents(now)
        problems += self._check_sources(now)
        problems += self._check_disk()
        self.storage.set_kv("health_state", json.dumps(self.state, ensure_ascii=False))
        self.last = {"checked": now, "problems": problems}
        return problems

    def _check_agents(self, now: float) -> list[str]:
        if self.registry is None:
            return []
        out, seen = [], set()
        limit = getattr(self.registry, "offline_after", 180)
        for a in self.registry.list_agents():
            key = f"agent_offline:{a['id']}"
            seen.add(key)
            if a.get("disabled") or not a.get("last_seen"):
                self._close(key, "비활성")
                continue
            idle = now - a["last_seen"]
            if idle > limit:
                name = a.get("hostname") or a["id"]
                title = f"서버 에이전트 연락 끊김: {name}"
                out.append(title)
                self._open(key, title,
                           f"{name} 에이전트가 {_fmt_dur(idle / 60)}째 연락이 없습니다 (마지막 IP {a.get('last_ip') or '-'}). "
                           "서버가 꺼졌거나, 네트워크가 끊겼거나, 누군가 에이전트를 멈췄을 수 있습니다. "
                           "그 서버에 접속해 에이전트가 실행 중인지 바로 확인하세요.", 3, host=name)
            else:
                self._close(key, "다시 연결됨")
        for key in [k for k in self.state if k.startswith("agent_offline:") and k not in seen]:
            self._close(key, "삭제됨")
        return out

    def _check_sources(self, now: float) -> list[str]:
        now_min = int(now // 60)
        rows = self.storage._q("SELECT source, minute FROM event_stats WHERE minute>=? AND count>0 ORDER BY source, minute",
                               (now_min - LEARN_DAYS * 1440,))
        by: dict[str, list[int]] = {}
        for r in rows:
            by.setdefault(r["source"], []).append(r["minute"])
        out = []
        for src, mins in by.items():
            key = f"log_silent:{src}"
            if len(mins) < MIN_ACTIVE_MINUTES:
                self._close(key, "판단 보류")
                continue
            idle = now_min - mins[-1]
            limit = silence_threshold(mins, now_min, self.silent_floor)
            if idle > limit:
                name = SOURCE_KO.get(src, src)
                title = f"로그 수집 끊김: {name}"
                out.append(title)
                self._open(key, title,
                           f"{name} 로그가 {_fmt_dur(idle)}째 들어오지 않습니다 (평소 가장 길게 쉰 시간을 넘음). "
                           "로그가 끊기면 공격도 보이지 않습니다. 로그를 보내는 서버·장비가 켜져 있는지, 로그 파일 경로가 "
                           "바뀌지 않았는지, 누군가 로그 기록을 끄지 않았는지 확인하세요.", 3)
            else:
                self._close(key, "다시 들어옴")
        return out

    def _check_disk(self) -> list[str]:
        try:
            free = shutil.disk_usage(self.data_dir).free / 1024 ** 3
        except OSError:
            return []
        if free < self.disk_min_gb:
            title = "관제 서버 디스크 공간 부족"
            self._open("disk_low", title, f"데이터 폴더가 있는 디스크에 {free:.1f}GB 밖에 남지 않았습니다. 공간이 없으면 로그와 "
                       "경보를 저장하지 못합니다. 오래된 백업을 옮기거나 디스크를 늘리세요.", 3)
            return [title]
        self._close("disk_low", "공간 확보")
        return []

    def status(self) -> dict:
        return {"enabled": self.enabled, **self.last,
                "open": [{"key": k, **v} for k, v in self.state.items()]}

    def start(self):
        if self.enabled:
            threading.Thread(target=self._loop, name="health", daemon=True).start()

    def _loop(self):
        time.sleep(30)  # 시작 직후에는 수집기가 자리 잡을 때까지 기다림
        while True:
            try:
                self.check()
            except Exception as e:  # noqa: BLE001
                log.exception("감시 상태 점검 오류: %s", e)
            time.sleep(self.interval)
