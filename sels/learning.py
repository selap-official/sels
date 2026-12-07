"""익히는 기간: 설치한 뒤 처음 2~3주 동안 이 회사의 평소 모습을 익힌다.

모델을 학습시키는 것이 아니다. 이 기간에는
  - 경보는 평소대로 낸다 (탐지는 줄이지 않는다)
  - 자동 차단은 하지 않고 승인 대기로 돌린다 (정상 업무를 막지 않게)
  - 알림 메일은 '심각' 등급만 보낸다 (처음 며칠의 알림 폭주를 막는다)
  - 담당자가 경보에 누른 '오탐'·'확인' 표시를 모은다
기간이 끝나면 "같은 규칙이 같은 대상에서 되풀이해 울렸고 담당자가 모두 오탐으로 표시한 것"을 숨기자고 제안한다.
제안은 관리자가 승인한 것만 적용되고, 자동으로 적용되는 것은 없다.

안전 장치
  - '심각' 등급 경보는 어떤 경우에도 숨기지 않는다.
  - 관제 자체의 경보(미끼 파일, 기록 위변조, 감시 중단, 파일 변경)는 숨김 대상이 아니다.
  - 숨김은 '규칙 + 대상(출발지·계정·호스트)' 단위이고 90일 뒤 자동으로 풀린다 (환경이 바뀌었는지 다시 보도록).
  - 익히는 기간에 이미 침해되어 있었다면 공격을 정상으로 배울 수 있다. 그래서 사람이 오탐으로 표시한 것만 근거로 삼는다.
"""
from __future__ import annotations

import json
import logging
import threading
import time

from fastapi import Request
from pydantic import BaseModel, Field

log = logging.getLogger("sels.learning")

KV = "learning_state"
CRITICAL = 4
NEVER_HIDE = ("soc.", "canary.", "integrity.", "fim.", "health.")  # 관제 자체의 경보
MIN_DAYS, MAX_DAYS = 3, 30
SUBJECT_SQL = "COALESCE(NULLIF(src_ip,''), NULLIF(user,''), NULLIF(host,''), '')"


def subject_of(src_ip, user, host) -> str:
    return str(src_ip or user or host or "")


class LearningPeriod:
    def __init__(self, cfg: dict, storage, engine=None, responder=None, notifier=None, analyzer=None,
                 now=time.time):
        c = cfg.get("learning") or {}
        self.enabled = bool(c.get("enabled", True))
        self.days = self._clamp_days(c.get("days", 14))
        self.hold_auto_block = bool(c.get("hold_auto_block", True))
        self.quiet_mail = bool(c.get("quiet_mail", True))
        self.min_fp = max(1, int(c.get("suggest_min_false_positives", 3)))
        self.min_days = max(1, int(c.get("suggest_min_days", 3)))
        self.hide_days = max(1, int(c.get("hide_days", 90)))
        self.storage, self.analyzer, self.now = storage, analyzer, now
        self.lock = threading.Lock()
        self.hidden_hits: dict[str, int] = {}
        self.state = self._load()
        if not self.enabled:
            return
        if engine is not None:
            engine.rule_filter = self.should_hide
        if responder is not None and self.hold_auto_block:
            responder.hold_auto = self.active
        if notifier is not None and self.quiet_mail:
            notifier.gate = self.allow_mail
        if analyzer is not None:
            analyzer.site_notes = self.notes_for

    @staticmethod
    def _clamp_days(v) -> int:
        try:
            return max(MIN_DAYS, min(MAX_DAYS, int(v)))
        except (TypeError, ValueError):
            return 14

    # ---------------------------------------------------------------- 상태
    def _load(self) -> dict:
        try:
            st = json.loads(self.storage.get_kv(KV) or "null")
        except (ValueError, TypeError):
            st = None
        if isinstance(st, dict) and st.get("started"):
            st.setdefault("hidden", {})
            return st
        now = self.now()
        st = {"started": now, "days": self.days, "ended": None, "hidden": {}}
        try:
            rows = self.storage._q("SELECT MIN(ts) AS t FROM alerts")
            oldest = rows[0]["t"] if rows else None
        except Exception:  # noqa: BLE001
            oldest = None
        if oldest and now - float(oldest) > 2 * 86400:
            # 이미 운영하던 곳에 새 판을 올린 경우: 잘 쓰던 자동 차단이 갑자기 멈추지 않게 익히는 기간을 건너뛴다
            st.update(ended=now, skipped=True)
        if self.enabled:
            self._save(st)
        return st

    def _save(self, st: dict | None = None):
        self.storage.set_kv(KV, json.dumps(st or self.state, ensure_ascii=False))

    def ends(self) -> float:
        return float(self.state["started"]) + int(self.state.get("days") or self.days) * 86400

    def active(self) -> bool:
        return self.enabled and not self.state.get("ended") and self.now() < self.ends()

    def allow_mail(self, severity: int) -> bool:
        """익히는 기간에는 '심각'만 알린다."""
        return not self.active() or int(severity) >= CRITICAL

    def restart(self, days=None) -> dict:
        with self.lock:
            self.state.update(started=self.now(), days=self._clamp_days(days or self.days), ended=None)
            self.state.pop("skipped", None)
            self._save()
        return self.status()

    def finish(self) -> dict:
        with self.lock:
            if not self.state.get("ended"):
                self.state["ended"] = self.now()
                self._save()
        return self.status()

    # ---------------------------------------------------------------- 숨김
    @staticmethod
    def key(rule_id, subject) -> str:
        return f"{rule_id}|{subject}"

    def should_hide(self, a) -> bool:
        """Engine 이 경보를 내기 직전에 묻는다. True 면 경보를 만들지 않는다 (원본 로그는 그대로 남는다)."""
        hidden = self.state.get("hidden") or {}
        if not hidden or int(getattr(a, "severity", 0) or 0) >= CRITICAL:
            return False
        k = self.key(a.rule_id, subject_of(a.src_ip, a.user, a.host))
        h = hidden.get(k)
        if not h:
            return False
        if float(h.get("until") or 0) < self.now():
            return False  # 기한이 지남 → 다시 울린다 (목록 정리는 status 에서)
        self.hidden_hits[k] = self.hidden_hits.get(k, 0) + 1
        return True

    def _rows(self, since: float) -> list[dict]:
        return self.storage._q(
            f"SELECT rule_id, {SUBJECT_SQL} AS subject, MAX(title) AS title, MAX(severity) AS severity, "
            "COUNT(*) AS alerts, SUM(COALESCE(count,1)) AS hits, "
            "COUNT(DISTINCT CAST(ts/86400 AS INTEGER)) AS days, "
            "SUM(CASE WHEN status='false_positive' THEN 1 ELSE 0 END) AS fp, "
            "SUM(CASE WHEN status IN ('ack','closed') THEN 1 ELSE 0 END) AS confirmed, "
            "SUM(CASE WHEN status='open' THEN 1 ELSE 0 END) AS open "
            f"FROM alerts WHERE ts>=? GROUP BY rule_id, {SUBJECT_SQL}", (since,))

    def suggestions(self) -> dict:
        """{'hide': 숨기자고 제안할 것, 'review': 아직 아무도 확인하지 않은 반복 경보}"""
        since = float(self.state["started"])
        hidden = self.state.get("hidden") or {}
        hide, review = [], []
        for r in self._rows(since):
            rid, subj = str(r["rule_id"] or ""), str(r["subject"] or "")
            if not rid or self.key(rid, subj) in hidden:
                continue
            item = {"key": self.key(rid, subj), "rule_id": rid, "subject": subj, "title": r["title"],
                    "severity": int(r["severity"] or 1), "alerts": int(r["alerts"] or 0), "hits": int(r["hits"] or 0),
                    "days": int(r["days"] or 0), "false_positive": int(r["fp"] or 0),
                    "confirmed": int(r["confirmed"] or 0), "open": int(r["open"] or 0)}
            protected = item["severity"] >= CRITICAL or rid.startswith(NEVER_HIDE)
            if (not protected and item["false_positive"] >= self.min_fp and item["confirmed"] == 0
                    and item["days"] >= self.min_days):
                hide.append(item)
            elif item["false_positive"] == 0 and item["confirmed"] == 0 and item["hits"] >= 10:
                review.append(item)
        hide.sort(key=lambda x: -x["hits"])
        review.sort(key=lambda x: -x["hits"])
        return {"hide": hide[:100], "review": review[:20]}

    def apply(self, keys: list[str], by: str = "") -> list[str]:
        """제안 가운데 관리자가 고른 것만 숨긴다. 제안 목록에 없는 키는 받지 않는다."""
        ok = {s["key"]: s for s in self.suggestions()["hide"]}
        done = []
        with self.lock:
            for k in keys:
                s = ok.get(str(k))
                if not s:
                    continue
                self.state["hidden"][s["key"]] = {
                    "rule_id": s["rule_id"], "subject": s["subject"], "title": s["title"], "by": by,
                    "at": self.now(), "until": self.now() + self.hide_days * 86400,
                    "basis": {"false_positive": s["false_positive"], "days": s["days"], "hits": s["hits"]}}
                done.append(s["key"])
            if done:
                self._save()
        return done

    def restore(self, key: str) -> bool:
        with self.lock:
            if self.state["hidden"].pop(str(key), None) is None:
                return False
            self.hidden_hits.pop(str(key), None)
            self._save()
        return True

    def _expire_hidden(self):
        now = self.now()
        with self.lock:
            old = [k for k, h in self.state["hidden"].items() if float(h.get("until") or 0) < now]
            for k in old:
                self.state["hidden"].pop(k, None)
            if old:
                self._save()

    # ---------------------------------------------------------------- LLM 에 주는 이 회사의 이력
    def notes_for(self, alert: dict) -> list[str]:
        """같은 규칙이 같은 대상에서 과거에 어떻게 처리됐는지. 숫자만 넘긴다 (로그에서 온 글자를 섞지 않는다)."""
        rid = alert.get("rule_id")
        subj = subject_of(alert.get("src_ip"), alert.get("user"), alert.get("host"))
        if not rid or not subj:
            return []
        try:
            r = self.storage._q(
                "SELECT SUM(CASE WHEN status='false_positive' THEN 1 ELSE 0 END) AS fp, "
                "SUM(CASE WHEN status IN ('ack','closed') THEN 1 ELSE 0 END) AS confirmed, "
                "COUNT(DISTINCT CAST(ts/86400 AS INTEGER)) AS days FROM alerts "
                f"WHERE rule_id=? AND {SUBJECT_SQL}=? AND ts>=? AND id<>?",
                (rid, subj, self.now() - 60 * 86400, int(alert.get("id") or 0)))[0]
        except Exception as e:  # noqa: BLE001
            log.debug("이력 조회 실패: %s", e)
            return []
        fp, conf, days = int(r["fp"] or 0), int(r["confirmed"] or 0), int(r["days"] or 0)
        out = []
        if fp or conf:
            out.append(f"이 규칙이 같은 대상에서 최근 60일 동안 {days}일에 걸쳐 울렸고, 담당자가 오탐 {fp}건, 실제 대응 {conf}건으로 처리함")
        if self.active():
            out.append("지금은 설치 후 환경을 익히는 기간이라 평소 업무도 경보로 잡힐 수 있음")
        return out

    # ---------------------------------------------------------------- 조회
    def status(self) -> dict:
        if not self.enabled:
            return {"enabled": False}
        self._expire_hidden()
        st, now = self.state, self.now()
        since = float(st["started"])
        try:
            tot = self.storage._q(
                "SELECT COUNT(*) AS n, SUM(CASE WHEN status<>'open' THEN 1 ELSE 0 END) AS reviewed "
                "FROM alerts WHERE ts>=?", (since,))[0]
        except Exception:  # noqa: BLE001
            tot = {"n": 0, "reviewed": 0}
        try:
            held = len(self.storage.list_pending("pending", 500))
        except Exception:  # noqa: BLE001
            held = 0
        active = self.active()
        sug = self.suggestions()
        hidden = [{"key": k, **h, "hidden_hits": self.hidden_hits.get(k, 0)} for k, h in st["hidden"].items()]
        return {"enabled": True, "active": active, "skipped": bool(st.get("skipped")), "started": since,
                "ends": self.ends(), "ended": st.get("ended") or (None if active else self.ends()),
                "days": int(st.get("days") or self.days),
                "day": min(int(st.get("days") or self.days), int((now - since) // 86400) + 1) if active else None,
                "alerts": int(tot["n"] or 0), "reviewed": int(tot["reviewed"] or 0), "pending_blocks": held,
                "holds_auto_block": self.hold_auto_block and active, "quiet_mail": self.quiet_mail and active,
                "suggest": sug, "hidden": sorted(hidden, key=lambda h: -float(h.get("at") or 0)),
                "rules": {"min_false_positives": self.min_fp, "min_days": self.min_days, "hide_days": self.hide_days}}


class _ApplyBody(BaseModel):
    keys: list[str] = Field(max_length=200)


class _KeyBody(BaseModel):
    key: str = Field(max_length=400)


class _RestartBody(BaseModel):
    days: int | None = Field(None, ge=MIN_DAYS, le=MAX_DAYS)


def register(app, lp: LearningPeriod, deps: dict):
    V, AD, audit, who = deps["V"], deps["AD"], deps["audit"], deps.get("who")

    def name(request: Request) -> str:
        try:
            return str(who(request)) if who else ""
        except Exception:  # noqa: BLE001
            return ""

    @app.get("/api/learning", dependencies=V)
    def learning_status():
        return lp.status()

    @app.post("/api/learning/apply", dependencies=AD)
    def learning_apply(body: _ApplyBody, request: Request):
        done = lp.apply([k[:400] for k in body.keys], name(request))
        audit(request, "learning.hide", "", {"keys": done}, bool(done))
        return {"ok": bool(done), "applied": done,
                "message": f"{len(done)}건을 숨겼습니다" if done else "숨길 수 있는 항목이 없습니다 (제안 목록에 있는 것만 가능)"}

    @app.post("/api/learning/restore", dependencies=AD)
    def learning_restore(body: _KeyBody, request: Request):
        ok = lp.restore(body.key)
        audit(request, "learning.restore", body.key, None, ok)
        return {"ok": ok, "message": "다시 경보가 울립니다" if ok else "숨김 목록에 없습니다"}

    @app.post("/api/learning/finish", dependencies=AD)
    def learning_finish(request: Request):
        audit(request, "learning.finish", "", None, True)
        return {"ok": True, "message": "익히는 기간을 마쳤습니다", **lp.finish()}

    @app.post("/api/learning/restart", dependencies=AD)
    def learning_restart(request: Request, body: _RestartBody | None = None):
        st = lp.restart((body or _RestartBody()).days)
        audit(request, "learning.restart", "", {"days": st.get("days")}, True)
        return {"ok": True, "message": f"익히는 기간을 {st.get('days')}일로 다시 시작했습니다", **st}

    @app.get("/api/llm/models", dependencies=V)
    def llm_models_info():
        an = lp.analyzer
        return an.model_info() if an is not None and hasattr(an, "model_info") else {}
