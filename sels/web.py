"""관제 대시보드 웹 서버 (FastAPI).

인증: 로그인 세션 + 역할(viewer < analyst < admin) + 2단계 인증(선택) — sels/auth.py
모든 변경 작업은 감사 로그에 기록된다. 변경 요청(POST 등)은 세션별 CSRF 토큰이 필요하다(auth.require 가 검사).
"""
from __future__ import annotations

import time
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

from . import playbook
from .auth import AuthStore, make_router, page_guard, require
from .responder import ISOLATE_PREFIX

STATIC = Path(__file__).parent / "static"
STATIC_FILES = {"app.js": "application/javascript", "ops.js": "application/javascript",
                "stats.js": "application/javascript", "setup.js": "application/javascript",
                "search.js": "application/javascript", "report.js": "application/javascript",
                "soc.js": "application/javascript", "wall.js": "application/javascript", "wall.css": "text/css",
                "style.css": "text/css"}


class StatusBody(BaseModel):
    status: str


MAX_ID = 2 ** 53  # SQLite 정수 범위 안에서 넉넉한 상한 (넘으면 저장 단계에서 오류가 난다)


class BlockBody(BaseModel):
    ip: str = Field(max_length=64)
    reason: str = Field("대시보드 수동 차단", max_length=300)
    minutes: int | None = Field(None, ge=0, le=525600)  # 최대 1년, 0 은 영구
    alert_id: int | None = Field(None, ge=1, le=MAX_ID)


class IpBody(BaseModel):
    ip: str = Field(max_length=64)


class ModeBody(BaseModel):
    mode: str | None = Field(None, max_length=16)
    clear: bool = False  # True 면 화면에서 바꾼 값을 지우고 설정 파일(ips.mode) 값으로 돌아간다


def create_app(cfg: dict, storage, analyzer, responder, engine, collectors: list, notifier=None,
               auth: AuthStore | None = None, extras: dict | None = None, settings=None) -> FastAPI:
    """extras: 선택 모듈 {'incidents', 'sigma', 'agents', 'fim', 'sca', 'threatintel', 'anomaly'} (있는 것만)."""
    extras = extras or {}
    auth = auth or AuthStore(storage.db, storage.lock, cfg=cfg)
    app = FastAPI(title="SelS", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.auth_store = auth
    app.state.extras = extras

    # 미들웨어는 나중에 등록한 것이 바깥쪽: page_guard 를 먼저 등록해 보안 헤더가 리다이렉트에도 붙게 한다.
    guard = page_guard(auth)

    async def guard_except_agents(request: Request, call_next):
        # 에이전트 통신(/api/agent/*)은 로그인 세션이 아니라 에이전트별 HMAC 서명으로 인증한다 (agent_api.py)
        if request.url.path.startswith("/api/agent/"):
            return await call_next(request)
        return await guard(request, call_next)

    app.middleware("http")(guard_except_agents)

    @app.middleware("http")
    async def headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'self'; style-src 'self'; "
                                                   "img-src 'self' data:; frame-ancestors 'none'; "
                                                   "form-action 'self'; base-uri 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.exception_handler(OverflowError)
    async def too_big(request: Request, exc: OverflowError):
        # 주소나 본문의 숫자가 저장할 수 있는 범위를 넘은 경우 (500 대신 400)
        return JSONResponse({"detail": "숫자 값이 허용 범위를 벗어났습니다"}, status_code=400)

    app.include_router(make_router(auth, cfg))  # /login, /account, /api/auth/*, /api/users, /api/audit

    V = [Depends(require("viewer"))]
    AN = [Depends(require("analyst"))]
    AD = [Depends(require("admin"))]

    def audit(request: Request, action: str, target="", detail=None, ok=True):
        auth.audit_request(request, action, str(target), detail, ok)

    def who(request: Request) -> str:
        u = getattr(request.state, "user", None) or {}
        return u.get("username", "?")

    @app.get("/", dependencies=V)
    def index(request: Request):
        u = getattr(request.state, "user", None) or {}
        if settings is not None and not settings.done and u.get("role") == "admin":
            return RedirectResponse("/setup", status_code=303)  # 처음 설치: 알림 메일부터 설정
        return FileResponse(STATIC / "index.html", media_type="text/html")

    @app.get("/static/{name}", dependencies=V)
    def static(name: str):
        if name not in STATIC_FILES:
            raise HTTPException(404)
        return FileResponse(STATIC / name, media_type=STATIC_FILES[name])

    # ------------------------------------------------------------------ 요약 / 경보
    @app.get("/api/summary", dependencies=V)
    def summary(request: Request):
        now = time.time()
        day = now - 86400
        minute = int(now // 60)
        epm = {r["minute"]: r["count"] for r in storage.events_per_minute(minute - 59)}
        out = {
            "now": now,
            "me": {k: (request.state.user or {}).get(k) for k in ("username", "role")},
            "severity_24h": storage.severity_counts(day),
            "events_per_minute": [[m, epm.get(m, 0)] for m in range(minute - 59, minute + 1)],
            "events_by_source_24h": storage.events_by_source(int(day // 60)),
            "events_total_session": engine.total,
            "top_ips": storage.top_ips(day, 8),
            "llm": analyzer.status(),
            "ips": {**responder.info(), "active": len(storage.active_blocks())},
            "collectors": collectors,
            "email": notifier.info() if notifier else {"enabled": False},
            "modules": sorted(extras),
        }
        if "incidents" in extras:
            out["incidents_open"] = len(extras["incidents"].list("open", 500, day))
        return out

    @app.get("/api/alerts", dependencies=V)
    def alerts(limit: int = 200, min_severity: int = 1, status: str = "all", hours: float = 168):
        rows = storage.list_alerts(max(1, min(limit, 1000)), min_severity, status, time.time() - hours * 3600)
        for r in rows:
            r.pop("samples", None)
            res = r.get("llm_result") or {}
            r["llm_brief"] = {k: res.get(k) for k in ("severity", "attack_type", "likely_false_positive",
                                                      "injection_suspected")} \
                if r.get("llm_status") == "done" else None
            r.pop("llm_result", None)
        return rows

    @app.get("/api/alerts/{alert_id}", dependencies=V)
    def alert(alert_id: int):
        a = storage.get_alert(alert_id)
        if not a:
            raise HTTPException(404)
        a["ip_blocked"] = bool(a["src_ip"]) and storage.is_blocked(a["src_ip"])
        a["guide"] = playbook.guide(a)  # 규칙별 기본 대응 안내 (LLM 없이도 항상 제공)
        from .playbooks import for_alert
        a["playbook"] = for_alert(a)    # 단계별 대응 절차 (준비 → 차단 → 복구)
        return a

    @app.post("/api/alerts/{alert_id}/status", dependencies=AN)
    def set_status(alert_id: int, body: StatusBody, request: Request):
        if body.status not in ("open", "ack", "closed", "false_positive"):
            raise HTTPException(400, "status 값 오류")
        if not storage.get_alert(alert_id):
            raise HTTPException(404, "경보를 찾을 수 없습니다")
        storage.set_status(alert_id, body.status)
        audit(request, "alert.status", alert_id, {"status": body.status})
        return {"ok": True}

    @app.post("/api/alerts/{alert_id}/analyze", dependencies=AN)
    def reanalyze(alert_id: int, request: Request):
        a = storage.get_alert(alert_id)
        if not a:
            raise HTTPException(404)
        if not analyzer.enabled:
            raise HTTPException(400, "LLM 이 꺼져 있습니다 (config.yaml 의 llm.enabled). 기본 대응 안내는 그대로 볼 수 있습니다")
        analyzer.submit(alert_id, a["severity"], force=True)
        audit(request, "alert.analyze", alert_id)
        return {"ok": True}

    # ------------------------------------------------------------------ IPS
    @app.get("/api/blocks", dependencies=V)
    def blocks():
        return storage.list_blocks(200)

    @app.post("/api/block", dependencies=AN)
    def block(body: BlockBody, request: Request):
        ok, msg = responder.block(body.ip, body.reason, body.alert_id, body.minutes, by=f"manual:{who(request)}")
        audit(request, "ips.block", body.ip, {"reason": body.reason, "result": msg}, ok)
        return JSONResponse({"ok": ok, "message": msg}, status_code=200 if ok else 400)

    @app.post("/api/unblock", dependencies=AN)
    def unblock(body: IpBody, request: Request):
        ok, msg = responder.unblock(body.ip, f"수동 해제({who(request)})")
        audit(request, "ips.unblock", body.ip, {"result": msg}, ok)
        return JSONResponse({"ok": ok, "message": msg}, status_code=200 if ok else 400)

    @app.post("/api/ips/mode", dependencies=AD)
    def ips_mode(body: ModeBody, request: Request):
        # 화면에서 고른 모드는 DB 에 저장되어 다시 시작해도 유지된다 (마지막으로 고른 값이 설정 파일보다 앞선다).
        before = responder.mode
        saved = True
        try:
            if body.clear:
                responder.clear_mode_override()
            elif body.mode is None:
                raise ValueError("mode 값이 필요합니다")
            else:
                saved = responder.set_mode(body.mode)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        audit(request, "ips.mode", responder.mode, {"before": before, "config": responder.config_mode,
                                                     "cleared": bool(body.clear), "saved": bool(saved)})
        return {"ok": True, "mode": responder.mode, "config_mode": responder.config_mode,
                "override": bool(responder.mode_override), "saved": bool(saved)}

    @app.get("/api/pending", dependencies=V)
    def pending(status: str = "pending"):
        rows = storage.list_pending(status if status in ("pending", "all") else "pending")
        registry = extras.get("agents")
        for p in rows:
            # kind: block(IP 차단) | isolate(서버 격리). 격리 항목은 화면에 보여 줄 서버 이름을 함께 준다.
            p["kind"], p["hostname"] = "block", None
            if str(p.get("ip") or "").startswith(ISOLATE_PREFIX):
                p["kind"], agent = "isolate", None
                try:
                    agent = registry.get_agent(p["ip"][len(ISOLATE_PREFIX):]) if registry is not None else None
                except Exception:  # noqa: BLE001  이름을 못 찾아도 목록은 보여 준다
                    agent = None
                p["hostname"] = (agent or {}).get("hostname") or None
        return rows

    @app.post("/api/pending/{pid}/approve", dependencies=AN)
    def approve(pid: int, request: Request):
        # 서버 격리는 직접 격리(/api/agents/{id}/isolate)와 같이 관리자만 승인할 수 있다. IP 차단은 분석가도 승인한다.
        p = storage.get_pending(pid)
        role = (getattr(request.state, "user", None) or {}).get("role")
        if p and str(p.get("ip") or "").startswith(ISOLATE_PREFIX) and role != "admin":
            audit(request, "ips.approve", pid, {"result": "서버 격리 승인은 관리자만 가능"}, False)
            raise HTTPException(403, "서버 격리 승인은 관리자만 할 수 있습니다. 관리자에게 요청하세요.")
        ok, msg = responder.approve(pid, who(request))
        audit(request, "ips.approve", pid, {"result": msg}, ok)
        return JSONResponse({"ok": ok, "message": msg}, status_code=200 if ok else 400)

    @app.post("/api/pending/{pid}/reject", dependencies=AN)
    def reject(pid: int, request: Request):
        # 서버 격리 요청은 승인과 같이 거부도 관리자만 한다 (분석가가 랜섬웨어 대응 요청을 없애지 못하게)
        p = storage.get_pending(pid)
        role = (getattr(request.state, "user", None) or {}).get("role")
        if p and str(p.get("ip") or "").startswith(ISOLATE_PREFIX) and role != "admin":
            audit(request, "ips.reject", pid, {"result": "서버 격리 거부는 관리자만 가능"}, False)
            raise HTTPException(403, "서버 격리 요청은 관리자만 거부할 수 있습니다. 관리자에게 요청하세요.")
        ok, msg = responder.reject(pid, who(request))
        audit(request, "ips.reject", pid, {"result": msg}, ok)
        return JSONResponse({"ok": ok, "message": msg}, status_code=200 if ok else 400)

    # ------------------------------------------------------------------ 사건(인시던트)
    if "incidents" in extras:
        inc = extras["incidents"]

        @app.get("/api/incidents", dependencies=V)
        def incidents(status: str = "open", hours: float = 168):
            return inc.list(status, 200, time.time() - hours * 3600)

        @app.get("/api/incidents/{inc_id}", dependencies=V)
        def incident(inc_id: int):
            d = inc.get(inc_id)
            if not d:
                raise HTTPException(404)
            d["alerts"] = [a for a in (storage.get_alert(i) for i in d["alert_ids"][-100:]) if a]
            for a in d["alerts"]:
                a.pop("samples", None)
                a.pop("llm_result", None)
            return d

        @app.post("/api/incidents/{inc_id}/status", dependencies=AN)
        def incident_status(inc_id: int, body: StatusBody, request: Request):
            try:
                inc.set_status(inc_id, body.status)
            except ValueError as e:
                raise HTTPException(400, str(e)) from e
            audit(request, "incident.status", inc_id, {"status": body.status})
            return {"ok": True}

    # ------------------------------------------------------------------ 알림 / 보고서
    @app.post("/api/notify/test", dependencies=AD)
    def notify_test(request: Request):
        if notifier is None:
            raise HTTPException(400, "알림 기능이 없습니다")
        ok, msg = notifier.send_test()
        audit(request, "mail.test", "", {"result": msg}, ok)
        return JSONResponse({"ok": ok, "message": msg}, status_code=200 if ok else 400)

    @app.post("/api/notify/daily", dependencies=AN)
    def notify_daily(request: Request):
        if notifier is None or not notifier.enabled:
            raise HTTPException(400, "알림이 꺼져 있습니다")
        ok, msg = notifier.send_daily()
        audit(request, "mail.daily", "", {"result": msg}, ok)
        return JSONResponse({"ok": ok, "message": msg}, status_code=200 if ok else 400)

    @app.post("/api/report", dependencies=AN)
    def report(request: Request, hours: int = 24):
        audit(request, "report.generate", hours)
        try:
            h = max(1, min(hours, 168))
            # 관제 화면이 켜져 있으면 규칙 기반 노출 판단을 '사실'로 함께 넘겨 AI 요약이 어긋나지 않게 한다
            return analyzer.report(h, facts=extras["soc"].report_facts(h) if "soc" in extras else None)
        except RuntimeError as e:
            raise HTTPException(409, str(e)) from e
        except Exception as e:  # noqa: BLE001
            raise HTTPException(502, f"LLM 호출 실패: {e}") from e

    @app.get("/ops", dependencies=V)
    def ops_page():
        return FileResponse(STATIC / "ops.html", media_type="text/html")

    # ------------------------------------------------------------------ 보안 현황 통계
    @app.get("/stats", dependencies=V)
    def stats_page():
        return FileResponse(STATIC / "stats.html", media_type="text/html")

    @app.get("/api/stats", dependencies=V)
    def stats_api(hours: float = 24):
        from . import stats
        return stats.build(storage, hours, extras.get("incidents"), extras.get("sca"))

    # 선택 모듈 관리 API (파일 무결성 / 설정 점검 / 이상행위 / 위협 정보 / Sigma / 에이전트)
    from .routes_ext import register
    deps = {"V": V, "AN": AN, "AD": AD, "audit": audit, "who": who, "engine": engine, "responder": responder,
            "cfg": cfg, "extras": extras, "auth": auth}
    register(app, extras, deps)
    from . import routes_sys
    routes_sys.register(app, storage, deps, STATIC)
    from . import assets as _assets, canary as _canary, integrity as _integrity, patches as _patches
    from . import learning as _learning
    for key, mod in (("canary", _canary), ("patches", _patches), ("assets", _assets), ("integrity", _integrity),
                     ("learning", _learning)):
        if key in extras:
            mod.register(app, extras[key], deps)
    if "soc" in extras:
        from . import soc as _soc
        _soc.register(app, extras["soc"], deps, STATIC)
    if settings is not None:
        from . import setup
        setup.register(app, cfg, settings, notifier, deps, STATIC)
    return app
