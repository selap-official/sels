"""선택 모듈(파일 무결성·설정 점검·이상행위·위협 정보·Sigma·에이전트)의 관리 API 등록."""
from __future__ import annotations

import ipaddress
import threading
import time

from fastapi import FastAPI, HTTPException, Request


def register(app: FastAPI, extras: dict, deps: dict):
    V, AN, AD, audit = deps["V"], deps["AN"], deps["AD"], deps["audit"]

    def bg(fn, *a):
        threading.Thread(target=fn, args=a, daemon=True).start()

    # ------------------------------------------------------------ 파일 무결성 감시
    fim = extras.get("fim")
    if fim is not None:
        @app.get("/api/fim/status", dependencies=V)
        def fim_status():
            return fim.status()

        @app.get("/api/fim/changes", dependencies=V)
        def fim_changes(limit: int = 200, hours: float = 168):
            return fim.list_changes(max(1, min(limit, 1000)), time.time() - hours * 3600)

        @app.post("/api/fim/scan", dependencies=AN)
        def fim_scan(request: Request):
            bg(fim.scan_once)
            audit(request, "fim.scan")
            return {"ok": True, "message": "파일 검사를 시작했습니다"}

        @app.post("/api/fim/baseline/reset", dependencies=AD)
        def fim_reset(request: Request):
            fim.baseline_reset()
            audit(request, "fim.baseline_reset")
            return {"ok": True, "message": "기준선을 초기화했습니다. 다음 검사에서 새 기준선을 만듭니다"}

    # ------------------------------------------------------------ 보안 설정 점검
    sca = extras.get("sca")
    if sca is not None:
        @app.get("/api/sca/latest", dependencies=V)
        def sca_latest():
            return sca.latest() or {}

        @app.get("/api/sca/history", dependencies=V)
        def sca_history():
            return sca.history()

        @app.post("/api/sca/run", dependencies=AN)
        def sca_run(request: Request):
            bg(sca.run)
            audit(request, "sca.run")
            return {"ok": True, "message": "보안 설정 점검을 시작했습니다 (수십 초 걸릴 수 있습니다)"}

    # ------------------------------------------------------------ 이상행위
    anomaly = extras.get("anomaly")
    if anomaly is not None:
        @app.get("/api/anomaly/status", dependencies=V)
        def anomaly_status():
            return anomaly.status()

        @app.post("/api/anomaly/reset", dependencies=AD)
        def anomaly_reset(request: Request):
            anomaly.reset_learning()
            audit(request, "anomaly.reset")
            return {"ok": True, "message": "학습을 처음부터 다시 시작합니다"}

    # ------------------------------------------------------------ 위협 정보
    ti = extras.get("threatintel")
    if ti is not None:
        @app.get("/api/ti/status", dependencies=V)
        def ti_status():
            return {"status": ti.status(), "feeds": ti.feed_status()}

        @app.post("/api/ti/refresh", dependencies=AD)
        def ti_refresh(request: Request):
            bg(ti.refresh_all, True)
            audit(request, "ti.refresh")
            return {"ok": True, "message": "위협 정보 목록을 새로 받습니다"}

        @app.get("/api/ti/ip/{ip}", dependencies=AN)
        def ti_ip(ip: str):
            try:
                ip = str(ipaddress.ip_address(ip))
            except ValueError as e:
                raise HTTPException(400, "IP 형식 오류") from e
            return {"ip": ip, "feeds": ti.match(ip), "reputation": ti.cached(ip)}

    # ------------------------------------------------------------ Sigma 규칙
    sigma = extras.get("sigma")
    if sigma is not None:
        @app.get("/api/sigma/rules", dependencies=V)
        def sigma_rules():
            return {"stats": getattr(sigma, "stats", {}), "rules": sigma_rule_list(sigma)}

        @app.post("/api/sigma/reload", dependencies=AD)
        def sigma_reload(request: Request):
            stats = sigma.load()
            sigma.stats = stats
            audit(request, "sigma.reload", "", {"loaded": stats.get("loaded")})
            return {"ok": True, "stats": stats}

    # ------------------------------------------------------------ 에이전트(다중 서버)
    registry = extras.get("agents")
    if registry is not None:
        from .agent_api import make_admin_router, make_router
        app.include_router(make_router(registry, deps["engine"], deps["responder"], deps["cfg"]))
        app.include_router(make_admin_router(registry, V, AD, audit=audit))


def sigma_rule_list(sigma) -> list[dict]:
    if callable(getattr(sigma, "rule_list", None)):
        return [{k: r.get(k) for k in ("id", "title", "level", "file", "enabled")} for r in sigma.rule_list()][:5000]
    rules = getattr(sigma, "rules", None)
    if callable(rules):
        rules = rules()
    out = []
    for r in rules or []:
        g = r.get if isinstance(r, dict) else (lambda k, _r=r: getattr(_r, k, None))
        out.append({k: g(k) for k in ("id", "title", "level", "file")})
    return out[:5000]
