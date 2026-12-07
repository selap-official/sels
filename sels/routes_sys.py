"""로그 검색, 보고서·CSV 내려받기, 백업, 감시 상태, 클라우드 로그, HTTPS 인증서 API."""
from __future__ import annotations

import csv
import io
import socket
import threading
import time
from datetime import datetime

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, Response

from . import playbooks

# 엑셀에서 열 때 수식으로 실행되지 않게 (로그에는 공격자가 넣은 문자열이 그대로 있다)
_FORMULA = ("=", "+", "-", "@", "\t", "\r", "＝", "＋", "－", "＠")


def _cell(v) -> str:
    if v is None:
        return ""
    if isinstance(v, float) and v > 1e9:  # epoch 시각
        v = datetime.fromtimestamp(v).strftime("%Y-%m-%d %H:%M:%S")
    s = str(v).replace("\x00", "")
    if s.startswith(_FORMULA):
        s = "'" + s
    return s


def csv_bytes(rows: list[dict], cols: list[tuple[str, str]]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow([h for _, h in cols])
    for r in rows:
        w.writerow([_cell(r.get(k)) for k, _ in cols])
    return ("﻿" + buf.getvalue()).encode("utf-8")  # BOM: 엑셀에서 한글이 깨지지 않게


def csv_response(rows, cols, name: str) -> Response:
    fn = f"sels-{name}-{datetime.now():%Y%m%d-%H%M}.csv"
    return Response(csv_bytes(rows, cols), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{fn}"'})


SEV_KO = {1: "낮음", 2: "보통", 3: "높음", 4: "심각"}
ST_KO = {"open": "미처리", "ack": "확인 중", "closed": "종결", "false_positive": "오탐"}
ALERT_COLS = [("id", "번호"), ("ts", "최초 발생"), ("last_ts", "마지막 발생"), ("sev", "위험도"), ("title", "탐지 내용"),
              ("rule_id", "규칙"), ("category", "종류"), ("mitre", "MITRE"), ("src_ip", "출발지 IP"), ("user", "계정"),
              ("host", "대상 서버"), ("source", "로그 출처"), ("count", "발생 횟수"), ("st", "처리 상태"),
              ("description", "탐지 근거")]
EVENT_COLS = [("ts", "시각"), ("source", "수집원"), ("host", "서버"), ("src_ip", "IP"), ("user", "계정"),
              ("message", "내용"), ("raw", "원본 로그")]
BLOCK_COLS = [("ts", "차단 시각"), ("ip", "IP"), ("reason", "사유"), ("by", "차단 주체"), ("backend", "방식"),
              ("active", "차단 중"), ("expires", "해제 예정"), ("result", "결과")]
AUDIT_COLS = [("ts", "시각"), ("username", "사용자"), ("ip", "접속 IP"), ("action", "작업"), ("target", "대상"),
              ("detail", "내용"), ("ok", "성공")]


def _alerts(storage, since: float, limit: int = 50000) -> list[dict]:
    rows = storage._q("SELECT id,ts,last_ts,severity,title,rule_id,category,mitre,src_ip,user,host,source,count,status,"
                      "description FROM alerts WHERE last_ts>=? ORDER BY last_ts DESC LIMIT ?", (since, limit))
    for r in rows:
        r["sev"] = SEV_KO.get(r["severity"], r["severity"])
        r["st"] = ST_KO.get(r["status"], r["status"])
    return rows


def register(app: FastAPI, storage, deps: dict, static_dir):
    V, AN, AD, audit = deps["V"], deps["AN"], deps["AD"], deps["audit"]
    extras = deps["extras"]
    cfg = deps["cfg"]
    auth = deps["auth"]
    evlog = extras.get("eventlog")

    def page(name):
        return FileResponse(static_dir / name, media_type="text/html")

    # ------------------------------------------------------------ 원본 로그 검색
    @app.get("/search", dependencies=AN)
    def search_page():
        return page("search.html")

    def _search(q, ip, user, host, source, hours, until, limit):
        if evlog is None:
            raise HTTPException(400, "원본 로그 저장이 꺼져 있습니다 (config.yaml 의 event_log.enabled)")
        hours = max(0.1, min(float(hours), 24 * 400))
        now = time.time()
        end = float(until) if until else now
        return evlog.search(q=q[:200], ip=ip[:64], user=user[:128], host=host[:128], source=source[:32],
                            since=end - hours * 3600, until=end if until else None, limit=limit)

    @app.get("/api/events", dependencies=AN)
    def events(request: Request, q: str = "", ip: str = "", user: str = "", host: str = "", source: str = "",
               hours: float = 24, until: float | None = None, limit: int = 500):
        res = _search(q, ip, user, host, source, hours, until, min(limit, 2000))
        audit(request, "events.search", "", {"q": q[:80], "ip": ip, "user": user, "host": host, "hours": hours})
        return res

    @app.get("/api/events/status", dependencies=V)
    def events_status():
        return evlog.status() if evlog else {"enabled": False}

    @app.get("/api/export/events.csv", dependencies=AN)
    def export_events(request: Request, q: str = "", ip: str = "", user: str = "", host: str = "", source: str = "",
                      hours: float = 24, until: float | None = None):
        res = _search(q, ip, user, host, source, hours, until, 100000)
        audit(request, "export.events", "", {"q": q[:80], "ip": ip, "user": user, "rows": res["count"]})
        return csv_response(res["rows"], EVENT_COLS, "logs")

    # ------------------------------------------------------------ 보고서 / CSV
    @app.get("/report", dependencies=V)
    def report_page():
        return page("report.html")

    @app.get("/api/report/data", dependencies=V)
    def report_data(hours: float = 168):
        from . import stats
        hours = max(1, min(float(hours), 720))
        now = time.time()
        since = now - hours * 3600
        st = stats.build(storage, hours, extras.get("incidents"), extras.get("sca"))
        important = storage._q("SELECT id,ts,last_ts,severity,title,rule_id,category,src_ip,user,host,source,count,status "
                               "FROM alerts WHERE last_ts>=? AND (severity>=3 OR status='open') "
                               "ORDER BY severity DESC, last_ts DESC LIMIT 200", (since,))
        for a in important:
            a["playbook"] = playbooks.for_alert(a)["title"]
        blocks = storage._q("SELECT ts,ip,reason,by,active,expires FROM blocks WHERE ts>=? ORDER BY ts DESC LIMIT 200",
                            (since,))
        bk, hl = extras.get("backup"), extras.get("health")
        return {"generated": now, "since": since, "hours": hours, "host": socket.gethostname(), "stats": st,
                "alerts": important, "blocks": blocks,
                "backup": {k: v for k, v in (bk.status() if bk else {}).items() if k in ("last_ok", "last_error", "enabled")},
                "health": hl.status() if hl else None,
                "events": evlog.status() if evlog else None}

    @app.get("/api/export/alerts.csv", dependencies=V)
    def export_alerts(request: Request, hours: float = 168):
        rows = _alerts(storage, time.time() - max(1, min(float(hours), 24 * 400)) * 3600)
        audit(request, "export.alerts", "", {"hours": hours, "rows": len(rows)})
        return csv_response(rows, ALERT_COLS, "alerts")

    @app.get("/api/export/blocks.csv", dependencies=V)
    def export_blocks(request: Request, hours: float = 720):
        rows = storage._q("SELECT * FROM blocks WHERE ts>=? ORDER BY ts DESC LIMIT 50000",
                          (time.time() - max(1, min(float(hours), 24 * 400)) * 3600,))
        for r in rows:
            r["active"] = "예" if r["active"] else "아니오"
            r["expires"] = r["expires"] or "영구"
        audit(request, "export.blocks", "", {"rows": len(rows)})
        return csv_response(rows, BLOCK_COLS, "blocks")

    @app.get("/api/export/audit.csv", dependencies=AD)
    def export_audit(request: Request):
        rows: list = []
        while len(rows) < 50000:
            part = auth.list_audit(limit=500, offset=len(rows))["items"]
            rows += part
            if len(part) < 500:
                break
        for r in rows:
            r["ok"] = "예" if r.get("ok") else "아니오"
        audit(request, "export.audit", "", {"rows": len(rows)})
        return csv_response(rows, AUDIT_COLS, "audit")

    # ------------------------------------------------------------ 백업
    bk = extras.get("backup")
    if bk is not None:
        @app.get("/api/backup/status", dependencies=V)
        def backup_status():
            return bk.status()

        @app.post("/api/backup/run", dependencies=AD)
        def backup_run(request: Request):
            if bk.state.get("running"):
                raise HTTPException(409, "이미 백업 중입니다")
            threading.Thread(target=bk.run, args=("manual",), daemon=True).start()
            audit(request, "backup.run")
            return {"ok": True, "message": "백업을 시작했습니다. 로그 양에 따라 몇 분 걸릴 수 있습니다"}

    # ------------------------------------------------------------ 감시 상태
    hl = extras.get("health")
    if hl is not None:
        @app.get("/api/health", dependencies=V)
        def health():
            return hl.status()

        @app.post("/api/health/check", dependencies=AN)
        def health_check(request: Request):
            audit(request, "health.check")
            return {"ok": True, "problems": hl.check()}

    # ------------------------------------------------------------ 클라우드
    cl = extras.get("cloud")

    @app.get("/api/cloud/status", dependencies=V)
    def cloud_status():
        return cl.status() if cl else {"sources": {}}

    if cl is not None:
        @app.post("/api/cloud/poll", dependencies=AD)
        def cloud_poll(request: Request):
            threading.Thread(target=cl.poll_once, daemon=True).start()
            audit(request, "cloud.poll")
            return {"ok": True, "message": "클라우드 로그를 지금 가져옵니다"}

    # ------------------------------------------------------------ HTTPS 인증서
    @app.get("/api/tls", dependencies=V)
    def tls_info():
        srv = cfg.get("server") or {}
        return {"https": srv.get("scheme") == "https", **{k: v for k, v in (srv.get("tls") or {}).items() if k != "cert"}}

    @app.get("/api/tls/cert.pem", dependencies=V)
    def tls_cert():
        t = (cfg.get("server") or {}).get("tls") or {}
        if not t.get("cert"):
            raise HTTPException(404, "HTTPS 를 쓰지 않습니다")
        return FileResponse(t["cert"], media_type="application/x-pem-file", filename="sels-cert.pem")
