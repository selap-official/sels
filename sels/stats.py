"""보안 현황 통계 — 담당자가 "지금 무엇이 문제인지" 한눈에 보도록 경보·차단·수집 기록을 집계한다.

/api/stats?hours=24 가 이 모듈의 build() 결과를 돌려준다. 읽기 전용이며, 새로 저장하는 데이터는 없다.
"""
from __future__ import annotations

import time

from .health import silence_threshold
from .models import SEV_KO

CATEGORY_KO = {
    "reconnaissance": "정찰", "recon": "정찰", "resource_development": "자원 개발",
    "initial_access": "최초 침투", "initial-access": "최초 침투", "execution": "실행",
    "persistence": "지속", "privilege_escalation": "권한 상승", "privilege-escalation": "권한 상승",
    "defense_evasion": "방어 회피", "defense-evasion": "방어 회피",
    "credential_access": "계정 탈취", "credential-access": "계정 탈취", "brute-force": "무차별 대입",
    "discovery": "내부 탐색", "lateral_movement": "측면 이동", "lateral-movement": "측면 이동",
    "collection": "수집", "command_and_control": "원격 조종", "exfiltration": "유출", "impact": "피해",
    "web-attack": "웹 공격", "web": "웹 공격", "scan": "스캔", "integrity": "파일 변조",
    "misconfiguration": "보안 설정 미흡", "anomaly": "이상 행위", "threat-intel": "위협 정보",
    "ids": "IDS 경보", "prompt-injection": "AI 조작 시도", "incident": "다단계 공격", "sigma": "기타 탐지",
    "monitoring": "감시 중단",
}
SOURCE_KO = {"web": "웹 서버", "auth": "리눅스 인증/syslog", "winevent": "Windows 이벤트", "firewall": "방화벽",
             "suricata": "Suricata", "auditd": "리눅스 auditd", "agent": "에이전트", "fim": "파일 감시",
             "sca": "설정 점검", "syslog": "syslog", "m365": "Microsoft 365", "gws": "Google Workspace", "aws": "AWS", "azure": "Azure", "gcp": "GCP", "k8s": "쿠버네티스", "container": "컨테이너",
             "soc": "관제 시스템"}
STATUS_KO = {"open": "미처리", "ack": "확인 중", "closed": "종결", "false_positive": "오탐"}

# 이 시간 넘게 아무 로그도 안 들어온 수집원은 "끊김"으로 본다 (최근 7일 안에 들어온 적이 있을 때만)
SILENT_MINUTES = 60


def _q(storage, sql, args=()):
    return storage._q(sql, args)


def _bucket_plan(hours: float, now: float):
    """시간 범위에 맞는 막대 단위: 48시간 이하는 1시간, 그 이상은 1일."""
    if hours <= 48:
        size = 3600
        n = int(round(hours))
    else:
        size = 86400
        n = int(round(hours / 24))
    end = (int(now // size) + 1) * size
    start = end - n * size
    return size, start, n


def build(storage, hours: float = 24, incidents=None, sca=None, now: float | None = None) -> dict:
    now = now or time.time()
    hours = max(1.0, min(float(hours), 720.0))
    since = now - hours * 3600
    prev = since - hours * 3600

    # ── 경보 전체 요약 (기간 안에 활동한 경보 = last_ts 기준)
    sev_rows = _q(storage, "SELECT severity, COUNT(*) a, SUM(count) e, "
                  "SUM(CASE WHEN status='open' THEN 1 ELSE 0 END) o FROM alerts WHERE last_ts>=? GROUP BY severity",
                  (since,))
    by_sev = {r["severity"]: r for r in sev_rows}
    total_alerts = sum(r["a"] for r in sev_rows)
    total_events = sum(r["e"] or 0 for r in sev_rows)
    prev_alerts = _q(storage, "SELECT COUNT(*) c FROM alerts WHERE last_ts>=? AND last_ts<?", (prev, since))[0]["c"]
    status_rows = _q(storage, "SELECT status, COUNT(*) c FROM alerts WHERE last_ts>=? GROUP BY status", (since,))
    status = {r["status"]: r["c"] for r in status_rows}
    llm_rows = _q(storage, "SELECT llm_status, COUNT(*) c FROM alerts WHERE last_ts>=? GROUP BY llm_status", (since,))

    # ── 추이 (처음 발생 시각 ts 기준, 위험도별로 쌓음)
    size, start, n = _bucket_plan(hours, now)
    trend = [{"t": start + i * size, "s": {1: 0, 2: 0, 3: 0, 4: 0}} for i in range(n)]
    for r in _q(storage, "SELECT CAST((ts-?)/? AS INTEGER) b, severity, COUNT(*) c FROM alerts "
                         "WHERE ts>=? AND ts<? GROUP BY b, severity", (start, size, start, start + n * size)):
        if 0 <= r["b"] < n and r["severity"] in (1, 2, 3, 4):
            trend[r["b"]]["s"][r["severity"]] += r["c"]
    trend = [{"t": b["t"], "s": [b["s"][1], b["s"][2], b["s"][3], b["s"][4]]} for b in trend]

    # ── 많이 일어난 탐지 (이전 같은 길이 기간과 비교)
    prev_by_rule = {r["rule_id"]: r["c"] for r in _q(
        storage, "SELECT rule_id, COUNT(*) c FROM alerts WHERE last_ts>=? AND last_ts<? GROUP BY rule_id", (prev, since))}
    seen_before = {r["rule_id"] for r in _q(
        storage, "SELECT DISTINCT rule_id FROM alerts WHERE ts<?", (since,))}
    top_rules = _q(storage, "SELECT rule_id, MAX(title) title, MAX(severity) sev, MAX(category) category, "
                   "COUNT(*) alerts, SUM(count) events, SUM(CASE WHEN status='open' THEN 1 ELSE 0 END) open, "
                   "SUM(CASE WHEN status='false_positive' THEN 1 ELSE 0 END) fp, "
                   "COUNT(DISTINCT src_ip) ips, COUNT(DISTINCT host) hosts, MAX(last_ts) last "
                   "FROM alerts WHERE last_ts>=? GROUP BY rule_id ORDER BY sev DESC, events DESC LIMIT 15", (since,))
    for r in top_rules:
        r["prev"] = prev_by_rule.get(r["rule_id"], 0)
        r["new"] = r["rule_id"] not in seen_before
        r["category_ko"] = CATEGORY_KO.get((r["category"] or "").lower(), r["category"] or "")

    # ── 공격 출발지 IP
    blocked = {b["ip"] for b in storage.active_blocks()}
    pending_ips = {p["ip"] for p in storage.list_pending("pending")}
    top_ips = _q(storage, "SELECT src_ip ip, COUNT(*) alerts, SUM(count) events, MAX(severity) sev, "
                 "COUNT(DISTINCT rule_id) kinds, COUNT(DISTINCT host) hosts, MIN(ts) first, MAX(last_ts) last, "
                 "GROUP_CONCAT(DISTINCT host) host_list FROM alerts "
                 "WHERE last_ts>=? AND src_ip IS NOT NULL AND src_ip!='' GROUP BY src_ip "
                 "ORDER BY sev DESC, events DESC LIMIT 15", (since,))
    for r in top_ips:
        r["blocked"] = r["ip"] in blocked
        r["pending"] = r["ip"] in pending_ips
        r["host_list"] = sorted(set((r["host_list"] or "").split(",")) - {""})[:5]

    # ── 공격 받는 서버 / 계정
    top_hosts = _q(storage, "SELECT host, COUNT(*) alerts, SUM(count) events, MAX(severity) sev, "
                   "COUNT(DISTINCT src_ip) ips, SUM(CASE WHEN status='open' THEN 1 ELSE 0 END) open "
                   "FROM alerts WHERE last_ts>=? AND host IS NOT NULL AND host!='' GROUP BY host "
                   "ORDER BY sev DESC, alerts DESC LIMIT 10", (since,))
    top_users = _q(storage, "SELECT user, COUNT(*) alerts, SUM(count) events, MAX(severity) sev, "
                   "COUNT(DISTINCT src_ip) ips FROM alerts WHERE last_ts>=? AND user IS NOT NULL "
                   "AND user NOT IN ('', '-') GROUP BY user ORDER BY sev DESC, alerts DESC LIMIT 10", (since,))

    # ── 공격 종류(분류)
    cats: dict[str, int] = {}
    for r in _q(storage, "SELECT category, COUNT(*) c FROM alerts WHERE last_ts>=? GROUP BY category", (since,)):
        k = CATEGORY_KO.get((r["category"] or "").lower(), r["category"] or "기타")
        cats[k] = cats.get(k, 0) + r["c"]
    by_category = [{"label": k, "n": v} for k, v in sorted(cats.items(), key=lambda x: -x[1])]

    # ── 로그 수집 상태
    now_min = int(now // 60)
    cur = {r["source"]: r["c"] for r in _q(storage, "SELECT source, SUM(count) c FROM event_stats WHERE minute>=? "
                                           "GROUP BY source", (int(since // 60),))}
    prv = {r["source"]: r["c"] for r in _q(storage, "SELECT source, SUM(count) c FROM event_stats WHERE minute>=? "
                                           "AND minute<? GROUP BY source", (int(prev // 60), int(since // 60)))}
    active: dict = {}
    for r in _q(storage, "SELECT source, minute FROM event_stats WHERE minute>=? AND count>0 ORDER BY source, minute",
                (now_min - 7 * 1440,)):
        active.setdefault(r["source"], []).append(r["minute"])
    sources = []
    for s in sorted(set(cur) | set(active)):
        mins = active.get(s) or []
        idle = now_min - mins[-1] if mins else None
        # 평소 가장 길게 쉬던 시간의 1.5배를 넘어야 '끊김' (밤에 원래 조용한 서버의 오경보 방지, health.py 와 같은 기준)
        limit = silence_threshold(mins, now_min, SILENT_MINUTES) if mins else SILENT_MINUTES
        sources.append({"source": s, "label": SOURCE_KO.get(s, s), "events": cur.get(s, 0), "prev": prv.get(s, 0),
                        "idle_min": idle, "limit_min": limit, "silent": idle is not None and idle > limit})

    # ── 차단·사건·설정 점검
    blocks_new = _q(storage, "SELECT COUNT(*) c FROM blocks WHERE ts>=?", (since,))[0]["c"]
    pending = storage.list_pending("pending")
    inc = None
    if incidents is not None:
        open_inc = incidents.list("open", 200, since)
        inc = {"open": len(open_inc), "escalated": sum(1 for i in open_inc if i.get("escalated")),
               "top": [{k: i.get(k) for k in ("id", "title", "severity", "severity_ko", "stages", "alert_count",
                                             "src_ip", "hosts", "last_ts", "escalated")} for i in open_inc[:5]]}
    sca_info = None
    if sca is not None:
        try:
            lt = sca.latest()
        except Exception:  # noqa: BLE001  통계 화면은 모듈 오류로 죽으면 안 된다
            lt = None
        if lt:
            sca_info = {"score": lt["score"], "ts": lt["ts"], "failed": lt["counts"].get("fail", 0),
                        "fails": [r["title"] for r in lt["results"] if r["status"] == "fail"][:5]}

    summary = {
        "alerts": total_alerts, "events": total_events, "prev_alerts": prev_alerts,
        "open": status.get("open", 0),
        "open_high": sum((by_sev.get(s) or {}).get("o", 0) or 0 for s in (3, 4)),
        "by_severity": [{"sev": s, "label": SEV_KO[s], "alerts": (by_sev.get(s) or {}).get("a", 0),
                         "open": (by_sev.get(s) or {}).get("o", 0) or 0} for s in (4, 3, 2, 1)],
        "status": [{"key": k, "label": STATUS_KO.get(k, k), "n": status.get(k, 0)}
                   for k in ("open", "ack", "closed", "false_positive")],
        "llm": {r["llm_status"]: r["c"] for r in llm_rows},
        "blocks_active": len(blocked), "blocks_new": blocks_new, "pending": len(pending),
        "attackers": _q(storage, "SELECT COUNT(DISTINCT src_ip) c FROM alerts WHERE last_ts>=? "
                                 "AND src_ip IS NOT NULL AND src_ip!=''", (since,))[0]["c"],
    }
    out = {"now": now, "hours": hours, "since": since, "bucket": size, "summary": summary, "trend": trend,
           "top_rules": top_rules, "top_ips": top_ips, "top_hosts": top_hosts, "top_users": top_users,
           "by_category": by_category, "sources": sources, "incidents": inc, "sca": sca_info,
           "pending": [{k: p.get(k) for k in ("id", "ip", "reason", "severity", "ts")} for p in pending[:10]]}
    out["issues"] = issues(out)
    return out


def issues(d: dict) -> list[dict]:
    """집계 결과에서 담당자가 지금 확인해야 할 일을 위험한 순서로 뽑는다.
    level: critical | high | medium | info,  where: 어디서 조치하는지 (화면 이름)"""
    s, out = d["summary"], []
    span = "지난 %s" % (f"{int(d['hours'])}시간" if d["hours"] <= 48 else f"{int(d['hours'] // 24)}일")

    def add(level, title, detail, where=""):
        out.append({"level": level, "title": title, "detail": detail, "where": where})

    crit_open = next(x["open"] for x in s["by_severity"] if x["sev"] == 4)
    high_open = next(x["open"] for x in s["by_severity"] if x["sev"] == 3)
    if crit_open:
        add("critical", f"처리하지 않은 '심각' 경보 {crit_open}건",
            "랜섬웨어 전조, 계정 탈취 후 로그인 등 바로 대응해야 하는 경보입니다. 경보를 열어 AI 설명과 권고를 확인하세요.",
            "관제 대시보드")
    inc = d.get("incidents") or {}
    if inc.get("escalated"):
        add("critical", f"여러 단계로 진행된 공격 {inc['escalated']}건",
            "같은 공격자가 정찰, 침투, 권한 상승처럼 단계를 밟아 가고 있습니다. 사건 목록에서 대상 서버를 먼저 확인하세요.",
            "관제 대시보드 › 사건")
    for src in d["sources"]:
        if src["silent"]:
            h = src["idle_min"] // 60
            ago = f"{h}시간" if h else f"{src['idle_min']}분"
            add("high", f"{src['label']} 로그가 {ago}째 안 들어옴",
                "서버가 꺼졌거나, 수집 설정이 바뀌었거나, 공격자가 로그를 끈 것일 수 있습니다. 해당 서버와 수집기 상태를 확인하세요.",
                "서버 확인")
    if high_open:
        add("high", f"처리하지 않은 '높음' 경보 {high_open}건",
            "오늘 안에 확인이 필요한 경보입니다. 오탐이면 '오탐' 처리해 두면 다음 통계에 반영됩니다.", "관제 대시보드")
    if s["alerts"] >= 10 and s["prev_alerts"] and s["alerts"] >= s["prev_alerts"] * 2:
        add("high", f"경보가 평소의 {s['alerts'] / s['prev_alerts']:.1f}배로 늘어남",
            f"{span} {s['alerts']}건, 그 전 같은 기간 {s['prev_alerts']}건. 아래 '많이 일어난 탐지'에서 늘어난 항목을 확인하세요.")
    new_bad = [r for r in d["top_rules"] if r["new"] and r["sev"] >= 3]
    if new_bad:
        names = ", ".join(r["title"] for r in new_bad[:3])
        add("high", f"처음 보는 공격 유형 {len(new_bad)}가지",
            f"이전에 한 번도 없던 탐지입니다: {names}{' 외' if len(new_bad) > 3 else ''}.", "관제 대시보드")
    multi = [r for r in d["top_ips"] if r["hosts"] >= 2 and not r["blocked"] and r["sev"] >= 2]
    if multi:
        ips = ", ".join(r["ip"] for r in multi[:3])
        add("high", f"여러 서버를 동시에 노리는 IP {len(multi)}개 (차단 안 됨)",
            f"{ips}{' 외' if len(multi) > 3 else ''}. 한 서버만 보는 것보다 위험 신호가 큽니다. 차단을 검토하세요.",
            "관제 대시보드 › 차단")
    unblocked = [r for r in d["top_ips"] if r["sev"] >= 3 and not r["blocked"] and not r["pending"] and r not in multi]
    if unblocked:
        add("medium", f"높은 위험 공격을 했지만 차단되지 않은 IP {len(unblocked)}개",
            ", ".join(r["ip"] for r in unblocked[:5]) + ". IPS가 '끔'·'수동'이거나 화이트리스트에 있는 IP일 수 있습니다.",
            "관제 대시보드 › 차단")
    if s["pending"]:
        add("medium", f"승인을 기다리는 차단 {s['pending']}건",
            "승인 후 차단 모드입니다. 승인하지 않으면 정해진 시간이 지나 자동으로 만료됩니다.", "관제 대시보드 › 차단 대기")
    sca = d.get("sca")
    if sca and sca["score"] is not None and sca["score"] < 70:
        add("medium", f"보안 설정 점검 점수 {sca['score']}점",
            "미흡 항목: " + ", ".join(sca["fails"]) + ("…" if sca["failed"] > len(sca["fails"]) else ""),
            "운영 관리 › 보안 설정 점검")
    noisy = [r for r in d["top_rules"] if r["fp"] >= 5 and r["fp"] >= r["alerts"] * 0.5]
    if noisy:
        add("info", f"오탐이 많은 규칙 {len(noisy)}개",
            ", ".join(r["title"] for r in noisy[:3]) + ". 정상 업무 때문이라면 규칙 끄기를 검토하세요.",
            "운영 관리 › Sigma 탐지 규칙")
    if not out:
        add("ok", "지금 바로 처리할 문제가 없습니다",
            f"{span} 경보 {s['alerts']}건은 모두 처리됐거나 낮은 위험입니다.")
    order = {"critical": 0, "high": 1, "medium": 2, "info": 3, "ok": 4}
    out.sort(key=lambda x: order[x["level"]])
    return out
