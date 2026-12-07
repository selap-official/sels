"""AI 분석에 더해 주는 '확인된 사실' 제공자.

관제 서버가 이미 알고 있는 것(자산 목록, 위협 정보 평판, 나라, 사건 단계)을 경보마다 찾아
Analyzer.context_providers 에 넣을 함수로 만든다. 함수 하나는 fn(alert dict) -> {이름: 값} | None 이다.

- 여기서는 새로 바깥에 묻지 않는다. 이미 저장돼 있는 값만 읽는다 (평판은 캐시에 있는 것만).
- 값의 길이 자르기, 무력화, 조작 문구 검사는 Analyzer 가 한다. 평판 피드나 에이전트가 보고한 값은
  바깥에서 온 글이기 때문이다.
- 어느 하나가 실패해도 분석은 계속된다 (Analyzer 가 예외를 삼킨다).

run.py 에서:
    analyzer.context_providers = llm_context.build_providers(
        assets=extras.get("assets"), threatintel=extras.get("threatintel"),
        geo=geoip, incidents=extras.get("incidents"))     # geoip 는 관제 화면과 따로 만든다
"""
from __future__ import annotations

import ipaddress
import time

IMPORTANCE_KO = {"low": "낮음", "normal": "보통", "high": "높음", "critical": "매우 높음(핵심 장비)"}


def _ip(v) -> str | None:
    try:
        a = ipaddress.ip_address(str(v).strip())
    except ValueError:
        return None
    mapped = getattr(a, "ipv4_mapped", None)
    return str(mapped or a)


def asset_provider(inventory):
    """자산 목록(assets.AssetInventory)에서 대상 장비의 중요도·담당자·이름·OS, 출발지가 등록된 사내 장비인지."""
    def agents() -> list:
        registry = getattr(inventory, "registry", None)
        try:
            return list(registry.list_agents()) if registry is not None else []
        except Exception:  # noqa: BLE001  에이전트 목록을 못 읽어도 자산 설명은 낸다
            return []

    def keys_for_ip(ip: str, ags: list) -> list[str]:
        """이 주소의 장비가 자산 목록에 적혀 있을 수 있는 키. 감시 중인 서버는 'host:이름' 으로 저장되므로
        주소로 그 서버를 찾는다 (관제 서버 자신, 에이전트의 마지막 주소, 이름이 주소인 로그 출처)."""
        keys = ["ip:" + ip, "host:" + ip]
        try:
            if ip in {x for x in (_ip(v) for v in (getattr(inventory, "local_addrs", None) or ())) if x}:
                keys.append("host:" + str(getattr(inventory, "hostname", "") or "").lower())
        except TypeError:
            pass
        for ag in ags:
            if ag.get("last_ip") and _ip(ag["last_ip"]) == ip:
                keys.append("host:" + str(ag.get("hostname") or ag.get("id") or "").lower())
        return [k for k in dict.fromkeys(keys) if k not in ("host:", "ip:")]

    def assets(alert: dict) -> dict | None:
        out: dict[str, str] = {}
        all_meta = inventory.meta()
        # 담당자가 적은 내용(이름·담당자·중요도)이 있는 것만 본다
        meta = {k: v for k, v in all_meta.items() if v and (v.get("name") or v.get("owner") or v.get("importance"))}
        ags = agents()
        host = str(alert.get("host") or "").strip()
        if host:
            m = meta.get("host:" + host.lower()) or {}
            if not m and _ip(host):          # 호스트 칸에 주소가 적힌 경보: 주소로 등록된 장비를 찾는다
                m = next((meta[k] for k in keys_for_ip(_ip(host), ags) if meta.get(k)), {})
            if m.get("importance"):
                out["대상 장비 중요도"] = IMPORTANCE_KO.get(m["importance"], str(m["importance"]))
            if m.get("name"):
                out["대상 장비 이름(담당자가 적음)"] = m["name"]
            if m.get("owner"):
                out["대상 장비 담당자"] = m["owner"]
            for ag in ags:
                if str(ag.get("hostname") or ag.get("id") or "").lower() == host.lower() and ag.get("os"):
                    out["대상 장비 OS"] = ag["os"]
                    break
        ip = _ip(alert.get("src_ip")) if alert.get("src_ip") else None
        if ip:
            # 'ip:주소'(로그에만 보인 사내 장비)뿐 아니라 감시 중인 서버('host:이름')도 찾는다
            m = next((meta[k] for k in keys_for_ip(ip, ags) if meta.get(k)), {})
            desc = ", ".join(x for x in (m.get("name"), ("담당 " + m["owner"]) if m.get("owner") else "",
                                         ("중요도 " + IMPORTANCE_KO.get(m.get("importance"), "")) if m.get("importance") else "")
                             if x)
            if desc:
                out["출발지(자산 목록에 등록된 사내 장비)"] = desc
        return out or None
    return assets


def reputation_provider(ti):
    """위협 정보(threatintel.ThreatIntel): 출발지가 악성 목록에 있는지, 캐시에 있는 AbuseIPDB 평판."""
    def reputation(alert: dict) -> dict | None:
        ip = _ip(alert.get("src_ip")) if alert.get("src_ip") else None
        if not ip:
            return None
        out: dict[str, str] = {}
        feeds = ti.match(ip)
        if feeds:
            out["출발지 평판(위협 정보 목록)"] = "악성·차단 대상으로 등록됨: " + ", ".join(
                "수동 거부 목록" if f == "manual" else str(f) for f in feeds[:5])
        d = ti.cached(ip)      # 저장돼 있는 것만 읽는다 (여기서 새로 조회하지 않는다)
        if d and d.get("score") is not None:
            bits = [f"악성 신고 점수 {d.get('score')}/100", f"신고 {d.get('reports') or 0}건"]
            if d.get("usage"):
                bits.append(f"용도 {d['usage']}")
            if d.get("isp"):
                bits.append(f"통신사 {d['isp']}")
            out["출발지 평판(AbuseIPDB)"] = ", ".join(bits)
        return out or None
    return reputation


def country_provider(geo):
    """나라(geo.GeoIP.lookup): 외부 주소일 때만. 주소 대역을 등록한 나라라서 VPN·클라우드를 거치면 다를 수 있다."""
    def country(alert: dict) -> dict | None:
        ip = _ip(alert.get("src_ip")) if alert.get("src_ip") else None
        if not ip:
            return None
        r = geo.lookup(ip)
        if r.get("kind") != "external" or not r.get("code"):
            return None
        return {"출발지 나라": f"{r.get('name')} ({r.get('code')}) - 주소 대역 등록 기준, VPN·클라우드를 거치면 실제와 다를 수 있음"}
    return country


def incident_provider(tracker, window: float = 86400, clock=time.time):
    """사건(incidents.IncidentTracker): 같은 공격자(출발지 IP, 없으면 계정@호스트)가 밟아 온 공격 단계."""
    def linked_key(alert: dict) -> str | None:
        """주소 없는 경보(계정@서버)가 합쳐졌을 수 있는, 그 계정으로 로그인한 주소의 사건 키.
        추적기가 기억하고 있는 '로그인 성공(계정@서버 → 주소)' 을 읽기만 한다."""
        if alert.get("src_ip") or not alert.get("user") or not alert.get("host"):
            return None
        links = getattr(tracker, "links", None)
        try:
            link = links.get((str(alert["user"]).lower(), str(alert["host"]).lower())) if links is not None else None
        except Exception:  # noqa: BLE001
            link = None
        return f"ip:{link[0]}" if link and link[0] else None

    def by_alert_id(alert: dict) -> dict | None:
        """경보 번호로 그 경보가 실제로 들어 있는 사건을 찾는다 (추적기에 for_alert 가 있을 때만)."""
        # incident_for 는 경보 dict 를 받아 번호 → 주소 → 로그인 연결(이름 정규화 포함) 순으로 찾는다
        whole = getattr(tracker, "incident_for", None)
        fn, aid = getattr(tracker, "for_alert", None), alert.get("id")
        try:
            if callable(whole):
                r = whole(alert)
            elif callable(fn) and aid is not None:
                r = fn(aid)
            else:
                return None
        except Exception:  # noqa: BLE001
            return None
        return r if isinstance(r, dict) and r.get("status") != "closed" else None

    def incident(alert: dict) -> dict | None:
        # 사건의 키는 경보만 보고 정할 수 없다. 주소 없는 경보(계정@서버)는 그 계정으로 로그인한 주소의 사건에
        # 합쳐질 수 있기 때문이다. 그래서 경보 번호로 먼저 찾고, 안 되면 경보의 키와 합쳐졌을 키를 모두 본다.
        r = by_alert_id(alert)
        if r is None:
            if alert.get("src_ip"):
                keys = [f"ip:{alert['src_ip']}"]
            elif alert.get("user"):
                keys = [f"user:{alert['user']}@{alert.get('host')}"]
                lk = linked_key(alert)
                if lk:
                    keys.append(lk)
            else:
                return None
            rows = [x for x in tracker.list("all", 500, since=clock() - window)
                    if x.get("key") in keys and x.get("status") != "closed"]
            if not rows:
                return None
            r = max(rows, key=lambda x: x.get("last_ts") or 0)
        stages = [str(s) for s in (r.get("stages") or [])]
        if not stages:
            return None
        text = " → ".join(stages) + f" (사건 #{r.get('id')}, 경보 {r.get('alert_count') or 0}건"
        if len(stages) >= 2:
            text += ", 여러 단계로 이어지는 공격"
        if r.get("escalated"):
            text += ", 다단계 공격으로 격상됨"
        return {"같은 공격자의 공격 단계": text + ")"}
    return incident


def build_providers(assets=None, threatintel=None, geo=None, incidents=None) -> list:
    """있는 모듈만으로 제공자 목록을 만든다 (None 은 건너뜀)."""
    out = []
    if assets is not None:
        out.append(asset_provider(assets))
    if threatintel is not None:
        out.append(reputation_provider(threatintel))
    if geo is not None:
        out.append(country_provider(geo))
    if incidents is not None:
        out.append(incident_provider(incidents))
    return out
