"""자산 목록: 회사의 서버·PC 중 무엇이 감시되고 무엇이 빠져 있는지.

모으는 곳
- 관제 서버 자신
- 서버 에이전트 (연결됨/끊김, OS, 마지막 IP)
- 로그를 보내오는 서버 (원본 로그의 host)
- 로그 속에 나타난 내부 IP (사설 대역: 10/8, 172.16/12, 192.168/16 등) 중 에이전트·로그 수집이 없는 것
  → '감시되지 않는 내부 장비' 로 보여 준다 (예: 관제 서버에 로그인한 직원 PC, 공유 폴더에 접근한 PC)
담당자는 장비마다 이름·담당자·중요도·'목록에서 제외'를 적어 둘 수 있다.
"""
from __future__ import annotations

import ipaddress
import socket
import sqlite3
import time

from fastapi import HTTPException, Request
from pydantic import BaseModel

class MetaBody(BaseModel):
    name: str | None = None
    owner: str | None = None
    importance: str | None = None
    ignored: bool | None = None
    note: str | None = None

IMPORTANCE = ("low", "normal", "high", "critical")


# 회사 내부망 주소만 (파이썬 is_private 은 문서용·예약 주소까지 포함하므로 직접 지정)
_INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]


def _private(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    return any(a.version == n.version and a in n for n in _INTERNAL)


def local_ips() -> set[str]:
    out = {"127.0.0.1", "::1"}
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            out.add(info[4][0].split("%")[0])
    except OSError:
        pass
    return out


class AssetInventory:
    def __init__(self, cfg: dict, conn, lock, registry=None, eventlog=None, hostname: str | None = None,
                 local_addrs=None, clock=time.time):
        c = cfg.get("assets") or {}
        self.hours = float(c.get("window_hours", 168))
        self.conn, self.lock = conn, lock
        self.registry, self.eventlog = registry, eventlog
        self.hostname = hostname or socket.gethostname()
        self.local_addrs = set(local_addrs) if local_addrs is not None else local_ips()
        self.clock = clock
        with self.lock:
            self.conn.execute("CREATE TABLE IF NOT EXISTS asset_meta(key TEXT PRIMARY KEY, name TEXT, owner TEXT, "
                              "importance TEXT, ignored INTEGER DEFAULT 0, note TEXT, updated REAL)")
            self.conn.commit()

    # ---------------------------------------------------------------- 메타
    def meta(self) -> dict:
        with self.lock:
            cur = self.conn.execute("SELECT key, name, owner, importance, ignored, note, updated FROM asset_meta")
            return {r[0]: {"name": r[1], "owner": r[2], "importance": r[3], "ignored": bool(r[4]), "note": r[5],
                           "updated": r[6]} for r in cur.fetchall()}

    def set_meta(self, key: str, name=None, owner=None, importance=None, ignored=None, note=None):
        if importance is not None and importance not in IMPORTANCE:
            raise ValueError("importance 는 low/normal/high/critical")
        cur = self.meta().get(key) or {}
        vals = {"name": name if name is not None else cur.get("name"),
                "owner": owner if owner is not None else cur.get("owner"),
                "importance": importance if importance is not None else cur.get("importance"),
                "ignored": int(ignored) if ignored is not None else int(bool(cur.get("ignored"))),
                "note": note if note is not None else cur.get("note")}
        with self.lock:
            self.conn.execute("INSERT OR REPLACE INTO asset_meta(key,name,owner,importance,ignored,note,updated) "
                              "VALUES(?,?,?,?,?,?,?)", (key, *(str(v)[:200] if isinstance(v, str) else v for v in
                                                                 (vals["name"], vals["owner"], vals["importance"],
                                                                  vals["ignored"], vals["note"])), self.clock()))
            self.conn.commit()

    # ---------------------------------------------------------------- 수집
    def _ev_query(self, sql: str, args=()) -> list:
        el = self.eventlog
        if el is None:
            return []
        deadline = time.monotonic() + 5.0
        with el.lock:
            el.db.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 20000)
            try:
                return [tuple(r) for r in el.db.execute(sql, args).fetchall()]
            except sqlite3.OperationalError:
                return []
            finally:
                el.db.set_progress_handler(None, 0)

    def build(self, hours: float | None = None) -> dict:
        now = self.clock()
        since = now - (hours or self.hours) * 3600
        assets: dict[str, dict] = {}

        def put(key, **kw):
            a = assets.setdefault(key, {"key": key, "kind": "host", "label": kw.get("label", key), "monitored": False,
                                        "via": [], "ips": [], "os": "", "last_seen": None, "online": None})
            for k, v in kw.items():
                if k == "via":
                    if v not in a["via"]:
                        a["via"].append(v)
                elif k == "ips":
                    for ip in v:
                        if ip and ip not in a["ips"]:
                            a["ips"].append(ip)
                elif k == "last_seen":
                    a["last_seen"] = max(a["last_seen"] or 0, v or 0) or None
                elif v not in (None, ""):
                    a[k] = v
            return a

        hn = self.hostname.lower()
        put("host:" + hn, label=self.hostname, monitored=True, via="관제 서버", ips=sorted(self.local_addrs - {"127.0.0.1", "::1"}),
            last_seen=now, online=True, role="관제 서버")
        known_ips = set(self.local_addrs)

        for ag in (self.registry.list_agents() if self.registry is not None else []):
            name = (ag.get("hostname") or ag["id"])
            put("host:" + name.lower(), label=name, monitored=not ag.get("disabled"), via="에이전트",
                os=ag.get("os") or "", ips=[ag.get("last_ip")], last_seen=ag.get("last_seen"),
                online=bool(ag.get("online")))
            if ag.get("last_ip"):
                known_ips.add(ag["last_ip"])

        for host, source, last, n in self._ev_query(
                "SELECT host, source, MAX(ts), COUNT(*) FROM events WHERE ts>=? AND host IS NOT NULL AND host!='' "
                "GROUP BY host, source LIMIT 2000", (since,)):
            if source in ("m365", "gws"):
                continue  # 클라우드 서비스는 장비가 아님
            a = put("host:" + str(host).lower(), label=host, monitored=True, via=f"로그({source})", last_seen=last)
            a["events"] = a.get("events", 0) + n

        # 이름이 IP 인 호스트는 그 IP 를 아는 것으로
        for a in assets.values():
            if _private(a["label"]) or a["label"] in self.local_addrs:
                known_ips.add(a["label"])
            known_ips.update(a["ips"])

        for ip, last, n, hosts in self._ev_query(
                "SELECT src_ip, MAX(ts), COUNT(*), GROUP_CONCAT(DISTINCT host) FROM events "
                "WHERE ts>=? AND src_ip IS NOT NULL AND src_ip!='' GROUP BY src_ip LIMIT 20000", (since,)):
            if not _private(ip) or ip in known_ips:
                continue
            a = put("ip:" + ip, label=ip, kind="ip", ips=[ip], last_seen=last, via="로그에만 보임")
            a["events"] = n
            a["seen_on"] = sorted(set((hosts or "").split(",")) - {""})[:5]

        meta = self.meta()
        out = []
        for key, a in assets.items():
            m = meta.get(key) or {}
            a["name"] = m.get("name") or ""
            a["owner"] = m.get("owner") or ""
            a["importance"] = m.get("importance") or "normal"
            a["ignored"] = bool(m.get("ignored"))
            a["note"] = m.get("note") or ""
            if a.get("online") is False:
                a["state"] = "offline"
            elif a["monitored"]:
                a["state"] = "monitored"
            else:
                a["state"] = "unmonitored"
            out.append(a)
        order = {"offline": 0, "unmonitored": 1, "monitored": 2}
        out.sort(key=lambda a: (a["ignored"], order[a["state"]], -(IMPORTANCE.index(a["importance"])), a["label"]))

        active = [a for a in out if not a["ignored"]]
        unmon = [a for a in active if a["state"] == "unmonitored"]
        offline = [a for a in active if a["state"] == "offline"]
        issues = []
        if offline:
            issues.append({"level": "high", "title": f"연락이 끊긴 에이전트 {len(offline)}대",
                           "detail": ", ".join(a["label"] for a in offline[:10])})
        if unmon:
            issues.append({"level": "medium", "title": f"감시되지 않는 내부 장비 {len(unmon)}대",
                           "detail": "로그에는 나타나지만 에이전트·로그 수집이 없는 내부 IP: "
                                     + ", ".join(a["label"] for a in unmon[:10])
                                     + (" 외" if len(unmon) > 10 else "")
                                     + ". 회사 장비면 에이전트를 설치하고, 아니면 '목록에서 제외'로 표시하세요."})
        summary = {"total": len(active), "monitored": sum(1 for a in active if a["state"] == "monitored"),
                   "unmonitored": len(unmon), "offline": len(offline), "ignored": len(out) - len(active)}
        return {"assets": out, "summary": summary, "issues": issues, "window_hours": hours or self.hours,
                "eventlog": self.eventlog is not None}


def register(app, inv: AssetInventory, deps: dict):
    V, AN, audit = deps["V"], deps["AN"], deps["audit"]

    @app.get("/api/assets", dependencies=V)
    def assets(hours: float = 168):
        return inv.build(max(1.0, min(float(hours), 24 * 90)))

    @app.post("/api/assets/{key}", dependencies=AN)
    def asset_meta(key: str, body: MetaBody, request: Request):
        if not (key.startswith("host:") or key.startswith("ip:")) or len(key) > 300:
            raise HTTPException(400, "자산 키 형식 오류")
        try:
            inv.set_meta(key, body.name, body.owner, body.importance, body.ignored, body.note)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        audit(request, "asset.update", key, body.model_dump(exclude_none=True))
        return {"ok": True}
