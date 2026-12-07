"""랜섬웨어 미끼 파일(canary).

사람이 열 일이 없는 그럴듯한 이름의 파일을 공유 폴더 등에 몇 개 놓아 두고 10초마다 확인한다.
랜섬웨어는 폴더의 파일을 차례로 암호화하므로 미끼가 바뀌거나 이름이 바뀌거나(.locked 등) 지워지면
즉시 '심각' 경보를 올리고, on_trigger(alert) 콜백으로 자동 대응(차단·격리)을 부를 수 있다.

- 이름이 '_' '!' 로 시작해 폴더 목록 맨 앞에 오도록 했다 (먼저 암호화되도록).
- 같은 이름의 파일이 이미 있으면(사용자 파일) 절대 덮어쓰지 않고 건너뛴다.
- Windows 에서는 숨김 속성을 붙인다(직원이 실수로 열어 오경보를 내지 않게). hide: false 로 끔.
- 한 번 울린 미끼는 '다시 설치(rearm)' 전까지 다시 울리지 않는다.
- 다른 서버의 공유 폴더에 미끼를 두려면 그 서버의 에이전트가 같은 방식으로 감시하면 된다(추후 에이전트 기능).
"""
from __future__ import annotations

import glob
import hashlib
import html
import io
import logging
import os
import platform
import socket
import subprocess
import threading
import time
import zipfile

from .models import Alert
from .responder import is_local_host

from fastapi import Request

log = logging.getLogger("sels.canary")

NOTICE = ("이 파일은 SelS 랜섬웨어 감시용 미끼 파일입니다. 열거나 고치거나 지우지 마세요.\r\n"
          "이 파일이 바뀌면 랜섬웨어로 판단해 보안 담당자에게 즉시 알림이 갑니다.\r\n")
RANSOM_EXT_HINT = (".locked", ".encrypted", ".enc", ".crypt", ".crypted", ".lock", ".lockbit", ".akira", ".ryk")


def _xlsx() -> bytes:
    """열리는 최소 엑셀 파일 (시트 1개, 안내 문구 1칸). 고정 시각으로 만들어 항상 같은 내용."""
    files = {
        "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '</Types>',
        "_rels/.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        '</Relationships>',
        "xl/workbook.xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>',
        "xl/_rels/workbook.xml.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        '</Relationships>',
        "xl/worksheets/sheet1.xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        '<row r="1"><c r="A1" t="inlineStr"><is><t>SelS 미끼 파일 - 열거나 고치지 마세요</t></is></c></row>'
        '</sheetData></worksheet>',
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            zi = zipfile.ZipInfo(name, date_time=(2026, 1, 2, 9, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, text.encode("utf-8"))
    return buf.getvalue()


def _csv() -> bytes:
    rows = ["사번,이름,부서,비고", "0000,미끼,감시용,SelS 랜섬웨어 감시 파일 - 수정 금지"]
    return ("\ufeff" + "\r\n".join(rows) + "\r\n").encode("utf-8")


# 파일 이름 -> 내용 만드는 함수
DEFAULT_FILES = {
    "_0000_급여대장_2026.xlsx": _xlsx,
    "!회계자료_백업_목록.csv": _csv,
    "_0000_비밀번호_목록_읽지마세요.txt": lambda: NOTICE.encode("utf-8"),
}


def default_dirs(system: str | None = None) -> list[str]:
    """보수적인 기본 위치: 실제로 있는 공유용 폴더만."""
    system = (system or platform.system()).lower()
    if system == "windows":
        pub = os.environ.get("PUBLIC") or r"C:\Users\Public"
        cands = [os.path.join(pub, "Documents")]
    else:
        cands = ["/srv/samba", "/srv/share", "/srv/smb"] + sorted(glob.glob("/home/*/Documents"))
    return [d for d in cands if os.path.isdir(d)]


def _sha(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 16), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


class CanaryMonitor:
    def __init__(self, cfg: dict, conn, lock, engine=None, on_trigger=None, system: str | None = None,
                 clock=time.time, hider=None):
        c = cfg.get("canary") or {}
        self.enabled = bool(c.get("enabled", False))
        self.interval = max(2.0, float(c.get("interval", 10)))
        self.system = (system or platform.system()).lower()
        dirs = c.get("dirs")
        self.dirs = [os.path.expandvars(d) for d in dirs] if dirs else default_dirs(self.system)
        self.dirs += [os.path.expandvars(d) for d in (c.get("extra_dirs") or [])]
        self.hide = bool(c.get("hide", True))
        self.files = DEFAULT_FILES
        self.conn, self.lock, self.engine = conn, lock, engine
        self.on_trigger = on_trigger
        self.clock = clock
        self.hider = hider or self._hide_windows
        self.host = socket.gethostname()
        self._stop = threading.Event()
        self.last_check = None
        with self.lock:
            self.conn.execute("CREATE TABLE IF NOT EXISTS canary(path TEXT PRIMARY KEY, sha256 TEXT, size INTEGER, "
                              "created REAL, tripped REAL, reason TEXT)")
            self.conn.commit()

    # ---------------------------------------------------------------- 설치
    def _hide_windows(self, path: str):
        if self.system != "windows":
            return
        try:
            subprocess.run(["attrib", "+h", path], capture_output=True, timeout=10, shell=False)
        except (OSError, subprocess.SubprocessError):
            pass

    def _rows(self) -> dict:
        with self.lock:
            cur = self.conn.execute("SELECT path, sha256, size, created, tripped, reason FROM canary")
            return {r[0]: {"path": r[0], "sha256": r[1], "size": r[2], "created": r[3], "tripped": r[4],
                           "reason": r[5]} for r in cur.fetchall()}

    def deploy(self) -> list[str]:
        """설정된 폴더에 미끼를 놓는다. 새로 만든 경로 목록을 돌려준다."""
        known = self._rows()
        made = []
        for d in self.dirs:
            if not os.path.isdir(d):
                log.warning("미끼 파일 폴더가 없습니다: %s", d)
                continue
            for name, maker in self.files.items():
                p = os.path.join(d, name)
                if p in known and not known[p]["tripped"]:
                    continue
                if os.path.exists(p) and p not in known:
                    log.warning("같은 이름의 파일이 이미 있어 미끼를 두지 않습니다: %s", p)
                    continue
                try:
                    if os.path.exists(p):  # 울렸던 미끼를 다시 설치: 남은 파일 지우고 새로
                        os.chmod(p, 0o666)
                        os.remove(p)
                    with open(p, "wb") as f:
                        f.write(maker())
                except OSError as e:
                    log.warning("미끼 파일을 만들지 못했습니다 %s: %s", p, e)
                    continue
                if self.hide:
                    self.hider(p)
                with self.lock:
                    self.conn.execute("INSERT OR REPLACE INTO canary(path,sha256,size,created,tripped,reason) "
                                      "VALUES(?,?,?,?,NULL,NULL)", (p, _sha(p), os.path.getsize(p), self.clock()))
                    self.conn.commit()
                made.append(p)
        if made:
            log.info("랜섬웨어 미끼 파일 %d개 설치", len(made))
        return made

    def rearm(self) -> list[str]:
        """사고 처리 후 울린 미끼를 다시 놓는다."""
        return self.deploy()

    # ---------------------------------------------------------------- 확인
    def _renamed_to(self, path: str) -> str | None:
        d, name = os.path.split(path)
        try:
            for f in os.listdir(d):
                if f != name and f.startswith(name):  # 예: 급여대장.xlsx.locked
                    return os.path.join(d, f)
        except OSError:
            pass
        return None

    def check(self) -> list[dict]:
        """바뀐 미끼 목록 [{path, reason}] (이번에 새로 울린 것만)."""
        hits = []
        for p, row in self._rows().items():
            if row["tripped"]:
                continue
            reason = None
            if not os.path.exists(p):
                other = self._renamed_to(p)
                reason = f"이름이 바뀜 → {os.path.basename(other)}" if other else "삭제됨"
            else:
                try:
                    size = os.path.getsize(p)
                except OSError:
                    size = -1
                if size != row["size"] or _sha(p) != row["sha256"]:
                    reason = "내용이 바뀜 (암호화 의심)"
            if reason:
                hits.append({"path": p, "reason": reason})
                with self.lock:
                    self.conn.execute("UPDATE canary SET tripped=?, reason=? WHERE path=?", (self.clock(), reason, p))
                    self.conn.commit()
        self.last_check = self.clock()
        if hits:
            self._alert(hits)
        return hits

    def _alert(self, hits: list[dict]):
        desc = ("사람이 열 일이 없는 미끼 파일이 바뀌었습니다. 랜섬웨어가 파일을 암호화하고 있을 가능성이 높습니다. "
                + " / ".join(f"{h['path']}: {h['reason']}" for h in hits[:10]))
        a = Alert(rule_id="canary.ransomware", title="랜섬웨어 의심: 미끼 파일 변조", severity=4, category="impact",
                  mitre="T1486", src_ip=None, user=None, host=self.host, source="canary", description=desc,
                  samples=[f"{h['path']} - {h['reason']}" for h in hits[:20]])
        log.critical("랜섬웨어 미끼 파일 변조: %s", desc)
        if self.engine is not None:
            try:
                aid = self.engine.raise_alert(a)
                # 경보 번호를 경보에 붙여 둔다. 자동 대응이 만든 승인 대기 항목이 이 경보와 이어지게 한다.
                if isinstance(aid, int) and not isinstance(aid, bool) and aid > 0:
                    a.alert_id = aid
            except Exception as e:  # noqa: BLE001
                log.exception("미끼 경보 실패: %s", e)
        if self.on_trigger is not None:
            try:
                self.on_trigger(a)
            except Exception as e:  # noqa: BLE001
                log.exception("미끼 자동 대응 실패: %s", e)

    # ---------------------------------------------------------------- 상태 / 실행
    def status(self) -> dict:
        rows = list(self._rows().values())
        return {"enabled": self.enabled, "dirs": self.dirs, "interval": self.interval, "last_check": self.last_check,
                "files": rows, "tripped": sum(1 for r in rows if r["tripped"])}

    def start(self):
        if not self.enabled:
            return
        self.deploy()
        threading.Thread(target=self._loop, name="canary", daemon=True).start()

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.wait(self.interval):
            try:
                self.check()
            except Exception as e:  # noqa: BLE001
                log.exception("미끼 파일 확인 오류: %s", e)


def make_trigger(cfg: dict | None = None, notifier=None, registry=None, responder=None):
    """미끼가 울렸을 때 부를 on_trigger(alert) 를 만든다.

    (a) 기존 알림 경로(메일·메신저)로 '지금 바로' 알린다. 경보 메일은 몇 분씩 묶어 보내므로 따로 즉시 보낸다.
    (b) 그 서버에 등록된 에이전트가 있고 에이전트의 격리 기능이 켜져 있으면 서버 격리를 요청한다.
        격리는 Responder.request_isolation 을 거친다: ips.mode 가 auto 일 때만 바로 격리하고,
        manual·approval 에서는 '차단 승인 대기'에 올려 담당자가 승인해야 격리된다. off 면 요청하지 않는다.
        관제 서버 자신은 auto 여도 바로 격리하지 않고 승인 대기로만 올린다.
        에이전트를 하나로 정할 수 없으면(없거나 같은 이름이 여럿) 요청하지 않고, 그 사실을 긴급 알림에 적는다.
    canary.isolate: false 로 (b) 를 끌 수 있다.
    """
    c = (cfg or {}).get("canary") or {}
    want_isolate = bool(c.get("isolate", True))
    try:
        minutes = int(c.get("isolate_minutes") or 0) or None
    except (TypeError, ValueError):
        minutes = None

    def _notify(alert, extra: str):
        if notifier is None or not getattr(notifier, "active", False):
            return
        subject = f"[SelS][긴급] {alert.title} - {alert.host}"
        lines = [f"{alert.host} 에서 랜섬웨어 미끼 파일이 바뀌었습니다. 지금 확인하세요.", alert.description]
        if extra:
            lines.append(extra)
        lines.append("바로 할 일: 해당 서버의 네트워크를 분리하고, 공유 폴더에 접속한 PC 를 확인하세요.")
        url = getattr(notifier, "dashboard_url", "")
        if url:
            lines.append(f"대시보드: {url}")
        text = "\n".join(lines)
        inner = "".join(f"<p>{html.escape(ln)}</p>" for ln in lines)
        wrap = getattr(notifier, "_wrap", None)
        body = wrap("랜섬웨어 의심 - 긴급", inner) if callable(wrap) else inner

        def _go():
            try:
                notifier.send(subject, text, body, 4)
            except Exception as e:  # noqa: BLE001
                log.warning("미끼 긴급 알림 실패: %s", e)
        threading.Thread(target=_go, name="canary-notify", daemon=True).start()

    def _isolate(alert) -> str:
        if not want_isolate or registry is None or responder is None:
            return ""
        try:
            agent = registry.find_by_hostname(alert.host)
        except Exception as e:  # noqa: BLE001
            log.warning("미끼 대응: 에이전트 확인 실패: %s", e)
            return ""
        if not agent:
            # 등록된 에이전트가 없거나, 같은 이름의 에이전트가 여럿이라 어느 서버인지 정할 수 없는 경우
            log.warning("미끼 대응: %s 이름으로 등록된 에이전트를 하나로 정할 수 없어 격리를 요청하지 않았습니다 "
                        "(에이전트가 없거나 같은 이름이 여럿)", alert.host)
            return (f"서버 격리는 요청하지 않았습니다: {alert.host} 이름으로 등록된 에이전트를 하나로 정할 수 없습니다 "
                    "(에이전트가 없거나 같은 이름이 여럿). 직접 네트워크를 분리하세요.")
        if not ((agent.get("info") or {}).get("response") or {}).get("isolate"):
            return f"서버 {agent['hostname']} 의 에이전트는 격리 기능이 꺼져 있어 격리를 요청하지 않았습니다."
        # 이 미끼는 관제 서버 자신의 폴더를 본다. 관제 서버 자신은 request_isolation 이 mode 와 상관없이
        # 자동으로 격리하지 않고 승인 대기로만 올린다 (대시보드·에이전트 수집이 끊기지 않게).
        # 이름뿐 아니라 에이전트가 접속해 온 주소(루프백·이 PC 의 주소)로도 관제 서버 자신인지 본다.
        # 풀 모드 에이전트는 last_ip 에 주소 대신 이름이 들어 있을 수 있어 등록한 주소(pull_url)도 함께 넘긴다.
        addrs = [v for v in (agent.get("last_ip"), agent.get("pull_url")) if v]
        uncertain = bool(agent.get("name_uncertain"))
        local = is_local_host(agent["hostname"], addrs)
        kind, msg = responder.request_isolation(agent["id"], agent["hostname"], f"랜섬웨어 미끼 파일 변조: {alert.host}",
                                                getattr(alert, "alert_id", None), alert.severity, minutes,
                                                addresses=addrs, uncertain=uncertain)
        log.warning("미끼 대응: 서버 %s 격리 요청 -> %s (%s)", agent["hostname"], kind, msg)
        pending = (f"서버 {agent['hostname']} 격리를 승인 대기에 올렸습니다. 대시보드의 '차단 승인 대기'에서 승인하면 "
                   "격리됩니다.")
        if uncertain:
            pending += (" 등록된 이름만으로는 어느 서버인지 확실하지 않아 자동으로 격리하지 않습니다. "
                        "에이전트 목록에서 주소를 확인한 뒤 승인하세요.")
        elif local:
            pending += (" 이 서버는 관제 서버 자신이라 자동으로 격리하지 않습니다. "
                        "승인하면 대시보드와 에이전트 수집도 함께 끊깁니다.")
        return {"isolated": f"서버 {agent['hostname']} 에 격리 명령을 보냈습니다.",
                "pending": pending,
                "duplicate": f"서버 {agent['hostname']} 격리가 이미 승인 대기 중입니다.",
                "failed": f"서버 {agent['hostname']} 격리 명령을 보내지 못했습니다: {msg}",
                "off": "서버 격리는 요청하지 않았습니다: 자동 대응(IPS)이 꺼져 있습니다 (mode=off).",
                "unavailable": f"서버 격리는 요청하지 않았습니다: {msg}"}.get(kind, "")

    def on_trigger(alert):
        extra = ""
        try:
            extra = _isolate(alert)
        except Exception as e:  # noqa: BLE001  격리 요청이 실패해도 알림은 보낸다
            log.exception("미끼 대응(격리 요청) 실패: %s", e)
        _notify(alert, extra)

    return on_trigger


def register(app, mon: CanaryMonitor, deps: dict):
    V, AD, audit = deps["V"], deps["AD"], deps["audit"]
    @app.get("/api/canary", dependencies=V)
    def canary_status():
        return mon.status()

    @app.post("/api/canary/rearm", dependencies=AD)
    def canary_rearm(request: Request):
        made = mon.rearm()
        audit(request, "canary.rearm", "", {"made": len(made)})
        return {"ok": True, "message": f"미끼 파일 {len(made)}개를 다시 놓았습니다"}
