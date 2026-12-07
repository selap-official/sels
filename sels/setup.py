"""처음 설치 마법사와 자동 설정.

- 화면에서 바꾼 설정은 data/settings.json 에, 메일 비밀번호는 data/secrets.json 에 저장한다
  (config.yaml 의 주석을 지우지 않으려고 따로 둔다. 실행할 때 config.yaml 위에 덮어 쓴다).
- 메일 주소만 넣으면 메일 서버 주소·포트·암호화 방식을 자동으로 채운다 (Gmail, 네이버, 다음/카카오, 네이트, Outlook).
- 이 PC 에 있는 로그(Windows 이벤트, IIS, 방화벽, 리눅스 인증·웹·Suricata·auditd)를 찾아 자동으로 수집 대상에 넣는다.
"""
from __future__ import annotations

import copy
import glob as _glob
import json
import logging
import os
import platform
import re
import threading

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

log = logging.getLogger("sels.setup")

# 도메인 -> (SMTP 서버, 포트, 암호화, 안내)
SMTP_PRESETS = {
    "gmail.com": ("smtp.gmail.com", 587, "starttls",
                  "Google 계정 → 보안 → 2단계 인증을 켠 뒤 '앱 비밀번호'를 만들어 넣으세요 (일반 비밀번호는 거부됩니다)"),
    "naver.com": ("smtp.naver.com", 465, "ssl",
                  "네이버 메일 → 환경설정 → POP3/IMAP 설정에서 'IMAP/SMTP 사용'을 켜세요. 2단계 인증을 쓰면 '애플리케이션 비밀번호'를 넣으세요"),
    "daum.net": ("smtp.daum.net", 465, "ssl",
                 "다음 메일 → 환경설정 → IMAP/SMTP 사용을 켜세요. 카카오 계정 2단계 인증을 쓰면 앱 비밀번호를 넣으세요"),
    "kakao.com": ("smtp.kakao.com", 465, "ssl", "카카오 메일 → 환경설정 → IMAP/SMTP 사용을 켜세요 (2단계 인증 시 앱 비밀번호)"),
    "nate.com": ("smtp.mail.nate.com", 465, "ssl", "네이트 메일 → 환경설정 → POP3/SMTP 사용을 켜세요"),
    "outlook.com": ("smtp-mail.outlook.com", 587, "starttls",
                    "Microsoft 계정 → 보안 → 2단계 인증을 켠 뒤 '앱 암호'를 만들어 넣으세요"),
}
SMTP_PRESETS["googlemail.com"] = SMTP_PRESETS["gmail.com"]
SMTP_PRESETS["hanmail.net"] = SMTP_PRESETS["daum.net"]
for _d in ("hotmail.com", "live.com", "msn.com"):
    SMTP_PRESETS[_d] = SMTP_PRESETS["outlook.com"]

EMAIL_RX = re.compile(r"^[^@\s,;<>\"']+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def guess_smtp(email: str) -> dict | None:
    dom = email.rsplit("@", 1)[-1].lower().strip()
    p = SMTP_PRESETS.get(dom)
    if not p:
        return None
    return {"smtp_host": p[0], "smtp_port": p[1], "security": p[2], "hint": p[3]}


def deep_merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _write_private(path: str, data: dict):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


class Settings:
    """data/settings.json (화면에서 바꾼 설정) + data/secrets.json (비밀값)."""

    def __init__(self, data_dir: str):
        os.makedirs(data_dir, exist_ok=True)
        self.path = os.path.join(data_dir, "settings.json")
        self.secret_path = os.path.join(data_dir, "secrets.json")
        self.lock = threading.Lock()

    def _read(self, p: str) -> dict:
        try:
            with open(p, encoding="utf-8") as f:
                return json.load(f) or {}
        except (OSError, ValueError):
            return {}

    def load(self) -> dict:
        return self._read(self.path)

    def save(self, patch: dict):
        with self.lock:
            _write_private(self.path, deep_merge(self.load(), patch))

    def secret(self, k: str) -> str:
        return str(self._read(self.secret_path).get(k) or "")

    def set_secret(self, k: str, v: str):
        with self.lock:
            d = self._read(self.secret_path)
            d[k] = v
            _write_private(self.secret_path, d)

    @property
    def done(self) -> bool:
        return bool((self.load().get("setup") or {}).get("done"))


def apply_overlay(cfg: dict, data_dir: str) -> dict:
    """config.yaml 위에 settings.json 을 덮고, 메일 비밀번호를 채운다."""
    st = Settings(data_dir)
    over = {k: v for k, v in st.load().items() if k != "setup"}
    merged = deep_merge(cfg, over)
    em = (merged.get("notify") or {}).get("email") or {}
    if em and not em.get("password") and st.secret("smtp_password"):
        em["password"] = st.secret("smtp_password")
    return merged


# ====================================================================== 로그 자동 찾기
def detect_sources(system: str | None = None, exists=os.path.exists, glob=_glob.glob) -> list[dict]:
    system = (system or platform.system()).lower()
    out: list[dict] = []
    if system == "windows":
        from .collectors import DEFAULT_WIN_CHANNELS
        out.append({"type": "winevent", "enabled": True, "interval": 10,
                    "channels": list(DEFAULT_WIN_CHANNELS),
                    "_why": "Windows 이벤트 로그 (로그인·계정·프로세스·Sysmon·Defender·원격 접속 등 "
                            f"{len(DEFAULT_WIN_CHANNELS)}개 채널)"})
        for d in sorted(glob("C:/inetpub/logs/LogFiles/W3SVC*")):
            d = d.replace("\\", "/")
            out.append({"type": "file", "kind": "web", "path": f"{d}/u_ex*.log", "start_at": "resume",
                        "_why": "IIS 웹 서버 접속 기록"})
        root = os.environ.get("SystemRoot", "C:/Windows").replace("\\", "/")
        fw = f"{root}/System32/LogFiles/Firewall/pfirewall.log"
        if exists(fw):
            out.append({"type": "file", "kind": "firewall", "path": fw, "_why": "Windows 방화벽 기록"})
        for p in ("C:/xampp/apache/logs/access.log", "C:/Apache24/logs/access.log", "C:/nginx/logs/access.log"):
            if exists(p):
                out.append({"type": "file", "kind": "web", "path": p, "_why": "웹 서버 접속 기록"})
        return out
    auth = next((p for p in ("/var/log/auth.log", "/var/log/secure") if exists(p)), None)
    if auth:
        out.append({"type": "file", "kind": "auth", "path": auth, "_why": "리눅스 로그인·sudo 기록"})
    elif exists("/run/systemd/journal") or exists("/var/log/journal"):
        out.append({"type": "journald", "enabled": True, "identifiers": ["sshd", "sudo", "useradd", "usermod", "su"],
                    "cursor_file": "data/journald.cursor", "_why": "systemd 저널 (로그인·sudo)"})
    for p, why in (("/var/log/nginx/access.log", "Nginx 웹 접속 기록"), ("/var/log/apache2/access.log", "Apache 웹 접속 기록"),
                   ("/var/log/httpd/access_log", "Apache 웹 접속 기록")):
        if exists(p):
            out.append({"type": "file", "kind": "web", "path": p, "_why": why})
    if exists("/var/log/ufw.log"):
        out.append({"type": "file", "kind": "firewall", "path": "/var/log/ufw.log", "_why": "UFW 방화벽 기록"})
    if exists("/var/log/suricata/eve.json"):
        out.append({"type": "file", "kind": "suricata", "path": "/var/log/suricata/eve.json", "_why": "Suricata IDS"})
    if exists("/var/log/audit/audit.log"):
        out.append({"type": "file", "kind": "auditd", "path": "/var/log/audit/audit.log", "_why": "auditd 프로세스 실행 기록"})
    if exists("/var/run/docker.sock") or exists("/run/docker.sock"):
        out.append({"type": "docker", "_why": "Docker 컨테이너 실행 기록 (특권 실행·호스트 폴더 연결)"})
    if exists("/var/log/kubernetes/audit.log"):
        out.append({"type": "file", "kind": "k8s", "path": "/var/log/kubernetes/audit.log", "_why": "쿠버네티스 API 감사 로그"})
    return out


def apply_autodetect(cfg: dict, **kw) -> list[dict]:
    """auto_sources 가 켜져 있으면(기본) 찾은 로그를 sources 에 더한다. 더한 목록을 돌려준다."""
    if not cfg.get("auto_sources", True):
        return []
    sources = cfg.setdefault("sources", []) or []
    cfg["sources"] = sources
    added = []
    for d in detect_sources(**kw):
        why = d.pop("_why", "")
        same = None
        for s in sources:
            if s.get("type") == d["type"] and (d["type"] in ("winevent", "journald") or
                                                os.path.normcase(str(s.get("path", ""))) == os.path.normcase(d["path"])):
                same = s
                break
        if same is None:
            sources.append(d)
            added.append({**d, "why": why})
        elif d["type"] in ("winevent", "journald") and not same.get("enabled", True):
            same["enabled"] = True
            # 예전 예시 설정(채널 4개)만 적혀 있으면 탐지 규칙이 쓰는 채널을 모두 더한다 (dict 로 직접 정한 경우는 그대로)
            if d["type"] == "winevent" and isinstance(same.get("channels"), list):
                have = {str(c).lower() for c in same["channels"]}
                same["channels"] = list(same["channels"]) + [c for c in d["channels"] if c.lower() not in have]
            added.append({**same, "why": why})
    cfg["_auto_sources"] = added
    for a in added:
        log.info("로그 자동 연결: %s %s", a.get("why"), a.get("path", ""))
    return added


# ====================================================================== 화면 API
class EmailBody(BaseModel):
    to: str
    sender: str = ""
    password: str = ""
    smtp_host: str = ""
    smtp_port: int | None = None
    security: str = ""
    min_severity: str = "high"
    save_without_test: bool = False


class GuessBody(BaseModel):
    email: str


def _email_cfg(body: EmailBody, current: dict, settings: Settings) -> dict:
    to = [x.strip() for x in re.split(r"[,;\s]+", body.to) if x.strip()]
    if not to or len(to) > 20 or not all(EMAIL_RX.match(x) for x in to):
        raise HTTPException(400, "받는 메일 주소 형식이 올바르지 않습니다")
    sender = (body.sender or to[0]).strip()
    if not EMAIL_RX.match(sender):
        raise HTTPException(400, "보내는 메일 주소 형식이 올바르지 않습니다")
    g = guess_smtp(sender) or {}
    host = (body.smtp_host or g.get("smtp_host") or "").strip()
    if not host or not re.match(r"^[A-Za-z0-9.-]+$", host):
        raise HTTPException(400, "이 메일 서비스는 자동 설정을 모릅니다. 메일 서버 주소(SMTP)를 직접 넣어 주세요")
    security = (body.security or g.get("security") or "starttls").lower()
    if security not in ("starttls", "ssl"):
        raise HTTPException(400, "암호화 방식은 starttls 또는 ssl 이어야 합니다")
    port = int(body.smtp_port or g.get("smtp_port") or (465 if security == "ssl" else 587))
    if not 1 <= port <= 65535:
        raise HTTPException(400, "포트 번호 오류")
    if body.min_severity not in ("low", "medium", "high", "critical"):
        raise HTTPException(400, "등급 값 오류")
    password = body.password or (settings.secret("smtp_password") if current.get("username") == sender else "")
    if not password:
        raise HTTPException(400, "보내는 메일 계정의 (앱) 비밀번호를 넣어 주세요")
    return {**current, "enabled": True, "smtp_host": host, "smtp_port": port, "security": security,
            "username": sender, "from": sender, "to": to, "password": password, "min_severity": body.min_severity}


def register(app: FastAPI, cfg: dict, settings: Settings, notifier, deps: dict, static_dir):
    V, AD, audit = deps["V"], deps["AD"], deps["audit"]
    extras = deps.get("extras") or {}

    @app.get("/setup", dependencies=AD)
    def setup_page():
        return FileResponse(static_dir / "setup.html", media_type="text/html")

    @app.get("/api/setup", dependencies=AD)
    def setup_state():
        em = (cfg.get("notify") or {}).get("email") or {}
        srv = cfg.get("server") or {}
        bk = extras.get("backup")
        return {
            "done": settings.done,
            "email": {"enabled": bool(notifier and notifier.enabled), "to": em.get("to") or [],
                      "sender": em.get("from") or em.get("username") or "", "smtp_host": em.get("smtp_host", ""),
                      "smtp_port": em.get("smtp_port"), "security": em.get("security", ""),
                      "min_severity": em.get("min_severity", "high"),
                      "has_password": bool(settings.secret("smtp_password") or em.get("password"))},
            "auto_sources": [{k: s.get(k) for k in ("type", "kind", "path", "why")} for s in cfg.get("_auto_sources") or []],
            "sources": [{k: s.get(k) for k in ("type", "kind", "path", "enabled")} for s in cfg.get("sources") or []],
            "https": {"on": srv.get("scheme") == "https", **(srv.get("tls") or {})},
            "backup": {k: v for k, v in (bk.status() if bk else {}).items() if k in ("enabled", "time", "dir", "keep")},
            "modules": sorted(extras),
        }

    @app.post("/api/setup/guess", dependencies=AD)
    def setup_guess(body: GuessBody):
        return guess_smtp(body.email) or {"hint": "자동 설정을 모르는 메일입니다. 회사 메일이면 메일 관리자에게 SMTP 서버 주소를 물어보세요"}

    @app.post("/api/setup/email", dependencies=AD)
    def setup_email(body: EmailBody, request: Request):
        if notifier is None:
            raise HTTPException(400, "알림 기능이 없습니다")
        current = dict((cfg.get("notify") or {}).get("email") or {})
        new = _email_cfg(body, current, settings)
        from .notify import EmailNotifier
        tester = EmailNotifier({"server": cfg.get("server") or {}, "notify": {"email": new}}, notifier.storage)
        if tester.config_error:
            raise HTTPException(400, tester.config_error)
        ok, msg = (True, "시험 메일 생략") if body.save_without_test else tester.send_test()
        audit(request, "setup.email", ",".join(new["to"]), {"result": msg[:200]}, ok)
        if not ok:
            return JSONResponse({"ok": False, "message": "시험 메일을 보내지 못했습니다. 설정은 저장하지 않았습니다. " + msg},
                                status_code=400)
        settings.set_secret("smtp_password", new["password"])
        settings.save({"notify": {"email": {k: v for k, v in new.items() if k != "password"}}})
        cfg.setdefault("notify", {})["email"] = new
        notifier.apply_email(new)
        return {"ok": True, "message": f"저장했습니다. {', '.join(new['to'])} 로 시험 메일을 보냈습니다 - 받은편지함(스팸함 포함)을 확인하세요"}

    @app.post("/api/setup/finish", dependencies=AD)
    def setup_finish(request: Request):
        settings.save({"setup": {"done": True}})
        audit(request, "setup.finish")
        return {"ok": True}

    @app.get("/api/setup/needed", dependencies=V)
    def setup_needed(request: Request):
        u = getattr(request.state, "user", None) or {}
        return {"needed": (not settings.done) and u.get("role") == "admin"}
