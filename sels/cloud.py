"""클라우드 메일·계정 로그 수집과 탐지 (Microsoft 365, Google Workspace).

중소기업 사고는 메일 계정 탈취 → 자동 전달 규칙 → 거래처 사기(BEC)로 이어지는 경우가 많다.
회사 PC 로그에는 이게 안 보이므로, 각 서비스의 공식 감사 로그 API 를 5분마다 읽어 온다.

- Microsoft 365: Office 365 Management Activity API (Audit.AzureActiveDirectory, Audit.Exchange)
  Entra ID 앱 등록(클라이언트 자격 증명) + ActivityFeed.Read 권한. 비밀값은 환경변수 SELS_M365_SECRET 권장.
- Google Workspace: Admin SDK Reports API (login, admin, user_accounts)
  서비스 계정 키(JSON) + 도메인 전체 위임 + 관리자 이메일(sub). 범위: admin.reports.audit.readonly

켜져 있을 때만 해당 서비스(Microsoft / Google 공식 주소)로 통신한다. 받은 로그는 이 PC 안에만 저장한다.
"""
from __future__ import annotations

import json
import logging
import os
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from datetime import datetime, timezone

from . import pki
from .models import Alert, Event

log = logging.getLogger("sels.cloud")
UA = "SelS-cloud/1.0"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context()), _NoRedirect())


def http(method: str, url: str, headers: dict | None = None, data: bytes | None = None, timeout: float = 30):
    """(status, headers(dict, 소문자 키), body bytes). https 만 허용."""
    if not url.startswith("https://"):
        raise ValueError("https 주소만 허용합니다")
    req = urllib.request.Request(url, data=data, method=method, headers={"User-Agent": UA, **(headers or {})})
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(50 * 1024 * 1024)
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, e.read(1024 * 1024)


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def _parse_time(s: str) -> float:
    s = (s or "").rstrip("Z").split(".")[0]
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return time.time()


def _clean_ip(ip) -> str | None:
    ip = str(ip or "").strip()
    if not ip:
        return None
    if ip.startswith("["):  # [IPv6]:port
        return ip[1:ip.find("]")] if "]" in ip else ip
    if ip.count(":") == 1:  # IPv4:port
        return ip.split(":")[0]
    return ip


class CloudError(RuntimeError):
    pass


# ====================================================================== Microsoft 365
class M365Source:
    name = "m365"
    label = "Microsoft 365"
    LOGIN = "https://login.microsoftonline.com"
    API = "https://manage.office.com/api/v1.0"

    def __init__(self, c: dict, kv, http_fn=http):
        self.tenant = str(c.get("tenant_id") or "").strip()
        self.client_id = str(c.get("client_id") or "").strip()
        self.secret = os.environ.get(c.get("client_secret_env", "SELS_M365_SECRET"), "") or c.get("client_secret", "")
        self.types = c.get("content_types") or ["Audit.AzureActiveDirectory", "Audit.Exchange"]
        self.kv, self.http = kv, http_fn
        self._token, self._token_exp = "", 0.0
        if not (self.tenant and self.client_id and self.secret):
            raise CloudError("tenant_id, client_id, 비밀값(SELS_M365_SECRET)이 모두 필요합니다")

    def token(self) -> str:
        if self._token and time.time() < self._token_exp - 60:
            return self._token
        body = urllib.parse.urlencode({"client_id": self.client_id, "client_secret": self.secret,
                                       "scope": "https://manage.office.com/.default",
                                       "grant_type": "client_credentials"}).encode()
        st, _, raw = self.http("POST", f"{self.LOGIN}/{urllib.parse.quote(self.tenant)}/oauth2/v2.0/token",
                               {"Content-Type": "application/x-www-form-urlencoded"}, body)
        if st != 200:
            raise CloudError(f"Microsoft 로그인 실패 (HTTP {st}): {raw[:200].decode('utf-8', 'replace')}")
        d = json.loads(raw)
        self._token, self._token_exp = d["access_token"], time.time() + float(d.get("expires_in", 3600))
        return self._token

    def _get(self, url: str):
        st, hdr, raw = self.http("GET", url, {"Authorization": "Bearer " + self.token()})
        if st != 200:
            raise CloudError(f"HTTP {st}: {raw[:200].decode('utf-8', 'replace')}")
        return hdr, json.loads(raw or b"[]")

    def _subscribe(self):
        if self.kv.get("cloud:m365:subscribed") == ",".join(self.types):
            return
        base = f"{self.API}/{urllib.parse.quote(self.tenant)}/activity/feed/subscriptions/start"
        for ct in self.types:
            st, _, raw = self.http("POST", f"{base}?contentType={ct}",
                                   {"Authorization": "Bearer " + self.token(), "Content-Type": "application/json"}, b"")
            if st not in (200, 201) and b"AF20024" not in raw:  # AF20024 = 이미 구독 중
                raise CloudError(f"{ct} 구독 시작 실패 (HTTP {st}): {raw[:200].decode('utf-8', 'replace')}")
        self.kv.set("cloud:m365:subscribed", ",".join(self.types))

    def poll(self, now: float | None = None) -> list[dict]:
        now = time.time() if now is None else now
        self._subscribe()
        seen = deque(json.loads(self.kv.get("cloud:m365:seen") or "[]"), maxlen=3000)
        seen_set = set(seen)
        out = []
        for ct in self.types:
            key = f"cloud:m365:end:{ct}"
            start = float(self.kv.get(key) or now - 3600)
            start = max(start, now - 7 * 86400 + 600)  # API 는 7일 이내만
            end = min(now, start + 86400)                # 한 번에 24시간 이내
            url = (f"{self.API}/{urllib.parse.quote(self.tenant)}/activity/feed/subscriptions/content"
                   f"?contentType={ct}&startTime={_iso(start)}&endTime={_iso(end)}")
            pages = 0
            while url and pages < 50:
                hdr, blobs = self._get(url)
                for b in blobs or []:
                    cid = b.get("contentId")
                    if not cid or cid in seen_set:
                        continue
                    _, recs = self._get(b["contentUri"])
                    out.extend(r for r in recs if isinstance(r, dict))
                    seen.append(cid)
                    seen_set.add(cid)
                url = hdr.get("nextpageuri")
                pages += 1
            self.kv.set(key, str(end))
        self.kv.set("cloud:m365:seen", json.dumps(list(seen)))
        return out

    @staticmethod
    def to_event(r: dict) -> Event:
        params = {p.get("Name"): p.get("Value") for p in (r.get("Parameters") or []) if isinstance(p, dict)}
        op = str(r.get("Operation") or "")
        user = r.get("UserId") or None
        ip = _clean_ip(r.get("ClientIP") or r.get("ClientIPAddress") or r.get("ActorIpAddress"))
        msg = f"{op} user={user or '-'} ip={ip or '-'} result={r.get('ResultStatus') or '-'}"
        if params:
            msg += " " + " ".join(f"{k}={str(v)[:120]}" for k, v in list(params.items())[:8])
        return Event(source="m365", host="Microsoft 365", message=msg,
                     raw=json.dumps(r, ensure_ascii=False)[:4000], src_ip=ip, user=user,
                     fields={"op": op, "result": str(r.get("ResultStatus") or ""), "params": params,
                             "workload": r.get("Workload"), "logon_error": r.get("LogonError")},
                     ts=_parse_time(r.get("CreationTime", "")))


# ====================================================================== Google Workspace
class GoogleSource:
    name = "gws"
    label = "Google Workspace"
    API = "https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications"
    SCOPE = "https://www.googleapis.com/auth/admin.reports.audit.readonly"

    def __init__(self, c: dict, kv, http_fn=http, base_dir: str = "."):
        path = c.get("service_account_file") or ""
        path = path if not path or os.path.isabs(path) else os.path.join(base_dir, path)
        self.admin = str(c.get("admin_email") or "").strip()
        if not (path and os.path.exists(path) and self.admin):
            raise CloudError("service_account_file(서비스 계정 키 JSON)과 admin_email 이 필요합니다")
        with open(path, encoding="utf-8") as f:
            sa = json.load(f)
        self.client_email = sa["client_email"]
        self.token_uri = sa.get("token_uri") or "https://oauth2.googleapis.com/token"
        if not self.token_uri.startswith("https://"):
            raise CloudError("token_uri 가 https 가 아닙니다")
        self.key = pki.RSAKey.from_pem(sa["private_key"])
        self.apps = c.get("applications") or ["login", "admin", "user_accounts"]
        self.kv, self.http = kv, http_fn
        self._token, self._token_exp = "", 0.0

    def token(self) -> str:
        if self._token and time.time() < self._token_exp - 60:
            return self._token
        now = int(time.time())
        jwt = pki.jwt_rs256({"iss": self.client_email, "scope": self.SCOPE, "aud": self.token_uri,
                             "iat": now, "exp": now + 3600, "sub": self.admin}, self.key)
        body = urllib.parse.urlencode({"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                                       "assertion": jwt}).encode()
        st, _, raw = self.http("POST", self.token_uri, {"Content-Type": "application/x-www-form-urlencoded"}, body)
        if st != 200:
            raise CloudError(f"Google 인증 실패 (HTTP {st}): {raw[:200].decode('utf-8', 'replace')}")
        d = json.loads(raw)
        self._token, self._token_exp = d["access_token"], time.time() + float(d.get("expires_in", 3600))
        return self._token

    def poll(self, now: float | None = None) -> list[dict]:
        now = time.time() if now is None else now
        seen = deque(json.loads(self.kv.get("cloud:gws:seen") or "[]"), maxlen=5000)
        seen_set = set(seen)
        out = []
        for app in self.apps:
            key = f"cloud:gws:last:{app}"
            last = float(self.kv.get(key) or now - 3600)
            start = _iso(last - 600) + "Z"  # 10분 겹쳐 읽고 중복은 seen 으로 거름 (Google 쪽 반영 지연 대비)
            token, newest, pages = "", last, 0
            while pages < 50:
                q = {"startTime": start, "maxResults": "1000"}
                if token:
                    q["pageToken"] = token
                st, _, raw = self.http("GET", f"{self.API}/{urllib.parse.quote(app)}?{urllib.parse.urlencode(q)}",
                                       {"Authorization": "Bearer " + self.token()})
                if st != 200:
                    raise CloudError(f"{app} 조회 실패 (HTTP {st}): {raw[:200].decode('utf-8', 'replace')}")
                d = json.loads(raw or b"{}")
                for it in d.get("items") or []:
                    i = it.get("id") or {}
                    uid = f"{i.get('time')}|{i.get('uniqueQualifier')}"
                    if uid in seen_set:
                        continue
                    seen.append(uid)
                    seen_set.add(uid)
                    newest = max(newest, _parse_time(i.get("time", "")))
                    out.append(it)
                token = d.get("nextPageToken") or ""
                pages += 1
                if not token:
                    break
            self.kv.set(key, str(newest))
        self.kv.set("cloud:gws:seen", json.dumps(list(seen)))
        return out

    @staticmethod
    def to_events(it: dict) -> list[Event]:
        i = it.get("id") or {}
        user = (it.get("actor") or {}).get("email")
        ip = _clean_ip(it.get("ipAddress"))
        out = []
        for e in it.get("events") or []:
            params = {}
            for p in e.get("parameters") or []:
                v = p.get("value", p.get("boolValue", p.get("intValue", p.get("multiValue"))))
                params[p.get("name")] = v
            name = e.get("name") or ""
            msg = f"{i.get('applicationName')}:{name} user={user or '-'} ip={ip or '-'}"
            if params:
                msg += " " + " ".join(f"{k}={str(v)[:120]}" for k, v in list(params.items())[:8])
            out.append(Event(source="gws", host="Google Workspace", message=msg,
                             raw=json.dumps({**it, "events": [e]}, ensure_ascii=False)[:4000], src_ip=ip, user=user,
                             fields={"app": i.get("applicationName"), "name": name, "type": e.get("type"),
                                     "params": params},
                             ts=_parse_time(i.get("time", ""))))
        return out


# ====================================================================== 탐지
class CloudDetector:
    """클라우드 로그인·메일 규칙 이벤트에서 경보를 만든다 (engine.add_detector)."""

    def __init__(self, cfg: dict | None = None):
        c = ((cfg or {}).get("cloud") or {}).get("detection") or {}
        self.fail_threshold = int(c.get("fail_threshold", 10))
        self.spray_users = int(c.get("spray_users", 5))
        self.window = float(c.get("window", 600))
        self.fails_by_user: dict = defaultdict(deque)
        self.fails_by_ip: dict = defaultdict(deque)

    def _a(self, ev, rid, title, sev, cat, mitre, desc):
        label = "Microsoft 365" if ev.source == "m365" else "Google Workspace"
        return Alert(rule_id=rid, title=f"[{label}] {title}", severity=sev, category=cat, mitre=mitre,
                     src_ip=ev.src_ip, user=ev.user, host=ev.host, source=ev.source, description=desc,
                     samples=[ev.message[:500]], ts=ev.ts)

    def _login(self, ev) -> str:
        f = ev.fields
        if ev.source == "m365":
            return {"UserLoginFailed": "fail", "UserLoggedIn": "ok"}.get(f.get("op"), "")
        if f.get("app") == "login":
            return {"login_failure": "fail", "login_success": "ok"}.get(f.get("name"), "")
        return ""

    def process(self, ev) -> list:
        if ev.source not in ("m365", "gws"):
            return []
        out = []
        kind = self._login(ev)
        t = ev.ts
        if kind == "fail":
            if ev.user:
                q = self.fails_by_user[ev.user.lower()]
                q.append(t)
                while q and q[0] < t - self.window:
                    q.popleft()
                if len(q) == self.fail_threshold:
                    out.append(self._a(ev, "cloud.bruteforce", "메일 계정 비밀번호 공격", 3, "credential-access", "T1110",
                                       f"{ev.user} 계정에 {int(self.window // 60)}분 안에 로그인 실패 {len(q)}회"))
            if ev.src_ip:
                q = self.fails_by_ip[ev.src_ip]
                q.append((t, (ev.user or "").lower()))
                while q and q[0][0] < t - self.window:
                    q.popleft()
                users = {u for _, u in q if u}
                if len(users) == self.spray_users:
                    out.append(self._a(ev, "cloud.spray", "여러 메일 계정에 비밀번호 뿌리기 공격", 3, "credential-access",
                                       "T1110.003", f"{ev.src_ip} 에서 {int(self.window // 60)}분 안에 계정 {len(users)}개에 "
                                       "로그인 실패"))
        elif kind == "ok":
            fails = 0
            if ev.user:
                q = self.fails_by_user.get(ev.user.lower()) or deque()
                fails = sum(1 for x in q if x >= t - 1800)
            if fails >= 5:
                out.append(self._a(ev, "cloud.signin_after_fail", "로그인 실패가 반복된 뒤 메일 계정 로그인 성공 (계정 탈취 의심)",
                                   4, "credential-access", "T1078",
                                   f"{ev.user} 계정이 최근 30분 동안 {fails}회 실패한 뒤 {ev.src_ip or '-'} 에서 로그인에 성공"))
        out += self._special(ev)
        return out

    def _special(self, ev) -> list:
        f = ev.fields
        p = f.get("params") or {}
        if ev.source == "m365":
            op = f.get("op") or ""
            keys = {str(k).lower() for k in p}
            if op in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules") and \
                    keys & {"forwardto", "forwardasattachmentto", "redirectto", "deletemessage"}:
                return [self._a(ev, "cloud.inbox_rule", "메일을 외부로 보내거나 지우는 받은편지함 규칙 생성", 3, "collection",
                                "T1114.003", f"{ev.user} 계정에 규칙 {op}: "
                                + ", ".join(f"{k}={str(v)[:80]}" for k, v in p.items() if str(k).lower() in
                                            ("forwardto", "forwardasattachmentto", "redirectto", "deletemessage")))]
            if op == "Set-Mailbox" and keys & {"forwardingsmtpaddress", "forwardingaddress"} and \
                    any(p.get(k) for k in p if str(k).lower() in ("forwardingsmtpaddress", "forwardingaddress")):
                return [self._a(ev, "cloud.mail_forward", "메일함 자동 전달 설정", 3, "collection", "T1114.003",
                                f"{ev.user} 이(가) 메일 자동 전달을 설정: "
                                + str(p.get("ForwardingSmtpAddress") or p.get("ForwardingAddress"))[:120])]
            if op == "Add member to role.":
                return [self._a(ev, "cloud.admin_grant", "관리자 역할 부여", 3, "privilege-escalation", "T1098.003",
                                f"{ev.user} 이(가) 역할 구성원을 추가")]
            if op == "Disable Strong Authentication.":
                return [self._a(ev, "cloud.mfa_disabled", "2단계 인증 해제", 3, "defense-evasion", "T1556.006",
                                f"{ev.user} 이(가) 2단계 인증을 해제")]
            if op == "Add-MailboxPermission":
                return [self._a(ev, "cloud.mailbox_permission", "다른 사람 메일함 접근 권한 부여", 2, "collection",
                                "T1098.002", f"{ev.user}: " + ", ".join(f"{k}={str(v)[:60]}" for k, v in p.items()))]
            return []
        name, app = f.get("name") or "", f.get("app") or ""
        if app == "login" and name in ("suspicious_login", "suspicious_login_less_secure_app",
                                       "suspicious_programmatic_login"):
            return [self._a(ev, "cloud.suspicious_login", "Google 이 의심스럽다고 판단한 로그인", 3, "credential-access",
                            "T1078", f"{ev.user} / {ev.src_ip or '-'} / {name}")]
        if app == "login" and name in ("account_disabled_hijacked", "account_disabled_password_leak"):
            return [self._a(ev, "cloud.account_hijacked", "Google 이 탈취·비밀번호 유출로 계정을 정지함", 4,
                            "credential-access", "T1078", f"{ev.user}: {name}")]
        if app == "login" and name == "gov_attack_warning":
            return [self._a(ev, "cloud.gov_attack", "국가 배후 공격 경고", 4, "credential-access", "T1078",
                            f"{ev.user} 계정에 Google 이 국가 배후 공격 경고를 표시")]
        if app == "user_accounts" and name == "2sv_disable":
            return [self._a(ev, "cloud.mfa_disabled", "2단계 인증 해제", 3, "defense-evasion", "T1556.006",
                            f"{ev.user} 이(가) 2단계 인증을 해제")]
        if app == "admin" and name in ("GRANT_ADMIN_PRIVILEGE", "ASSIGN_ROLE"):
            return [self._a(ev, "cloud.admin_grant", "관리자 권한 부여", 3, "privilege-escalation", "T1098.003",
                            f"{ev.user} 이(가) {p.get('USER_EMAIL') or '-'} 에게 {p.get('ROLE_NAME') or '관리자 권한'} 부여")]
        return []


# ====================================================================== 주기 수집
class _KV:
    def __init__(self, storage):
        self.s = storage

    def get(self, k):
        return self.s.get_kv(k)

    def set(self, k, v):
        self.s.set_kv(k, v)


class CloudCollector:
    """설정된 클라우드 로그(메일 계정 + 클라우드 서버 계정)를 주기적으로 읽어 엔진에 넣는다."""

    def __init__(self, cfg: dict, storage, engine, base_dir: str = ".", http_fn=http):
        from .cloudinfra import AWSSource, AzureSource, GCPSource
        c = cfg.get("cloud") or {}
        self.interval = max(60.0, float(c.get("interval", 300)))
        self.engine = engine
        self.sources: list = []
        self.status_map: dict = {}
        kv = _KV(storage)
        table = [  # (설정 키, 상태 키, 이름, 만들기)
            ("m365", "m365", M365Source.label, lambda sc: M365Source(sc, kv, http_fn)),
            ("google_workspace", "gws", GoogleSource.label, lambda sc: GoogleSource(sc, kv, http_fn, base_dir)),
            ("aws", "aws", AWSSource.label, lambda sc: AWSSource(sc, kv, http_fn)),
            ("azure", "azure", AzureSource.label, lambda sc: AzureSource(sc, kv, http_fn)),
            ("gcp", "gcp", GCPSource.label, lambda sc: GCPSource(sc, kv, http_fn, base_dir)),
        ]
        for cfg_key, key, label, make in table:
            sc = c.get(cfg_key) or {}
            if not sc.get("enabled"):
                continue
            try:
                src = make(sc)
                self.sources.append(src)
                self.status_map[src.name] = {"label": label, "ok": None, "last_ok": None, "last_error": "", "events": 0}
            except Exception as e:  # noqa: BLE001
                self.status_map[key] = {"label": label, "ok": False, "last_ok": None, "events": 0,
                                        "last_error": f"설정 오류: {e}"}
                log.error("%s 설정 오류: %s", label, e)

    def poll_once(self, now: float | None = None) -> int:
        n = 0
        for src in self.sources:
            st = self.status_map[src.name]
            try:
                recs = src.poll(now)
                evs = []
                for r in recs:
                    evs += src.to_events(r) if hasattr(src, "to_events") else [src.to_event(r)]
                for ev in sorted(evs, key=lambda e: e.ts):
                    self.engine.ingest_event(ev)
                st.update(ok=True, last_ok=time.time(), last_error=getattr(src, "warning", "") or "",
                          events=st["events"] + len(evs))
                n += len(evs)
            except Exception as e:  # noqa: BLE001
                st.update(ok=False, last_error=f"{type(e).__name__}: {e}"[:300])
                log.warning("%s 로그 수집 실패: %s", src.label, e)
        return n

    def status(self) -> dict:
        return {"interval": self.interval, "sources": self.status_map}

    def start(self):
        if self.sources:
            threading.Thread(target=self._loop, name="cloud", daemon=True).start()

    def _loop(self):
        while True:
            self.poll_once()
            time.sleep(self.interval)
