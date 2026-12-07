"""추가 알림 채널: 텔레그램, 슬랙, 디스코드, 일반 웹훅.

EmailNotifier 와 같은 메시지 모델(subject, text, html)을 받는다. 채널은 일반 텍스트(text)를 보낸다.

보안 원칙
- urllib 만 사용, timeout, TLS 인증서 검증, 리다이렉트는 따라가지 않는다.
- 응답 상태 코드를 확인하고, 오류는 예외 대신 (False, 메시지) 로 돌려준다.
- 토큰/웹훅 URL/공유 비밀은 로그와 오류 메시지에 절대 남기지 않는다.
- 로그 문자열은 공격자가 조작할 수 있으므로 서식(parse_mode, mrkdwn, 멘션)이 해석되지 않게 보낸다.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from .models import SEV_KO, sev_value

log = logging.getLogger("sels.channels")
USER_AGENT = "SelS-notify/1.0"
SEV_TAG = {v: k for k, v in SEV_KO.items()}  # "심각" -> 4


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None  # 리다이렉트를 따라가지 않음 → HTTPError(3xx) 로 처리


def default_urlopen(req, timeout: float):
    ctx = ssl.create_default_context()  # 인증서/호스트명 검증
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect())
    return opener.open(req, timeout=timeout)


def chunk_text(text: str, limit: int) -> list[str]:
    """limit 글자 이하 조각으로 나눈다. 가능하면 줄바꿈 경계에서 자른다."""
    text = text or ""
    out = []
    while len(text) > limit:
        cut = text.rfind("\n", 0, limit)
        if cut < limit // 2:
            cut = limit
        out.append(text[:cut])
        text = text[cut:].lstrip("\n") if cut < limit else text[cut:]
    if text or not out:
        out.append(text)
    return out


def severity_from_subject(subject: str) -> int | None:
    m = re.search(r"\[(낮음|보통|높음|심각)\]", subject or "")
    return SEV_TAG.get(m.group(1)) if m else None


def sign(secret: str, body: bytes, ts: str) -> str:
    """웹훅 서명: HMAC-SHA256(secret, "<ts>." + body) 를 hex 로. 헤더 값은 'sha256=<hex>'."""
    mac = hmac.new(secret.encode("utf-8"), ts.encode("ascii") + b"." + body, hashlib.sha256)
    return "sha256=" + mac.hexdigest()


def verify_signature(secret: str, body: bytes, ts: str, header: str, max_age: float | None = 300) -> bool:
    """수신 측 검증용. 시간 차가 max_age 초를 넘으면 재전송 공격으로 보고 거부한다."""
    if max_age is not None:
        try:
            if abs(time.time() - float(ts)) > max_age:
                return False
        except (TypeError, ValueError):
            return False
    return hmac.compare_digest(sign(secret, body, ts), header or "")


class Channel:
    """알림 채널 공통 부모. send(subject, text, html) -> (ok, msg)"""
    kind = "base"

    def __init__(self, name: str | None = None, timeout: float = 10.0, min_severity=None, urlopen=None):
        self.name = name or self.kind
        self.timeout = float(timeout)
        self.min_sev = sev_value(min_severity, 1) if min_severity is not None else 1
        self.urlopen = urlopen or default_urlopen
        self.state = {"last_sent": None, "last_error": "", "sent_total": 0}

    # 하위 클래스가 비밀값 목록을 돌려준다 (오류 메시지에서 가리기 위해)
    def _secrets(self) -> list[str]:
        return []

    def _redact(self, s: str) -> str:
        s = str(s)
        for sec in self._secrets():
            if sec:
                s = s.replace(sec, "***")
                q = urllib.parse.quote(sec, safe="")
                if q != sec:
                    s = s.replace(q, "***")
        return s

    def wants(self, severity: int | None) -> bool:
        return severity is None or severity >= self.min_sev

    def _post_json(self, url: str, payload: dict, headers: dict | None = None,
                   body: bytes | None = None) -> tuple[bool, int, bytes, str]:
        """(ok, status, body, error). 예외를 던지지 않는다."""
        data = body if body is not None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        h = {"Content-Type": "application/json; charset=utf-8", "User-Agent": USER_AGENT}
        h.update(headers or {})
        req = urllib.request.Request(url, data=data, headers=h, method="POST")
        try:
            resp = self.urlopen(req, timeout=self.timeout)
            try:
                status = int(getattr(resp, "status", None) or resp.getcode())
                rb = resp.read(65536) or b""
            finally:
                try:
                    resp.close()
                except Exception:  # noqa: BLE001
                    pass
            if 200 <= status < 300:
                return True, status, rb, ""
            return False, status, rb, f"HTTP {status}"
        except urllib.error.HTTPError as e:
            if 300 <= e.code < 400:
                return False, e.code, b"", f"HTTP {e.code} 리다이렉트 거부"
            try:
                rb = e.read(4096) or b""
            except Exception:  # noqa: BLE001
                rb = b""
            return False, e.code, rb, f"HTTP {e.code}"
        except urllib.error.URLError as e:
            return False, 0, b"", self._redact(f"연결 실패: {e.reason}")
        except (socket.timeout, TimeoutError):
            return False, 0, b"", "시간 초과"
        except Exception as e:  # noqa: BLE001
            return False, 0, b"", self._redact(f"{type(e).__name__}: {e}")

    def _done(self, ok: bool, err: str = "") -> tuple[bool, str]:
        err = self._redact(err)[:300]
        if ok:
            self.state.update(last_sent=time.time(), last_error="", sent_total=self.state["sent_total"] + 1)
            log.info("알림 발송(%s/%s) 성공", self.kind, self.name)
            return True, f"{self.name}: 발송 성공"
        self.state["last_error"] = err
        log.warning("알림 발송(%s/%s) 실패: %s", self.kind, self.name, err)
        return False, f"{self.name}: 발송 실패 - {err}"

    def send(self, subject: str, text: str, html: str = "", meta: dict | None = None) -> tuple[bool, str]:
        raise NotImplementedError

    def info(self) -> dict:
        return {"name": self.name, "type": self.kind, "min_severity": self.min_sev, **self.state}

    def __repr__(self):
        return f"<{type(self).__name__} {self.name}>"


def _require_https(url: str, allow_http: bool = False) -> str:
    u = urllib.parse.urlsplit(url or "")
    if u.scheme not in ("https", "http") or not u.hostname:
        raise ValueError("웹훅 URL 형식이 올바르지 않습니다")
    if u.scheme != "https" and not allow_http:
        raise ValueError("웹훅 URL 은 https 여야 합니다 (평문 http 는 allow_http: true 일 때만)")
    if u.username or u.password:
        raise ValueError("웹훅 URL 에 사용자 정보를 넣을 수 없습니다")
    return url


# ---------------------------------------------------------------- 텔레그램
class TelegramChannel(Channel):
    kind = "telegram"
    LIMIT = 4096
    _TOKEN_RE = re.compile(r"^\d{3,20}:[A-Za-z0-9_\-]{20,100}$")

    def __init__(self, token: str, chat_id, api_base: str = "https://api.telegram.org", **kw):
        super().__init__(**kw)
        if not token or not self._TOKEN_RE.match(token):
            raise ValueError("텔레그램 봇 토큰 형식이 올바르지 않습니다")
        if chat_id in (None, ""):
            raise ValueError("텔레그램 chat_id 가 없습니다")
        if not re.match(r"^(-?\d{1,20}|@[A-Za-z0-9_]{5,64})$", str(chat_id)):
            raise ValueError("텔레그램 chat_id 형식이 올바르지 않습니다")
        self._token, self.chat_id = token, str(chat_id)
        self.api_base = _require_https(api_base).rstrip("/")

    def _secrets(self):
        return [self._token]

    def send(self, subject, text, html="", meta=None):
        body = f"{subject}\n\n{text}" if subject else (text or "")
        url = f"{self.api_base}/bot{self._token}/sendMessage"
        parts = chunk_text(body, self.LIMIT)
        for i, part in enumerate(parts):
            # parse_mode 를 지정하지 않음 → 로그 속 HTML/Markdown 이 해석되지 않는다
            payload = {"chat_id": self.chat_id, "text": part, "disable_web_page_preview": True}
            ok, status, rb, err = self._post_json(url, payload)
            if ok:
                try:
                    j = json.loads(rb.decode("utf-8", errors="replace") or "{}")
                    if isinstance(j, dict) and j.get("ok") is False:
                        ok, err = False, f"API 오류: {str(j.get('description', ''))[:120]}"
                except ValueError:
                    pass
            if not ok:
                return self._done(False, f"{i + 1}/{len(parts)}번째 조각 - {err}")
        return self._done(True)


# ---------------------------------------------------------------- 슬랙
def slack_escape(s: str) -> str:
    """Slack mrkdwn 제어 문자 이스케이프 (&, <, >) → 링크/멘션(<!channel>, <@U..>) 주입 방지."""
    return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class SlackChannel(Channel):
    kind = "slack"
    LIMIT = 39000

    def __init__(self, webhook_url: str, **kw):
        super().__init__(**kw)
        self._url = _require_https(webhook_url)

    def _secrets(self):
        return [self._url, urllib.parse.urlsplit(self._url).path]

    def send(self, subject, text, html="", meta=None):
        body = slack_escape(text or "")
        if len(body) > self.LIMIT:
            body = body[:self.LIMIT] + "\n…(생략)"
        msg = f"*{slack_escape(subject)}*\n{body}" if subject else body
        ok, status, rb, err = self._post_json(self._url, {"text": msg})
        return self._done(ok, err)


# ---------------------------------------------------------------- 디스코드
class DiscordChannel(Channel):
    kind = "discord"
    LIMIT = 2000

    def __init__(self, webhook_url: str, **kw):
        super().__init__(**kw)
        self._url = _require_https(webhook_url)

    def _secrets(self):
        return [self._url, urllib.parse.urlsplit(self._url).path]

    def send(self, subject, text, html="", meta=None):
        body = f"{subject}\n\n{text}" if subject else (text or "")
        parts = chunk_text(body, self.LIMIT)
        for i, part in enumerate(parts):
            # allowed_mentions 비움 → 로그 속 @everyone/@here 가 알림을 울리지 않는다
            ok, status, rb, err = self._post_json(self._url, {"content": part, "allowed_mentions": {"parse": []}})
            if not ok:
                return self._done(False, f"{i + 1}/{len(parts)}번째 조각 - {err}")
            if len(parts) > 1:
                time.sleep(0.3)  # 레이트 리밋 완화
        return self._done(True)


# ---------------------------------------------------------------- 일반 웹훅
class WebhookChannel(Channel):
    """JSON POST {source, subject, text, severity, severity_name, ts, ...meta}.

    secret 이 있으면 X-SelS-Timestamp 와 X-SelS-Signature: sha256=HMAC(secret, "<ts>." + body) 를 붙인다.
    """
    kind = "webhook"

    def __init__(self, url: str, secret: str | None = None, allow_http: bool = False,
                 headers: dict | None = None, include_html: bool = False, **kw):
        super().__init__(**kw)
        self._url = _require_https(url, allow_http)
        self._secret = secret or ""
        self.include_html = include_html
        self.headers = {}
        for k, v in (headers or {}).items():
            if re.match(r"^[A-Za-z0-9\-]{1,64}$", str(k)) and "\n" not in str(v) and "\r" not in str(v):
                self.headers[str(k)] = str(v)

    def _secrets(self):
        return [self._secret, self._url] + [v for v in self.headers.values() if len(v) >= 8]

    def build(self, subject, text, html="", meta=None) -> tuple[bytes, dict]:
        meta = dict(meta or {})
        sev = meta.pop("severity", None)
        sev = (sev_value(sev, 0) or None) if sev is not None else severity_from_subject(subject)
        payload = {"source": "sels", "subject": subject, "text": text, "severity": sev,
                   "severity_name": SEV_KO.get(sev) if sev else None, "ts": int(time.time())}
        if self.include_html:
            payload["html"] = html
        for k, v in meta.items():
            payload.setdefault(str(k), v)
        body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        headers = dict(self.headers)
        if self._secret:
            ts = str(payload["ts"])
            headers["X-SelS-Timestamp"] = ts
            headers["X-SelS-Signature"] = sign(self._secret, body, ts)
        return body, headers

    def send(self, subject, text, html="", meta=None):
        body, headers = self.build(subject, text, html, meta)
        ok, status, rb, err = self._post_json(self._url, {}, headers, body=body)
        return self._done(ok, err)


# ---------------------------------------------------------------- 팩토리 / 팬아웃
def _secret(c: dict, key: str, env_default: str) -> str:
    env = c.get(f"{key}_env") or env_default
    return os.environ.get(str(env), "") or str(c.get(key) or "")


def build_channel(c: dict) -> Channel:
    t = str(c.get("type", "")).lower()
    common = {"name": c.get("name") or t, "timeout": float(c.get("timeout", 10)),
              "min_severity": c.get("min_severity")}
    if t == "telegram":
        return TelegramChannel(_secret(c, "token", "SELS_TELEGRAM_TOKEN"), c.get("chat_id"),
                               api_base=c.get("api_base", "https://api.telegram.org"), **common)
    if t == "slack":
        return SlackChannel(_secret(c, "webhook_url", "SELS_SLACK_WEBHOOK"), **common)
    if t == "discord":
        return DiscordChannel(_secret(c, "webhook_url", "SELS_DISCORD_WEBHOOK"), **common)
    if t == "webhook":
        return WebhookChannel(_secret(c, "url", "SELS_WEBHOOK_URL"), _secret(c, "secret", "SELS_WEBHOOK_SECRET"),
                              allow_http=bool(c.get("allow_http", False)), headers=c.get("headers"),
                              include_html=bool(c.get("include_html", False)), **common)
    raise ValueError(f"알 수 없는 알림 채널 type: {t}")


def build_channels(cfg: dict) -> list[Channel]:
    """config 의 notify.channels 목록으로 채널을 만든다. 잘못된 항목은 건너뛰고 경고만 남긴다 (비밀값은 기록하지 않음)."""
    out = []
    for i, c in enumerate(((cfg.get("notify") or {}).get("channels")) or []):
        if not isinstance(c, dict) or not c.get("enabled", True):
            continue
        try:
            ch = build_channel(c)
            out.append(ch)
            log.info("알림 채널 켜짐: %s (%s)", ch.name, ch.kind)
        except ValueError as e:
            log.error("알림 채널 #%d(%s) 설정 오류: %s (건너뜀)", i + 1, c.get("type"), e)
    return out


def send_all(channels, subject: str, text: str, html: str = "", severity: int | None = None,
             meta: dict | None = None) -> list[tuple[str, bool, str]]:
    """모든 채널로 보낸다. 한 채널의 실패가 다른 채널을 막지 않는다. [(이름, 성공, 메시지)]"""
    res = []
    m = dict(meta or {})
    if severity is not None:
        m.setdefault("severity", severity)
    for ch in channels or []:
        if not ch.wants(severity if severity is not None else severity_from_subject(subject)):
            continue
        try:
            ok, msg = ch.send(subject, text, html, m)
        except Exception as e:  # noqa: BLE001
            ok, msg = False, f"{ch.name}: 오류 {type(e).__name__}"
        res.append((ch.name, ok, msg))
    return res
