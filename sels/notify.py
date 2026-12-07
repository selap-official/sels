"""이메일 알림: 실시간 경보 메일 + 일일 관제 보고서 메일.

- 경보는 짧은 시간 단위로 묶어서 보낸다(메일 폭탄 방지). '심각'은 빠르게 보낸다.
- 시간당 발송 상한을 넘으면 버리지 않고 다음 메일에 합쳐 보낸다.
- 로그는 공격자가 조작한 문자열을 담고 있으므로 HTML 본문은 전부 escape 한다.
"""
from __future__ import annotations

import html
import json
import logging
import os
import smtplib
import ssl
import threading
import time
from collections import deque
from datetime import datetime
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from . import playbook
from . import playbooks
from .channels import build_channels, send_all
from .llm import call_report
from .models import SEV_KO, sev_value

log = logging.getLogger("sels.notify")
SEV_COLOR = {1: "#5aa3e8", 2: "#e5c453", 3: "#f2994a", 4: "#e5484d"}
LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")
NO_ROUTE = "보낼 알림 경로가 없습니다 (메일/채널 설정 확인)"
RETRY_MAX_AGE = 24 * 3600  # 이만큼 지나도 못 보낸 경보는 알림을 포기한다 (경보 자체는 대시보드에 남는다)


def _sample_text(x, n: int = 500) -> str:
    """원본 로그 표본을 글자로. 파일 감시·설정 점검 경보는 표본이 dict 이다."""
    if not isinstance(x, str):
        try:
            x = json.dumps(x, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            x = str(x)
    return x[:n]


def _one_line(s, n=200) -> str:
    """메일 헤더 주입 방지: 줄바꿈 제거."""
    return " ".join(str(s or "").split())[:n]


def _fmt(ts) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else "-"


class EmailNotifier:
    def __init__(self, cfg: dict, storage, analyzer=None, responder=None):
        c = ((cfg.get("notify") or {}).get("email")) or {}
        srv = cfg.get("server") or {}
        self.dashboard_url = srv.get("public_url") or             f"{srv.get('scheme', 'http')}://{srv.get('host', '127.0.0.1')}:{srv.get('port', 8787)}"
        self.storage, self.analyzer, self.responder = storage, analyzer, responder
        self.pending: list[tuple[int, int, float]] = []  # (alert_id, severity, 수신시각)
        self.dropped = 0
        self.sent: deque = deque()
        self.lock = threading.Lock()
        self.state = {"last_sent": None, "last_error": "", "sent_total": 0}
        self._started = False
        self.daily_extras: list = []  # 일일 보고서 끝에 붙일 글을 돌려주는 함수들
        # fn(hours) -> [문장]. 관제 화면이 규칙으로 판정한 요약 (SocConsole.report_facts). 관제 화면이 있으면
        # 그쪽에서 채운다. 없으면 None 이고, 일일 보고의 AI 의견은 예전처럼 집계만으로 만든다.
        self.report_facts = None
        self.extra_channels = build_channels(cfg)
        self._load_email(c)

    def _load_email(self, c: dict):
        self.enabled = bool(c.get("enabled", False))
        self.host = c.get("smtp_host", "")
        self.port = int(c.get("smtp_port", 587))
        self.security = str(c.get("security", "starttls")).lower()  # starttls | ssl | none
        self.username = c.get("username", "")
        self.password = os.environ.get(c.get("password_env", "SELS_SMTP_PASSWORD"), "") or c.get("password", "")
        self.sender = c.get("from") or self.username
        to = c.get("to") or []
        self.to = [to] if isinstance(to, str) else list(to)
        self.min_sev = sev_value(c.get("min_severity", "high"), 3)
        self.batch_seconds = float(c.get("batch_seconds", 60))
        self.critical_seconds = float(c.get("critical_batch_seconds", 10))
        self.max_per_hour = int(c.get("max_per_hour", 20))
        self.include_samples = bool(c.get("include_samples", True))
        self.daily_time = c.get("daily_report_time", "09:00") or ""
        self.daily_ai = bool(c.get("daily_ai_report", False))
        self.config_error = self._validate() if self.enabled else ""
        if self.config_error:
            log.error("이메일 알림 설정 오류: %s (메일 알림을 끕니다)", self.config_error)
            self.enabled = False
        self.active = self.enabled or bool(self.extra_channels)  # 메일 또는 채널 중 하나라도 있으면 동작
        self._fail = 0          # 연속 발송 실패 횟수 (재시도 간격을 늘리는 데 사용)
        self._retry_at = 0.0    # 이 시각 전에는 다시 보내지 않는다
        self._inflight = 0      # 보내는 중인 승인 요청 메일 수 (시간당 상한 계산에 포함)

    def apply_email(self, c: dict):
        """설치 마법사에서 메일 설정을 바꾸면 재시작 없이 바로 적용."""
        with self.lock:
            self._load_email(c)
            self._fail, self._retry_at = 0, 0.0   # 설정을 고쳤으니 밀린 알림을 바로 다시 보낸다
        if self.active and not self._started:
            self.start()

    def _wanted(self, severity: int) -> bool:
        """이 등급을 받을 경로가 하나라도 있는가."""
        if severity < self.min_sev:
            return False
        return self.enabled or any(ch.wants(severity) for ch in self.extra_channels)

    def _validate(self) -> str:
        if not self.host:
            return "smtp_host 가 비어 있습니다"
        if not self.to:
            return "받는 사람(to)이 없습니다"
        if not self.sender:
            return "보내는 사람(from)이 없습니다"
        if self.security not in ("starttls", "ssl", "none"):
            return "security 는 starttls / ssl / none 중 하나"
        if self.security == "none" and self.username and self.host not in LOCAL_HOSTS:
            return "암호화 없는(security: none) 연결로 비밀번호를 보낼 수 없습니다. starttls 또는 ssl 을 쓰세요"
        if self.username and not self.password:
            return "SMTP 비밀번호가 없습니다 (환경변수 SELS_SMTP_PASSWORD 또는 password)"
        return ""

    def info(self) -> dict:
        return {"enabled": self.active, "email_enabled": self.enabled,
                "channels": [c.info() for c in self.extra_channels], "to": self.to if self.enabled else [], "min_severity": self.min_sev,
                "daily_report_time": self.daily_time, "pending": len(self.pending),
                "config_error": self.config_error, **self.state}

    def start(self):
        if self.active and not self._started:
            self._started = True
            threading.Thread(target=self._loop, name="email-notify", daemon=True).start()
            log.info("이메일 알림 켜짐 -> %s (등급 %s 이상)", ", ".join(self.to), SEV_KO[self.min_sev])

    # ---------------------------------------------------------------- 엔진에서 호출
    gate = None  # fn(severity) -> False 면 이 경보는 알리지 않는다 (익히는 기간에는 '심각'만)

    def on_alert(self, alert_id: int, severity: int):
        if self.gate is not None:
            try:
                if not self.gate(severity):
                    return
            except Exception as e:  # noqa: BLE001  판단이 실패하면 알린다
                log.warning("알림 조건 확인 오류: %s", e)
        if not self.active or not self._wanted(severity):
            return
        with self.lock:
            if len(self.pending) >= 500:
                self.dropped += 1
                return
            self.pending.append((alert_id, severity, time.time()))

    # ---------------------------------------------------------------- 발송
    def _smtp_send(self, subject: str, text: str, html_body: str):
        msg = EmailMessage()
        msg["Subject"] = _one_line(subject, 180)
        msg["From"] = self.sender
        msg["To"] = ", ".join(self.to)
        msg["Date"] = formatdate(localtime=True)
        msg["Message-ID"] = make_msgid(domain="sels")
        msg.set_content(text)
        msg.add_alternative(html_body, subtype="html")
        ctx = ssl.create_default_context()
        if self.security == "ssl":
            smtp = smtplib.SMTP_SSL(self.host, self.port, context=ctx, timeout=30)
        else:
            smtp = smtplib.SMTP(self.host, self.port, timeout=30)
        with smtp as s:
            s.ehlo()
            if self.security == "starttls":
                s.starttls(context=ctx)
                s.ehlo()
            if self.username:
                s.login(self.username, self.password)
            s.send_message(msg)

    def send(self, subject: str, text: str, html_body: str, severity: int | None = None) -> tuple[bool, str]:
        """메일 + 추가 채널(텔레그램/슬랙/웹훅/디스코드)로 보낸다. 하나라도 성공하면 전달된 것으로 본다."""
        results = []
        if self.enabled:
            results.append(("메일",) + self._send_email(subject, text, html_body))
        if self.extra_channels:
            for name, ok, msg in send_all(self.extra_channels, subject, text, html_body, severity=severity):
                results.append((name, ok, msg))
                if not ok:
                    self.state["last_error"] = f"{name}: {msg}"[:300]
        if not results:
            return False, NO_ROUTE
        ok_any = any(ok for _, ok, _ in results)
        if ok_any and self.enabled is False:
            self.state.update(last_sent=time.time(), sent_total=self.state["sent_total"] + 1)
            self.sent.append(time.time())
        return ok_any, " / ".join(f"{n}: {'성공' if ok else '실패'}" + ("" if ok else f" ({m})")
                                  for n, ok, m in results)

    def _send_email(self, subject: str, text: str, html_body: str) -> tuple[bool, str]:
        try:
            self._smtp_send(subject, text, html_body)
            self.state.update(last_sent=time.time(), last_error="", sent_total=self.state["sent_total"] + 1)
            self.sent.append(time.time())
            log.info("메일 발송: %s", _one_line(subject, 100))
            return True, "발송 성공: " + ", ".join(self.to)
        except Exception as e:  # noqa: BLE001
            err = f"{type(e).__name__}: {e}"[:300]
            self.state["last_error"] = err
            log.warning("메일 발송 실패: %s", err)
            return False, "발송 실패: " + err

    def send_test(self) -> tuple[bool, str]:
        if not self.active:
            return False, self.config_error or "이메일 알림이 꺼져 있습니다 (config.yaml 의 notify.email.enabled)"
        body = "SelS 테스트 메일입니다. 이 메일이 보이면 경보 메일을 받을 수 있습니다."
        return self.send("[SelS] 테스트 메일", body + f"\n\n대시보드: {self.dashboard_url}",
                         self._wrap("테스트 메일", f"<p>{html.escape(body)}</p>"))

    def on_pending(self, pid: int, ip: str, reason: str, severity: int):
        """IPS 승인 모드: 차단 후보가 생기면 즉시 승인 요청 메일 (별도 스레드, 시간당 상한 적용)."""
        if not self.active:
            return
        now = time.time()
        # 자리를 먼저 잡고 보낸다. 보낸 뒤에만 세면 한꺼번에 몰린 요청이 모두 상한을 통과한다.
        with self.lock:
            while self.sent and self.sent[0] < now - 3600:
                self.sent.popleft()
            if len(self.sent) + self._inflight >= self.max_per_hour:
                log.warning("시간당 메일 상한으로 승인 요청 메일 생략 (요청 #%s)", pid)
                return
            self._inflight += 1
        e = html.escape
        subject = f"[SelS][승인 필요] {ip} 차단 요청 - {reason}"
        text = "\n".join([
            f"룰 엔진이 {ip} 차단을 요청했습니다.",
            f"사유: {reason} (등급 {SEV_KO.get(severity, severity)})",
            f"대시보드에서 승인 또는 거부하세요: {self.dashboard_url}",
            "승인하지 않으면 차단되지 않으며, 일정 시간이 지나면 요청이 만료됩니다."])
        body = self._wrap("차단 승인 요청", (
            f'<p style="font-size:15px"><b>{e(ip)}</b> 차단 요청</p>'
            f'<p>사유: {e(reason)} · 등급 {e(SEV_KO.get(severity, str(severity)))}</p>'
            f'<p>대시보드의 <b>차단 승인 대기</b> 목록에서 승인 또는 거부하세요. '
            f'승인하지 않으면 차단되지 않으며 일정 시간이 지나면 만료됩니다.</p>'))
        def _go():
            try:
                self.send(subject, text, body, max(severity, 3))
            finally:
                with self.lock:
                    self._inflight -= 1

        threading.Thread(target=_go, daemon=True).start()

    # ---------------------------------------------------------------- 주기 작업
    def _loop(self):
        while True:
            time.sleep(5)
            try:
                self._maybe_flush()
                self._maybe_daily()
            except Exception as e:  # noqa: BLE001
                log.exception("알림 처리 오류: %s", e)

    def _maybe_flush(self, force: bool = False):
        now = time.time()
        with self.lock:
            if not self.pending:
                return
            oldest = min(p[2] for p in self.pending)
            wait = self.critical_seconds if max(p[1] for p in self.pending) >= 4 else self.batch_seconds
            if not force and now - oldest < wait:
                return
            while self.sent and self.sent[0] < now - 3600:
                self.sent.popleft()
            if not force and len(self.sent) >= self.max_per_hour:
                return  # 상한 도달: 쌓아 두었다가 다음에 한 통으로
            if not force and now < self._retry_at:
                return  # 직전 발송이 실패했다: 간격을 두고 다시 (5초마다 SMTP 로그인을 반복하지 않는다)
            batch, self.pending = self.pending, []
            dropped, self.dropped = self.dropped, 0
        ok, msg = False, ""
        try:
            alerts = [a for a in (self.storage.get_alert(i) for i, _, _ in batch) if a]
            if not alerts:
                return
            subject, text, body = self.render_alerts(alerts, dropped)
            ok, msg = self.send(subject, text, body, max(a["severity"] for a in alerts))
        except Exception as e:  # noqa: BLE001  본문 생성 오류로 경보 묶음이 통째로 사라지면 안 된다
            log.exception("경보 알림 생성 오류: %s", e)
            msg = f"{type(e).__name__}: {e}"
            self.state["last_error"] = msg[:300]
        if ok or msg == NO_ROUTE:  # 받을 경로가 없는 것은 실패가 아니다 (다시 보내도 같다)
            self._fail, self._retry_at = 0, 0.0
            return
        # 실패: 되돌려 놓고 간격을 늘려 가며 재시도 (30초, 1분, 2분 … 최대 30분)
        self._fail += 1
        self._retry_at = time.time() + min(1800, 30 * 2 ** min(self._fail - 1, 6))
        keep = [p for p in batch if now - p[2] < RETRY_MAX_AGE]
        if len(keep) < len(batch):
            log.error("알림을 %d시간 넘게 보내지 못해 경보 %d건의 알림을 포기합니다 (경보는 대시보드에 있습니다)",
                      RETRY_MAX_AGE // 3600, len(batch) - len(keep))
        with self.lock:
            self.pending = keep + self.pending
            self.dropped += dropped

    def _maybe_daily(self):
        if not self.daily_time:
            return
        try:
            hh, mm = (int(x) for x in self.daily_time.split(":"))
        except ValueError:
            return
        now = datetime.now()
        today = now.strftime("%Y-%m-%d")
        last = self.storage.get_kv("daily_report_sent")
        due = (now.hour, now.minute) >= (hh, mm)
        if last is None:  # 첫 실행: 오늘 시각이 이미 지났으면 내일부터
            self.storage.set_kv("daily_report_sent", today if due else "")
            return
        if due and last != today:
            self.storage.set_kv("daily_report_sent", today)
            self.send_daily()

    # ---------------------------------------------------------------- 본문 생성
    def _wrap(self, title: str, inner: str) -> str:
        url = html.escape(self.dashboard_url)
        return (f'<!DOCTYPE html><html><body style="font-family:Malgun Gothic,Apple SD Gothic Neo,sans-serif;'
                f'color:#222;max-width:760px">'
                f'<h2 style="margin:0 0 12px">SelS · {html.escape(title)}</h2>{inner}'
                f'<hr style="border:0;border-top:1px solid #ddd;margin:20px 0">'
                f'<p style="color:#888;font-size:12px">대시보드: <a href="{url}">{url}</a><br>'
                f'AI 분석은 로컬 LLM 의 참고 의견이며 최종 판단은 담당자가 합니다. '
                f'원본 로그에는 공격자가 넣은 문자열이 포함될 수 있으니 링크를 누르지 마세요.</p></body></html>')

    def render_alerts(self, alerts: list[dict], dropped: int = 0) -> tuple[str, str, str]:
        alerts.sort(key=lambda a: (-a["severity"], -a["last_ts"]))
        counts: dict = {}
        for a in alerts:
            counts[a["severity"]] = counts.get(a["severity"], 0) + 1
        top = alerts[0]
        tag = SEV_KO[top["severity"]]
        if len(alerts) == 1:
            subject = f"[SelS][{tag}] {top['title']} - {top.get('src_ip') or top.get('user') or ''} ({top['host']})"
        else:
            dist = ", ".join(f"{SEV_KO[s]} {n}" for s, n in sorted(counts.items(), reverse=True))
            subject = f"[SelS][{tag}] 보안 경보 {len(alerts)}건 ({dist}) - {top['title']} 외"
        texts, blocks = [], []
        for a in alerts[:20]:
            texts.append(self._alert_text(a))
            blocks.append(self._alert_html(a, detail=len(alerts) <= 5))
        more = len(alerts) - 20 + dropped
        if more > 0:
            texts.append(f"... 외 {more}건은 대시보드에서 확인하세요.")
            blocks.append(f"<p>... 외 {more}건은 대시보드에서 확인하세요.</p>")
        text = "\n\n".join(texts) + f"\n\n대시보드: {self.dashboard_url}"
        return subject, text, self._wrap(f"보안 경보 {len(alerts)}건", "".join(blocks))

    def _blocked(self, ip) -> bool:
        try:
            return bool(ip) and self.storage.is_blocked(ip)
        except Exception:  # noqa: BLE001
            return False

    def _alert_text(self, a: dict) -> str:
        lines = [f"[{SEV_KO[a['severity']]}] {a['title']}",
                 f"  시각: {_fmt(a['ts'])} ~ {_fmt(a['last_ts'])} / {a['count']}회",
                 f"  출발지: {a.get('src_ip') or '-'}{' (차단됨)' if self._blocked(a.get('src_ip')) else ''}"
                 f" / 계정: {a.get('user') or '-'} / 대상: {a['host']} ({a['source']})",
                 f"  근거: {a.get('description') or '-'}"]
        steps = playbooks.first_steps(a)
        if steps:
            lines.append("  지금 할 일:")
            lines += [f"   {i}. {x}" for i, x in enumerate(steps, 1)]
        r = a.get("llm_result") if a.get("llm_status") == "done" else None
        if r:
            lines.append(f"  AI 분석: {r.get('summary', '')}")
            for x in r.get("recommended_actions") or []:
                lines.append(f"   - {x}")
        else:  # AI 분석이 아직 없거나 꺼져 있으면 규칙 기반 안내를 넣는다
            g = self._guide(a)
            if g:
                lines.append(f"  기본 대응 안내(규칙 기반): {g['what']}")
                for x in g["actions"][:3]:
                    lines.append(f"   - {x}")
        return "\n".join(lines)

    @staticmethod
    def _guide(a: dict) -> dict | None:
        try:
            g = playbook.guide(a)
            return g if g and g.get("what") else None
        except Exception:  # noqa: BLE001  안내를 못 만들어도 알림은 나가야 한다
            return None

    def _alert_html(self, a: dict, detail: bool) -> str:
        e = html.escape
        sev = a["severity"]
        ip = a.get("src_ip")
        blocked = ' <b style="color:#3fb68b">[차단됨]</b>' if self._blocked(ip) else ""
        rows = [("시각", f"{_fmt(a['ts'])} ~ {_fmt(a['last_ts'])} ({a['count']}회)"),
                ("출발지 IP", ip or "-"), ("계정", a.get("user") or "-"),
                ("대상", f"{a['host']} · {a['source']}"), ("탐지 근거", a.get("description") or "-"),
                ("MITRE", a.get("mitre") or "-")]
        tbl = "".join(f'<tr><td style="color:#888;padding:2px 10px 2px 0;white-space:nowrap">{e(k)}</td>'
                      f'<td style="padding:2px 0">{e(str(v))}{blocked if k == "출발지 IP" else ""}</td></tr>'
                      for k, v in rows)
        out = (f'<div style="border:1px solid #ddd;border-left:5px solid {SEV_COLOR[sev]};padding:10px 14px;'
               f'margin:0 0 12px;border-radius:4px">'
               f'<div style="font-size:15px;font-weight:bold"><span style="background:{SEV_COLOR[sev]};color:#fff;'
               f'padding:1px 7px;border-radius:3px;font-size:12px">{e(SEV_KO[sev])}</span> {e(a["title"])}</div>'
               f'<table style="font-size:13px;margin-top:6px;border-collapse:collapse">{tbl}</table>')
        steps = playbooks.first_steps(a)
        if steps and detail:
            out += ('<div style="margin-top:8px;font-size:13px"><b>지금 할 일</b><ol style="margin:4px 0 0;padding-left:20px">'
                    + "".join(f"<li>{e(x)}</li>" for x in steps) + "</ol></div>")
        r = a.get("llm_result") if a.get("llm_status") == "done" else None
        if r:
            acts = "".join(f"<li>{e(x)}</li>" for x in r.get("recommended_actions") or [])
            fp = " · <b>오탐 가능성 있음</b>" if r.get("likely_false_positive") else ""
            out += (f'<div style="background:#f3f7fd;border:1px solid #d6e4f7;border-radius:4px;padding:8px 10px;'
                    f'margin-top:8px;font-size:13px"><b>AI 분석</b> ({e(r.get("attack_type") or "")}{fp})'
                    f'<p style="margin:4px 0">{e(r.get("summary") or "")}</p>'
                    + (f'<b>권장 조치</b><ul style="margin:2px 0">{acts}</ul>' if acts else "") + "</div>")
        else:
            g = self._guide(a)
            if g:
                acts = "".join(f"<li>{e(str(x))}</li>" for x in g["actions"][:3])
                chk = "".join(f"<li>{e(str(x))}</li>" for x in (g.get("check") or [])[:3])
                out += (f'<div style="background:#f7f7f7;border:1px solid #e2e2e2;border-radius:4px;padding:8px 10px;'
                        f'margin-top:8px;font-size:13px"><b>기본 대응 안내</b> (규칙 기반)'
                        f'<p style="margin:4px 0">{e(str(g["what"]))}</p>'
                        + (f'<b>먼저 확인할 것</b><ul style="margin:2px 0">{chk}</ul>' if chk else "")
                        + (f'<b>권장 조치</b><ul style="margin:2px 0">{acts}</ul>' if acts else "") + "</div>")
            if a.get("llm_status") in ("queued", "running"):
                out += '<p style="color:#888;font-size:12px">AI 분석 진행 중 - 결과는 대시보드에서 확인</p>'
        if detail and self.include_samples and a.get("samples"):
            s = "\n".join(_sample_text(x) for x in a["samples"][-3:])
            out += (f'<div style="font-size:12px;color:#888;margin-top:6px">원본 로그 (일부)</div>'
                    f'<pre style="background:#f6f6f6;padding:6px;font-size:11px;white-space:pre-wrap;'
                    f'word-break:break-all;margin:2px 0">{e(s)}</pre>')
        return out + "</div>"

    def send_daily(self, hours: int = 24) -> tuple[bool, str]:
        since = time.time() - hours * 3600
        digest = self.storage.alert_digest(since)
        ips = self.storage.top_ips(since, 10)
        blocks = self.storage.active_blocks()
        e = html.escape
        # 숫자는 관제 브리핑과 같은 기준으로 센다: 전체(그 기간에 난 것 전부) / 미처리(아무도 안 본 것) /
        # 확인 중 / 종결(종결+오탐 처리). '미처리'에 확인한 것과 오탐 처리한 것을 섞지 않는다.
        # 위험 수준은 아직 끝나지 않은 것(미처리+확인 중)의 등급으로 정한다.
        try:
            from .soc import alert_counts
            cnt = alert_counts(self.storage, since)
            sev, total, n_open, n_ack, n_closed = cnt["by_sev_active"], cnt["total"], cnt["open"], cnt["ack"], cnt["closed"]
        except Exception as ex:  # noqa: BLE001  세는 방법을 못 쓰는 저장소면 유형별 집계로 센다
            log.debug("경보 수 집계를 유형별 집계로 대신함: %s", ex)
            sev = {}
            for d in digest:
                if d.get("open_alerts"):
                    k = str(d.get("severity"))
                    sev[k] = sev.get(k, 0) + int(d.get("open_alerts") or 0)
            total = sum(int(d.get("alerts") or 0) for d in digest)
            n_open, n_ack, n_closed = sum(sev.values()), 0, 0
        active = n_open + n_ack
        dist = " / ".join(f"{SEV_KO[s]} {sev.get(str(s), 0)}" for s in (4, 3, 2, 1))
        counts = f"전체 경보 {total}건 · 미처리 {n_open}건 · 확인 중 {n_ack}건 · 종결 {n_closed}건"
        if sev.get("4"):
            level = "위험"
        elif sev.get("3"):
            level = "경고"
        elif active:
            level = "주의"
        else:
            level = "양호"
        subject = f"[SelS] 일일 보안 관제 보고서 {datetime.now():%Y-%m-%d} - {level} (미처리 경보 {n_open}건)"
        ai_text, ai_title = "", "AI 종합 의견"
        if self.daily_ai and self.analyzer is not None and digest:
            try:
                # 관제 화면의 노출 판정을 함께 넘긴다 (브리핑과 같은 내용). AI 의견이 판정과 어긋나지 않게 하기 위해서다.
                facts = None
                if callable(self.report_facts):
                    try:
                        facts = self.report_facts(hours) or None
                    except Exception as ex:  # noqa: BLE001  판정 요약이 없어도 보고서는 나가야 한다
                        log.info("일일 보고의 판정 요약 생략: %s", ex)
                rep = call_report(self.analyzer, hours, facts)
                ai_text = rep.get("text", "")
                if rep.get("engine") == "rule":  # LLM 이 꺼져 있거나 응답이 없어 규칙으로 만든 요약
                    ai_title = "종합 요약 (규칙 기반)"
            except Exception as ex:  # noqa: BLE001
                ai_text = f"(AI 보고서 생성 실패: {ex})"
        t = [f"최근 {hours}시간 보안 관제 요약 - 위험 수준: {level}", counts,
             f"처리 중(미처리+확인 중) 경보의 등급: {dist}", ""]
        rows = ""
        for d in digest[:25]:
            t.append(f"- [{SEV_KO.get(d['severity'], d['severity'])}] {d['title']}: 경보 {d['alerts']}건 / "
                     f"이벤트 {d['events']}회 / IP {d['ips'] or '-'}")
            rows += (f'<tr><td><span style="color:{SEV_COLOR.get(d["severity"], "#888")}">'
                     f'{e(SEV_KO.get(d["severity"], str(d["severity"])))}</span></td><td>{e(d["title"])}</td>'
                     f'<td>{d["alerts"]}</td><td>{d["events"]}</td><td>{e((d["ips"] or "-")[:120])}</td></tr>')
        ip_rows = "".join(f'<tr><td>{e(r["ip"])}</td><td>{e(SEV_KO.get(r["max_sev"], ""))}</td>'
                          f'<td>{r["alerts"]}</td><td>{r["events"]}</td>'
                          f'<td>{"차단 중" if self._blocked(r["ip"]) else ""}</td></tr>' for r in ips)
        th = 'style="text-align:left;color:#888;font-weight:normal;border-bottom:1px solid #ddd;padding:4px"'
        tbl = 'style="border-collapse:collapse;font-size:13px;width:100%"'
        inner = (f'<p style="font-size:15px">위험 수준: <b>{e(level)}</b> · {e(counts)} · '
                 f'차단 중 IP {len(blocks)}개</p>'
                 f'<p style="font-size:13px;color:#555">처리 중(미처리+확인 중) 경보의 등급: {e(dist)}</p>')
        if ai_text:
            inner += (f'<h3>{e(ai_title)}</h3><div style="background:#f3f7fd;border:1px solid #d6e4f7;padding:10px;'
                      f'white-space:pre-wrap;font-size:13px">{e(ai_text)}</div>')
            t += ["", f"[{ai_title}]", ai_text]
        if digest:
            inner += (f'<h3>경보 유형별</h3><table {tbl}><tr><th {th}>등급</th><th {th}>경보</th><th {th}>건수</th>'
                      f'<th {th}>이벤트</th><th {th}>출발지 IP</th></tr>{rows}</table>')
        else:
            inner += "<p>최근 탐지된 보안 경보가 없습니다.</p>"
        if ips:
            inner += (f'<h3>주요 공격 출발지</h3><table {tbl}><tr><th {th}>IP</th><th {th}>최고 등급</th>'
                      f'<th {th}>경보</th><th {th}>이벤트</th><th {th}>상태</th></tr>{ip_rows}</table>')
        for fn in self.daily_extras:  # 관제 기록 확인값(위변조 방지) 등
            try:
                extra = fn()
            except Exception as ex:  # noqa: BLE001
                extra = f"(추가 정보 생성 실패: {ex})"
            if extra:
                t += ["", extra]
                inner += f'<pre style="font-size:12px;background:#f6f6f6;padding:8px;white-space:pre-wrap">{e(extra)}</pre>'
        text = "\n".join(t) + f"\n\n대시보드: {self.dashboard_url}"
        return self.send(subject, text, self._wrap("일일 보안 관제 보고서", inner))
