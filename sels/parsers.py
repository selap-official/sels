"""로그 파서: 원본 한 줄을 Event 로 정규화한다."""
from __future__ import annotations

import calendar
import ipaddress
import json
import re
import socket
import time
from collections import OrderedDict, deque
from urllib.parse import unquote_plus

from .models import Event

HOSTNAME = socket.gethostname()
MAX_RAW = 4000

# ---------------------------------------------------------------- 로그에 적힌 시각
# 이벤트 시각(ev.ts)은 로그 줄에 적힌 시각을 쓴다. 밀린 로그를 한꺼번에 읽어도(재시작, 처음부터 읽기)
# 며칠 치가 몇 초로 뭉쳐 임계치 룰이 잘못 걸리지 않고, 저장되는 시각도 실제 발생 시각이 된다.
# 믿기 어려운 값(시계가 틀린 장비, 시간대가 다른 서버의 미래 시각, 1970년 같은 초기값)은 버리고
# 받은 시각(time.time)을 그대로 둔다.
MAX_FUTURE_SKEW = 300.0                 # 이보다 더 미래면 버린다 (초)
MAX_EVENT_AGE = 10 * 365 * 86400.0      # 이보다 오래됐으면 버린다 (초)
_MONTHS = {m: i + 1 for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun",
                                           "jul", "aug", "sep", "oct", "nov", "dec"))}
_ISO_TS = re.compile(r"^\s*(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:[.,](\d{1,9}))?\s*(Z|z|[+-]\d\d(?::?\d\d)?)?")
_BSD_TS = re.compile(r"^\s*([A-Za-z]{3})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)")
_CLF_TS = re.compile(r"^\s*(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d\d):(\d\d):(\d\d)(?:\s*([+-]\d{4}))?")


def _epoch(y, mo, d, h, mi, s, frac: float = 0.0, off: float | None = None) -> float | None:
    """달력 값 -> epoch 초. off(UTC 와의 차이, 초)가 None 이면 이 서버의 현지 시각으로 본다."""
    try:
        if not (1 <= mo <= 12 and 1 <= d <= 31 and h <= 23 and mi <= 59 and s <= 60):
            return None
        if off is None:
            return time.mktime((y, mo, d, h, mi, s, 0, 0, -1)) + frac
        return calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0)) - off + frac
    except (ValueError, OverflowError, OSError):
        return None


def _tz_offset(tz: str | None) -> float | None:
    if not tz:
        return None
    if tz in ("Z", "z"):
        return 0.0
    digits = tz[1:].replace(":", "")
    sec = int(digits[:2]) * 3600 + (int(digits[2:4]) * 60 if len(digits) >= 4 else 0)
    return float(-sec if tz[0] == "-" else sec)


def parse_iso_ts(s) -> float | None:
    """ISO 8601 / RFC 3339 시각 (2026-12-02T10:00:00.123+09:00, …Z, …+0900, 시간대 없으면 현지 시각)."""
    if not isinstance(s, str):
        return None
    m = _ISO_TS.match(s)
    if not m:
        return None
    frac = float("0." + m[7]) if m[7] else 0.0
    return _epoch(int(m[1]), int(m[2]), int(m[3]), int(m[4]), int(m[5]), int(m[6]), frac, _tz_offset(m[8]))


def parse_bsd_ts(s: str, now: float | None = None) -> float | None:
    """옛 syslog 시각 'Dec  2 10:00:00' (연도·시간대 없음 → 현지 시각, 연도는 '미래가 아닌 가장 가까운 해').

    해가 바뀌는 순간: 시계가 조금 빠른 장비가 12월 31일 23:59:55 에 'Jan  1 00:00:10' 을 보내면, 올해 1월로
    읽어 거의 1년 전 일이 된다. 올해로 읽은 값이 한참 과거(30일 넘게)이고 내년으로 읽은 값이 허용하는
    미래 범위(MAX_FUTURE_SKEW) 안이면 내년으로 본다.
    """
    m = _BSD_TS.match(s or "")
    mo = _MONTHS.get(m[1].lower()) if m else None
    if not mo:
        return None
    now = time.time() if now is None else now
    year = time.localtime(now).tm_year
    ts = _epoch(year, mo, int(m[2]), int(m[3]), int(m[4]), int(m[5]))
    if ts is not None and ts > now + 86400:   # 12월 로그를 1월에 읽는 경우
        ts = _epoch(year - 1, mo, int(m[2]), int(m[3]), int(m[4]), int(m[5]))
    elif ts is not None and ts < now - 30 * 86400:
        nxt = _epoch(year + 1, mo, int(m[2]), int(m[3]), int(m[4]), int(m[5]))
        if nxt is not None and nxt <= now + MAX_FUTURE_SKEW:
            ts = nxt
    return ts


def parse_clf_ts(s: str) -> float | None:
    """웹 로그 시각 '02/Dec/2026:10:00:00 +0900' (nginx 의 $time_iso8601 도 받는다)."""
    m = _CLF_TS.match(s or "")
    if not m:
        return parse_iso_ts(s)
    mo = _MONTHS.get(m[2].lower())
    if not mo:
        return None
    return _epoch(int(m[3]), mo, int(m[1]), int(m[4]), int(m[5]), int(m[6]), 0.0, _tz_offset(m[7]))


def sane_ts(ts, now: float | None = None) -> float | None:
    """믿을 수 있는 시각이면 그대로, 아니면 None (너무 미래이거나 터무니없이 오래된 값)."""
    if not isinstance(ts, (int, float)) or ts != ts:
        return None
    now = time.time() if now is None else now
    if ts > now + MAX_FUTURE_SKEW or ts < now - MAX_EVENT_AGE:
        return None
    return float(ts)


def _stamp(ev: Event, ts) -> Event:
    """로그에서 읽은 시각이 믿을 만하면 이벤트 시각으로 쓴다. 아니면 받은 시각 그대로."""
    ts = sane_ts(ts, ev.ts)
    if ts is not None:
        ev.ts = ts
    return ev


def clean_ip(v) -> str | None:
    if not v or not isinstance(v, str):
        return None
    v = v.strip().strip("[]")
    try:
        a = ipaddress.ip_address(v)
    except ValueError:
        return None
    # IPv4 매핑 IPv6(::ffff:1.2.3.4, 0:0:0:0:0:ffff:102:304 등 어떤 표기든)는 IPv4 로 통일한다
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return str(a)


# ---------------------------------------------------------------- 웹 (Apache/Nginx/IIS)
_Q = r'"((?:[^"\\]|\\.)*)"'
WEB_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] ' + _Q.replace("(", "(?P<req>", 1)
    + r' (?P<status>\d{3}) (?P<size>\S+)(?: ' + _Q.replace("(", "(?P<ref>", 1)
    + r' ' + _Q.replace("(", "(?P<ua>", 1) + r')?'
)
IIS_DEFAULT = ["date", "time", "s-ip", "cs-method", "cs-uri-stem", "cs-uri-query", "s-port",
               "cs-username", "c-ip", "cs(User-Agent)", "cs(Referer)", "sc-status",
               "sc-substatus", "sc-win32-status", "time-taken"]


MAX_DECODE_ROUNDS = 8   # URL 디코딩을 되풀이하는 최대 횟수 (%25252e… 처럼 여러 겹으로 감싼 것)
MAX_HEADER = 2000       # 헤더 값(Referer, User-Agent)을 필드에 담는 최대 길이


def _decode(s: str) -> str:
    """URL 디코딩을 더 바뀌지 않을 때까지 되풀이한다 (두 겹·세 겹 인코딩으로 룰을 피하지 못하게)."""
    for _ in range(MAX_DECODE_ROUNDS):
        if "%" not in s and "+" not in s:
            break
        t = unquote_plus(s)
        if t == s:
            break
        s = t
    return s


_LOG_ESC = re.compile(r'(?:\\x[0-9A-Fa-f]{2})+|\\["\\]')


def _log_unescape(s: str) -> str:
    """웹 서버가 로그에 쓸 때 바꿔 적은 글자를 되돌린다.

    nginx 는 따옴표·역슬래시·제어문자·비ASCII 바이트를 \\xNN 으로, Apache 는 \\" \\\\ \\xNN 으로 적는다.
    되돌리지 않으면 '\\x22><script>' 나 '\\x24{jndi:' 처럼 적힌 공격 문자열이 룰에 걸리지 않는다.
    """
    if "\\" not in s:
        return s

    def rep(m):
        g = m.group(0)
        if g[1] == "x":
            return bytes.fromhex(g.replace("\\x", "")).decode("utf-8", errors="replace")
        return g[1]
    return _LOG_ESC.sub(rep, s)


_HTTP_PROTO = re.compile(r"^HTTP/\d(?:\.\d)?$", re.I)


def split_request(req: str) -> tuple[str, str, str]:
    """요청 줄 'METHOD 경로 HTTP/x' -> (method, path, protocol). 경로 안의 공백도 경로로 본다."""
    parts = req.split(" ")
    if len(parts) < 2:
        return "", req, ""
    if len(parts) >= 3 and _HTTP_PROTO.match(parts[-1]):
        return parts[0], " ".join(parts[1:-1]), parts[-1]
    return parts[0], " ".join(parts[1:]), ""


class WebParser:
    """Apache/Nginx combined 형식과 IIS W3C 형식을 모두 처리한다."""

    def __init__(self):
        self.iis_fields = list(IIS_DEFAULT)

    def __call__(self, line: str, host: str | None = None) -> Event | None:
        if line.startswith("#Fields:"):
            self.iis_fields = line[8:].split()
            return None
        if line.startswith("#"):
            return None
        m = WEB_RE.match(line)
        if m:
            method, path, proto = split_request(_log_unescape(m["req"]))
            ev = self._event(line, host, m["ip"], m["user"], method, path, int(m["status"]),
                             _log_unescape(m["ua"] or ""), _log_unescape(m["ref"] or ""), proto)
            return _stamp(ev, parse_clf_ts(m["time"]))
        parts = line.split(" ")
        if len(parts) >= len(self.iis_fields) - 2 and re.match(r"\d{4}-\d{2}-\d{2}$", parts[0]):
            d = dict(zip(self.iis_fields, parts))
            path = d.get("cs-uri-stem", "")
            q = d.get("cs-uri-query", "-")
            if q and q != "-":
                path += "?" + q
            try:
                status = int(d.get("sc-status", "0"))
            except ValueError:
                status = 0
            ua = d.get("cs(User-Agent)", "").replace("+", " ")
            ev = self._event(line, host, d.get("c-ip"), d.get("cs-username", "-"),
                             d.get("cs-method", ""), path, status, ua, d.get("cs(Referer)", ""),
                             d.get("cs-version", ""))
            if d.get("date") and d.get("time"):   # IIS W3C 로그의 시각은 UTC
                _stamp(ev, parse_iso_ts(f"{d['date']}T{d['time']}Z"))
            return ev
        return None

    @staticmethod
    def _event(line, host, ip, user, method, path, status, ua, referer="", proto=""):
        referer = "" if referer in (None, "-") else referer[:MAX_HEADER]
        f = {"method": method, "path": path, "decoded": _decode(path), "status": status, "ua": ua}
        if proto:
            f["proto"] = proto
        if referer:
            # 헤더에 실린 공격 문자열(Referer 에 넣은 JNDI 등)도 룰이 볼 수 있게 넘긴다
            f["referer"] = referer
            f["referer_decoded"] = _decode(referer)
        return Event(
            source="web", host=host or HOSTNAME, raw=line[:MAX_RAW],
            message=f"{method} {path[:300]} -> {status}",
            src_ip=clean_ip(ip), user=None if user in (None, "-") else user,
            fields=f,
        )


# ---------------------------------------------------------------- syslog / auth.log
SYSLOG_RE = re.compile(
    r"^(?:<\d+>)?(?:(?P<bsd>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})|(?P<iso>\d{4}-\d{2}-\d{2}T\S+))"
    r"\s+(?P<host>\S+)\s+(?P<prog>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)
_IP = r"(?P<ip>[0-9a-fA-F.:]+)"
# OpenSSH 9.8 부터 접속마다 뜨는 프로세스가 sshd-session(9.9 부터 인증 단계는 sshd-auth)으로 나뉘어,
# 로그인 성공·실패 줄이 'sshd' 가 아닌 이 이름으로 기록된다. 셋 모두 sshd 로 다룬다.
SSHD_PROGS = frozenset({"sshd", "sshd-session", "sshd-auth"})
# sshd 줄은 반드시 '본문 맨 앞'에서부터 맞춘다. 로그인 이름은 공격자가 마음대로 넣을 수 있어서
# (예: 이름을 "Accepted password for root from 8.8.4.4 port 22 ssh2" 로 접속 시도)
# 본문 중간에서 찾으면 "Invalid user Accepted password for root from 8.8.4.4 …" 줄이
# 'root 로그인 성공'으로 읽힌다. 이름 부분은 욕심 많게(.*) 잡아 IP 는 항상 줄의 마지막 'from IP' 를 쓴다.
_PORT = r"(?: port \d+)?"
SSH_FAIL = re.compile(r"^Failed (?P<method>[\w/-]+) for (?:invalid user )?(?P<user>.*) from " + _IP + _PORT
                      + r"(?: ssh\d?)?(?::.*)?\s*$")
SSH_OK = re.compile(r"^Accepted (?P<method>[\w/-]+) for (?P<user>[^\s]{1,64}) from " + _IP + r" port \d+(?: ssh\d?)?(?::.*)?\s*$")
SSH_INVALID = re.compile(r"^Invalid user (?P<user>.*) from " + _IP + _PORT + r"\s*$")
SSH_REPEAT = re.compile(r"^message repeated \d+ times: \[\s*(?P<msg>.*?)\s*\]\s*$")
SUDO_CMD = re.compile(r"^\s*(?P<user>\S+) : .*?COMMAND=(?P<cmd>.*)$")
SUDO_FAIL = re.compile(r"^\s*(?P<user>\S+) : (?:\d+ )?incorrect password attempts?")
# 실행되지 않은 sudo: 권한이 없거나 허용되지 않은 명령. 줄에 COMMAND= 가 있어도 실행된 것이 아니다.
# sudo 가 남기는 줄의 모양은 두 가지다:
#   실행됨:      "사용자 : TTY=… ; PWD=… ; USER=… ; COMMAND=…"
#   실행 안 됨:  "사용자 : <사유> ; TTY=… ; PWD=… ; USER=… ; COMMAND=…"
# 그래서 '사용자 :' 바로 뒤가 TTY= 같은 '이름=' 꼴이 아니면 사유가 있는 줄이고, 그 명령은 이 줄로 실행된 것이 아니다.
# 사유 문구는 sudo 판마다 조금씩 다르고 계속 늘어나므로 목록에 없는 사유도 '실행됨'으로 읽지 않는다.
# 아래 목록은 사유를 거부(sudo_denied)·비밀번호 실패(sudo_fail)·단순 오류 알림(sudo_error)으로 가르는 데 쓴다.
SUDO_HEAD = re.compile(r"^\s*(?P<user>\S+) : (?P<rest>.*)$", re.S)
SUDO_KEY = re.compile(r"[A-Z][A-Z_]*=")
_SUDO_DENIED_WORDS = (
    r"user NOT in sudoers|command not allowed|user NOT authorized on host|"
    r"user not allowed to [^;]*|"                       # change directory / set a command timeout / preserve the environment …
    r"a password is required|a terminal is required[^;]*|no tty(?: present[^;]*)?|"
    r"account validation failure[^;]*|sudoers specifies that root is not allowed to sudo|"
    r"root is not allowed[^;]*|command too long|"
    r"sorry, you (?:must have a tty|are not allowed)[^;]*")
SUDO_DENIED = re.compile(r"^\s*(?P<user>\S+) : (?P<why>" + _SUDO_DENIED_WORDS + r")", re.I)
_SUDO_DENIED_REASON = re.compile(r"(?:" + _SUDO_DENIED_WORDS + r")", re.I)
_SUDO_FAIL_REASON = re.compile(r"(?:\d+ incorrect password attempts?|incorrect password attempts?|authentication failure)", re.I)
# 거부가 아니라 sudo 자신의 문제를 알리는 줄 (설정 오류, 이름 풀이 실패 등). 실행도 거부도 아니다.
_SUDO_ERROR_REASON = re.compile(r"(?:unable to |problem with |parse error|error |ignoring |timestamp |"
                                r"unknown (?:user|group|uid|gid)|/\S+ is |\S+: )", re.I)


def _sudo_classify(msg: str):
    """sudo 줄 → (action, user, 사유, 줄에 적힌 명령). 해당 없으면 (None, None, None, None)."""
    m = SUDO_HEAD.match(msg)
    if not m:
        return None, None, None, None
    user, rest = m["user"], m["rest"]
    cm = re.search(r"COMMAND=(.*)$", rest, re.S)
    cmd = cm.group(1) if cm else None
    if SUDO_KEY.match(rest):
        # 사유 없이 바로 TTY= … : 실행된 명령
        return ("sudo" if cmd is not None else None), user, None, cmd
    reason = rest.split(" ; ", 1)[0].strip()
    if _SUDO_FAIL_REASON.match(reason):
        return "sudo_fail", user, reason, cmd
    if _SUDO_DENIED_REASON.match(reason):
        return "sudo_denied", user, reason, cmd
    if _SUDO_ERROR_REASON.match(reason):
        return "sudo_error", user, reason, cmd
    if cmd is not None:
        # 목록에 없는 사유: 무엇이든 '그대로 실행됨'은 아니다. 놓치는 것보다 거부로 알리는 편이 낫다.
        return "sudo_denied", user, reason, cmd
    return None, user, reason, None


GROUP_ADD = re.compile(r"add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'")
NEW_USER = re.compile(r"new user: name=(?P<user>[^,\s]+)")


RFC5424_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>1 (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) (?P<procid>\S+) (?P<msgid>\S+)(?: (?P<rest>.*))?$",
    re.S)
RFC5424_START = re.compile(r"^<\d{1,3}>1 ")
BOM = "﻿"


def _nil(v):
    return None if v in (None, "", "-") else v


def _split_sd(rest: str) -> tuple[str, str]:
    """RFC 5424 STRUCTURED-DATA 를 건너뛰고 (SD, MSG) 를 돌려준다. 따옴표 안의 ']' 와 백슬래시 이스케이프를 처리한다."""
    if rest.startswith("-"):
        return "", rest[2:] if rest[1:2] == " " else rest[1:]
    if not rest.startswith("["):
        return "", rest  # 형식 위반이지만 관대하게 본문으로 취급
    i, n = 0, len(rest)
    while i < n and rest[i] == "[":
        j, inq = i + 1, False
        while j < n:
            c = rest[j]
            if c == "\\":
                j += 2
                continue
            if c == '"':
                inq = not inq
            elif c == "]" and not inq:
                break
            j += 1
        if j >= n:
            return rest, ""  # 닫히지 않은 SD
        i = j + 1
    msg = rest[i:]
    return rest[:i], msg[1:] if msg.startswith(" ") else msg


def is_rfc5424(line: str) -> bool:
    return bool(RFC5424_START.match(line.lstrip(BOM)))


def parse_rfc5424(line: str, host: str | None = None, fallback_host: str | None = None) -> Event | None:
    """RFC 5424: <PRI>1 TIMESTAMP HOST APP-NAME PROCID MSGID [SD] MSG  ('-' 는 NILVALUE)."""
    line = line.lstrip(BOM)
    m = RFC5424_RE.match(line)
    if not m:
        return None
    _sd, msg = _split_sd(m["rest"] or "")
    msg = msg.lstrip(BOM).rstrip("\r\n")
    pri = int(m["pri"])
    prog = _nil(m["app"]) or "unknown"
    extra = {"pid": _nil(m["procid"]), "msgid": _nil(m["msgid"]), "facility": pri >> 3,
             "syslog_severity": pri & 7, "format": "rfc5424"}
    if _nil(m["ts"]):
        extra["log_time"] = m["ts"]
    ev = _auth_event(prog, msg, host or _nil(m["host"]) or fallback_host or HOSTNAME, line, extra)
    return _stamp(ev, parse_iso_ts(m["ts"]))


def parse_syslog(line: str, host: str | None = None, fallback_host: str | None = None) -> Event | None:
    """BSD(RFC 3164) 형식과 RFC 5424 형식을 모두 처리한다."""
    line = line.lstrip(BOM)
    if RFC5424_START.match(line):
        return parse_rfc5424(line, host, fallback_host)
    m = SYSLOG_RE.match(line)
    if not m:
        return None
    ev = _auth_event(m["prog"], m["msg"], host or m["host"], line)
    return _stamp(ev, _syslog_ts(m))


def _syslog_ts(m) -> float | None:
    """SYSLOG_RE 일치 결과에서 줄 머리의 시각을 읽는다."""
    return parse_iso_ts(m["iso"]) if m["iso"] else parse_bsd_ts(m["bsd"])


def _journal_str(v) -> str:
    """journald JSON 값: 문자열, 바이트 배열(int 리스트), 또는 같은 필드가 여러 번(리스트)."""
    if v is None:
        return ""
    if isinstance(v, str):
        return v
    if isinstance(v, list):
        if v and all(isinstance(x, int) for x in v):
            return bytes(x & 0xFF for x in v).decode("utf-8", errors="replace")
        return _journal_str(v[0]) if v else ""
    return str(v)


def parse_journal(rec: dict, host: str | None = None) -> Event | None:
    """journalctl -o json 레코드 한 건을 auth 계열 Event 로 바꾼다 (sshd/sudo/useradd 룰이 그대로 동작)."""
    if not isinstance(rec, dict):
        return None
    msg = _journal_str(rec.get("MESSAGE")).rstrip("\r\n")
    if not msg:
        return None
    prog = (_journal_str(rec.get("SYSLOG_IDENTIFIER")) or _journal_str(rec.get("_COMM"))).strip() or "unknown"
    pid = _journal_str(rec.get("_PID")) or _journal_str(rec.get("SYSLOG_PID")) or None
    h = host or _journal_str(rec.get("_HOSTNAME")) or HOSTNAME
    raw = f"{h} {prog}{'[' + pid + ']' if pid else ''}: {msg}"
    extra = {"pid": pid, "format": "journald", "unit": _journal_str(rec.get("_SYSTEMD_UNIT")) or None}
    ev = _auth_event(prog, msg, h, raw, extra)
    ts = _journal_str(rec.get("__REALTIME_TIMESTAMP"))
    if ts.isdigit() and len(ts) <= 20:
        _stamp(ev, int(ts) / 1e6)   # 다른 로그와 같이 믿기 어려운 시각(너무 미래·너무 과거)은 버린다
    return ev


def _auth_event(prog: str, msg: str, host: str, raw: str, extra: dict | None = None) -> Event:
    """프로그램 이름/본문으로 auth 계열 Event 를 만든다 (BSD syslog, RFC 5424, journald 공통)."""
    f = {"prog": prog, "action": None}
    if extra:
        f.update(extra)
    ip = user = None
    if prog in SSHD_PROGS:
        body = msg.strip()
        rep = SSH_REPEAT.match(body)  # rsyslog 의 반복 줄 묶음: "message repeated 3 times: [ Failed password … ]"
        if rep:
            body = rep["msg"]
        for rx, act in ((SSH_FAIL, "ssh_fail"), (SSH_OK, "ssh_success"), (SSH_INVALID, "ssh_invalid")):
            mm = rx.match(body)
            if mm:
                f["action"], user, ip = act, mm["user"][:64], mm["ip"]
                break
    elif prog == "sudo":
        # 사유가 붙은 줄(실패·거부)에도 COMMAND= 가 들어 있다. 줄의 모양으로 먼저 가른다 (_sudo_classify).
        act, who, why, cmd = _sudo_classify(msg)
        if act == "sudo":
            f["action"], user, f["cmd"] = "sudo", who, cmd
        elif act:
            f["action"], user = act, who
            if act != "sudo_fail":
                f["reason"] = why[:200]
            if cmd is not None:
                f["cmd_attempted"] = cmd  # 실행되지 않은 명령 (실행된 명령 'cmd' 와 구분)
    elif prog in ("useradd", "adduser"):
        mm = NEW_USER.search(msg)
        if mm:
            f["action"], user = "user_created", mm["user"]
    elif prog in ("usermod", "gpasswd"):
        mm = GROUP_ADD.search(msg)
        if mm:
            f["action"], user, f["group"] = "group_add", mm["user"], mm["group"]
    return Event(source="auth", host=host, message=f"{prog}: {msg}"[:1000],
                 raw=raw[:MAX_RAW], src_ip=clean_ip(ip), user=user or None, fields=f)


# ---------------------------------------------------------------- 방화벽 (iptables/UFW, Windows 방화벽)
KV_RE = re.compile(r"\b(SRC|DST|DPT|SPT|PROTO|IN)=(\S*)")


def _header(line: str) -> tuple[str | None, float | None, str]:
    """syslog 머리 -> (호스트, 시각, 머리 뒤 본문). 머리가 없으면 (None, None, 줄 전체)."""
    m = RFC5424_RE.match(line)
    if m:
        return _nil(m["host"]), parse_iso_ts(m["ts"]), m["rest"] or ""
    sm = SYSLOG_RE.match(line)
    if sm:
        return sm["host"], _syslog_ts(sm), sm["msg"]
    return None, None, line


def _header_host(line: str) -> str | None:
    return _header(line)[0]


_FW_BLOCK = re.compile(r"BLOCK|DROP|REJECT|DENY|DENIED", re.I)
_FW_ALLOW = re.compile(r"\b(?:ALLOW(?:ED)?|ACCEPT(?:ED)?|PERMIT(?:TED)?|PASS(?:ED)?)\b", re.I)
_FW_AUDIT = re.compile(r"\bUFW AUDIT\b(?! INVALID)")


def firewall_action(prefix: str) -> str:
    """iptables/UFW 줄에서 'IN=' 앞에 붙은 머리말로 처리 결과를 정한다.

    BLOCK  막았다는 표시가 있음 (BLOCK/DROP/REJECT/DENY, 대소문자 무관: 'iptables-dropped:' 도 포함)
    ALLOW  통과시켰다는 표시만 있음 ([UFW ALLOW], ACCEPT …)
    AUDIT  UFW 의 감사 기록(막기 전에 모든 새 연결을 적는 줄). 막힌 것은 [UFW BLOCK] 줄이 따로 나온다
    LOG    표시가 없음. iptables 의 LOG 는 보통 버리기 직전에 적으므로 '막힌 것일 수 있음'으로 둔다
    막았다는 표시를 먼저 본다 (통과 표시와 함께 있으면 BLOCK).
    """
    if _FW_BLOCK.search(prefix):
        return "BLOCK"
    if _FW_AUDIT.search(prefix):
        return "AUDIT"
    if _FW_ALLOW.search(prefix):
        return "ALLOW"
    return "LOG"


def parse_firewall(line: str, host: str | None = None, fallback_host: str | None = None) -> Event | None:
    line = line.lstrip(BOM)
    if line.startswith("#"):
        return None
    if "SRC=" in line:
        kv = dict(KV_RE.findall(line))
        hhost, hts, body = _header(line)
        # 처리 결과는 본문의 머리말(IN=/SRC= 앞)에서만 찾는다. 줄 전체에서 찾으면 호스트 이름
        # (예: allow-gw)이나 뒤쪽 값 때문에 결과가 바뀐다. 머리가 없는 줄은 SRC= 앞 전체를 본다.
        cut = min([i for i in (body.find("IN="), body.find("SRC=")) if i >= 0] or [len(body)])
        action = firewall_action(body[:cut])
        # 요약 문장의 첫 단어는 예전처럼 BLOCK / LOG 두 가지만 쓴다. 'ALLOW ' 로 시작하는 요약은 Windows
        # 방화벽 로그라는 뜻으로 쓰는 규칙이 있다. 자세한 처리 결과는 fields["action"] 에 있다.
        label = "BLOCK" if action == "BLOCK" else "LOG"
        ev = Event(source="firewall", host=host or hhost or fallback_host or HOSTNAME,
                   raw=line[:MAX_RAW],
                   message=f"{label} {kv.get('PROTO', '')} {kv.get('SRC')} -> {kv.get('DST')}:{kv.get('DPT', '')}",
                   src_ip=clean_ip(kv.get("SRC")),
                   fields={"action": action, "dst_ip": kv.get("DST"), "dport": kv.get("DPT"),
                           "proto": kv.get("PROTO")})
        return _stamp(ev, hts)
    p = line.split()
    # Windows pfirewall.log: date time action protocol src-ip dst-ip src-port dst-port ...
    if len(p) >= 8 and re.match(r"\d{4}-\d{2}-\d{2}$", p[0]) and p[2] in ("DROP", "ALLOW", "INFO-EVENTS-LOST"):
        ev = Event(source="firewall", host=host or fallback_host or HOSTNAME, raw=line[:MAX_RAW],
                   message=f"{p[2]} {p[3]} {p[4]} -> {p[5]}:{p[7]}",
                   src_ip=clean_ip(p[4]),
                   fields={"action": "BLOCK" if p[2] == "DROP" else p[2], "dst_ip": p[5],
                           "dport": None if p[7] == "-" else p[7], "proto": p[3]})
        return _stamp(ev, parse_iso_ts(f"{p[0]}T{p[1]}"))   # pfirewall.log 의 시각은 현지 시각
    return None


# ---------------------------------------------------------------- Suricata eve.json (네트워크 IDS/IPS)
def parse_suricata(line: str, host: str | None = None, fallback_host: str | None = None) -> Event | None:
    s = line.lstrip(BOM)
    if not s.startswith("{") and "{" in s:  # syslog 헤더가 붙어 온 eve.json
        s = s[s.index("{"):]
    try:
        d = json.loads(s)
    except (ValueError, TypeError):
        return None
    if not isinstance(d, dict):
        return None
    et = d.get("event_type")
    f = {"event_type": et}
    msg = et or "event"
    if et == "alert":
        a = d.get("alert") or {}
        f.update({"signature": a.get("signature", "unknown"), "signature_id": a.get("signature_id"),
                  "category": a.get("category"), "sev": a.get("severity", 3),
                  "ids_action": a.get("action"), "dest_ip": d.get("dest_ip"),
                  "dest_port": d.get("dest_port"), "proto": d.get("proto")})
        msg = f"[{a.get('action', 'allowed')}] {f['signature']}"
    ev = Event(source="suricata", host=host or d.get("host") or fallback_host or HOSTNAME, raw=line[:MAX_RAW],
               message=msg, src_ip=clean_ip(d.get("src_ip")), fields=f)
    return _stamp(ev, parse_iso_ts(d.get("timestamp")))


# ---------------------------------------------------------------- Windows 이벤트 (수집기에서 dict 로 전달)
# 메시지가 비어 있을 때(수집 속도를 위해 Data 가 있으면 Message 렌더링을 생략) 요약에 쓸 필드, 앞의 것부터
_WIN_SUMMARY = ("CommandLine", "Image", "TargetObject", "Details", "QueryName", "DestinationIp", "DestinationPort",
                "ImageLoaded", "TargetFilename", "PipeName", "TargetImage", "ServiceName", "ImagePath", "ObjectDN",
                "AttributeLDAPDisplayName", "ShareName", "RelativeTargetName", "TargetUserName", "IpAddress",
                "Threat Name", "Path", "Action Name", "ActionName", "TaskName", "url", "FullFilePath", "Param1",
                "Param3", "CONSUMER", "Operation", "ApplicationPath", "File Name", "TargetName")


def _win_summary(data: dict) -> str:
    parts = []
    for k in _WIN_SUMMARY:
        v = data.get(k)
        if v not in (None, "", "-"):
            parts.append(f"{k}={str(v)[:200]}")
        if len(parts) >= 4:
            break
    return " ".join(parts)


def parse_winevent(rec: dict, host: str | None = None) -> Event:
    data = rec.get("Data") or {}
    if not isinstance(data, dict):
        data = {}
    chan = str(rec.get("Channel") or "")
    eid = int(rec.get("Id") or 0)
    if chan.lower() == "microsoft-windows-sysmon/operational" and eid == 3:
        # 네트워크 연결: 이 PC 가 연결을 시작했으면 상대(목적지)가, 받았으면 출발지가 '바깥 주소'
        outbound = str(data.get("Initiated", "")).lower() == "true"
        ip = clean_ip(data.get("DestinationIp") if outbound else data.get("SourceIp"))
    elif chan.lower() == "microsoft-windows-terminalservices-remoteconnectionmanager/operational":
        ip = clean_ip(data.get("Param3"))  # 1149: Param1 사용자, Param2 도메인, Param3 접속한 주소
    else:
        ip = clean_ip(data.get("IpAddress") or data.get("SourceAddress") or data.get("SourceIp")
                      or data.get("ClientAddress"))
    user = data.get("TargetUserName") or data.get("SubjectUserName") or data.get("User") or data.get("Param1")
    if user in ("-", ""):
        user = None
    raw = json.dumps(rec, ensure_ascii=False)[:MAX_RAW]
    msg = (rec.get("Msg") or "").strip() or _win_summary(data)
    ev = Event(source="winevent", host=host or rec.get("Host") or HOSTNAME,
               message=f"[{chan}/{eid}] {msg[:300]}",
               raw=raw, src_ip=ip, user=user,
               fields={"event_id": eid, "channel": rec.get("Channel"),
                       "provider": rec.get("Provider") or "", "data": data})
    return _stamp(ev, parse_iso_ts(rec.get("Time")))   # 수집기가 TimeCreated 를 ISO 형식으로 넘긴다


def classify_syslog(line: str) -> str:
    """syslog 수신 시 내용을 보고 파서를 고른다."""
    s = line.lstrip().lstrip(BOM)
    if '"event_type"' in s and (s.startswith("{") or (s.startswith("<") and "{" in s)):
        return "suricata"
    if "SRC=" in s and "DST=" in s:
        return "firewall"
    return "auth"


def parse_remote(line: str, sender: str | None = None) -> Event | None:
    """원격 syslog 한 줄: 내용으로 파서를 고르고, 헤더에 호스트가 없으면 보낸 쪽 주소를 호스트로 쓴다."""
    kind = classify_syslog(line)
    if kind == "suricata":
        return parse_suricata(line, None, sender)
    if kind == "firewall":
        return parse_firewall(line, None, sender)
    return parse_syslog(line, None, sender)


def make_parser(kind: str):
    kind = kind.lower()
    if kind == "web":
        return WebParser()
    if kind in ("auth", "syslog", "linux", "rfc5424"):
        return parse_syslog
    if kind == "firewall":
        return parse_firewall
    if kind == "suricata":
        return parse_suricata
    if kind in ("auditd", "audit"):
        return AuditdParser()
    if kind in ("k8s", "kubernetes"):
        from .cloudinfra import k8s_parser  # 순환 import 방지

        return lambda line, host=None, fallback_host=None: k8s_parser(line, host or fallback_host)
    if kind == "container":
        from .containers import parse_line

        return lambda line, host=None, fallback_host=None: parse_line(line, host or fallback_host)
    raise ValueError(f"알 수 없는 로그 종류: {kind}")


# ---------------------------------------------------------------- auditd (리눅스 감사 로그: /var/log/audit/audit.log)
# 한 '사건'은 같은 serial 을 가진 여러 줄(SYSCALL, EXECVE, CWD, PATH, PROCTITLE, EOE ...)로 나뉘어 기록된다.
# AuditdParser 가 serial 별로(여러 serial 을 동시에) 모았다가 EOE 가 오면 Event 하나로 만든다.
# parse_auditd() 는 상태 없는 한 줄(또는 줄바꿈으로 이은 여러 줄) 해석기다.
AUDIT_HDR = re.compile(r"(?:^|\s)type=(?P<type>[A-Z_0-9]+|UNKNOWN\[\d+\])\s+msg=audit\((?P<ts>\d+(?:\.\d+)?):(?P<serial>\d+)\):\s?(?P<body>.*)$", re.S)
AUDIT_NODE = re.compile(r"(?:^|\s)node=(?P<node>\S+)\s+type=")
AUDIT_KV = re.compile(r"([A-Za-z_][\w\-]*(?:\[\d+\])?)=(\"[^\"]*\"|'[^']*'|\S*)")
_HEX = re.compile(r"^(?:[0-9A-Fa-f]{2})+$")
AUDIT_UNSET = "4294967295"
# 해석 결과를 이벤트 필드로 옮길 SYSCALL 항목 (a0~a3 은 EXECVE 인자와 겹치므로 syscall_a0.. 로 옮김)
_SYSCALL_KEEP = ("arch", "syscall", "success", "exit", "ppid", "pid", "auid", "uid", "gid", "euid", "suid",
                 "fsuid", "egid", "sgid", "fsgid", "tty", "ses", "comm", "exe", "subj", "key")
# arch -> {syscall 번호: 이름} (규칙에서 자주 쓰는 것만)
_SYSCALLS = {
    "c000003e": {59: "execve", 322: "execveat", 2: "open", 257: "openat", 437: "openat2", 85: "creat",
                 82: "rename", 264: "renameat", 316: "renameat2", 87: "unlink", 263: "unlinkat", 84: "rmdir",
                 90: "chmod", 91: "fchmod", 268: "fchmodat", 92: "chown", 94: "lchown", 260: "fchownat",
                 175: "init_module", 313: "finit_module", 176: "delete_module", 165: "mount", 101: "ptrace",
                 42: "connect", 49: "bind", 43: "accept", 288: "accept4", 319: "memfd_create",
                 188: "setxattr", 189: "lsetxattr", 190: "fsetxattr", 105: "setuid", 106: "setgid",
                 86: "link", 88: "symlink", 265: "linkat", 266: "symlinkat", 76: "truncate", 77: "ftruncate",
                 161: "chroot", 308: "setns", 272: "unshare", 62: "kill", 310: "process_vm_readv",
                 311: "process_vm_writev"},
    "c00000b7": {221: "execve", 281: "execveat", 56: "openat", 437: "openat2", 38: "renameat", 276: "renameat2",
                 35: "unlinkat", 53: "fchmodat", 52: "fchmod", 54: "fchownat", 105: "init_module",
                 273: "finit_module", 106: "delete_module", 40: "mount", 117: "ptrace", 203: "connect",
                 200: "bind", 279: "memfd_create", 51: "chroot", 268: "setns", 97: "unshare", 129: "kill"},
    "40000003": {11: "execve", 358: "execveat", 5: "open", 295: "openat", 8: "creat", 38: "rename",
                 10: "unlink", 15: "chmod", 128: "init_module", 350: "finit_module", 21: "mount", 26: "ptrace"},
}
_WRITE_FLAGS = 0x1 | 0x2 | 0x40 | 0x200 | 0x400  # O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND
MAX_AUDIT_ARGS = 128
MAX_AUDIT_RECORDS = 64  # serial 하나에 모을 최대 줄 수


def _audit_unhex(v: str) -> str:
    try:
        return bytes.fromhex(v).decode("utf-8", errors="replace")
    except ValueError:
        return v


def _audit_val(v: str, hexable: bool = False) -> str | None:
    """따옴표 값은 그대로, 따옴표 없는 16진수 값은 (hexable 일 때) 해독한다. (null)/? 는 None."""
    if v.startswith('"') and v.endswith('"') and len(v) >= 2:
        return v[1:-1]
    if v in ("(null)", "?", "(none)", ""):
        return None
    if hexable and _HEX.match(v):
        return _audit_unhex(v)
    return v


def _audit_kv(body: str) -> list[tuple[str, str]]:
    """key=value 목록. msg='...' 안쪽(USER_* 레코드)도 펼친다. ENRICHED 형식(0x1d 뒤 대문자 이름)은 *_name 으로."""
    out = []
    raw, _, enriched = body.partition("\x1d")
    for k, v in AUDIT_KV.findall(raw):
        if k == "msg" and v.startswith("'"):
            out.extend(AUDIT_KV.findall(v[1:-1] if v.endswith("'") else v[1:]))
        else:
            out.append((k, v))
    for k, v in AUDIT_KV.findall(enriched):
        out.append((k.lower() + "_name", v.strip('"')))
    return out


def _audit_split(line: str):
    """한 줄 -> (type, ts, serial, node, [(k, v)...]) 또는 None."""
    line = line.lstrip(BOM).rstrip("\r\n")
    m = AUDIT_HDR.search(line)
    if not m:
        return None
    nm = AUDIT_NODE.search(line[:m.start() + 1 + 5])
    node = nm["node"] if nm else None
    if node is None:  # audisp-syslog 등으로 syslog 헤더가 붙어 온 경우
        sm = SYSLOG_RE.match(line)
        if sm and m.start("type") - 5 >= sm.start("msg"):
            node = sm["host"]
    return m["type"], m["ts"], m["serial"], node, _audit_kv(m["body"])


def _audit_build(recs: list, host: str | None, fallback_host: str | None, raw: str) -> Event | None:
    """같은 serial 의 레코드 목록 [(type, ts, serial, node, kv), ...] 를 Event 하나로 만든다."""
    if not recs:
        return None
    types = [r[0] for r in recs if r[0] != "EOE"]
    if not types:
        return None
    ts, serial, node = recs[0][1], recs[0][2], next((r[3] for r in recs if r[3]), None)
    primary = "SYSCALL" if "SYSCALL" in types else types[0]
    f: dict = {"type": primary, "record_types": ",".join(dict.fromkeys(types)), "audit_id": f"{ts}:{serial}"}
    argv: dict[int, str] = {}
    chunks: dict[int, dict[int, str]] = {}
    paths: list[dict] = []
    proctitle = None
    for typ, _ts, _ser, _node, kv in recs:
        if typ == "SYSCALL":
            for k, v in kv:
                if k in ("a0", "a1", "a2", "a3"):
                    f["syscall_" + k] = v
                elif k in _SYSCALL_KEEP:
                    val = _audit_val(v, hexable=(k in ("key", "comm", "exe")))
                    if k == "key" and val:
                        val = val.replace("\x01", ",")
                    f[k] = val
                elif k.endswith("_name"):
                    f[k] = v
        elif typ == "EXECVE":
            for k, v in kv:
                if k == "argc":
                    f["argc"] = v
                elif k.startswith("a") and k[1:].isdigit():
                    i = int(k[1:])
                    if i < MAX_AUDIT_ARGS:
                        argv[i] = _audit_val(v, hexable=True) or ""
                elif k.startswith("a") and "[" in k:  # 긴 인자: a1_len=.. a1[0]=.. a1[1]=..
                    mm = re.match(r"a(\d+)\[(\d+)\]$", k)
                    if mm and int(mm[1]) < MAX_AUDIT_ARGS:
                        chunks.setdefault(int(mm[1]), {})[int(mm[2])] = _audit_val(v, hexable=True) or ""
        elif typ == "CWD":
            for k, v in kv:
                if k == "cwd":
                    f["cwd"] = _audit_val(v, hexable=True)
        elif typ == "PATH":
            p = {}
            for k, v in kv:
                if k in ("item", "name", "nametype", "mode", "ouid", "ogid", "inode"):
                    p[k] = _audit_val(v, hexable=(k == "name"))
            paths.append(p)
        elif typ == "PROCTITLE":
            for k, v in kv:
                if k == "proctitle":
                    s = _audit_val(v, hexable=True) or ""
                    proctitle = s.replace("\x00", " ").strip()
        elif typ == "SOCKADDR":
            for k, v in kv:
                if k == "saddr":
                    f["saddr"] = v
                elif k.endswith("_name") or k in ("laddr", "lport"):
                    f[k] = v
        else:  # USER_*, ADD_USER, CRED_*, SERVICE_*, AVC, ANOM_* 등 독립 레코드
            for k, v in kv:
                if k in f and k != "type":
                    continue
                if k == "type":
                    continue
                val = _audit_val(v, hexable=(k in ("cmd", "cwd", "acct", "exe", "name", "key")))
                if val is not None:
                    f[k] = val
    for i, parts in chunks.items():
        argv.setdefault(i, "".join(parts[j] for j in sorted(parts)))
    if argv:
        args = [argv[i] for i in sorted(argv)]
        for i, a in enumerate(args):
            f[f"a{i}"] = a
        f["cmd"] = " ".join(args)
        f["argv0"] = args[0]
    elif proctitle and primary == "SYSCALL":
        f["cmd"] = proctitle
    if proctitle:
        f["proctitle"] = proctitle
    # 시스템 호출 이름
    sc = f.get("syscall")
    if sc and str(sc).isdigit():
        name = f.get("syscall_name") or _SYSCALLS.get(str(f.get("arch") or "c000003e").lower(), {}).get(int(sc))
        if name:
            f["syscall_name"] = str(name).lower()
    elif sc:
        f["syscall_name"] = str(sc).lower()
    # 경로
    if paths:
        cwd = f.get("cwd") or ""
        names = [p.get("name") for p in paths if p.get("name")]
        f["names"] = " ".join(names)
        main = next((p for p in paths if p.get("nametype") == "CREATE"), None) \
            or next((p for p in paths if p.get("name") and p.get("nametype") not in ("PARENT", "DELETE")), None) \
            or next((p for p in paths if p.get("name")), None)
        parent = next((p for p in paths if p.get("nametype") == "PARENT" and p.get("name")), None)
        if main:
            nm = main.get("name") or ""
            f["name"] = nm
            f["nametype"] = main.get("nametype")
            if main.get("mode"):
                f["mode"] = main["mode"]
            if main.get("ouid"):
                f["ouid"] = main["ouid"]
            full = nm
            if nm and not nm.startswith("/"):
                base = (parent.get("name") if parent and parent.get("name", "").startswith("/") else cwd) or ""
                if base:
                    full = base.rstrip("/") + "/" + (nm[2:] if nm.startswith("./") else nm)
            f["path"] = full
        if any(p.get("nametype") == "DELETE" for p in paths):
            f["deleted"] = next(p.get("name") for p in paths if p.get("nametype") == "DELETE")
    for k in ("key", "acct", "exe", "comm", "cmd", "cwd"):
        if f.get(k) is not None and not isinstance(f[k], str):
            f[k] = str(f[k])
    user = f.get("auid_name") or f.get("uid_name") or f.get("acct")
    if user in ("unset", "?", ""):
        user = f.get("uid_name") or f.get("acct")
    ip = clean_ip(f.get("addr")) if f.get("addr") not in (None, "?") else None
    summary = f.get("cmd") or f.get("name") or f.get("op") or ""
    msg = f"auditd {primary}"
    if f.get("exe"):
        msg += f" exe={f['exe']}"
    if summary:
        msg += f" {str(summary)[:300]}"
    if f.get("key"):
        msg += f" key={f['key']}"
    ev = Event(source="auditd", host=host or node or fallback_host or HOSTNAME, message=msg[:1000],
               raw=raw[:MAX_RAW], src_ip=ip, user=user or None, fields=f)
    try:
        # audit(99999999999.000:1) 같은 터무니없는 시각을 그대로 쓰면 그 출처의 시간 창 집계가 망가진다
        _stamp(ev, float(ts))
    except (ValueError, OverflowError):
        pass
    return ev


def parse_auditd(line: str, host: str | None = None, fallback_host: str | None = None) -> Event | None:
    """auditd 로그 한 줄(또는 같은 serial 의 여러 줄을 줄바꿈으로 이은 문자열)을 Event 로 만든다 (상태 없음).

    EXECVE 한 줄만 있어도 a0..aN 으로 명령줄(cmd)을 만든다. EOE 한 줄만 있거나 형식이 아니면 None.
    """
    recs = [r for r in (_audit_split(x) for x in str(line).split("\n")) if r]  # splitlines 는 0x1d 도 자름
    return _audit_build(recs[:MAX_AUDIT_RECORDS], host, fallback_host, str(line))


AUDIT_OPEN_MAX = 64     # 동시에 모으는 사건(serial) 수. 넘으면 가장 오래된 것부터 낸다
AUDIT_MAX_AGE = 1.0     # 같은 서버에서 감사 시각이 이만큼(초) 더 지난 줄이 오면 끝난 사건으로 본다
AUDIT_LINE_GAP = 256    # 마지막 줄 뒤로 다른 줄이 이만큼 지나가면 끝난 사건으로 본다
# 프로그램(PAM, sshd, useradd, systemd …)이 직접 남기는 레코드. 항상 한 줄짜리라 다음 줄을 기다리지 않는다.
_AUDIT_SINGLE_PREFIX = ("USER_", "CRED_", "DAEMON_", "SERVICE_", "SYSTEM_", "CRYPTO_", "GRP_")
_AUDIT_SINGLE = frozenset({"ADD_USER", "DEL_USER", "ADD_GROUP", "DEL_GROUP", "ACCT_LOCK", "ACCT_UNLOCK",
                           "CHGRP_ID", "CHUSER_ID", "ROLE_ASSIGN", "ROLE_REMOVE", "SOFTWARE_UPDATE",
                           "TRUSTED_APP", "TEST"})


class AuditdParser:
    """줄 단위 수집 경로용 auditd 상관기 (WebParser 처럼 호출 가능).

    같은 serial 의 줄을 모아 Event 하나로 낸다. 바쁜 서버에서는 서로 다른 serial 의 줄이 섞여 기록되므로
    (SYSCALL 456, SYSCALL 457, EXECVE 456, EXECVE 457 …) 여러 serial 을 동시에 모은다. 다른 serial 이
    보였다고 바로 내면 뒤따라오는 EXECVE/PATH 줄(명령줄, 파일 경로)을 잃는다.

    사건을 내는 때:
      - 그 serial 의 EOE 줄이 왔을 때
      - 한 줄짜리 레코드(USER_LOGIN, USER_CMD, ADD_USER …)는 받은 즉시
      - 같은 서버의 감사 시각이 max_age 초 넘게 지난 줄이 왔을 때, 또는 마지막 줄 뒤로 line_gap 줄이 지났을 때
      - 모으는 중인 serial 이 max_open 개를 넘을 때 (가장 오래된 것부터)
      - flush()
    호출 한 번에 돌려주는 Event 는 최대 하나다. 한꺼번에 여러 사건이 끝나면 나머지는 대기열(ready)에 두고
    다음 호출·pop_ready()·flush() 로 내보낸다 (Engine.ingest 가 pop_ready 로 바로 비운다).
    이미 낸 serial 의 늦은 줄은 버린다(중복 경보 방지). 모으는 serial 수, 기억하는 serial 수, 대기열 길이가
    모두 제한되어 있어 메모리는 일정 크기를 넘지 않는다.
    """

    def __init__(self, max_serials: int = 512, max_open: int = AUDIT_OPEN_MAX, max_age: float = AUDIT_MAX_AGE,
                 line_gap: int = AUDIT_LINE_GAP):
        self.max_serials = max(1, int(max_serials))            # 기억하는 '이미 낸 serial' 수
        self.max_open = max(1, min(int(max_open), self.max_serials))
        self.max_age, self.line_gap = float(max_age), max(1, int(line_gap))
        self.pending: OrderedDict = OrderedDict()   # sid -> [records, raw lines, host, 마지막 줄 번호, 감사 시각(믿을 수 없으면 None)]
        self.done: OrderedDict = OrderedDict()      # 최근에 낸 serial
        self.ready: deque = deque()                 # 끝났지만 아직 돌려주지 못한 Event
        self.current = None                         # 마지막으로 받은 serial (참고용)
        self._n = 0                                 # 받은 줄 수
        self._newest: dict = {}                     # 서버(node) -> 지금까지 본 가장 늦은 감사 시각

    def _remember(self, sid):
        self.done[sid] = True
        while len(self.done) > self.max_serials:
            self.done.popitem(last=False)

    def _finish(self, sid):
        item = self.pending.pop(sid, None)
        if item is None:
            return
        self._remember(sid)
        ev = _audit_build(item[0], item[2], None, "\n".join(item[1]))
        if ev is not None:
            self.ready.append(ev)
            while len(self.ready) > 4 * self.max_serials:   # 아무도 꺼내 가지 않는 경우의 안전장치
                self.ready.popleft()

    def _expire(self, node, keep):
        """시간이 지났거나 오래 소식이 없는 사건을 끝낸다 (먼저 시작한 것부터 차례로 낸다).

        모으는 중인 사건을 전부 본다(많아야 max_open 개). 예전에는 아직 끝나지 않은 첫 사건에서 멈췄는데,
        시각이 하루 뒤로 찍힌 줄 하나가 맨 앞에 남으면 그 뒤의 사건들이 모두 그 뒤에 갇혀 늦게 나갔다.
        """
        newest = self._newest.get(node, 0.0)
        for sid in list(self.pending):
            if sid == keep:
                continue
            item = self.pending[sid]
            aged = False
            if sid[0] == node:
                if item[4] is None and newest > 0.0:
                    item[4] = newest     # 믿을 수 없는 시각으로 시작한 사건: 믿을 수 있는 시각을 처음 본 때부터 잰다
                aged = item[4] is not None and newest - item[4] > self.max_age
            if aged or self._n - item[3] > self.line_gap:
                self._finish(sid)

    def has_pending(self) -> bool:
        """모으는 중인 사건이나 꺼내 가지 않은 사건이 있는가 (수집기가 조용할 때 flush 할지 정하는 데 쓴다)."""
        return bool(self.pending or self.ready)

    def pop_ready(self) -> Event | None:
        """끝난 사건을 하나 꺼낸다 (없으면 None)."""
        return self.ready.popleft() if self.ready else None

    def __call__(self, line: str, host: str | None = None) -> Event | None:
        rec = _audit_split(line)
        if rec is None:
            return self.pop_ready()
        node = rec[3]
        sid = (node, rec[1], rec[2])
        self._n += 1
        try:
            ts = float(rec[1])
        except ValueError:
            ts = self._newest.get(node, 0.0)
        # 터무니없이 미래인 시각 한 줄이 '가장 늦은 시각'이 되면 그 뒤의 모든 사건이 '이미 오래됨'으로
        # 판정되어 EXECVE/PATH 줄을 기다리지 않고 잘려 나간다. 믿을 수 있는 시각만 기준으로 삼는다.
        if ts > self._newest.get(node, 0.0) and ts <= time.time() + MAX_FUTURE_SKEW:
            if node not in self._newest and len(self._newest) >= 256:
                self._newest.clear()
            self._newest[node] = ts
        elif ts > time.time() + MAX_FUTURE_SKEW:
            # 믿을 수 없는(너무 미래) 시각은 사건의 시작 시각으로도 쓰지 않는다. 그대로 두면 그 사건은
            # '아직 오래되지 않음'으로 남아 줄 수·개수 상한에 걸릴 때까지 나가지 않는다.
            ts = self._newest.get(node) or None
        self._expire(node, sid)
        if sid not in self.done:
            if rec[0] == "EOE":
                self._finish(sid)
            else:
                item = self.pending.get(sid)
                if item is None:
                    item = self.pending[sid] = [[], [], host, self._n, ts]
                if len(item[0]) < MAX_AUDIT_RECORDS:
                    item[0].append(rec)
                    item[1].append(line.rstrip("\r\n")[:2000])
                item[3] = self._n
                self.current = sid
                if rec[0] in _AUDIT_SINGLE or rec[0].startswith(_AUDIT_SINGLE_PREFIX):
                    self._finish(sid)
                while len(self.pending) > self.max_open:
                    self._finish(next(iter(self.pending)))   # 가장 먼저 시작한 사건부터 낸다 (버리지 않는다)
        return self.pop_ready()

    def flush(self) -> list[Event]:
        """끝난 사건과 모으는 중인 사건을 모두 Event 로 낸다 (파일 끝, 시험용)."""
        for sid in list(self.pending):
            self._finish(sid)
        out = list(self.ready)
        self.ready.clear()
        return out
