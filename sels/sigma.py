"""Sigma 규칙 엔진.

Sigma(https://sigmahq.io) 형식의 YAML 탐지 규칙을 읽어서, SelS 가 정규화한 Event 에
바로 적용한다. 외부 변환기(pySigma 등) 없이 표준 라이브러리 + PyYAML 만 사용한다.

지원 범위
- 단일 이벤트 규칙: 이름 붙은 selection(맵=AND, 맵의 리스트=OR, 값 리스트=OR), 키워드 리스트,
  null 값, 수정자 contains/startswith/endswith/all/re(i,m,s)/cidr/base64/base64offset/
  wide(utf16le)/utf16be/utf16/windash/gt/gte/lt/lte/exists/cased/fieldref
- 조건식: and / or / not / 괄호 / "1 of sel*" / "all of sel*" / "1 of them" / "all of them" / "N of ..."
  (eval 을 쓰지 않는 토크나이저 + 재귀 하강 파서)
- 다중 문서 YAML 과 구형 "action: global/reset/repeat" 묶음
- 집계 조건(timeframe 필수): "<조건> | count() [by f1[, f2]] > N",
  "<조건> | count(f) [by g] > N" (f 의 서로 다른 값 개수), 비교는 > / >=.
  규칙·그룹마다 크기가 제한된 슬라이딩 창으로 세고, 같은 그룹은 창 하나에 한 번만 경보한다.

지원하지 않는 것 (경고 후 건너뛰고 load() 통계에 집계)
- 상관(correlation) 규칙, 필터(filter) 규칙
- 집계 조건 중 count() 이외의 함수(min/max/avg/sum), "<"/"=" 비교, timeframe 이 없는 집계
- expand(플레이스홀더) 수정자, SelS 가 만들지 않는 로그 소스

Sigma 규칙으로 만든 경보는 절대로 IPS 자동 차단(block=True)을 일으키지 않는다.

엔진 연동 예:
    sig = SigmaEngine.from_config(cfg)      # cfg["sigma"] 사용
    stats = sig.load()
    engine.add_detector(sig)                # process(ev) -> list[Alert]
"""
from __future__ import annotations

import base64
import bisect
import hashlib
import ipaddress
import logging
import os
import re
import threading
import time
from collections import Counter, OrderedDict, deque

import yaml

from .models import Alert, Event

log = logging.getLogger("sels.sigma")

try:  # C 확장 로더가 있으면 훨씬 빠르다
    _YAML_LOADER = yaml.CSafeLoader
except AttributeError:  # pragma: no cover
    _YAML_LOADER = yaml.SafeLoader

LEVEL_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
LEVEL_SEVERITY = {"informational": 1, "low": 1, "medium": 2, "high": 3, "critical": 4}
LEVEL_KO = {"informational": "정보", "low": "낮음", "medium": "보통", "high": "높음", "critical": "심각"}

TACTICS = {
    "reconnaissance", "resource-development", "initial-access", "execution", "persistence",
    "privilege-escalation", "defense-evasion", "credential-access", "discovery", "lateral-movement",
    "collection", "command-and-control", "exfiltration", "impact",
}
_TECH_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.I)
RULE_EXTS = (".yml", ".yaml")


class SigmaError(Exception):
    """규칙 구조/문법 오류."""


class SigmaUnsupported(Exception):
    """문법상 맞지만 이 엔진이 지원하지 않는 기능을 쓰는 규칙."""


# =====================================================================================
# 로그 소스 / 필드 매핑
# =====================================================================================
# Windows 채널 이름 → Sigma logsource.service
CHANNEL_SERVICE = {
    "security": "security",
    "system": "system",
    "application": "application",
    "microsoft-windows-sysmon/operational": "sysmon",
    "microsoft-windows-powershell/operational": "powershell",
    "windows powershell": "powershell-classic",
    "microsoft-windows-windows defender/operational": "windefend",
    "microsoft-windows-taskscheduler/operational": "taskscheduler",
    "microsoft-windows-wmi-activity/operational": "wmi",
    "microsoft-windows-bits-client/operational": "bits-client",
    "microsoft-windows-dns-client/operational": "dns-client",
    "microsoft-windows-ntlm/operational": "ntlm",
    "microsoft-windows-codeintegrity/operational": "codeintegrity-operational",
    "microsoft-windows-windows firewall with advanced security/firewall": "firewall-as",
    "microsoft-windows-terminalservices-localsessionmanager/operational": "terminalservices-localsessionmanager",
    "microsoft-windows-terminalservices-remoteconnectionmanager/operational": "terminalservices-remoteconnectionmanager",
    "microsoft-windows-applocker/exe and dll": "applocker",
    "microsoft-windows-applocker/msi and script": "applocker",
    "microsoft-windows-smbclient/security": "smbclient-security",
    "microsoft-windows-openssh/operational": "openssh",
}
# Sysmon 이벤트 ID → Sigma logsource.category
SYSMON_CATEGORY = {
    1: ("process_creation",), 2: ("file_change",), 3: ("network_connection",),
    5: ("process_termination",), 6: ("driver_load",), 7: ("image_load",),
    8: ("create_remote_thread",), 9: ("raw_access_thread",), 10: ("process_access",),
    11: ("file_event",), 12: ("registry_add", "registry_delete", "registry_event"),
    13: ("registry_set", "registry_event"), 14: ("registry_rename", "registry_event"),
    15: ("create_stream_hash",), 17: ("pipe_created",), 18: ("pipe_created",),
    19: ("wmi_event",), 20: ("wmi_event",), 21: ("wmi_event",), 22: ("dns_query",),
    23: ("file_delete",), 24: ("clipboard_capture",), 25: ("process_tampering",),
    26: ("file_delete",), 29: ("file_executable_detected",),
}
LINUX_SERVICES = {"auth", "syslog", "sshd", "sudo", "cron", "su", "useradd", "groupadd", "usermod",
                  "passwd", "chpasswd", "systemd", "login", "auditd"}
LINUX_CATEGORIES = {"process_creation", "file_event"}  # file_event 는 auditd PATH(생성/쓰기) 에서만 나옴
WINDOWS_SERVICES = set(CHANNEL_SERVICE.values())
WINDOWS_CATEGORIES = {c for v in SYSMON_CATEGORY.values() for c in v} | {"ps_script", "ps_module"}
# 제품 없이 category 만으로 쓰는 범주
GENERIC_CATEGORIES = {"webserver", "firewall"}


def event_logsource(ev: Event) -> tuple[tuple, tuple, tuple]:
    """이벤트가 해당하는 Sigma 로그 소스 (products, services, categories)."""
    return _view(ev)[0]


def event_fields(ev: Event) -> dict:
    """이벤트를 Sigma 필드 이름 기준의 평면 dict 로 바꾼다 (값이 None 인 필드 포함 가능)."""
    return _view(ev)[1]


def _view(ev: Event):
    fn = _VIEWS.get(ev.source)
    if fn is None:
        flat = {k: v for k, v in (ev.fields or {}).items() if not isinstance(v, (dict, list))}
        flat.setdefault("message", ev.message)
        return ((), (), ()), flat
    return fn(ev)


def _view_winevent(ev: Event):
    f = ev.fields or {}
    data = f.get("data") or {}
    flat = {}
    if isinstance(data, dict):
        for k, v in data.items():
            if isinstance(v, (list, tuple)):
                v = " ".join(str(x) for x in v)
            elif isinstance(v, dict):
                continue
            flat[str(k)] = v
    eid = f.get("event_id")
    try:
        eid = int(eid)
    except (TypeError, ValueError):
        eid = 0
    chan = f.get("channel") or ""
    svc = CHANNEL_SERVICE.get(chan.lower(), chan.lower())
    flat["EventID"] = eid
    flat["Channel"] = chan
    flat["Provider_Name"] = f.get("provider") or ""
    flat["Computer"] = ev.host
    cats: tuple = ()
    if svc == "sysmon":
        cats = SYSMON_CATEGORY.get(eid, ())
    elif svc == "security" and eid == 4688:
        cats = ("process_creation",)
        # Security 4688 필드를 Sysmon/Sigma 표준 이름으로 맞춘다
        if "Image" not in flat and flat.get("NewProcessName"):
            flat["Image"] = flat["NewProcessName"]
        if "ParentImage" not in flat and flat.get("ParentProcessName"):
            flat["ParentImage"] = flat["ParentProcessName"]
        if "ProcessId" not in flat and flat.get("NewProcessId") is not None:
            flat["ProcessId"] = flat["NewProcessId"]
        if "User" not in flat and flat.get("SubjectUserName"):
            dom = flat.get("SubjectDomainName")
            flat["User"] = f"{dom}\\{flat['SubjectUserName']}" if dom else flat["SubjectUserName"]
    elif svc == "security" and eid == 4697:
        if "ImagePath" not in flat and flat.get("ServiceFileName"):
            flat["ImagePath"] = flat["ServiceFileName"]
    elif svc == "powershell":
        if eid == 4104:
            cats = ("ps_script",)
        elif eid == 4103:
            cats = ("ps_module",)
    return (("windows",), (svc,) if svc else (), cats), flat


def _view_auth(ev: Event):
    f = ev.fields or {}
    prog = f.get("prog") or ""
    msg = ev.message or ""
    if prog and msg.startswith(prog + ": "):
        msg = msg[len(prog) + 2:]
    flat = {"message": msg, "program": prog, "user": ev.user, "src_ip": ev.src_ip,
            "action": f.get("action"), "hostname": ev.host}
    if f.get("group"):
        flat["group"] = f["group"]
    cats: tuple = ()
    cmd = f.get("cmd")
    if cmd:
        cats = ("process_creation",)
        flat["CommandLine"] = cmd
        flat["Image"] = cmd.strip().split(" ", 1)[0]
        # 필드 이름은 대소문자를 구분하지 않으므로 User 는 위의 user(sudo 를 실행한 계정)와 같다
    services = ["auth", "syslog"]
    p = prog.lower()
    if p and p not in services:
        services.append(p)
    # OpenSSH 9.8 이후의 sshd-session / sshd-auth 줄도 'service: sshd' 규칙에 걸리게 한다
    if p in ("sshd-session", "sshd-auth") and "sshd" not in services:
        services.append("sshd")
    return (("linux",), tuple(services), cats), flat


def _view_web(ev: Event):
    f = ev.fields or {}
    dec = f.get("decoded") or f.get("path") or ""
    stem, _, query = dec.partition("?")
    ua = f.get("ua") or ""
    flat = {"cs-method": f.get("method") or "", "c-uri": dec, "cs-uri": dec, "cs-uri-stem": stem,
            "cs-uri-query": query, "sc-status": f.get("status"), "c-useragent": ua,
            "cs-user-agent": ua, "c-ip": ev.src_ip, "cs-username": ev.user,
            "c-uri-raw": f.get("path") or ""}
    if f.get("referer"):   # 헤더에 실린 공격 문자열을 규칙이 볼 수 있게 (없으면 필드를 만들지 않는다)
        # 주소(c-uri)와 같은 방식: 규칙이 보는 값은 해독한 것(%24%7Bjndi -> ${jndi), 원문은 -raw 필드로 따로 둔다.
        # 원문은 키워드 검색(ev.raw)에도 그대로 들어 있다.
        flat["cs-referer"] = flat["cs-referrer"] = flat["c-referer"] = f.get("referer_decoded") or f["referer"]
        flat["cs-referer-raw"] = f["referer"]
    return ((), (), ("webserver",)), flat


def _view_firewall(ev: Event):
    f = ev.fields or {}
    flat = {"src_ip": ev.src_ip, "dst_ip": f.get("dst_ip"), "dst_port": f.get("dport"),
            "action": f.get("action"), "protocol": f.get("proto"), "message": ev.message}
    return ((), (), ("firewall",)), flat


def _view_suricata(ev: Event):
    f = ev.fields or {}
    flat = {k: v for k, v in f.items() if not isinstance(v, (dict, list))}
    flat.update({"src_ip": ev.src_ip, "dst_ip": f.get("dest_ip"), "dst_port": f.get("dest_port"),
                 "message": ev.message})
    return (("suricata",), (), ("ids",)), flat


_AUDIT_EXEC = {"execve", "execveat"}
_AUDIT_OPEN_FLAGS_ARG = {"open": "syscall_a1", "openat": "syscall_a2"}


def _audit_hex_int(v) -> int:
    try:
        return int(str(v), 16)
    except (TypeError, ValueError):
        return 0


def _view_auditd(ev: Event):
    """auditd 사건: 원래 필드(type, key, name, a0.., comm, exe, syscall, success, uid ...) +
    실행(execve) 이면 process_creation(Image/CommandLine/CurrentDirectory/User),
    파일 생성·쓰기 열기·이름 바꾸기면 file_event(TargetFilename/Image)."""
    f = ev.fields or {}
    flat = {k: v for k, v in f.items() if not isinstance(v, (dict, list))}
    flat.update({"message": ev.message, "hostname": ev.host, "src_ip": ev.src_ip})
    # 대소문자를 구분하지 않으므로 User 하나로: 프로세스가 실행된 계정(이름을 알면 이름, 아니면 uid)
    flat["User"] = f.get("uid_name") or f.get("uid") or ev.user
    sc = f.get("syscall_name") or ""
    cats: tuple = ()
    if "EXECVE" in (f.get("record_types") or "") or (f.get("type") == "SYSCALL" and sc in _AUDIT_EXEC):
        cats = ("process_creation",)  # EXECVE 한 줄만 와도 실행으로 본다 (Image 는 argv[0] 로 대신)
        flat.update({"Image": f.get("exe") or f.get("argv0"), "CommandLine": f.get("cmd") or f.get("proctitle"),
                     "CurrentDirectory": f.get("cwd"), "ProcessId": f.get("pid"), "ParentProcessId": f.get("ppid")})
    elif f.get("type") == "SYSCALL" and f.get("path"):
        write = f.get("nametype") == "CREATE" or sc in ("creat", "rename", "renameat", "renameat2")
        if not write and sc in _AUDIT_OPEN_FLAGS_ARG:
            write = bool(_audit_hex_int(f.get(_AUDIT_OPEN_FLAGS_ARG[sc])) & 0x643)
        if write and f.get("success") != "no":
            cats = ("file_event",)
            flat.update({"TargetFilename": f.get("path"), "Image": f.get("exe"), "ProcessId": f.get("pid")})
    return (("linux",), ("auditd",), cats), flat


_VIEWS = {"winevent": _view_winevent, "auth": _view_auth, "web": _view_web,
          "firewall": _view_firewall, "suricata": _view_suricata, "auditd": _view_auditd}


def logsource_supported(ls) -> tuple[bool, str]:
    """규칙의 logsource 를 SelS 이벤트가 만들어 낼 수 있는지 확인한다."""
    if not isinstance(ls, dict):
        return False, "logsource 없음"
    prod = _lower(ls.get("product"))
    svc = _lower(ls.get("service"))
    cat = _lower(ls.get("category"))
    if not (prod or svc or cat):
        return False, "logsource 가 비어 있음"
    if prod == "windows":
        if svc and svc not in WINDOWS_SERVICES:
            return False, f"지원하지 않는 Windows 서비스: {svc}"
        if cat and cat not in WINDOWS_CATEGORIES:
            return False, f"지원하지 않는 Windows 범주: {cat}"
        return True, ""
    if prod == "linux":
        if svc and svc not in LINUX_SERVICES:
            return False, f"지원하지 않는 Linux 서비스: {svc}"
        if cat and cat not in LINUX_CATEGORIES:
            return False, f"지원하지 않는 Linux 범주: {cat}"
        return True, ""
    if prod == "suricata":
        return True, ""
    if prod:
        return False, f"지원하지 않는 제품: {prod}"
    if svc:
        return False, f"지원하지 않는 서비스: {svc}"
    if cat in GENERIC_CATEGORIES:
        return True, ""
    return False, f"지원하지 않는 범주: {cat}"


def _lower(v):
    return str(v).strip().lower() if v not in (None, "") else None


# =====================================================================================
# 값 매칭 (와일드카드 / 수정자)
# =====================================================================================
_ANY, _ONE = object(), object()
RE_MAX_INPUT = 8192  # |re 수정자에 한 번에 넘기는 길이(글자). 더 긴 값은 이 크기의 창을 옮겨 가며 본다
RE_SLOW_INPUT = 512  # 느린 것으로 판정된 정규식의 창 크기
RE_SCAN_CAP = 65536  # 보통 정규식이 창을 옮겨 가며 살피는 범위(앞에서부터). 그 뒤는 맨 끝 창만 본다
RE_SLOW_SCAN_CAP = 16384  # 느린 정규식이 살피는 범위
RE_SCAN_BUDGET = 0.03  # 이벤트 하나에서 긴 값의 가운데 창들에 쓰는 기본 시간 상한(초). 넘으면 멈추고 경보를 남긴다
#   느린 정규식은 이 값이 전부다(모든 느린 규칙이 나눠 쓴다). 보통 정규식은 값 길이에 비례해 더 받는다:
#   RE_SCAN_BUDGET + 글자당 RE_SCAN_PER_CHAR, 많아도 RE_SCAN_BUDGET_MAX. 평범한 16~64KB 스크립트 블록을
#   규칙 백여 개가 끝까지 보는 데 드는 시간(글자당 0.5~4 마이크로초)보다 넉넉하게 잡은 값이다.
RE_SCAN_PER_CHAR = 12e-6
RE_SCAN_BUDGET_MAX = 1.0
RE_LITERAL_MIN_VALUE = 256  # 값이 이보다 길 때만 '꼭 있어야 하는 글자열' 사전 확인을 한다 (짧은 값은 바로 정규식)
RE_SLOW_SECONDS = 0.004  # 시험 문자열(4KB) 하나에 이보다 오래 걸리면 느린 정규식
_RE_PROBES = ("a" * 4096, "/" + "db" * 2047, "a " * 2048, " " * 4096, "a=1&" * 1024, "/a.b" * 1024, "A1-_" * 1024,
              "/" + "a.-" * 1365, "=" + "../" * 1365, "a" * 4095 + ".", "'" + "a " * 2047, "\\" + "a" * 4094)
SLOW_REGEXES: list[str] = []  # 불러올 때 느리다고 판정된 정규식 (상태 화면·테스트용)


def _re_limit(rx) -> int:
    """규칙을 불러올 때 정규식을 시험 문자열에 돌려 보고, 느리면 입력 길이를 더 짧게 자른다.

    로그 한 줄의 길이는 공격자가 정한다. 되돌아가기가 많은 정규식 하나가 긴 URL 한 줄에 수백 ms 를 쓰면
    그런 줄을 계속 보내는 것만으로 탐지 전체가 밀린다.
    """
    import time as _t
    worst = 0.0
    for p in _RE_PROBES:
        t0 = _t.perf_counter()
        rx.search(p)
        dt = _t.perf_counter() - t0
        if dt > RE_SLOW_SECONDS:  # 일시적인 지연일 수 있으니 한 번 더 재서 빠른 쪽을 쓴다
            t0 = _t.perf_counter()
            rx.search(p)
            dt = min(dt, _t.perf_counter() - t0)
        worst = max(worst, dt)
        if worst > RE_SLOW_SECONDS:
            break
    if worst > RE_SLOW_SECONDS:
        if rx.pattern not in SLOW_REGEXES:
            SLOW_REGEXES.append(rx.pattern)
            log.warning("느린 정규식: 긴 값은 %d자 창으로 나눠 검사합니다 (%.0f ms) %s", RE_SLOW_INPUT,
                        worst * 1000, rx.pattern[:120])
        return RE_SLOW_INPUT
    return RE_MAX_INPUT


_RE_BUDGET_WARNED: set = set()


def _re_search_bounded(rx, v: str, lim: int, ctx=None) -> bool:
    """정규식을 값 v 에 적용하되 한 번에 lim 글자까지만 넘긴다.

    로그 한 줄의 길이는 공격자가 정한다(URL, 명령줄). 되돌아가기가 많은 정규식은 입력 길이의 제곱으로
    느려지므로 한 번에 넘기는 길이를 제한한다. 예전에는 긴 값의 앞 lim 자와 뒤 lim 자만 보았는데,
    그러면 앞뒤를 아무 글자로 채워 넣는 것만으로 가운데의 공격 문자열을 숨길 수 있었다.
    지금은 lim 크기의 창을 절반씩 겹쳐 옮겨 가며 전체를 본다:
      - 길이가 lim/2 이하인 일치는 값 어디에 있든 어느 한 창 안에 온전히 들어가므로 반드시 찾는다.
        알려진 한계: 길이가 lim/2 보다 긴 일치(예: '.*' 로 수천 글자를 건너뛰는 정규식)는 lim 보다 긴 값에서
        두 창의 경계에 걸치면 놓칠 수 있다. 창을 더 촘촘히 옮기면 비용이 그만큼 늘어 이 한계는 그대로 둔다.
      - 창을 옮기는 범위는 앞에서부터 RE_SCAN_CAP(느린 정규식은 RE_SLOW_SCAN_CAP) 글자까지다.
        그보다 긴 값은 그 범위와 맨 끝 창만 본다 (비용 상한). 범위의 끝과 맨 끝 창이 창 반 개 이내로
        가까우면 창을 하나 더 놓아 둘을 잇는다. 그러지 않으면 둘이 맞닿기만 하고 겹치지 않아, 그 경계에
        걸친 일치를 아무 표시 없이 놓친다.
      - 가운데 창들에 쓰는 시간이 상한을 넘으면 멈춘다. 앞·뒤 창은 항상 먼저 본다.
        느린 정규식의 상한은 RE_SCAN_BUDGET 이고 이벤트 하나의 모든 느린 규칙이 나눠 쓴다.
        보통 정규식의 상한은 값 길이에 비례해 늘어난다(RE_SCAN_PER_CHAR, 최대 RE_SCAN_BUDGET_MAX). 평범한
        수십 KB 스크립트 블록은 모든 규칙이 끝까지 보고, 일부러 오래 걸리게 만든 값만 상한에 걸린다.
      - 위 두 경우(범위 상한, 시간 상한) 모두 보지 못한 부분이 남으면 조용히 넘어가지 않는다:
        ctx.trunc 에 표시해 SigmaEngine 이 '끝까지 검사하지 못한 긴 값' 경보를 따로 올리고, 로그에도 남긴다.
        '검사했는데 이상 없음'과 '다 보지 못함'은 다르다.
    창은 문자열을 자르지 않고 search(v, pos, endpos) 로 지정한다. 그래서 '^' 와 뒤돌아보기는 실제 문자열을
    기준으로 동작한다. 창의 끝은 '$' 와 앞보기에게 문자열 끝처럼 보이므로, 끝에 고정된 정규식은 아주 긴
    값의 창 경계에서 더 걸릴 수 있다 (놓치는 쪽이 아니라 더 걸리는 쪽).
    """
    n = len(v)
    if n <= lim:
        return rx.search(v) is not None
    if rx.search(v, 0, lim) is not None or rx.search(v, n - lim) is not None:
        return True
    step = lim >> 1
    slow = lim < RE_MAX_INPUT
    scan_cap = RE_SLOW_SCAN_CAP if slow else RE_SCAN_CAP
    tail = n - lim                      # 맨 끝 창이 시작하는 곳
    # 가운데 창은 pos = step, 2*step, ... < last 에 놓는다. 맨 끝 창과 창 반 개 이내로 가까우면 끝까지 잇는다.
    last = tail if tail <= scan_cap + step else scan_cap
    if last <= step:
        return False  # 앞 창과 뒤 창이 절반 넘게 겹친다: 이미 다 보았다
    # 시간 상한은 이벤트 하나(ctx)가 모든 규칙에 걸쳐 나눠 쓴다. 느린 규칙이 여럿이어도 긴 줄 하나에
    # 쓰는 시간이 상한의 배수로 늘지 않는다. 느린 정규식과 보통 정규식은 따로 센다: 보통 규칙 백여 개가
    # 긴 스크립트를 정상적으로 보느라 쓴 시간 때문에 느린 규칙이 검사를 건너뛰면 안 된다.
    t0 = time.perf_counter()
    if slow:
        budget = RE_SCAN_BUDGET
        spent = ctx.spent if ctx is not None else 0.0
    else:
        budget = min(RE_SCAN_BUDGET + min(n, scan_cap + 2 * lim) * RE_SCAN_PER_CHAR,
                     max(RE_SCAN_BUDGET, RE_SCAN_BUDGET_MAX))
        spent = getattr(ctx, "spent_n", 0.0) if ctx is not None else 0.0
    deadline = t0 + budget - spent
    pos, found, cut = step, False, False
    while pos < last:
        if time.perf_counter() > deadline:
            cut = True
            break
        if rx.search(v, pos, pos + lim) is not None:
            found = True
            break
        pos += step
    if ctx is not None:
        dt = time.perf_counter() - t0
        if slow:
            ctx.spent += dt
        else:
            ctx.spent_n = spent + dt
    if found:
        return True
    # 다 보지 못한 부분이 남았는가: 시간 상한에 걸렸거나(cut), 값이 살피는 범위(scan_cap)보다 길어
    # 가운데 창이 닿은 곳과 맨 끝 창 사이가 비었다. 어느 쪽이든 '검사 못 한 값'으로 표시한다.
    # seen_to: 여기서 끝나는 일치(길이 step 이하)까지는 어느 한 창에 온전히 들어갔다. 맨 끝 창이 같은 것을
    # 보장하는 범위는 tail + step 부터이므로, 그 사이가 한 글자라도 비면 표시한다.
    seen_to = pos + step
    if cut or seen_to < tail + step:
        if ctx is not None and ctx.trunc is None:
            ctx.trunc = (n, seen_to)
        if rx.pattern not in _RE_BUDGET_WARNED and len(_RE_BUDGET_WARNED) < 200:
            _RE_BUDGET_WARNED.add(rx.pattern)
            log.warning("긴 값(%d자)의 %d자 이후 가운데 부분을 보지 못했습니다 (%s): %s", n, seen_to,
                        "시간 상한 %.0f ms" % (budget * 1000) if cut else "검사 범위 상한 %d자" % scan_cap,
                        rx.pattern[:120])
    return False


# ---- 정규식에 '꼭 있어야 하는 글자열' (사전 확인)
# 정규식 규칙 백여 개가 수십 KB 스크립트 블록을 하나씩 훑으면 이벤트 하나에 수백 ms 가 든다. 정규식이
# 일치하려면 값 안에 반드시 있어야 하는 글자열을 정규식에서 뽑아 두고, 그 글자열이 값에 없으면 정규식을
# 돌리지 않는다('없음'이 확실하므로). 틀리면 공격을 놓치므로 확실한 것만 뽑는다:
#   - 순서대로 이어진 글자(LITERAL)만 글자열로 삼는다. 글자 묶음([..]), 임의 글자, 0번 반복 가능한 부분,
#     앞보기/뒤돌아보기, 조건부 그룹, 부분적으로 대소문자 설정을 바꾸는 그룹((?i:..))에서는 아무것도 뽑지 않는다.
#   - 'a|b|c' 는 갈래마다 글자열이 있을 때만 '이 중 하나는 있어야 함'으로 쓴다. 하나라도 없으면 쓰지 않는다.
#   - 대소문자 무시(i)일 때는 ASCII 글자만 쓰고, 값은 _fold() 로 접어서 비교한다. 정규식 엔진이 ASCII 글자와
#     같다고 보는 비ASCII 글자는 네 개뿐이다(İ ı → i, ſ → s, K(켈빈 기호) → k). 테스트가 전체 유니코드로 확인한다.
# 뽑기에 실패하거나 뽑을 것이 없으면 사전 확인 없이 정규식을 그대로 돌린다.
try:  # Python 3.11 이상
    import re._constants as _sre_c
    import re._parser as _sre_p
except ImportError:  # pragma: no cover - 3.10 이하
    import sre_constants as _sre_c
    import sre_parse as _sre_p

_FOLD_FIX = {0x130: "i", 0x131: "i", 0x17F: "s", 0x212A: "k"}
_REQ_REPEATS = tuple(getattr(_sre_c, k) for k in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT") if hasattr(_sre_c, k))
_REQ_ATOMIC = getattr(_sre_c, "ATOMIC_GROUP", None)
_REQ_MAX_ALTS = 24    # '이 중 하나' 묶음의 최대 크기
_REQ_MIN_LEN = 3      # 이보다 짧은 글자열은 어느 값에나 있어 거르는 효과가 없다
_REQ_MAX_CLAUSES = 3


def _fold(v: str) -> str:
    """대소문자 무시 비교용으로 접은 문자열. 정규식 엔진이 ASCII 글자와 같게 보는 글자는 모두 그 글자가 된다."""
    return v.lower() if v.isascii() else v.translate(_FOLD_FIX).lower()


def _req_score(clause) -> tuple:
    return (min(len(x) for x in clause), -len(clause))


def _req_seq(items, icase: bool, depth: int) -> list:
    """이어진 항목들 → 묶음(clause) 목록. 묶음마다 그 안의 글자열 중 하나는 일치한 글 안에 반드시 있다."""
    out, run = [], []
    if depth > 40:
        return out
    for op, av in items:
        if op is _sre_c.LITERAL and (not icase or av < 128):
            run.append(chr(av).lower() if icase else chr(av))
            continue
        if run:
            out.append(("".join(run),))
            run = []
        if op is _sre_c.SUBPATTERN:
            if not av[1] and not av[2]:            # 그룹 안에서 설정(i 등)을 바꾸지 않을 때만
                out.extend(_req_seq(av[3], icase, depth + 1))
        elif op is _REQ_ATOMIC:
            out.extend(_req_seq(av, icase, depth + 1))
        elif op in _REQ_REPEATS:
            if av[0] >= 1:                         # 적어도 한 번은 나온다
                out.extend(_req_seq(av[2], icase, depth + 1))
        elif op is _sre_c.BRANCH:
            clause = set()
            for alt in av[1]:
                cs = _req_seq(alt, icase, depth + 1)
                if not cs:
                    clause = None                  # 글자열이 없는 갈래가 있다: 이 갈림에서는 뽑지 않는다
                    break
                clause.update(max(cs, key=_req_score))
                if len(clause) > _REQ_MAX_ALTS:
                    clause = None
                    break
            if clause:
                out.append(tuple(sorted(clause)))
    if run:
        out.append(("".join(run),))
    return out


def _re_required(pattern: str, flags: int = 0):
    """정규식이 일치하려면 값에 꼭 있어야 하는 글자열. (대소문자 무시 여부, 묶음들) 또는 None.

    묶음마다 그 안의 글자열 가운데 적어도 하나가 값에 들어 있어야 한다. 하나라도 그렇지 않으면 일치할 수 없다.
    """
    try:
        p = _sre_p.parse(pattern, flags)
        icase = bool(p.state.flags & re.IGNORECASE)
        clauses = [c for c in _req_seq(p, icase, 0) if _req_score(c)[0] >= _REQ_MIN_LEN]
    except Exception:  # noqa: BLE001  분석에 실패하면 사전 확인을 하지 않을 뿐이다
        return None
    if not clauses:
        return None
    clauses = sorted(set(clauses), key=_req_score, reverse=True)[:_REQ_MAX_CLAUSES]
    return icase, tuple(clauses)


def _re_cannot_match(req, v: str, low) -> bool:
    """꼭 있어야 하는 글자열이 값에 없으면 True (정규식을 돌릴 필요가 없다). low 는 접은 값을 주는 함수."""
    hay = low() if req[0] else v
    for clause in req[1]:
        for lit in clause:
            if lit in hay:
                break
        else:
            return True
    return False



_DASHES = ("-", "/", "\u2013", "\u2014", "\u2015")
_WINDASH_RE = re.compile(r"(?:(?<=\s)|^)[-/](?=\w)")  # 규칙에 '/c' 로 적혀 있어도 '-c' 와 맞게 (pySigma 와 같은 동작)
_B64_START = (0, 2, 3)
_B64_END = (None, -3, -2)
STRING_TYPES = ("contains", "startswith", "endswith")


def parse_wildcards(s: str) -> list:
    """Sigma 문자열을 토큰(리터럴 str / _ANY / _ONE) 목록으로 바꾼다.

    '*' 는 임의 길이, '?' 는 한 글자. '\\*', '\\?', '\\\\' 는 해당 문자 그대로.
    그 밖의 역슬래시는 문자 그대로 취급한다 (C:\\Windows 등).
    """
    out, buf, i, n = [], [], 0, len(s)
    while i < n:
        c = s[i]
        if c == "\\" and i + 1 < n and s[i + 1] in "*?\\":
            buf.append(s[i + 1])
            i += 2
            continue
        if c == "*" or c == "?":
            if buf:
                out.append("".join(buf))
                buf = []
            out.append(_ANY if c == "*" else _ONE)
        else:
            buf.append(c)
        i += 1
    if buf:
        out.append("".join(buf))
    return out


def _classify(tokens: list):
    """토큰 목록 → (종류, 값). 종류: eq / in / starts / ends / rx / any."""
    lead = trail = False
    t = list(tokens)
    while t and t[0] is _ANY:
        lead = True
        t.pop(0)
    while t and t[-1] is _ANY:
        trail = True
        t.pop()
    if not t:
        return ("any", None) if (lead or trail) else ("eq", "")
    if all(isinstance(x, str) for x in t):
        lit = "".join(t)
        if lead and trail:
            return "in", lit
        if lead:
            return "ends", lit
        if trail:
            return "starts", lit
        return "eq", lit
    return "glob", _glob_matcher(t, lead, trail)


class _Seg:
    """'*' 사이의 한 조각: 글자 그대로인 부분과 '?'(한 글자)로 이루어진다."""
    __slots__ = ("length", "lit", "parts")

    def __init__(self, toks: list):
        self.parts, off, buf = [], 0, []
        for x in toks:
            if x is _ONE:
                off += 1
            else:
                self.parts.append((off, x))
                off += len(x)
        self.length = off
        self.lit = toks[0] if len(toks) == 1 and isinstance(toks[0], str) else None

    def at(self, v: str, pos: int) -> bool:
        if pos < 0 or pos + self.length > len(v):
            return False
        for off, lit in self.parts:
            if not v.startswith(lit, pos + off):
                return False
        return True

    def find(self, v: str, start: int, end: int) -> int:
        """start 이후, 조각 끝이 end 를 넘지 않는 가장 왼쪽 위치. 없으면 -1."""
        if self.lit is not None:
            return v.find(self.lit, start, end)
        if not self.parts:  # '?' 뿐
            return start if start + self.length <= end else -1
        off0, lit0 = self.parts[0]
        i = start + off0
        while True:
            i = v.find(lit0, i, end)
            if i < 0:
                return -1
            pos = i - off0
            if pos + self.length > end:
                return -1
            if self.at(v, pos):
                return pos
            i += 1


def _glob_matcher(tokens: list, lead: bool, trail: bool):
    """가운데에 '*' 나 '?' 가 있는 패턴의 전체 일치 판정 함수.

    예전에는 '.*a.*b.*' 정규식으로 바꿔 fullmatch 했는데, '*' 가 여러 개인 패턴은 일치하지 않는
    긴 입력에서 처리 시간이 폭증했다(800자에 9초). 이 판정은 수집 잠금을 잡은 채 실행되므로
    한 줄로 전체 수집을 멈출 수 있었다. 여기서는 조각을 왼쪽부터 차례로 찾기만 하므로 되돌아가지 않는다.
    """
    groups: list = [[]]
    for x in tokens:
        if x is _ANY:
            if groups[-1]:
                groups.append([])
        else:
            groups[-1].append(x)
    segs = [_Seg(g) for g in groups if g]

    def m(v: str) -> bool:
        n, pos, i, k = len(v), 0, 0, len(segs)
        if not lead:
            if not segs[0].at(v, 0):
                return False
            pos, i = segs[0].length, 1
            if k == 1:
                return trail or pos == n
        end = n
        if not trail:
            last = segs[-1]
            end = n - last.length
            if end < pos or not last.at(v, end):
                return False
            k -= 1
        for j in range(i, k):
            s = segs[j]
            idx = s.find(v, pos, end)
            if idx < 0:
                return False
            pos = idx + s.length
        return True
    return m


def _string_matcher(patterns: list[list], cased: bool):
    """여러 패턴(OR)을 하나의 빠른 판정 함수 v -> bool 로 합친다."""
    eqs, ins, sw, ew, globs = set(), [], [], [], []
    anyv = False
    for toks in patterns:
        if not cased:
            toks = [x.lower() if isinstance(x, str) else x for x in toks]
        kind, val = _classify(toks)
        if kind == "eq":
            eqs.add(val)
        elif kind == "in":
            ins.append(val)
        elif kind == "starts":
            sw.append(val)
        elif kind == "ends":
            ew.append(val)
        elif kind == "glob":
            globs.append(val)
        else:
            anyv = True
    if anyv:
        return lambda v: True
    sw_t, ew_t = tuple(sw), tuple(ew)
    kinds = sum(1 for x in (eqs, ins, sw, ew, globs) if x)
    if kinds == 1:  # 가장 흔한 경우를 특화해 속도를 낸다
        if ins:
            if len(ins) == 1:
                needle = ins[0]
                return lambda v: needle in v
            ins_t = tuple(ins)

            def has_any(v):  # any(제너레이터) 보다 2배쯤 빠르다
                for n in ins_t:
                    if n in v:
                        return True
                return False
            return has_any
        if eqs:
            return eqs.__contains__
        if sw:
            return lambda v: v.startswith(sw_t)
        if ew:
            return lambda v: v.endswith(ew_t)
        if len(globs) == 1:
            return globs[0]
        return lambda v: any(g(v) for g in globs)

    def m(v):
        if v in eqs:
            return True
        for n in ins:
            if n in v:
                return True
        if sw_t and v.startswith(sw_t):
            return True
        if ew_t and v.endswith(ew_t):
            return True
        for g in globs:
            if g(v):
                return True
        return False
    return m


def _windash(values: list[str]) -> list[str]:
    out = []
    for v in values:
        for d in _DASHES:
            nv = _WINDASH_RE.sub(lambda _m, d=d: d, v)
            if nv not in out:
                out.append(nv)
    return out


def _b64(values, enc):
    return [base64.b64encode(v.encode(enc)).decode("ascii") for v in values]


def _b64offset(values, enc):
    out = []
    for v in values:
        raw = v.encode(enc)
        for i in range(3):
            # i 바이트 뒤에 값이 올 때, 앞뒤 바이트에 영향받지 않는 base64 글자만 남긴다
            e = base64.b64encode(b"\x00" * i + raw).decode("ascii")
            s = e[_B64_START[i]:]
            end = _B64_END[(len(raw) + i) % 3]
            s = s[:end] if end else s
            if s and s not in out:
                out.append(s)
    return out


def _scalar_str(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


class _Ctx:
    """이벤트 하나에 대한 매칭 문맥 (필드 원문/소문자 사전, 지연 계산되는 키워드 본문)."""
    __slots__ = ("ev", "s", "low", "_kw", "_kwl", "trunc", "spent", "spent_n", "_fold")

    def __init__(self, ev: Event, flat: dict):
        s = {}
        for k, v in flat.items():
            if v is None:
                continue
            if not isinstance(v, str):
                v = _scalar_str(v)
            s[k.lower()] = v
        self.ev = ev
        self.s = s
        self.low = {k: v.lower() for k, v in s.items()}
        self._kw = self._kwl = None
        self.trunc = None  # (값 길이, 멈춘 위치): 시간 상한 때문에 정규식이 값을 끝까지 보지 못했을 때
        self.spent = 0.0   # 이 이벤트에서 긴 값의 가운데 창 검사에 쓴 시간(초): 느린 정규식
        self.spent_n = 0.0  # 같은 시간: 보통 정규식
        self._fold = None  # 비ASCII 값을 대소문자 무시 비교용으로 접은 것 (필드 키 → 문자열, 필요할 때만)

    def kw(self) -> str:
        if self._kw is None:
            ev = self.ev
            self._kw = "\n".join([ev.raw or "", ev.message or "", *self.s.values()])
        return self._kw

    def kwl(self) -> str:
        if self._kwl is None:
            self._kwl = self.kw().lower()
        return self._kwl

    def folded(self, fkey) -> str:
        """정규식 사전 확인용으로 접은 값. fkey=None 이면 키워드 본문. ASCII 값은 이미 있는 소문자 값을 쓴다."""
        v = self.kw() if fkey is None else self.s[fkey]
        if v.isascii():
            return self.kwl() if fkey is None else self.low[fkey]
        d = self._fold
        if d is None:
            d = self._fold = {}
        f = d.get(fkey)
        if f is None:
            f = d[fkey] = _fold(v)
        return f


def compile_item(field: str | None, modifiers: list[str], values) -> callable:
    """필드 하나(+수정자)와 값(들)을 ctx -> bool 함수로 컴파일한다. field=None 이면 키워드 검색."""
    fkey = field.lower() if field else None
    vals = values if isinstance(values, list) else [values]
    if not vals:
        raise SigmaError(f"'{field}' 의 값 목록이 비어 있음")
    mtype = None
    sub = None  # fieldref 와 함께 쓰는 contains/startswith/endswith
    all_ = cased = False
    re_flags = 0
    trans = []
    for m in modifiers:
        m = m.strip().lower()
        if not m:
            continue
        if m in ("contains", "startswith", "endswith", "re", "cidr", "gt", "gte", "lt", "lte",
                 "exists", "fieldref"):
            if mtype is None:
                mtype = m
            elif mtype == "fieldref" and m in STRING_TYPES and sub is None:
                sub = m
            elif m == "fieldref" and mtype in STRING_TYPES and sub is None:
                mtype, sub = "fieldref", mtype
            else:
                raise SigmaError(f"함께 쓸 수 없는 수정자: {mtype}|{m}")
        elif m in ("i", "ignorecase"):
            re_flags |= re.I
        elif m in ("m", "multiline"):
            re_flags |= re.M
        elif m in ("s", "dotall"):
            re_flags |= re.S
        elif m == "all":
            all_ = True
        elif m == "cased":
            cased = True
        elif m in ("windash", "base64", "base64offset", "wide", "utf16le", "utf16be", "utf16"):
            trans.append(m)
        elif m == "expand":
            raise SigmaUnsupported("expand(플레이스홀더) 수정자")
        else:
            raise SigmaUnsupported(f"알 수 없는 수정자: {m}")
    if re_flags and mtype != "re":
        raise SigmaError("i/m/s 수정자는 re 와 함께만 쓸 수 있음")

    # ---- 존재 여부
    if mtype == "exists":
        if len(vals) != 1 or not isinstance(vals[0], bool) or fkey is None:
            raise SigmaError("exists 수정자 값은 true/false 하나여야 함")
        want = vals[0]
        return lambda ctx: (fkey in ctx.s) is want

    null_ok = any(v is None for v in vals)
    vals = [v for v in vals if v is not None]
    if null_ok and (mtype or trans):
        raise SigmaError("null 값에는 수정자를 쓸 수 없음")
    if fkey is None and null_ok:
        raise SigmaError("키워드에 null 값을 쓸 수 없음")

    # ---- 숫자 비교
    if mtype in ("gt", "gte", "lt", "lte"):
        if fkey is None:
            raise SigmaError("숫자 비교 수정자는 필드가 필요함")
        try:
            nums = [float(v) for v in vals if not isinstance(v, bool)]
        except (TypeError, ValueError):
            raise SigmaError(f"숫자가 아닌 값: {vals!r}") from None
        if len(nums) != len(vals):
            raise SigmaError("숫자 비교 값이 숫자가 아님")
        op = {"gt": float.__gt__, "gte": float.__ge__, "lt": float.__lt__, "lte": float.__le__}[mtype]

        def num(ctx):
            v = ctx.s.get(fkey)
            if v is None:
                return False
            try:
                x = float(v)
            except ValueError:
                return False
            return (all if all_ else any)(op(x, n) for n in nums)
        return num

    # ---- CIDR
    if mtype == "cidr":
        if fkey is None:
            raise SigmaError("cidr 수정자는 필드가 필요함")
        try:
            nets = [ipaddress.ip_network(str(v).strip(), strict=False) for v in vals]
        except ValueError as e:
            raise SigmaError(f"잘못된 CIDR: {e}") from None

        def cidr(ctx):
            v = ctx.s.get(fkey)
            if not v:
                return False
            try:
                ip = ipaddress.ip_address(v.strip().strip("[]"))
            except ValueError:
                return False
            mapped = getattr(ip, "ipv4_mapped", None)
            if mapped is not None:  # ::ffff:10.1.1.1 은 10.1.1.1 로 본다
                ip = mapped
            return any(ip.version == n.version and ip in n for n in nets)
        return cidr

    # ---- 다른 필드 참조
    if mtype == "fieldref":
        if fkey is None:
            raise SigmaError("fieldref 수정자는 필드가 필요함")
        refs = [str(v).lower() for v in vals]
        d = "s" if cased else "low"
        op = {None: str.__eq__, "contains": lambda a, b: b in a,
              "startswith": str.startswith, "endswith": str.endswith}[sub]

        def fref(ctx):
            src = getattr(ctx, d)
            v = src.get(fkey)
            if v is None:
                return False
            res = (src.get(r) for r in refs)
            return (all if all_ else any)(r is not None and op(v, r) for r in res)
        return fref

    # ---- 값 변환 (windash / base64 계열)
    svals = [_scalar_str(v) for v in vals]
    enc = "utf-8"
    for t in trans:
        if t == "windash":
            svals = _windash(svals)
        elif t in ("wide", "utf16le"):
            enc = "utf-16-le"
        elif t == "utf16be":
            enc = "utf-16-be"
        elif t == "utf16":
            enc = "utf-16"
        elif t == "base64":
            svals, cased = _b64(svals, enc), True
        elif t == "base64offset":
            svals, cased = _b64offset(svals, enc), True
            if mtype is None:
                mtype = "contains"
    if enc != "utf-8" and not any(t.startswith("base64") for t in trans):
        raise SigmaUnsupported("wide/utf16 수정자는 base64 와 함께만 지원")

    # ---- 정규식
    if mtype == "re":
        try:
            rxs = [re.compile(v, re_flags) for v in svals]
        except re.error as e:
            raise SigmaUnsupported(f"정규식 컴파일 실패: {e}") from None
        if not all_ and len(rxs) > 1:
            try:
                rxs = [re.compile("|".join(f"(?:{v})" for v in svals), re_flags)]
            except re.error:
                pass

        lim = min(_re_limit(r) for r in rxs)
        reqs = [_re_required(r.pattern, r.flags) for r in rxs]   # 꼭 있어야 하는 글자열 (없으면 None)
        pairs = list(zip(rxs, reqs))
        has_req = any(q is not None for q in reqs)

        def check(v, ctx):
            # 정규식에 한 번에 넘기는 길이를 제한한다. 긴 값은 겹치는 창으로 나눠 전체를 본다
            # (앞뒤만 보면 가운데에 숨긴 공격 문자열을 놓친다). 자세한 것은 _re_search_bounded.
            n = len(v)
            if has_req and n > RE_LITERAL_MIN_VALUE:
                # 꼭 있어야 하는 글자열이 값에 없는 정규식은 돌리지 않는다 (일치할 수 없음이 확실하다)
                def low():
                    return ctx.folded(fkey)
                if n > lim:
                    return (all if all_ else any)(
                        not (q is not None and _re_cannot_match(q, v, low)) and _re_search_bounded(r, v, lim, ctx)
                        for r, q in pairs)
                return (all if all_ else any)(
                    not (q is not None and _re_cannot_match(q, v, low)) and r.search(v) is not None
                    for r, q in pairs)
            if n > lim:
                return (all if all_ else any)(_re_search_bounded(r, v, lim, ctx) for r in rxs)
            return (all if all_ else any)(r.search(v) is not None for r in rxs)
        if fkey is None:
            return lambda ctx: check(ctx.kw(), ctx)

        def refn(ctx):
            v = ctx.s.get(fkey)
            return v is not None and check(v, ctx)
        return refn

    # ---- 문자열 (기본 = 같음, 와일드카드 허용)
    if fkey is None and mtype is None:
        mtype = "contains"  # 키워드는 본문 어디든 포함되면 일치
    pats = []
    for v in svals:
        toks = parse_wildcards(v)
        if mtype in ("contains", "endswith"):
            toks = [_ANY] + toks
        if mtype in ("contains", "startswith"):
            toks = toks + [_ANY]
        pats.append(toks)
    if not pats:
        sm = None
    elif all_ and len(pats) > 1:
        ms = tuple(_string_matcher([p], cased) for p in pats)

        def sm(v):
            for m in ms:
                if not m(v):
                    return False
            return True
    else:
        sm = _string_matcher(pats, cased)

    if fkey is None:
        if cased:
            return lambda ctx: sm(ctx.kw())
        return lambda ctx: sm(ctx.kwl())

    attr = "s" if cased else "low"
    if not null_ok:
        if cased:
            def f_c(ctx):
                v = ctx.s.get(fkey)
                return v is not None and sm(v)
            return f_c

        def f_l(ctx):
            v = ctx.low.get(fkey)
            return v is not None and sm(v)
        return f_l

    def f_null(ctx):
        v = getattr(ctx, attr).get(fkey)
        if v is None or v == "":
            return True
        return sm is not None and sm(v)
    return f_null


def _and(fns):
    if len(fns) == 1:
        return fns[0]
    if len(fns) == 2:
        a, b = fns
        return lambda ctx: a(ctx) and b(ctx)

    def f(ctx):
        for fn in fns:
            if not fn(ctx):
                return False
        return True
    return f


def _or(fns):
    if len(fns) == 1:
        return fns[0]
    if len(fns) == 2:
        a, b = fns
        return lambda ctx: a(ctx) or b(ctx)

    def f(ctx):
        for fn in fns:
            if fn(ctx):
                return True
        return False
    return f


def _compile_map(d: dict, fields: list):
    if not d:
        raise SigmaError("빈 selection 맵")
    fns = []
    for key, val in d.items():
        parts = str(key).split("|")
        field = parts[0].strip() or None
        if field:
            fields.append(field)
        if isinstance(val, dict):
            raise SigmaError(f"'{key}' 의 값으로 맵을 쓸 수 없음")
        if isinstance(val, list) and any(isinstance(x, (dict, list)) for x in val):
            raise SigmaError(f"'{key}' 의 값 목록에 중첩 구조가 있음")
        fns.append(compile_item(field, parts[1:], val))
    return _and(fns)


def compile_selection(val, fields: list | None = None):
    """detection 의 selection 하나를 ctx -> bool 함수로 컴파일한다."""
    fields = [] if fields is None else fields
    if isinstance(val, dict):
        return _compile_map(val, fields)
    if isinstance(val, list):
        if not val:
            raise SigmaError("빈 selection 목록")
        parts, kws = [], []
        for item in val:
            if isinstance(item, dict):
                parts.append(_compile_map(item, fields))
            elif isinstance(item, list) or item is None:
                raise SigmaError("selection 목록에 허용되지 않는 항목")
            else:
                kws.append(item)
        if kws:
            parts.append(compile_item(None, [], kws))
        return _or(parts)
    if isinstance(val, (str, int, float)) and not isinstance(val, bool):
        return compile_item(None, [], [val])
    raise SigmaError(f"selection 형식 오류: {type(val).__name__}")


# =====================================================================================
# 조건식 파서 (토크나이저 + 재귀 하강, eval 사용 안 함)
# =====================================================================================
_COND_TOKEN = re.compile(r"\s*(\(|\)|[^\s()]+)")
_KEYWORDS = {"and", "or", "not", "of", "them"}


def tokenize_condition(cond: str) -> list[str]:
    if "|" in cond:
        raise SigmaUnsupported("집계 조건(| count() 등)")
    pos, out = 0, []
    cond = cond.strip()
    while pos < len(cond):
        m = _COND_TOKEN.match(cond, pos)
        if not m:  # pragma: no cover  (정규식상 도달 불가)
            raise SigmaError(f"조건식 해석 실패: {cond[pos:]!r}")
        out.append(m.group(1))
        pos = m.end()
        while pos < len(cond) and cond[pos].isspace():
            pos += 1
    return out


class _CondParser:
    def __init__(self, tokens: list[str]):
        self.t, self.i = tokens, 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else None

    def peek_kw(self):
        p = self.peek()
        return p.lower() if p is not None else None

    def take(self):
        tok = self.peek()
        if tok is None:
            raise SigmaError("조건식이 예상보다 일찍 끝남")
        self.i += 1
        return tok

    def parse(self):
        if not self.t:
            raise SigmaError("빈 조건식")
        node = self.or_()
        if self.i != len(self.t):
            raise SigmaError(f"조건식에 해석할 수 없는 부분: {' '.join(self.t[self.i:])!r}")
        return node

    def or_(self):
        items = [self.and_()]
        while self.peek_kw() == "or":
            self.i += 1
            items.append(self.and_())
        return items[0] if len(items) == 1 else ("or", items)

    def and_(self):
        items = [self.not_()]
        while self.peek_kw() == "and":
            self.i += 1
            items.append(self.not_())
        return items[0] if len(items) == 1 else ("and", items)

    def not_(self):
        if self.peek_kw() == "not":
            self.i += 1
            return ("not", self.not_())
        return self.primary()

    def primary(self):
        tok = self.take()
        low = tok.lower()
        if tok == "(":
            node = self.or_()
            if self.take() != ")":
                raise SigmaError("괄호가 닫히지 않음")
            return node
        if tok == ")":
            raise SigmaError("예상하지 못한 ')'")
        if (low in ("all", "any") or low.isdigit()) and self.peek_kw() == "of":
            self.i += 1
            target = self.take()
            if target in ("(", ")") or target.lower() in ("and", "or", "not", "of"):
                raise SigmaError(f"'of' 뒤에 대상이 필요함: {target!r}")
            q = "all" if low == "all" else 1 if low == "any" else int(low)
            if q == 0:
                raise SigmaError("'0 of' 는 허용되지 않음")
            return ("of", q, target)
        if low in _KEYWORDS:
            raise SigmaError(f"예상하지 못한 키워드: {tok!r}")
        return ("id", tok)


def parse_condition(cond: str):
    """조건 문자열을 AST(튜플)로 파싱한다."""
    return _CondParser(tokenize_condition(cond)).parse()


def _match_names(pattern: str, names) -> list[str]:
    if pattern.lower() == "them":
        return [n for n in names if not n.startswith("_")]
    if "*" in pattern or "?" in pattern:
        rx = re.compile("".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern) + r"\Z")
        return [n for n in names if rx.match(n)]
    return [n for n in names if n == pattern]


def compile_condition(cond, selections: dict) -> callable:
    """조건식(문자열 또는 문자열 목록=OR)을 ctx -> bool 함수로 컴파일한다."""
    conds = cond if isinstance(cond, list) else [cond]
    if not conds or not all(isinstance(c, str) for c in conds):
        raise SigmaError("condition 은 문자열(또는 문자열 목록)이어야 함")
    return _or([_compile_node(parse_condition(c), selections) for c in conds])


def _compile_node(node, sels: dict):
    kind = node[0]
    if kind == "id":
        name = node[1]
        if name not in sels:
            raise SigmaError(f"정의되지 않은 selection: {name}")
        return sels[name]
    if kind == "not":
        f = _compile_node(node[1], sels)
        return lambda ctx: not f(ctx)
    if kind == "and":
        return _and([_compile_node(n, sels) for n in node[1]])
    if kind == "or":
        return _or([_compile_node(n, sels) for n in node[1]])
    if kind == "of":
        _, q, pat = node
        names = _match_names(pat, list(sels))
        if not names:
            raise SigmaError(f"'{pat}' 에 해당하는 selection 이 없음")
        fns = [sels[n] for n in names]
        if q == "all":
            return _and(fns)
        if q == 1:
            return _or(fns)
        need = q
        return lambda ctx: sum(1 for f in fns if f(ctx)) >= need
    raise SigmaError(f"알 수 없는 조건 노드: {kind}")  # pragma: no cover


# =====================================================================================
# 집계 조건 ("selection | count() by field > N")
# =====================================================================================
_AGG_RE = re.compile(
    r"^count\(\s*(?P<field>[^\s()|,]+)?\s*\)"
    r"(?:\s+by\s+(?P<by>[^\s,<>=]+(?:\s*,\s*[^\s,<>=]+)*))?"
    r"\s*(?P<op>>=|>|<=|<|==|=|!=)\s*(?P<n>\d+)$", re.I)
_TIMEFRAME_RE = re.compile(r"^\s*(\d+)\s*([smhdM])\s*$")
_TF_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400, "M": 30 * 86400}
AGG_MAX_KEYS = 5000        # 규칙 하나가 기억하는 그룹 키 최대 개수 (넘으면 가장 오래 안 쓰인 키부터 버림)
AGG_MAX_TIMEFRAME = 7 * 86400


def parse_timeframe(v) -> float:
    """'30s' / '5m' / '1h' / '2d' (M=30일) → 초."""
    m = _TIMEFRAME_RE.match(str(v or ""))
    if not m:
        raise SigmaError(f"timeframe 형식 오류: {v!r} (예: 30s, 5m, 1h, 1d)")
    sec = int(m.group(1)) * _TF_UNIT[m.group(2)]
    if sec <= 0:
        raise SigmaError("timeframe 은 0보다 커야 함")
    if sec > AGG_MAX_TIMEFRAME:
        raise SigmaUnsupported(f"집계 조건: timeframe 이 너무 김 (최대 7일): {v}")
    return float(sec)


def split_aggregation(cond: str) -> tuple[str, str | None]:
    """'sel and not f | count() by ip > 5' → ('sel and not f', 'count() by ip > 5')."""
    if "|" not in cond:
        return cond, None
    base, _, agg = cond.partition("|")
    if "|" in agg:
        raise SigmaUnsupported("집계 조건: 파이프가 두 번 이상")
    return base.strip(), agg.strip()


class Aggregation:
    """규칙 하나의 집계 상태. 그룹 키마다 크기 제한된 슬라이딩 창을 둔다 (스레드 안전).

    - count()        : 창 안의 일치 이벤트 수가 기준을 넘으면 경보
    - count(field)   : 창 안에서 field 의 서로 다른 값 개수가 기준을 넘으면 경보
    경보 후 그 그룹은 창을 비우고, timeframe 동안 다시 경보하지 않는다 (창 하나에 한 번).
    기준만 넘으면 되므로 그룹마다 최근 (기준+1)개만 기억해 메모리를 제한한다.
    """

    def __init__(self, expr: str, timeframe, max_keys: int = AGG_MAX_KEYS):
        m = _AGG_RE.match(expr.strip())
        if not m:
            low = expr.strip().lower()
            if re.match(r"^(min|max|avg|sum)\s*\(", low):
                raise SigmaUnsupported(f"집계 조건: count() 이외의 집계 함수: {expr}")
            if low.startswith("near"):
                raise SigmaUnsupported(f"집계 조건: near: {expr}")
            raise SigmaUnsupported(f"집계 조건: 해석할 수 없는 형식: {expr}")
        op = m.group("op")
        if op not in (">", ">="):
            raise SigmaUnsupported(f"집계 조건: '{op}' 비교는 실시간 탐지에서 지원하지 않음 (> 또는 >= 만)")
        if timeframe in (None, ""):
            raise SigmaUnsupported("집계 조건: timeframe 이 없음")
        self.expr = expr.strip()
        self.window = parse_timeframe(timeframe)
        self.timeframe = str(timeframe).strip()
        n = int(m.group("n"))
        self.need = n + 1 if op == ">" else max(n, 1)  # 이 개수에 도달하면 경보
        self.field = m.group("field").lower() if m.group("field") else None
        self.field_name = m.group("field")
        by = m.group("by")
        self.by_names = [b.strip() for b in by.split(",")] if by else []
        self.by = [b.lower() for b in self.by_names]
        self.max_keys = max(1, int(max_keys))
        self._groups: OrderedDict = OrderedDict()   # key -> [기록, 경보 억제 시각, 표본]
        self._lock = threading.Lock()

    def feed(self, ctx, now: float):
        """일치한 이벤트 하나를 넣는다. 기준을 넘으면 (그룹 키, 개수, 표본 목록) 을 돌려준다."""
        s = ctx.s
        key = tuple(s.get(b) for b in self.by)
        val = None
        if self.field is not None:
            val = s.get(self.field)
            if val is None:
                return None
        raw = ctx.ev.raw
        with self._lock:
            g = self._groups.get(key)
            if g is None:
                if len(self._groups) >= self.max_keys:
                    self._groups.popitem(last=False)
                g = [OrderedDict() if self.field is not None else deque(), 0.0, deque(maxlen=5)]
                self._groups[key] = g
            else:
                self._groups.move_to_end(key)
            if now < g[1]:  # 이번 창에서 이미 경보함
                return None
            # 이벤트 시각(로그에 적힌 시각)으로 세므로 순서가 뒤바뀌어 들어올 수 있다 (여러 파일·여러 에이전트,
            # 밀린 로그). 기록을 시각 순으로 두고, '지금 들어온 이벤트를 포함해 window 안에 need 개'가
            # 모였는지를 본다. 순서대로 들어올 때의 결과는 예전과 같다.
            rec, need, cap = g[0], self.need, self.need + 16
            if self.field is None:
                if not rec or now >= rec[-1]:
                    rec.append(now)
                    i = len(rec) - 1
                else:
                    i = bisect.bisect_right(rec, now)
                    rec.insert(i, now)
                if len(rec) > cap:   # 메모리 상한: 지금 이벤트에서 시간이 더 먼 쪽 끝을 버린다
                    if now - rec[0] >= rec[-1] - now:
                        rec.popleft()
                        i -= 1
                    else:
                        rec.pop()
                times = rec
            else:
                old = rec.get(val)
                rec[val] = now if old is None else max(old, now)
                if len(rec) > cap:
                    far = max((k for k in rec if k != val), key=lambda k: abs(rec[k] - now))
                    del rec[far]
                times = sorted(rec.values())
                i = bisect.bisect_left(times, rec[val])
            g[2].append(raw)
            count = 0
            for j in range(max(0, i - need + 1), i + 1):   # i 를 포함하는 need 개 묶음이 window 안에 드는가
                k = j + need - 1
                if k < len(times) and times[k] - times[j] < self.window:
                    count = need
                    break
            if not count:
                return None
            samples = list(g[2])
            rec.clear()
            g[2].clear()
            g[1] = now + self.window
            return key, count, samples

    def reset(self):
        with self._lock:
            self._groups.clear()

    def group_count(self) -> int:
        return len(self._groups)

    def describe(self, key, count) -> str:
        what = f"서로 다른 {self.field_name} 값 {count}개" if self.field else f"{count}회"
        grp = ", ".join(f"{n}={v!r}" for n, v in zip(self.by_names, key)) if self.by else "전체"
        return f"집계: {self.timeframe} 안에 {what} (조건: {self.expr}, 그룹: {grp})"


# =====================================================================================
# 사전 거르기 (prefilter): 규칙이 참이 되려면 반드시 필요한 EventID / 실행 파일 이름
# =====================================================================================
# 규칙의 조건식을 분석해 "EventID 가 이 값들 중 하나" 또는 "Image/OriginalFileName 의 파일 이름이
# 이 값들 중 하나" 가 **필요조건**인 경우를 찾는다. 엔진은 이벤트의 EventID·파일 이름으로 바로 후보를
# 고르므로, 같은 logsource 의 규칙 수백 개를 하나하나 돌리지 않아도 된다. 필요조건만 쓰므로 결과는
# 사전 거르기가 없을 때와 완전히 같다 (분석할 수 없으면 None = 항상 검사).
_PF_FIELDS = {"image": "img", "originalfilename": "img", "eventid": "eid"}
_PF_SEP = re.compile(r"[\\/]")


def _basename_low(v: str) -> str:
    return v.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]


def _pf_item(key, val):
    parts = str(key).split("|")
    field = parts[0].strip().lower()
    dim = _PF_FIELDS.get(field)
    if dim is None:
        return None
    mods = {m.strip().lower() for m in parts[1:] if m.strip()} - {"cased"}
    if mods - ({"endswith"} if dim == "img" else set()):
        return None
    vals = val if isinstance(val, list) else [val]
    if not vals:
        return None
    out = set()
    for v in vals:
        if v is None or isinstance(v, (dict, list, bool)):
            return None
        toks = parse_wildcards(_scalar_str(v).lower())
        if "endswith" in mods:
            toks = [_ANY] + toks
        kind, lit = _classify(toks)
        if dim == "eid":
            if kind != "eq":
                return None
            out.add(("eid", lit))
        elif kind == "eq":
            base = _basename_low(lit)
            if not base:
                return None
            out.add(("img", base))
        elif kind == "ends" and _PF_SEP.search(lit) and not _PF_SEP.match(lit[-1]):
            # '\\certutil.exe', '\\sub\\a.exe', '/usr/bin/apt' → 마지막 구분자 뒤가 곧 파일 이름
            out.add(("img", _basename_low(lit)))
        else:
            return None
    return out


def _pf_best(reqs):
    """AND: 필요조건 후보 중 가장 좁은 것 (파일 이름 > EventID, 값 개수가 적을수록)."""
    reqs = [r for r in reqs if r]
    if not reqs:
        return None
    return min(reqs, key=lambda r: (0 if next(iter(r))[0] == "img" else 1, len(r)))


def _pf_union(reqs):
    """OR: 모든 갈래에 필요조건이 있고 종류가 같을 때만 합집합."""
    if not reqs or any(not r for r in reqs):
        return None
    u = set().union(*reqs)
    return u if len({t[0] for t in u}) == 1 else None


def _pf_selection(val):
    if isinstance(val, dict):
        return _pf_best([_pf_item(k, v) for k, v in val.items()])
    if isinstance(val, list) and val and all(isinstance(x, dict) for x in val):
        return _pf_union([_pf_selection(x) for x in val])
    return None


def _pf_node(node, sels: dict):
    kind = node[0]
    if kind == "id":
        return sels.get(node[1])
    if kind == "and":
        return _pf_best([_pf_node(n, sels) for n in node[1]])
    if kind == "or":
        return _pf_union([_pf_node(n, sels) for n in node[1]])
    if kind == "of":
        _, q, pat = node
        reqs = [sels.get(n) for n in _match_names(pat, list(sels))]
        return _pf_best(reqs) if q == "all" else _pf_union(reqs)  # N of: 적어도 하나는 참
    return None  # not


def rule_prefilter(cond, det: dict):
    """규칙의 필요조건 토큰 집합 {("eid", "4688")} / {("img", "certutil.exe"), ...} 또는 None."""
    try:
        sels = {str(k): _pf_selection(v) for k, v in det.items() if k not in ("condition", "timeframe")}
        conds = cond if isinstance(cond, list) else [cond]
        return _pf_union([_pf_node(parse_condition(c), sels) for c in conds])
    except Exception:  # noqa: BLE001  분석 실패 = 사전 거르기 없음 (항상 검사)
        return None


def event_prefilter_tokens(low: dict) -> list:
    toks = []
    eid = low.get("eventid")
    if eid is not None:
        toks.append(("eid", eid))
    seen = None
    for f in ("image", "originalfilename"):
        v = low.get(f)
        if v:
            b = _basename_low(v)
            if b != seen:
                toks.append(("img", b))
                seen = b
    return toks


# =====================================================================================
# 규칙
# =====================================================================================
class SigmaRule:
    """파싱 + 컴파일된 Sigma 규칙 하나."""

    def __init__(self, doc: dict, file: str = ""):
        if not isinstance(doc, dict):
            raise SigmaError("규칙 문서가 맵 형식이 아님")
        if "correlation" in doc:
            raise SigmaUnsupported("상관(correlation) 규칙")
        if "filter" in doc and "detection" not in doc:
            raise SigmaUnsupported("필터(filter) 규칙")
        title = doc.get("title")
        if not isinstance(title, str) or not title.strip():
            raise SigmaError("title 이 없음")
        det = doc.get("detection")
        if not isinstance(det, dict):
            raise SigmaError("detection 이 없거나 맵이 아님")
        if "condition" not in det:
            raise SigmaError("detection.condition 이 없음")
        self.file = file
        self.title = title.strip()
        self.id = str(doc.get("id") or "").strip()
        self.status = str(doc.get("status") or "").strip().lower()
        lvl = str(doc.get("level") or "medium").strip().lower()
        self.level = lvl if lvl in LEVEL_RANK else "medium"
        self.severity = LEVEL_SEVERITY[self.level]
        self.description = str(doc.get("description") or "").strip()
        self.author = str(doc.get("author") or "").strip()
        self.license = str(doc.get("license") or "").strip()
        self.references = [str(x) for x in (doc.get("references") or []) if x]
        fps = doc.get("falsepositives") or []
        self.falsepositives = [str(x) for x in (fps if isinstance(fps, list) else [fps]) if x]
        tags = doc.get("tags") or []
        self.tags = [str(t).strip().lower() for t in (tags if isinstance(tags, list) else [tags]) if t]
        self.mitre = []
        self.tactics = []
        for t in self.tags:
            m = _TECH_RE.match(t)
            if m:
                tech = m.group(1).upper()
                if tech not in self.mitre:
                    self.mitre.append(tech)
            elif t.startswith("attack."):
                tac = t[7:].replace("_", "-")
                if tac in TACTICS and tac not in self.tactics:
                    self.tactics.append(tac)
        ls = doc.get("logsource")
        if not isinstance(ls, dict):
            raise SigmaError("logsource 가 없음")
        self.logsource = {k: str(ls[k]).strip() for k in ("product", "category", "service") if ls.get(k)}
        if self.status in ("deprecated", "unsupported"):
            raise SigmaUnsupported(f"status: {self.status}")
        ok, why = logsource_supported(ls)
        if not ok:
            raise SigmaUnsupported(why)
        self.key = (_lower(ls.get("product")), _lower(ls.get("service")), _lower(ls.get("category")))

        cond = det.get("condition")
        conds = cond if isinstance(cond, list) else [cond]
        self.agg = None
        if any(isinstance(c, str) and "|" in c for c in conds):
            if len(conds) != 1:
                raise SigmaUnsupported("집계 조건: condition 목록과 함께 쓸 수 없음")
            base, agg_expr = split_aggregation(conds[0])
            if not base:
                raise SigmaError("집계 조건 앞에 selection 조건이 필요함")
            self.agg = Aggregation(agg_expr, det.get("timeframe"))
            cond = base
        self.selections: dict = {}
        self.sel_fields: dict = {}
        for name, val in det.items():
            if name in ("condition", "timeframe"):
                continue
            fields: list = []
            self.selections[str(name)] = compile_selection(val, fields)
            self.sel_fields[str(name)] = fields
        if not self.selections:
            raise SigmaError("selection 이 하나도 없음")
        self.condition = cond if self.agg is None else f"{cond} | {self.agg.expr}"
        self._match = compile_condition(cond, self.selections)
        self.prefilter = rule_prefilter(cond, det)
        if self.id:
            self.rule_id = "sigma." + self.id
        else:
            slug = re.sub(r"[^a-z0-9]+", "-", self.title.lower()).strip("-")
            self.rule_id = "sigma." + (slug[:60] if len(slug) >= 8
                                       else hashlib.sha1(self.title.encode("utf-8")).hexdigest()[:12])

    def matches(self, ctx: _Ctx) -> bool:
        return self._match(ctx)

    def match_event(self, ev: Event) -> bool:
        """로그 소스 확인 없이 이벤트에 직접 적용 (테스트/도구용)."""
        return self._match(_Ctx(ev, _view(ev)[1]))

    def matched_selections(self, ctx: _Ctx) -> list[str]:
        out = []
        for n, f in self.selections.items():
            try:
                if f(ctx):
                    out.append(n)
            except Exception:  # noqa: BLE001
                pass
        return out

    def evaluate(self, ev: Event, ctx: _Ctx, now: float | None = None) -> Alert | None:
        """이벤트 하나를 적용해 경보(또는 None)를 돌려준다. 집계 규칙은 기준을 넘을 때만 경보한다."""
        if not self._match(ctx):
            return None
        if self.agg is None:
            return self.to_alert(ev, ctx)
        return self._agg_alert(ev, ctx, now)

    def _agg_alert(self, ev: Event, ctx: _Ctx, now: float | None = None) -> Alert | None:
        """(이미 일치한) 이벤트를 집계 창에 넣고, 기준을 넘으면 경보를 만든다."""
        if now is None:
            now = ev.ts if isinstance(ev.ts, (int, float)) else time.time()
        hit = self.agg.feed(ctx, now)
        return self.to_alert(ev, ctx, hit) if hit else None

    def to_alert(self, ev: Event, ctx: _Ctx, agg_hit=None) -> Alert:
        names = self.matched_selections(ctx)
        shown, seen = [], set()
        for n in names:
            for fld in self.sel_fields.get(n, ()):
                k = fld.lower()
                if k in seen or k not in ctx.s:
                    continue
                seen.add(k)
                v = ctx.s[k]
                shown.append(f"{fld}={v[:200]!r}")
                if len(shown) >= 5:
                    break
        lines = [f"Sigma 규칙 '{self.title}' 에 일치했습니다.",
                 f"일치한 조건: {', '.join(names) or '-'} (조건식: {self.condition})",
                 f"수준: {LEVEL_KO[self.level]}({self.level})" + (f" / 상태: {self.status}" if self.status else "")]
        if shown:
            lines.append("주요 필드: " + ", ".join(shown))
        if agg_hit:
            lines.append(self.agg.describe(agg_hit[0], agg_hit[1]))
        if self.description:
            lines.append(f"설명: {self.description}")
        if self.falsepositives:
            lines.append("오탐 가능성: " + "; ".join(self.falsepositives))
        src = os.path.basename(self.file) if self.file else "-"
        lines.append(f"규칙 파일: {src}" + (f" (작성자: {self.author})" if self.author else ""))
        lines.append("※ Sigma 규칙 경보는 IPS 자동 차단 대상이 아닙니다.")
        return Alert(rule_id=self.rule_id, title="[Sigma] " + self.title, severity=self.severity,
                     category=self.tactics[0] if self.tactics else "sigma",
                     mitre=",".join(self.mitre[:3]), src_ip=ev.src_ip, user=ev.user, host=ev.host,
                     source=ev.source, description="\n".join(lines),
                     samples=list(agg_hit[2]) if agg_hit else [ev.raw], block=False)

    def to_dict(self) -> dict:
        return {"id": self.id, "rule_id": self.rule_id, "title": self.title, "level": self.level,
                "status": self.status, "logsource": dict(self.logsource), "file": self.file,
                "tags": list(self.tags), "mitre": list(self.mitre), "author": self.author}


# =====================================================================================
# 파일 로드
# =====================================================================================
def _deep_merge(a: dict, b: dict) -> dict:
    out = dict(a)
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def iter_rule_docs(docs):
    """다중 문서 YAML 을 규칙 문서 단위로 풀어 준다 (구형 action: global/reset/repeat 지원)."""
    glob: dict = {}
    prev = None
    for d in docs:
        if d is None:
            continue
        if not isinstance(d, dict):
            yield d
            continue
        act = d.get("action")
        if act == "global":
            glob = {k: v for k, v in d.items() if k != "action"}
            continue
        if act == "reset":
            glob = {}
            continue
        body = {k: v for k, v in d.items() if k != "action"}
        if act == "repeat" and prev is not None:
            merged = _deep_merge(prev, body)
        else:
            merged = _deep_merge(glob, body) if glob else body
        prev = merged
        yield merged


def load_file(path: str):
    """YAML 파일 하나를 읽는다.

    반환: (rules, unsupported[(file, 이유)], errors[(file, 메시지)])
    파일이 깨져 있어도 예외를 던지지 않는다.
    """
    rules, unsupported, errors = [], [], []
    try:
        with open(path, encoding="utf-8-sig") as fh:
            docs = list(yaml.load_all(fh, Loader=_YAML_LOADER))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
        errors.append((path, f"YAML 읽기 실패: {str(e).splitlines()[0] if str(e) else type(e).__name__}"))
        return rules, unsupported, errors
    for i, doc in enumerate(iter_rule_docs(docs)):
        tag = path if i == 0 else f"{path}#{i + 1}"
        try:
            rules.append(SigmaRule(doc, path))
        except SigmaUnsupported as e:
            unsupported.append((tag, str(e)))
        except SigmaError as e:
            errors.append((tag, str(e)))
        except Exception as e:  # noqa: BLE001  어떤 규칙도 로드 전체를 멈추면 안 된다
            errors.append((tag, f"규칙 처리 오류: {type(e).__name__}: {e}"))
    return rules, unsupported, errors


def iter_rule_files(paths):
    for p in paths:
        if not p:
            continue
        if os.path.isfile(p):
            yield p
        elif os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs.sort()
                for fn in sorted(files):
                    if fn.lower().endswith(RULE_EXTS):
                        yield os.path.join(root, fn)
        else:
            log.warning("Sigma 규칙 경로를 찾을 수 없음: %s", p)


# =====================================================================================
# 엔진
# =====================================================================================
class SigmaEngine:
    """Sigma 규칙 묶음을 이벤트에 적용하는 탐지기 플러그인 (engine.add_detector 용)."""

    def __init__(self, paths: list[str], min_level: str = "low", enabled: bool = True,
                 disabled_ids: set | None = None):
        self.paths = [paths] if isinstance(paths, str) else list(paths or [])
        ml = str(min_level or "low").strip().lower()
        self.min_level = ml if ml in LEVEL_RANK else "low"
        self.enabled = bool(enabled)
        self.disabled_ids = {str(x).strip() for x in (disabled_ids or ())}
        self.rules: list[SigmaRule] = []       # 실제로 적용되는 규칙
        self.all_rules: list[SigmaRule] = []   # 파싱에 성공한 모든 규칙 (비활성 포함)
        self.stats: dict = {}
        self._index: dict = {}
        self._cache: dict = {}
        self._plans: dict = {}
        self._state = (self._index, self._plans)  # load() 가 한 번에 바꿔 끼우는 (색인, 실행 계획 캐시)

    @classmethod
    def from_config(cls, cfg: dict, base_dir: str | None = None) -> "SigmaEngine":
        """설정의 sigma 절로 엔진을 만든다.

        sigma:
          enabled: true
          paths: [rules/sigma]
          min_level: low
          disabled: [<규칙 id>, ...]
        """
        s = (cfg or {}).get("sigma") or {}
        paths = s.get("paths") or ["rules/sigma"]
        if isinstance(paths, str):
            paths = [paths]
        if base_dir:
            paths = [p if os.path.isabs(p) else os.path.join(base_dir, p) for p in paths]
        return cls(paths, min_level=s.get("min_level", "low"), enabled=s.get("enabled", True),
                   disabled_ids=set(s.get("disabled") or ()))

    def _is_disabled(self, r: SigmaRule) -> bool:
        return bool(self.disabled_ids) and (r.id in self.disabled_ids or r.rule_id in self.disabled_ids)

    def load(self) -> dict:
        """규칙을 (다시) 읽는다. 처리 중인 process() 와 경쟁하지 않도록 새 색인을 만든 뒤 교체한다."""
        all_rules, active = [], []
        unsupported, errors = [], []
        reasons: Counter = Counter()
        skipped_level = skipped_disabled = duplicates = files = 0
        seen = set()
        min_rank = LEVEL_RANK[self.min_level]
        for path in iter_rule_files(self.paths):
            files += 1
            rs, un, er = load_file(path)
            unsupported += un
            errors += er
            for _, why in un:
                reasons[why.split(":")[0]] += 1
            for r in rs:
                if r.rule_id in seen:
                    duplicates += 1
                    log.warning("중복된 Sigma 규칙 id 무시: %s (%s)", r.id, path)
                    continue
                seen.add(r.rule_id)
                all_rules.append(r)
                if self._is_disabled(r):
                    skipped_disabled += 1
                elif LEVEL_RANK[r.level] < min_rank:
                    skipped_level += 1
                else:
                    active.append(r)
        index: dict = {}
        for i, r in enumerate(active):
            index.setdefault(r.key, []).append((i, r))
        for f, why in unsupported:
            log.info("Sigma 규칙 건너뜀(미지원): %s - %s", f, why)
        for f, msg in errors:
            log.warning("Sigma 규칙 오류: %s - %s", f, msg)
        self.all_rules, self.rules = all_rules, active
        plans: dict = {}
        self._index, self._cache, self._plans = index, {}, plans
        self._state = (index, plans)
        self.stats = {"files": files, "loaded": len(active), "parsed": len(all_rules),
                      "skipped_unsupported": len(unsupported), "unsupported": unsupported,
                      "unsupported_reasons": dict(reasons), "skipped_level": skipped_level,
                      "skipped_disabled": skipped_disabled, "duplicates": duplicates, "errors": errors}
        log.info("Sigma 규칙 %d개 적용 (파일 %d개, 미지원 %d개, 오류 %d개)",
                 len(active), files, len(unsupported), len(errors))
        return self.stats

    reload = load

    def _candidates(self, key) -> list[SigmaRule]:
        hit = self._cache.get(key)
        if hit is not None:
            return hit
        prods, svcs, cats = key
        found = []
        for p in (None, *prods):
            for s in (None, *svcs):
                for c in (None, *cats):
                    if p is None and s is None and c is None:
                        continue
                    found += self._index.get((p, s, c), ())
        found.sort(key=lambda x: x[0])
        rules = [r for _, r in found]
        if len(self._cache) > 4096:
            self._cache = {}
        self._cache[key] = rules
        return rules

    @staticmethod
    def _make_plan(index: dict, key):
        """logsource 키 하나의 실행 계획: (항상 검사할 규칙, {필요조건 토큰: 규칙들}). 원소는 (순번, 규칙)."""
        prods, svcs, cats = key
        found = []
        for p in (None, *prods):
            for s in (None, *svcs):
                for c in (None, *cats):
                    if p is None and s is None and c is None:
                        continue
                    found += index.get((p, s, c), ())
        found.sort(key=lambda x: x[0])
        always, buckets = [], {}
        for item in found:
            pf = item[1].prefilter
            if pf:
                for tok in pf:
                    buckets.setdefault(tok, []).append(item)
            else:
                always.append(item)
        return tuple(always), buckets

    def process(self, ev: Event) -> list[Alert]:
        index, plans = self._state
        if not self.enabled or not index:
            return []
        key, flat = _view(ev)
        plan = plans.get(key)
        if plan is None:
            plan = self._make_plan(index, key)
            if len(plans) > 4096:
                plans.clear()
            plans[key] = plan
        always, buckets = plan
        if not always and not buckets:
            return []
        ctx = _Ctx(ev, flat)
        extra = None
        if buckets:
            for tok in event_prefilter_tokens(ctx.low):
                b = buckets.get(tok)
                if b:
                    extra = b if extra is None else sorted(set(extra) | set(b), key=lambda x: x[0])
        out = []
        for seq in (always, extra or ()):
            for i, r in seq:
                try:
                    if r._match(ctx):
                        a = r.to_alert(ev, ctx) if r.agg is None else r._agg_alert(ev, ctx)
                        if a is not None:
                            out.append((i, a))
                except Exception as e:  # noqa: BLE001  규칙 하나의 오류가 다른 규칙을 막으면 안 된다
                    log.debug("Sigma 규칙 실행 오류(%s): %s", r.rule_id, e)
        if len(out) > 1 and extra:
            out.sort(key=lambda x: x[0])  # 규칙 순서대로 (사전 거르기 없을 때와 같은 순서)
        alerts = [a for _, a in out]
        if ctx.trunc is not None:
            alerts.append(self._unchecked_alert(ev, ctx.trunc))
        return alerts

    @staticmethod
    def _unchecked_alert(ev: Event, trunc) -> Alert:
        """정규식 검사가 시간 상한이나 범위 상한에 걸려 값의 가운데를 다 보지 못했음을 알리는 경보.

        느린 정규식이 오래 걸리는 글자로 값을 길게 채우거나 값을 아주 길게 만들면 검사를 끝까지 못 하게
        만들 수 있다. 그런 값은 '검사했는데 이상 없음'이 아니므로, 조용히 넘기지 않고 경보로 남겨 사람이 보게 한다.

        설명 글은 매번 같게 둔다. 엔진은 주소·계정이 없는 경보를 (룰, 서버, 설명 앞부분)으로 묶는데,
        설명에 길이나 멈춘 위치처럼 매번 달라지는 숫자가 있으면 같은 일이 경보 여러 건으로 쪼개진다.
        숫자는 표본(samples) 첫 줄에 적는다.
        """
        n, pos = trunc
        return Alert(rule_id="sigma.unchecked_long_value", title="[Sigma] 너무 길어 끝까지 검사하지 못한 값",
                     severity=2, category="defense-evasion", mitre="T1027", src_ip=ev.src_ip, user=ev.user,
                     host=ev.host, source=ev.source,
                     description=("아주 긴 값을 정규식 규칙으로 검사하다가 시간 또는 범위 상한에 걸려 가운데 부분을 "
                                  "다 보지 못했습니다(앞부분과 끝부분은 검사함). 의미 없는 글자를 길게 "
                                  "채워 탐지를 피하려는 시도일 수 있으니 원본 줄을 확인하세요. "
                                  "값의 길이와 검사가 멈춘 위치는 표본 첫 줄에 있습니다.\n"
                                  "※ Sigma 규칙 경보는 IPS 자동 차단 대상이 아닙니다."),
                     samples=[f"값 길이 {n}자, {pos}자 이후의 가운데 부분을 검사하지 못함",
                              (ev.raw or ev.message or "")[:500]], block=False)

    def rule_list(self) -> list[dict]:
        """UI 용 규칙 목록 (비활성 규칙 포함, enabled 로 구분)."""
        active = {id(r) for r in self.rules}
        out = []
        for r in self.all_rules:
            d = r.to_dict()
            d["enabled"] = id(r) in active
            out.append(d)
        return out
